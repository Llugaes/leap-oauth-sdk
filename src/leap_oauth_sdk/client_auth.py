"""Policies, verified client identities and durable device-session envelopes."""

from __future__ import annotations

import json
import ssl
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, cast

import jwt

from ._client import Transport, send_transport
from .device import PRINCIPAL_DEVICE_PATH, ROOT_REFRESH_PATHS, ROOT_REVOKE_PATHS, access_token
from .employee import User
from .errors import Forbidden, InvalidResponse, OAuthSDKError, ReauthRequired, Retryable
from .native import NativeIdentity
from .runtime import AppRuntime
from .web_entry import BrowserCredentials

SAKAMOTO_CONTRACTS = frozenset({"principal_v1", "feishu_native_v2"})
PORTABLE_CONTRACT = "provider_session"
ROOT_CONTRACTS = SAKAMOTO_CONTRACTS | {PORTABLE_CONTRACT}
_PURPOSES = frozenset({"access", "entitlement_probe"})
_CREDENTIAL_PREFIX = "provider:"


def _object(value: object) -> Mapping[str, Any]:
    return cast(Mapping[str, Any], value) if isinstance(value, Mapping) else {}


class AuthorityResponseError(OAuthSDKError):
    """Status and machine code of a bounded legacy authority response."""

    def __init__(self, code: str, status: int, *, barrier_exact: bool) -> None:
        super().__init__(code, "authority request returned an error")
        self.upstream_status = status
        self.barrier_exact = barrier_exact


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> Any:
    raise ValueError("nonfinite value")


def authority_json(
    transport: Transport,
    base: str,
    method: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Read a legacy authority route without repeating a failed transport call."""
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        raise InvalidResponse("request_invalid", "authority route is invalid")
    body = json.dumps(dict(payload or {}), separators=(",", ":")).encode("utf-8")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, content = send_transport(transport, method, base + path, headers, body)
    if not 200 <= status < 300:
        code = "redirect_blocked" if 300 <= status < 400 else "upstream_error"
        exact = False
        try:
            detail = json.loads(
                content, object_pairs_hook=_unique_object, parse_constant=_reject_constant
            )
            exact = status == 503 and detail == {"detail": {"code": "identity_cutover_in_progress"}}
            body_object = _object(detail)
            fields = _object(body_object.get("detail")) or body_object
            code = str(fields.get("code") or fields.get("error") or code)
        except (UnicodeError, ValueError, TypeError):
            pass
        raise AuthorityResponseError(code, status, barrier_exact=exact)
    try:
        value = json.loads(content)
    except (UnicodeError, ValueError) as exc:
        raise InvalidResponse("response_invalid", "authority response is invalid") from exc
    if not isinstance(value, dict):
        raise InvalidResponse("response_invalid", "authority response must be an object")
    return cast(dict[str, Any], value)


def bind_provider_credential(value: str, provider: str | None) -> str:
    """Keep an opaque credential on its selected provider across requests."""
    return value if provider is None else f"{_CREDENTIAL_PREFIX}{provider}:{value}"


def read_provider_credential(value: str, provider: str | None) -> str:
    if provider is None and not value.startswith(_CREDENTIAL_PREFIX):
        return value
    if provider is not None:
        prefix = f"{_CREDENTIAL_PREFIX}{provider}:"
        if value.startswith(prefix) and len(value) > len(prefix):
            return value[len(prefix) :]
    raise ReauthRequired("credential_provider_mismatch", "credential belongs to another provider")


def read_browser_refresh_token(value: str, provider: str | None) -> str:
    try:
        token = read_provider_credential(value, provider)
    except ReauthRequired as exc:
        raise ReauthRequired(
            "browser_session_invalid", "browser credential belongs to another authority"
        ) from exc
    if provider is None and not token.startswith("brt1."):
        raise InvalidResponse("request_invalid", "browser refresh credential is invalid")
    return token


@dataclass(frozen=True, slots=True)
class ResourcePolicy:
    issuer: str
    audience: str
    resource: str | None
    contract: str
    feishu_tenant: str | None = None


def validate_resource_policy(
    policy: object, *, issuer: str, audience: str, resource: str | None, default_selected: bool
) -> ResourcePolicy:
    if (
        not isinstance(policy, ResourcePolicy)
        or policy.contract not in (SAKAMOTO_CONTRACTS if default_selected else {PORTABLE_CONTRACT})
        or policy.audience != audience
        or policy.resource != resource
        or not isinstance(cast(object, policy.issuer), str)
        or not policy.issuer
        or policy.issuer != policy.issuer.strip()
        or (default_selected and policy.issuer != issuer)
    ):
        raise InvalidResponse("resource_metadata_invalid", "resource identity metadata is invalid")
    return policy


def parse_resource_policy(
    payload: Mapping[str, Any],
    *,
    issuer: str,
    audience: str,
    resource: str | None = None,
    purpose: str = "access",
) -> ResourcePolicy:
    """Check the exact resource contract returned by the default authority."""
    contract = payload.get("sakamoto_identity_contract")
    tenant = payload.get("feishu_tenant")
    purposes = payload.get("allowed_purposes")
    if (
        payload.get("issuer") != issuer
        or payload.get("audience") != audience
        or (resource is not None and payload.get("resource") != resource)
        or not isinstance(contract, str)
        or contract not in SAKAMOTO_CONTRACTS
        or not isinstance(purposes, list)
        or any(
            not isinstance(item, str) or item not in _PURPOSES
            for item in cast(list[object], purposes)
        )
        or purpose not in purposes
        or (
            contract == "feishu_native_v2"
            and (not isinstance(tenant, str) or not tenant or tenant != tenant.strip())
        )
    ):
        raise InvalidResponse("resource_metadata_invalid", "resource identity metadata is invalid")
    return ResourcePolicy(
        issuer, audience, resource, contract, tenant if isinstance(tenant, str) else None
    )


_PolicyKey = tuple[str, str, str | None, str]


class ResourcePolicyCache:
    """A bounded cache of public policy only, partitioned by issuer and purpose."""

    def __init__(self, ttl_seconds: float, *, capacity: int = 256) -> None:
        self._ttl = ttl_seconds
        self._capacity = max(1, capacity)
        self._entries: OrderedDict[_PolicyKey, tuple[float, ResourcePolicy]] = OrderedDict()
        self._lock = Lock()

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def get(
        self, key: _PolicyKey, *, fresh: bool, load: Callable[[], ResourcePolicy]
    ) -> ResourcePolicy:
        if not fresh:
            with self._lock:
                entry = self._entries.get(key)
                if entry is not None and time.monotonic() < entry[0]:
                    self._entries.move_to_end(key)
                    return entry[1]
        policy = load()
        with self._lock:
            self._entries[key] = (time.monotonic() + self._ttl, policy)
            self._entries.move_to_end(key)
            if len(self._entries) > self._capacity:
                self._entries.popitem(last=False)
        return policy


@dataclass(frozen=True, slots=True)
class ClientIdentity:
    """Verified identity data for application-owned roles and policy."""

    subject_id: str
    root_contract: str
    display_name: str | None = None
    email: str | None = None
    browser_session_id: str | None = field(default=None, repr=False)
    expires_at: int | None = None
    barrier_local: bool = False
    client_id: str | None = None
    source_channel: str | None = None
    actor_present: bool = False
    issued_at: int | None = None
    browser_session_present: bool = False
    owner_check: Callable[[], bool] | None = field(default=None, repr=False, compare=False)
    audience: str | None = None
    purpose: str = "access"
    username: str | None = field(default=None, kw_only=True, compare=False)

    def require(self, *, audience: str, browser: bool, default_selected: bool) -> None:
        if (
            not self.subject_id
            or self.subject_id != self.subject_id.strip()
            or len(self.subject_id) > 255
            or self.root_contract not in ROOT_CONTRACTS
            or (self.root_contract == PORTABLE_CONTRACT) == default_selected
            or self.purpose != "access"
        ):
            raise ReauthRequired("authentication_required", "root identity is invalid")
        if not default_selected and (
            self.audience != audience
            or type(self.expires_at) is not int
            or self.expires_at <= time.time()
        ):
            raise ReauthRequired("authentication_required", "root identity binding is invalid")
        if browser and (not self.browser_session_id or self.actor_present):
            raise Forbidden("human_browser_session_required", "human browser session required")


def read_client_identity(
    runtime: AppRuntime,
    default: Callable[..., ClientIdentity],
    token: str,
    *,
    audience: str,
    require_browser: bool,
) -> ClientIdentity:
    """Dispatch verification and enforce the credential profile expected at this entry."""
    with runtime.pin() as selected:
        identity = selected.call(
            "resource.verify",
            default,
            token,
            audience=audience,
            require_browser=require_browser,
        )
        if not isinstance(cast(object, identity), ClientIdentity):
            raise InvalidResponse("response_invalid", "root identity proof is invalid")
        identity.require(
            audience=audience,
            browser=require_browser,
            default_selected=selected.provider is None,
        )
        runtime.require_unscoped_account(identity.subject_id)
        return identity


def client_owner_check(
    runtime: AppRuntime,
    identity: ClientIdentity,
    *,
    authority: str,
    audience: str,
) -> Callable[[], bool] | None:
    """Create a live role check for a direct verified identity in the selected authority."""
    if identity.root_contract != PORTABLE_CONTRACT or identity.actor_present:
        return None
    selection = runtime.snapshot()
    if selection.provider is None:
        return None
    try:
        employee = User(authority, identity.subject_id, username=identity.username)
    except ValueError:
        return None

    def check() -> bool:
        with runtime.pin() as current:
            if current.provider is not selection.provider:
                return False
            try:
                identity.require(audience=audience, browser=False, default_selected=False)
            except OAuthSDKError:
                return False
            from .employment import resolve_employee

            try:
                resolve_employee(employee, issued_at=identity.issued_at, check_time=True)
                return runtime.is_central_owner(employee)
            except OAuthSDKError:
                return False

    return check


def verify_portable_browser_session(
    session: object,
    *,
    audience: str,
    client_id: str,
    verify: Callable[[str], ClientIdentity],
) -> BrowserCredentials:
    if not isinstance(session, BrowserCredentials):
        raise InvalidResponse("browser_credentials_invalid", "invalid browser credentials")
    session.require_live()
    proof = verify(session.access_token)
    proof.require(audience=audience, browser=True, default_selected=False)
    if (
        session.audience != audience
        or session.client_id != client_id
        or proof.subject_id != session.user.account
        or proof.username != session.user.username
        or proof.browser_session_id != session.session_id
        or proof.client_id != session.client_id
        or proof.expires_at != session.expires_at
        or session.expires_at > session.auth_expires_at
    ):
        raise ReauthRequired("browser_session_mismatch", "browser credential binding mismatch")
    return session


def require_online_browser(
    payload: Mapping[str, Any],
    *,
    subject: str,
    audience: str,
) -> None:
    if (
        payload.get("active") is not True
        or payload.get("subject_id") != subject
        or payload.get("audience") != audience
    ):
        raise ReauthRequired(
            "browser_session_mismatch", "browser session does not match the credential"
        )


def browser_claim_binding(
    payload: Mapping[str, Any],
    *,
    client_id: object,
    redirect_uri: object,
    resource: object,
    native: bool,
    max_ttl: int,
) -> tuple[str, int]:
    source = _object(payload.get("source"))
    issued, nbf, expires, session_id = (
        payload.get(key) for key in ("iat", "nbf", "exp", "browser_sid")
    )
    if (
        not native
        or source.get("channel") != "feishu_oauth"
        or "act" in payload
        or payload.get("purpose") != "access"
        or type(issued) is not int
        or type(nbf) is not int
        or type(expires) is not int
        or not 0 < expires - issued <= max_ttl
        or not isinstance(session_id, str)
        or not session_id
        or session_id != session_id.strip()
    ):
        raise Forbidden("human_browser_session_required", "human browser session required")
    for claim, expected in (
        ("browser_client_id", client_id),
        ("browser_redirect_uri", redirect_uri),
        ("browser_resource", resource),
    ):
        if not isinstance(expected, str) or not expected or payload.get(claim) != expected:
            raise Forbidden("human_browser_session_required", "browser binding required")
    if payload.get("client_id") != client_id:
        raise Forbidden("human_browser_session_required", "browser client binding required")
    return session_id, expires


def legacy_root_subject(
    payload: Mapping[str, Any],
    *,
    max_ttl: int,
    legacy_until: int,
    services_only: bool,
) -> str:
    def invalid(message: str) -> ReauthRequired:
        return ReauthRequired("authentication_required", message)

    if payload.get("ver") != "sakamoto_access_token.v1" or payload.get("status") != "active":
        raise invalid("root token contract is invalid")
    if payload.get("principal_type") not in {"service", "bot"}:
        raise invalid("legacy human root authentication retired")
    if any(type(payload.get(key)) is not int for key in ("iat", "nbf", "exp")):
        raise invalid("root token timestamps are invalid")
    source = _object(payload.get("source"))
    legacy = payload["exp"] - payload["iat"] > max_ttl or (
        source.get("channel") == "device" and not payload.get("sid")
    )
    if legacy and time.time() >= legacy_until:
        raise invalid("legacy root session migration window ended")
    if payload.get("purpose", "access") != "access":
        raise invalid("probe credential cannot access the application")
    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip() or len(subject.strip()) > 255:
        raise invalid("root token verification failed")
    return subject.strip()


def require_device_route(endpoint: object, *, revoke: bool = False) -> None:
    if endpoint is not None and (
        not isinstance(endpoint, str)
        or endpoint not in (ROOT_REVOKE_PATHS if revoke else ROOT_REFRESH_PATHS)
    ):
        raise InvalidResponse("request_invalid", "root device endpoint is invalid")


def root_session_envelope(response: Mapping[str, Any]) -> str | dict[str, Any]:
    """Retain legacy storage bytes and allow endpoint-free, authority-bound sessions."""
    token = access_token(response)
    renewal = response.get("root_session")
    contract = response.get("identity_contract", "principal_v1")
    if not isinstance(contract, str) or contract not in ROOT_CONTRACTS:
        raise InvalidResponse("response_invalid", "root identity contract is invalid")
    if renewal is None and contract in SAKAMOTO_CONTRACTS:
        return token
    access = response.get("access_token")
    if not isinstance(renewal, Mapping) or not isinstance(access, Mapping):
        raise InvalidResponse("response_invalid", "root renewal response is invalid")
    renewal = cast(Mapping[str, Any], renewal)
    access = cast(Mapping[str, Any], access)
    client_id, secret = renewal.get("client_id"), renewal.get("refresh_token")
    if not isinstance(client_id, str) or not client_id or not isinstance(secret, str) or not secret:
        raise InvalidResponse("response_invalid", "root renewal response is incomplete")
    if type(access.get("expires_at")) is not int or type(renewal.get("expires_at")) is not int:
        raise InvalidResponse("response_invalid", "root renewal expiry is invalid")
    envelope = {
        "access_token": token,
        "expires_at": access["expires_at"],
        "client_id": client_id,
        "refresh_token": secret,
        "session_expires_at": renewal["expires_at"],
        "identity_contract": contract,
    }
    refresh, revoke = renewal.get("refresh_endpoint"), renewal.get("revoke_endpoint")
    if contract == PORTABLE_CONTRACT:
        authority = response.get("authority")
        if (
            not isinstance(authority, str)
            or not authority
            or authority != authority.strip()
            or refresh is not None
            or revoke is not None
        ):
            raise InvalidResponse("response_invalid", "provider session binding is invalid")
        envelope["authority"] = authority
        subject = response.get("subject_id")
        if subject is not None:
            if not isinstance(subject, str) or not subject or subject != subject.strip():
                raise InvalidResponse("response_invalid", "provider session subject is invalid")
            envelope["subject_id"] = subject
        return envelope
    if contract == "principal_v1":
        refresh = refresh or PRINCIPAL_DEVICE_PATH + "/refresh"
        revoke = revoke or PRINCIPAL_DEVICE_PATH + "/session/revoke"
    if (
        not isinstance(refresh, str)
        or refresh not in ROOT_REFRESH_PATHS
        or not isinstance(revoke, str)
        or revoke not in ROOT_REVOKE_PATHS
        or refresh.removesuffix("/refresh") != revoke.removesuffix("/session/revoke")
    ):
        raise InvalidResponse("response_invalid", "root renewal endpoints are invalid")
    envelope.update(refresh_endpoint=refresh, revoke_endpoint=revoke)
    return envelope


def bind_portable_session(response: Mapping[str, Any], policy: ResourcePolicy) -> None:
    if (response.get("identity_contract") == PORTABLE_CONTRACT) != (
        policy.contract == PORTABLE_CONTRACT
    ):
        raise ReauthRequired("root_contract_mismatch", "root session authority does not match")
    if policy.contract == PORTABLE_CONTRACT:
        envelope = root_session_envelope(response)
        if (
            not isinstance(envelope, dict)
            or envelope.get("identity_contract") != PORTABLE_CONTRACT
            or envelope.get("authority") != policy.issuer
        ):
            raise ReauthRequired("root_contract_mismatch", "root session authority does not match")


def verify_portable_session(
    response: Mapping[str, Any],
    policy: ResourcePolicy,
    *,
    verify: Callable[[str], ClientIdentity],
    previous_subject: str | None = None,
) -> dict[str, Any]:
    """Validate the authority, bearer and device binding before persisting a response."""
    bind_portable_session(response, policy)
    if policy.contract != PORTABLE_CONTRACT:
        return dict(response)
    envelope = root_session_envelope(response)
    assert isinstance(envelope, dict)
    proof = verify(envelope["access_token"])
    proof.require(audience=policy.audience, browser=False, default_selected=False)
    if (
        proof.actor_present
        or proof.browser_session_id
        or proof.browser_session_present
        or proof.client_id != envelope["client_id"]
        or proof.expires_at != envelope["expires_at"]
        or envelope["expires_at"] > envelope["session_expires_at"]
        or (previous_subject is not None and previous_subject != proof.subject_id)
    ):
        raise ReauthRequired("root_contract_mismatch", "root device session binding does not match")
    return {**response, "subject_id": proof.subject_id}


def require_session_policy(envelope: Mapping[str, Any], policy: ResourcePolicy) -> None:
    stored = envelope.get("identity_contract", "principal_v1")
    if (stored == PORTABLE_CONTRACT or policy.contract == PORTABLE_CONTRACT) and (
        stored != policy.contract or envelope.get("authority") != policy.issuer
    ):
        raise ReauthRequired("root_contract_mismatch", "root session authority does not match")


def require_session_dispatch(envelope: Mapping[str, Any], *, default_selected: bool) -> None:
    portable = envelope.get("identity_contract") == PORTABLE_CONTRACT
    if portable == default_selected or (
        portable
        and any(envelope.get(key) is not None for key in ("refresh_endpoint", "revoke_endpoint"))
    ):
        raise ReauthRequired("root_contract_mismatch", "root session belongs to another provider")


def refresh_retryable(code: str, status: int | None) -> bool:
    """Retry only errors for which native rotation supports receipt recovery."""
    return code in {
        "network_error",
        "refresh_rotation_in_progress",
        "root_verification_unavailable",
        "root_verification_tls_failed",
    } or (status == 503 and code == "temporarily_unavailable")


def _native_root_error(exc: Exception) -> str:
    """只暴露固定分类，不输出底层异常文本、响应或票据。"""
    current: BaseException | None = exc
    for _ in range(8):
        if current is None:
            break
        if isinstance(current, jwt.ImmatureSignatureError):
            return "root_token_not_yet_valid"
        if isinstance(current, jwt.ExpiredSignatureError):
            return "root_token_expired"
        if isinstance(current, jwt.InvalidSignatureError):
            return "root_token_signature_invalid"
        if isinstance(current, (jwt.InvalidIssuerError, jwt.InvalidAudienceError)):
            return "root_token_namespace_mismatch"
        if isinstance(current, ssl.SSLCertVerificationError):
            return "root_verification_tls_failed"
        code = getattr(current, "code", "")
        if code in {"native_token_invalid_tenant", "native_token_invalid_namespace"}:
            return "root_token_namespace_mismatch"
        if code == "native_person_inactive":
            return "root_person_inactive"
        if code == "native_token_purpose_rejected":
            return "root_token_purpose_invalid"
        if code in {
            "native_token_invalid_source",
            "native_token_invalid_actor",
            "native_token_invalid_actor_client_binding",
        }:
            return "root_token_source_invalid"
        if code in {
            "native_token_invalid_subject",
            "native_token_invalid_person",
            "native_token_invalid_status",
            "native_token_invalid_union_id",
        }:
            return "root_token_person_invalid"
        if code in {
            "access_token_key_not_found",
            "access_token_kid_required",
            "access_token_alg_rejected",
        }:
            return "root_token_key_invalid"
        if isinstance(current, jwt.InvalidTokenError) or code in {
            "native_token_invalid_header",
            "native_token_invalid_profile",
            "native_token_invalid_time",
            "native_token_invalid_lifetime",
            "native_token_invalid_client_id",
            "native_token_invalid_name",
            "native_token_invalid_email",
            "native_token_invalid_username",
        }:
            return "root_token_format_invalid"
        current = current.__cause__
    return "root_token_invalid"


def verify_device_response(
    payload: Mapping[str, Any],
    *,
    contract: str,
    verify: Callable[[str], NativeIdentity],
    clock_wait_seconds: int = 0,
    sleep: Callable[[float], None] = time.sleep,
    diagnostic_codes: bool = False,
) -> None:
    """Verify native response-to-token binding after the device envelope check."""
    from .device import validate_device_contract

    validate_device_contract(payload, contract)
    if contract != "feishu_native_v2":
        return
    access = cast(Mapping[str, Any], payload["access_token"])
    for attempt in range(clock_wait_seconds + 1):
        try:
            identity = verify(access_token(payload))
            break
        except Exception as exc:
            code = _native_root_error(exc)
            if code == "root_token_not_yet_valid" and attempt < clock_wait_seconds:
                sleep(1)
                continue
            if isinstance(exc, Retryable):
                retry_code = (
                    code
                    if diagnostic_codes and code == "root_verification_tls_failed"
                    else "root_verification_unavailable"
                )
                raise Retryable(retry_code, "native root verification unavailable") from exc
            raise ReauthRequired(
                code if diagnostic_codes else "root_token_invalid",
                "native root verification failed",
            ) from exc
    else:
        raise AssertionError("device certificate validation did not finish")
    renewal = _object(payload.get("root_session"))
    person = _object(payload.get("person"))
    if identity.source.get("channel") != "feishu_oauth":
        cause = "root_response_channel_mismatch"
    elif (
        type(access.get("expires_at")) is not int or access.get("expires_at") != identity.expires_at
    ):
        cause = "root_response_expiry_mismatch"
    elif renewal.get("client_id") != identity.client_id:
        cause = "root_response_client_mismatch"
    elif "username" in person and person["username"] != identity.username:
        cause = "root_response_username_mismatch"
    else:
        return
    raise ReauthRequired(
        cause if diagnostic_codes else "root_token_invalid", "native root response binding mismatch"
    )


def renewal_successor(
    envelope: Mapping[str, Any],
    response: Mapping[str, Any],
    contract: str,
) -> str | None:
    """Return only a same-family replacement received before access verification."""
    if (
        contract != "feishu_native_v2"
        or envelope.get("identity_contract") != contract
        or response.get("identity_contract") != contract
    ):
        return None
    renewal = _object(response.get("root_session"))
    if not renewal or renewal.get("client_id") != envelope.get("client_id"):
        return None
    before = refresh_family(envelope.get("refresh_token"))
    after = refresh_family(renewal.get("refresh_token"))
    if (
        before is None
        or before != after
        or any(
            renewal.get(key) is not None and renewal[key] != envelope.get(key)
            for key in ("refresh_endpoint", "revoke_endpoint")
        )
    ):
        return None
    return cast(str, renewal["refresh_token"])


def refresh_family(token: object) -> tuple[str, str] | None:
    if not isinstance(token, str):
        return None
    parts = token.split(".", 2)
    if len(parts) != 3 or parts[0] not in {"drt1", "nrt2"} or not all(parts):
        return None
    return parts[0], parts[1]
