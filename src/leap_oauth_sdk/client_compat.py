"""Provider-selected compatibility client for established device and resource flows."""

from __future__ import annotations

import json
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NoReturn, cast

from .client_auth import (
    PORTABLE_CONTRACT,
    SAKAMOTO_CONTRACTS,
    AuthorityResponseError,
    ClientIdentity,
    ResourcePolicy,
    ResourcePolicyCache,
    authority_json,
    parse_resource_policy,
    refresh_family,
    refresh_retryable,
    renewal_successor,
    require_device_route,
    require_session_dispatch,
    require_session_policy,
    validate_resource_policy,
    verify_device_response,
    verify_portable_session,
)
from .delegation import DelegationClient
from .device import (
    PRINCIPAL_DEVICE_PATH,
    DeviceClient,
    DeviceStart,
    access_token,
    validate_device_start,
    wait_for_device,
)
from .employee import User, validate_key
from .errors import Forbidden, InvalidResponse, OAuthSDKError, ReauthRequired, Retryable
from .native import NativeIdentity
from .profiles import user_profile
from .runtime import AppRuntime

DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0


def exact_directory_rows(accounts: Sequence[str], rows: object) -> dict[str, Mapping[str, Any]]:
    """Index legacy validation responses by exact submitted account, allowing missing rows."""
    if not isinstance(rows, list):
        raise ValueError("Expected a list of directory rows")
    requested = set(accounts)
    indexed: dict[str, Mapping[str, Any]] = {}
    for value in cast(list[object], rows):
        if not isinstance(value, Mapping):
            raise ValueError("Expected a directory row")
        row = cast(Mapping[str, Any], value)
        account = validate_key(row.get("subject_id"), "directory account")
        if account not in requested or account in indexed:
            raise ValueError("Unexpected or duplicate directory account")
        indexed[account] = row
    return indexed


def directory_user(authority: str, account: str, row: Mapping[str, Any]) -> User:
    """Project a picker or validation response for display, without inferring identity."""
    sources = [row]
    for key in ("principal", "directory_user"):
        nested = row.get(key)
        if isinstance(nested, Mapping):
            sources.append(cast(Mapping[str, Any], nested))
    # Legacy picker rows carry a null subject until the selection is resolved.
    for source in sources:
        if source.get("subject_id") not in (None, account) or source.get("authority") not in (
            None,
            authority,
        ):
            return User(authority, account)

    def text(field: str) -> str | None:
        for source in sources:
            value = source.get(field)
            if isinstance(value, str) and value.strip():
                return value
        return None

    path = row.get("department_path")
    if not isinstance(path, (list, tuple)) or not path:
        department = text("department")
        path = (department,) if department else ()
    return user_profile(
        User(
            authority,
            account,
            text("display_name") or text("name"),
            text("email"),
            department_path=tuple(cast(Sequence[str], path)),
        )
    )


class SakamotoClientError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "sakamoto_error",
        status: int | None = None,
        barrier_exact: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.barrier_exact = barrier_exact
        self.response: Mapping[str, Any] | None = None


class RootContractChanged(SakamotoClientError):
    """A response kept only in memory until fresh authoritative metadata is read."""

    def __init__(self, response: Mapping[str, Any]):
        super().__init__("root identity contract changed", code="root_contract_changed")
        self.response = response


Transport = Callable[..., Any]


class SakamotoClient:
    """Sakamoto defaults with alternative providers dispatched by the application runtime."""

    native_diagnostic_codes = False
    native_clock_wait_seconds = 0

    def __init__(
        self,
        base_url: str,
        *,
        runtime: AppRuntime,
        verify_native: Callable[[str, str, str, str, str], NativeIdentity],
        http_transport: Transport,
        audience: str,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        identity_contract: str | None = None,
        expected_feishu_tenant: str | None = None,
        jwks_url: str | None = None,
        issuer: str | None = None,
        on_root_response: Callable[[Mapping[str, Any]], None] | None = None,
        allowed_audiences: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    ) -> None:
        contract = "feishu_native_v2" if identity_contract is None else identity_contract
        if contract not in {"principal_v1", "feishu_native_v2", PORTABLE_CONTRACT}:
            raise SakamotoClientError(
                "identity contract is invalid", code="identity_contract_invalid"
            )
        self._runtime = runtime
        self._verify_native = verify_native
        self._on_root_response = on_root_response
        self.identity_contract = contract
        # Device login defaults to native. Machine brokers may still use the original endpoint.
        self._delegation_contract = "principal_v1" if identity_contract is None else contract
        self.audience = audience
        self.allowed_audiences = None if allowed_audiences is None else frozenset(allowed_audiences)
        self.issuer = issuer or base_url.rstrip("/")
        self.expected_feishu_tenant = expected_feishu_tenant
        self.jwks_url = jwks_url or self.issuer + "/.well-known/jwks.json"
        self.device_prefix = (
            "/api/v2/feishu/device" if contract == "feishu_native_v2" else "/api/identity/device"
        )
        parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise SakamotoClientError("Sakamoto URL is invalid", code="url_invalid")
        self.base_url = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", "")
        )
        self.http_transport = http_transport
        self.timeout = timeout
        self._device_client = self._new_device_client()

    def _sdk_transport(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        try:
            return self.http_transport(method, url, *args, **kwargs)
        except SakamotoClientError as exc:
            if exc.status in {400, 401}:
                error: OAuthSDKError = ReauthRequired(exc.code, str(exc))
            elif exc.status == 403:
                error = Forbidden(exc.code, str(exc))
            elif exc.status in {408, 425, 429} or (exc.status is not None and exc.status >= 500):
                error = Retryable(exc.code, str(exc))
            else:
                error = InvalidResponse(exc.code, str(exc))
            error.__dict__["upstream_status"] = exc.status
            error.__dict__["sakamoto_error"] = exc
            raise error from exc

    def _raise_sdk_error(self, exc: OAuthSDKError) -> NoReturn:
        response = getattr(exc, "response", None)
        if isinstance(response, Mapping):
            raise RootContractChanged(cast(Mapping[str, Any], response)) from exc
        original = getattr(exc, "sakamoto_error", None)
        if isinstance(original, SakamotoClientError):
            raise original
        raise SakamotoClientError(
            str(exc),
            code=getattr(exc, "code", "sakamoto_error"),
            status=getattr(exc, "status", None),
        ) from exc

    def _new_device_client(self) -> DeviceClient:
        return DeviceClient(
            self.base_url,
            identity_contract="principal_v1"
            if self.identity_contract == PORTABLE_CONTRACT
            else self.identity_contract,
            audience=self.audience,
            timeout=self.timeout,
            http_transport=self._sdk_transport,
        )

    def _delegation_client(self) -> DelegationClient:
        return DelegationClient(
            self.base_url,
            identity_contract=self._delegation_contract,
            allowed_audiences=self.allowed_audiences,
            timeout=self.timeout,
            http_transport=self._sdk_transport,
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        try:
            return authority_json(
                self.http_transport, self.base_url, method, path, payload=payload, token=token
            )
        except AuthorityResponseError as exc:
            raise SakamotoClientError(
                str(exc), code=exc.code, status=exc.upstream_status, barrier_exact=exc.barrier_exact
            ) from exc
        except OAuthSDKError as exc:
            self._raise_provider_error(exc)

    def browser_session(self, token: str) -> dict[str, Any]:
        return self._request("POST", "/api/identity/browser/session", token=token)

    def logout_browser(self, token: str, scope: str) -> dict[str, Any]:
        return self._request(
            "POST", "/api/identity/browser/logout", payload={"scope": scope}, token=token
        )

    def exchange_browser_credential(self, data: Mapping[str, str]) -> dict[str, Any]:
        status, _, body = self.http_transport(
            "POST",
            self.base_url + "/api/oauth/token",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body=urllib.parse.urlencode(data).encode("utf-8"),
        )
        if status != 200:
            code = "sakamoto_error"
            try:
                error = json.loads(body)
                if isinstance(error, dict):
                    error = cast(dict[str, Any], error)
                    code = str(error.get("error") or code)
                    if (
                        code == "temporarily_unavailable"
                        and error.get("error_description") == "refresh_rotation_in_progress"
                    ):
                        code = "refresh_rotation_in_progress"
            except (ValueError, TypeError):
                pass
            raise SakamotoClientError("浏览器登录换票失败", code=code, status=status)
        try:
            result = json.loads(body)
            if not isinstance(result, dict):
                raise ValueError("invalid_response")  # noqa: TRY004
            return cast(dict[str, Any], result)
        except (ValueError, TypeError) as exc:
            raise SakamotoClientError("浏览器登录响应无效") from exc

    def _default_start_device_flow(
        self, *, audience: str | None = None, renewable_session: bool = False
    ) -> DeviceStart:
        try:
            started = self._device_client.start(
                audience=self.audience if audience is None else audience,
                renewable_session=renewable_session,
            )
        except OAuthSDKError as exc:
            self._raise_sdk_error(exc)
        return DeviceStart(
            device_code=started.device_code,
            user_code=started.user_code,
            verification_uri=started.verification_uri,
            expires_in=started.expires_in,
            interval=started.interval,
        )

    def _default_poll_device_flow(self, start: DeviceStart) -> Mapping[str, Any] | None:
        try:
            payload = self._device_client.poll(start)
        except OAuthSDKError as exc:
            self._raise_sdk_error(exc)
        if payload is None:
            return None
        self._validate_root_contract(payload)
        return payload

    def _validate_root_contract(self, payload: Mapping[str, Any]) -> None:
        def verify(token: str) -> NativeIdentity:
            return self._verify_native(
                self.issuer, self.jwks_url, self.audience, self.expected_feishu_tenant or "", token
            )

        try:
            verify_device_response(
                payload,
                contract=self.identity_contract,
                verify=verify,
                clock_wait_seconds=self.native_clock_wait_seconds,
                diagnostic_codes=self.native_diagnostic_codes,
                sleep=time.sleep,
            )
        except OAuthSDKError as exc:
            contract = payload.get("identity_contract", "principal_v1")
            if (
                exc.code == "identity_contract_mismatch"
                and contract != self.identity_contract
                and contract in SAKAMOTO_CONTRACTS
            ):
                raise RootContractChanged(payload) from exc
            self._raise_provider_error(exc)

    def wait_for_device_flow(
        self, start: DeviceStart, *, sleep: Callable[[float], None] = time.sleep
    ) -> Mapping[str, Any]:
        with self._runtime.pin():
            try:
                return wait_for_device(
                    start, self.poll_device_flow, sleep=sleep, monotonic=time.monotonic
                )
            except OAuthSDKError as exc:
                self._raise_provider_error(exc)

    @staticmethod
    def exchange_access_token(payload: Mapping[str, Any]) -> str:
        try:
            return access_token(payload)
        except OAuthSDKError as exc:
            raise SakamotoClientError(str(exc), code=exc.code) from exc

    def check_admin_principal(self, subject_id: str, *, token: str) -> bool:
        if not subject_id or not token:
            raise SakamotoClientError("admin check inputs are required", code="request_invalid")
        payload = self._request(
            "POST", "/api/identity/admin/check", payload={"subject_id": subject_id}, token=token
        )
        if not isinstance(payload.get("admin"), bool):
            raise SakamotoClientError("admin check response is invalid", code="response_invalid")
        return bool(payload["admin"])

    def search_principal_picker(self, query: str, *, token: str, limit: int = 20) -> dict[str, Any]:
        raise SakamotoClientError(
            "legacy principal picker retired; use the employee directory",
            code="principal_directory_retired",
            status=410,
        )

    def resolve_directory_principal(
        self,
        user_id: str,
        *,
        directory_user: Mapping[str, Any] | None,
        token: str,
    ) -> dict[str, Any]:
        raise SakamotoClientError(
            "legacy principal binding retired; use the employee directory",
            code="principal_directory_retired",
            status=410,
        )

    def validate_principals(self, subject_ids: list[str], *, token: str) -> dict[str, Any]:
        normalized = list(
            dict.fromkeys(subject_id.strip() for subject_id in subject_ids if subject_id.strip())
        )
        if not token:
            raise SakamotoClientError(
                "principal validation token is required", code="request_invalid"
            )
        return self._request(
            "POST", "/api/principals/validate", payload={"subject_ids": normalized}, token=token
        )

    def exchange_on_behalf_of(
        self,
        subject_token: str,
        target_audience: str,
        issue_token: str,
        *,
        ttl_seconds: int | None = None,
        purpose: str | None = None,
    ) -> str:
        try:
            return self._delegation_client().exchange(
                subject_token,
                target_audience,
                issue_token,
                ttl_seconds=ttl_seconds,
                purpose=purpose,
            )
        except OAuthSDKError as exc:
            self._raise_sdk_error(exc)

    def _default_refresh_root_session(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> dict[str, Any]:
        try:
            response = self._device_client.refresh(
                client_id=client_id, refresh_token=refresh_token, endpoint=endpoint
            )
        except OAuthSDKError as exc:
            self._raise_sdk_error(exc)
        if self._on_root_response is not None:
            self._on_root_response(response)
        self._validate_root_contract(response)
        return dict(response)

    def _default_revoke_root_session(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> dict[str, Any]:
        try:
            response = self._device_client.revoke(
                client_id=client_id, refresh_token=refresh_token, endpoint=endpoint
            )
        except OAuthSDKError as exc:
            self._raise_sdk_error(exc)
        return dict(response)

    @staticmethod
    def _raise_provider_error(error: OAuthSDKError) -> NoReturn:
        status = error.upstream_status
        if status is None and error.retryable:
            status = error.status
        raise SakamotoClientError(str(error), code=error.code, status=status) from error

    def start_device_flow(
        self, *, audience: str | None = None, renewable_session: bool = False
    ) -> DeviceStart:
        try:
            start = self._runtime.call(
                "device.start",
                self._default_start_device_flow,
                audience=self.audience if audience is None else audience,
                renewable_session=renewable_session,
            )
            return validate_device_start(start)
        except OAuthSDKError as exc:
            self._raise_provider_error(exc)

    def poll_device_flow(self, start: DeviceStart) -> Mapping[str, Any] | None:
        try:
            return self._runtime.call("device.poll", self._default_poll_device_flow, start)
        except OAuthSDKError as exc:
            self._raise_provider_error(exc)

    def refresh_root_session(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> dict[str, Any]:
        try:
            require_device_route(endpoint)
            return self._runtime.call(
                "device.refresh",
                self._default_refresh_root_session,
                client_id=client_id,
                refresh_token=refresh_token,
                endpoint=endpoint,
            )
        except OAuthSDKError as exc:
            self._raise_provider_error(exc)

    def upgrade_root_session(self, token: str, *, audience: str) -> dict[str, Any]:
        """Retired compatibility method. Start a new native device flow."""
        raise SakamotoClientError(
            "legacy device login retired; sign in with Feishu again",
            code="legacy_human_auth_retired",
            status=410,
        )

    def revoke_root_session(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> dict[str, Any]:
        try:
            require_device_route(endpoint, revoke=True)
            return self._runtime.call(
                "device.revoke",
                self._default_revoke_root_session,
                client_id=client_id,
                refresh_token=refresh_token,
                endpoint=endpoint,
            )
        except OAuthSDKError as exc:
            self._raise_provider_error(exc)


def read_client_resource_policy(
    runtime: AppRuntime,
    client: SakamotoClient,
    cache: ResourcePolicyCache,
    *,
    audience: str,
    resource: str | None,
    purpose: str,
    fresh: bool,
) -> ResourcePolicy:
    """Match the authoritative policy to the operation, credential and selected provider."""

    def default(
        *, audience: str, resource: str | None, purpose: str, fresh: bool
    ) -> ResourcePolicy:
        def load() -> ResourcePolicy:
            locator = {"resource": resource} if resource is not None else {"aud": audience}
            payload = client._request(  # pyright: ignore[reportPrivateUsage]
                "GET",
                "/api/identity/resources/metadata?" + urllib.parse.urlencode(locator),
            )
            return parse_resource_policy(
                payload,
                issuer=client.base_url,
                audience=audience,
                resource=resource,
                purpose=purpose,
            )

        return cache.get((client.base_url, audience, resource, purpose), fresh=fresh, load=load)

    try:
        with runtime.pin() as selected:
            result = selected.call(
                "resource.policy",
                default,
                audience=audience,
                resource=resource,
                purpose=purpose,
                fresh=fresh,
            )
            return validate_resource_policy(
                result,
                issuer=client.base_url,
                audience=audience,
                resource=resource,
                default_selected=selected.provider is None,
            )
    except OAuthSDKError as exc:
        raise SakamotoClientError(str(exc), code=exc.code, status=exc.upstream_status) from exc


class ContinuitySakamotoClient(SakamotoClient):
    """Compatibility for native CLI rotation and diagnostics."""

    native_diagnostic_codes = True

    def _sdk_error(self, exc: OAuthSDKError) -> SakamotoClientError:
        code = str(getattr(exc, "code", "sakamoto_error"))
        if code == "auth_upstream_unavailable":
            code = "network_error"
        status = getattr(exc, "upstream_status", None)
        message = (
            "root identity contract mismatch"
            if code == "identity_contract_mismatch"
            else "Sakamoto request failed"
        )
        error = SakamotoClientError(
            message,
            code=code,
            status=int(status) if isinstance(status, int) else None,
            barrier_exact=code == "identity_cutover_in_progress" and status == 503,
        )
        response = getattr(exc, "response", None)
        if isinstance(response, Mapping):
            error.response = dict(cast(Mapping[str, Any], response))
        return error

    def _sdk_transport(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        return self.http_transport(method, url, *args, **kwargs)

    def _raise_sdk_error(self, exc: OAuthSDKError) -> NoReturn:
        raw = getattr(exc, "response", None)
        if isinstance(raw, Mapping):
            response = cast(Mapping[str, Any], raw)
            contract = response.get("identity_contract")
            if contract in SAKAMOTO_CONTRACTS and contract != self.identity_contract:
                raise RootContractChanged(dict(response)) from exc
        raise self._sdk_error(exc) from exc


_LEGACY_REFRESH = PRINCIPAL_DEVICE_PATH + "/refresh"
_LEGACY_REVOKE = PRINCIPAL_DEVICE_PATH + "/session/revoke"
_VERIFICATION_UNAVAILABLE = {"root_verification_unavailable", "root_verification_tls_failed"}


def verify_device_session(
    response: Mapping[str, Any],
    policy: ResourcePolicy,
    *,
    verify: Callable[[str, str], ClientIdentity],
    previous_subject: str | None = None,
) -> dict[str, Any]:
    try:
        return verify_portable_session(
            response,
            policy,
            verify=lambda token: verify(token, policy.audience),
            previous_subject=previous_subject,
        )
    except OAuthSDKError as exc:
        status = exc.upstream_status if exc.upstream_status is not None else exc.status
        raise SakamotoClientError(str(exc), code=exc.code, status=status) from exc


def _require_saved_routes(envelope: Mapping[str, Any], *, default_selected: bool) -> None:
    try:
        require_device_route(envelope.get("refresh_endpoint"))
        require_device_route(envelope.get("revoke_endpoint"), revoke=True)
    except OAuthSDKError as exc:
        code = (
            "root_contract_mismatch"
            if envelope.get("identity_contract") == "feishu_native_v2"
            else exc.code
        )
        raise SakamotoClientError(str(exc), code=code) from exc
    try:
        require_session_dispatch(envelope, default_selected=default_selected)
    except OAuthSDKError as exc:
        raise SakamotoClientError(str(exc), code=exc.code) from exc


def _require_session_policy(envelope: Mapping[str, Any], policy: ResourcePolicy) -> None:
    try:
        require_session_policy(envelope, policy)
    except OAuthSDKError as exc:
        raise SakamotoClientError(str(exc), code=exc.code) from exc


class DeviceSessions:
    """Login and rotation rules shared by existing application-owned device stores.

    The legacy_upgrade keyword remains accepted for callers on older SDK signatures.
    """

    def __init__(
        self,
        *,
        runtime: AppRuntime,
        client: Callable[..., SakamotoClient],
        policy: Callable[..., ResourcePolicy],
        cached_policy: Callable[..., ResourcePolicy],
        verify: Callable[[str, str], ClientIdentity],
        audience: str,
        retry_delays: tuple[float, ...],
        legacy_upgrade: bool = False,
    ) -> None:
        self._runtime = runtime
        self._client = client
        self._policy = policy
        self._cached_policy = cached_policy
        self._verify = verify
        self._audience = audience
        self._retry_delays = retry_delays

    def _for_policy(
        self,
        policy: ResourcePolicy,
        on_root_response: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> SakamotoClient:
        return self._client(
            identity_contract=policy.contract,
            audience=self._audience,
            expected_feishu_tenant=policy.feishu_tenant,
            **({"on_root_response": on_root_response} if on_root_response is not None else {}),
        )

    def login(
        self,
        on_started: Callable[[DeviceStart], None],
    ) -> tuple[DeviceStart, Mapping[str, Any]]:
        with self._runtime.pin():
            policy = self._policy(self._client(), audience=self._audience)
            if policy.contract == "principal_v1":
                raise SakamotoClientError(
                    "legacy device login retired; sign in with Feishu again",
                    code="legacy_human_auth_retired",
                    status=410,
                )
            client = self._for_policy(policy)
            started = client.start_device_flow(audience=self._audience, renewable_session=True)
            on_started(started)
            response = client.wait_for_device_flow(started)
            return started, verify_device_session(response, policy, verify=self._verify)

    def renew(
        self,
        envelope: Mapping[str, Any],
        *,
        force_refresh: bool,
        retain_successor: Callable[[str], None] | None = None,
    ) -> str | dict[str, Any]:
        """Return the active token or a verified replacement for the caller to store."""
        if envelope.get("identity_contract", "principal_v1") == "principal_v1":
            raise SakamotoClientError(
                "legacy device login retired; sign in with Feishu again",
                code="legacy_human_auth_retired",
                status=410,
            )
        with self._runtime.pin() as selection:
            _require_saved_routes(envelope, default_selected=selection.provider is None)
            policy = self._cached_policy(self._client(), audience=self._audience)
            _require_session_policy(envelope, policy)
            return self._renew(envelope, policy, force_refresh, retain_successor)

    def _renew(
        self,
        envelope: Mapping[str, Any],
        policy: ResourcePolicy,
        force_refresh: bool,
        retain_successor: Callable[[str], None] | None,
    ) -> str | dict[str, Any]:
        stored = envelope["identity_contract"]
        if stored != policy.contract:
            raise SakamotoClientError(
                "root identity contract mismatch", code="root_contract_mismatch"
            )
        if not force_refresh and int(envelope.get("expires_at", 0)) > time.time() + 60:
            return str(envelope["access_token"])
        if not envelope.get("refresh_token"):
            raise SakamotoClientError(
                "device session needs a fresh login", code="native_login_required", status=401
            )

        # A cached contract cannot authorize a new rotation.
        policy = self._policy(self._client(), audience=self._audience)
        _require_session_policy(envelope, policy)
        if stored != policy.contract:
            raise SakamotoClientError(
                "root identity contract mismatch", code="root_contract_mismatch"
            )
        response, policy = self._refresh(envelope, policy, retain_successor)
        renewal = response.get("root_session")
        if not isinstance(renewal, Mapping) or not renewal:
            raise SakamotoClientError(
                "renewal response lacks root session", code="response_invalid"
            )
        renewal = cast(Mapping[str, Any], renewal)
        if renewal.get("client_id") != envelope["client_id"]:
            raise SakamotoClientError(
                "root renewal client binding mismatch", code="response_invalid"
            )
        family = refresh_family(envelope["refresh_token"])
        if (
            family is not None
            and family[0] == "drt1"
            and refresh_family(renewal.get("refresh_token")) != family
        ):
            raise SakamotoClientError(
                "root renewal family binding mismatch", code="response_invalid"
            )
        return verify_device_session(
            response,
            policy,
            verify=self._verify,
            previous_subject=envelope.get("subject_id"),
        )

    def _refresh(
        self,
        envelope: Mapping[str, Any],
        policy: ResourcePolicy,
        retain_successor: Callable[[str], None] | None,
    ) -> tuple[Mapping[str, Any], ResourcePolicy]:
        received: Mapping[str, Any] | None = None

        def remember(payload: Mapping[str, Any]) -> None:
            nonlocal received
            received = payload
            successor = renewal_successor(envelope, payload, policy.contract)
            if successor is not None and retain_successor is not None:
                retain_successor(successor)

        native = policy.contract == "feishu_native_v2"
        client = self._for_policy(
            policy, remember if native and retain_successor is not None else None
        )
        stored = envelope.get("identity_contract", "principal_v1")
        endpoint = envelope.get(
            "refresh_endpoint", None if stored == PORTABLE_CONTRACT else _LEGACY_REFRESH
        )
        delays = self._retry_delays if native else ()
        for delay in (*delays, None):
            try:
                response = client.refresh_root_session(
                    client_id=envelope["client_id"],
                    refresh_token=envelope["refresh_token"],
                    endpoint=endpoint,
                )
                return response, policy
            except RootContractChanged as error:
                # Reverify the already-received response against fresh metadata without resending.
                latest = self._policy(self._client(), audience=self._audience)
                if stored == "feishu_native_v2" and latest.contract != stored:
                    raise SakamotoClientError(
                        "root identity contract mismatch", code="root_contract_mismatch"
                    ) from error
                response = error.response
                assert response is not None
                client = self._for_policy(latest)
                client._validate_root_contract(response)  # pyright: ignore[reportPrivateUsage]
                return response, latest
            except SakamotoClientError as error:
                if received is not None:
                    if native and error.code in _VERIFICATION_UNAVAILABLE:
                        return self._retry_verification(client, received, error), policy
                    raise
                if delay is None or not refresh_retryable(error.code, error.status):
                    raise
                # Only native rotation supports recovering the receipt from the same family.
                time.sleep(delay)
        raise AssertionError("device renewal did not finish")

    def _retry_verification(
        self,
        client: SakamotoClient,
        response: Mapping[str, Any],
        error: SakamotoClientError,
    ) -> Mapping[str, Any]:
        for delay in self._retry_delays:
            time.sleep(delay)
            try:
                client._validate_root_contract(response)  # pyright: ignore[reportPrivateUsage]
                return response
            except SakamotoClientError as latest:
                if latest.code not in _VERIFICATION_UNAVAILABLE:
                    raise
                error = latest
        raise error

    def revoke(self, envelope: Mapping[str, Any]) -> None:
        if not envelope.get("refresh_token"):
            return
        with self._runtime.pin() as selection:
            _require_saved_routes(envelope, default_selected=selection.provider is None)
            contract = envelope.get("identity_contract", "principal_v1")
            if contract == PORTABLE_CONTRACT:
                policy = self._policy(self._client(), audience=self._audience)
                _require_session_policy(envelope, policy)
            client = self._client(identity_contract=contract)
            endpoint = envelope.get(
                "revoke_endpoint", None if contract == PORTABLE_CONTRACT else _LEGACY_REVOKE
            )
            client.revoke_root_session(
                client_id=envelope["client_id"],
                refresh_token=envelope["refresh_token"],
                endpoint=endpoint,
            )
