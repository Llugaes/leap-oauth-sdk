"""Resource-server verification. A client ID identifies software, never the employee."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Protocol, cast

import httpx
import jwt

from ._bearer import token_digest
from .config import DEFAULT_TOKEN_VERSION, STRICT_ACCESS_TOKEN_MAX_BYTES, LeapAuthConfig
from .employee import Request, User, VerifiedEmployee, validate_key, validate_setting
from .errors import ConfigurationError, Forbidden, ReauthRequired, Retryable
from .facade import Auth, EmployeeActor, ResourceActor
from .native import NativeAccessTokenVerifier, NativeIdentity
from .providers import bearer_token, native_user, require_direct
from .tokens import AccessTokenVerifier, RegisteredClaimsPolicy, VerifiedTokenClaims


def _selector(token: str) -> Mapping[str, Any]:
    """Hints only. The selected verifier must independently validate every claim."""
    try:
        return jwt.decode_complete(token, options={"verify_signature": False})["payload"]
    except (jwt.PyJWTError, RecursionError, ValueError) as exc:
        raise ReauthRequired("access_token_invalid", "Invalid access token") from exc


def select_audience(token: str, audiences: Sequence[str]) -> str:
    """Choose among registered targets, preserving the caller's validation error order."""
    if isinstance(audiences, str) or not audiences:
        raise ValueError("Expected a list of trusted audiences")
    if len(audiences) > 1:
        value = _selector(token).get("aud")
        for audience in audiences:
            if value == audience or (
                isinstance(value, list) and audience in cast(list[Any], value)
            ):
                return audience
    # The configured default still checks the signature and rejects a mismatched aud.
    return audiences[0]


def verify_native(
    token: str,
    access: NativeAccessTokenVerifier,
    *,
    probe: NativeAccessTokenVerifier | None = None,
) -> NativeIdentity:
    """Select a purpose once. Never retry a failed access check as an installation check."""
    if access.required_purpose != "access":
        raise ConfigurationError("The access verifier must require access")
    if len(token) > STRICT_ACCESS_TOKEN_MAX_BYTES or not token.isascii():
        raise ReauthRequired("access_token_invalid", "Invalid native token envelope")
    if probe is not None:
        if (
            probe.required_purpose != "entitlement_probe"
            or probe.config != access.config
            or probe.expected_feishu_tenant != access.expected_feishu_tenant
        ):
            raise ConfigurationError("Expected a matching probe verifier for this resource")
        if _selector(token).get("purpose") == "entitlement_probe":
            return probe.verify(token)
    return access.verify(token)


def verify_browser_session_response(
    response: httpx.Response, *, subject_id: str, audience: str
) -> None:
    """Validate the online response against an already authenticated access token."""
    if response.status_code == 401:
        raise ReauthRequired("browser_session_revoked", "Browser session revoked")
    if response.is_success:
        try:
            value: Any = response.json()
        except (ValueError, RecursionError):
            value = None
        if isinstance(value, dict):
            session = cast(dict[str, Any], value)
            if (
                session.get("active") is True
                and session.get("subject_id") == subject_id
                and session.get("audience") == audience
            ):
                return
            raise ReauthRequired("browser_session_mismatch", "Browser session mismatch")
    raise Retryable("browser_session_unavailable", "Browser session check unavailable")


@dataclass(frozen=True, slots=True)
class ServiceActor(ResourceActor):
    """A signed machine identity, with no employee privileges."""

    subject_id: str
    principal_type: str
    issuer: str
    audience: str
    expires_at: int
    purpose: str
    raw_claims: Mapping[str, Any] = field(repr=False)


def service_actor(
    verified: VerifiedTokenClaims, *, allow_probe: bool = False, audience: str | None = None
) -> ServiceActor:
    """Validate machine semantics after verify_claims has verified the registered claims."""
    claims = verified.raw_claims
    if claims.get("ver") != DEFAULT_TOKEN_VERSION:
        raise ReauthRequired("access_token_version_rejected", "Invalid machine token version")
    status = claims.get("status")
    if status not in (None, "active", ""):
        raise Forbidden("access_token_principal_inactive", "Machine identity inactive")
    purpose = claims.get("purpose", "access")
    if purpose != "access" and not (allow_probe and purpose == "entitlement_probe"):
        raise Forbidden("access_token_purpose_rejected", "Invalid machine token purpose")
    kind = claims.get("principal_type")
    if kind not in ("service", "bot"):
        raise ReauthRequired("access_token_machine_identity_required", "Machine identity required")
    target = claims.get("aud")
    if isinstance(target, list) and audience in cast(list[Any], target):
        target = audience
    try:
        if audience is not None and target != audience:
            raise ValueError("Wrong machine audience")
        expiry = claims.get("exp")
        # Legacy machine clients may use decimal strings accepted by the verifier.
        if isinstance(expiry, str):
            expiry = int(expiry)
        if not isinstance(expiry, int) or isinstance(expiry, bool):
            raise ValueError("Invalid machine expiry")
        return ServiceActor(
            validate_key(claims.get("sub")),
            kind,
            validate_key(claims.get("iss")),
            validate_key(cast(object, target)),
            expiry,
            purpose,
            claims,
        )
    except ValueError as exc:
        raise ReauthRequired("access_token_invalid", "Invalid machine token claims") from exc


@dataclass(frozen=True, slots=True)
class DelegatedActor(ResourceActor):
    """The employee and the verified party acting for them, never a direct Owner."""

    user: User
    client_id: str
    channel: str
    audience: str
    expires_at: int
    delegation: Mapping[str, Any] = field(repr=False)
    issued_at: int | None = field(default=None, kw_only=True)

    def require_current(self) -> None:
        from .employment import resolve_employee

        ResourceActor.require_current(self)
        resolve_employee(self.user, issued_at=self.issued_at, check_time=True)


# The existing live actors are the proof. A profile or an installation probe is not.
RequestProof = EmployeeActor | ServiceActor | DelegatedActor


def require_proof[T: (EmployeeActor, ServiceActor, DelegatedActor)](
    proof: object, expected: type[T]
) -> T:
    """Narrow an already bound proof, including one obtained from a synchronous MCP tool."""
    if expected not in (EmployeeActor, ServiceActor, DelegatedActor):
        raise ValueError("Expected one concrete access actor type")
    if not isinstance(proof, expected):
        raise Forbidden("actor_kind_mismatch", "Unexpected access actor")
    if isinstance(proof, ServiceActor) and proof.purpose != "access":
        raise Forbidden("access_required", "An installation probe cannot authorize access")
    proof.require_current()
    return proof


def audit_fields(proof: RequestProof) -> Mapping[str, str | bool]:
    """Return an allowlisted identity snapshot, never reusable as authorization."""
    if not isinstance(cast(object, proof), RequestProof):
        raise Forbidden("access_required", "Expected a business access proof")
    proof.require_current()
    if isinstance(proof, ServiceActor):
        if proof.purpose != "access":
            raise Forbidden("access_required", "Expected a business access proof")
        return MappingProxyType(
            {
                "kind": "service",
                "authority": proof.issuer,
                "account": proof.subject_id,
                "principal_type": proof.principal_type,
                "platform_owner": False,
            }
        )
    fields: dict[str, str | bool] = {
        "authority": proof.user.authority,
        "account": proof.user.account,
    }
    if isinstance(proof, DelegatedActor):
        fields.update(
            kind="delegated",
            channel=proof.channel,
            delegated_by=proof.client_id,
            platform_owner=False,
        )
    else:
        fields.update(kind="employee", platform_owner=proof.has_platform_owner())
    return MappingProxyType(fields)


@dataclass(frozen=True, slots=True)
class EntitlementProbe(ResourceActor):
    """Eligibility input for an installation endpoint, never business access."""

    subject_id: str
    audience: str
    expires_at: int
    platform_owner_probe: bool = False
    username: str | None = field(default=None, kw_only=True, compare=False)


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedResource:
    actor: VerifiedEmployee | DelegatedActor | ServiceActor | EntitlementProbe
    native: NativeIdentity | None = None
    request_id: object | None = None
    session_check_ms: float = 0.0
    client_id: str | None = field(default=None, kw_only=True)

    @property
    def oauth_client_id(self) -> str | None:
        """An adapter can supply a verified client ID without a native identity."""
        return self.native.client_id if self.native is not None else self.client_id

    def employee(self) -> VerifiedEmployee:
        if not isinstance(self.actor, VerifiedEmployee):
            raise Forbidden("direct_employee_required", "Direct employee identity required")
        return self.actor


NativeFactory = Callable[[str], NativeAccessTokenVerifier]


class SakamotoResourceProvider:
    """One resource with dynamic OAuth clients, or one explicitly machine-only entry.

    A verifier factory is useful for existing services with their own key rotation cache.
    Its token argument may select only preconfigured resources. The chosen verifier
    still enforces issuer, audience, tenant, purpose, channel and expiry.
    """

    credential_headers = frozenset({b"authorization"})

    def __init__(
        self,
        access: NativeAccessTokenVerifier | AccessTokenVerifier | NativeFactory,
        *,
        authority: str,
        probe: NativeAccessTokenVerifier | NativeFactory | None = None,
        check_session: Callable[[str, NativeIdentity], None] | None = None,
    ) -> None:
        self._authority = validate_setting(authority, "authority")
        self._access = access
        self._probe = probe
        self._check_session = check_session
        if isinstance(access, AccessTokenVerifier) and (probe or check_session):
            raise ConfigurationError("Machine authentication cannot use an employee verifier")

    @property
    def authority(self) -> str:
        return self._authority

    def verify(self, token: str, *, allow_probe: bool = False) -> VerifiedResource:
        if isinstance(self._access, AccessTokenVerifier):
            verified = self._access.verify_claims(token, policy=RegisteredClaimsPolicy.STRICT)
            machine = service_actor(verified, audience=self._access.config.audience)
            if "browser_sid" in machine.raw_claims:
                raise Forbidden("machine_browser_session", "Expected a service token")
            return VerifiedResource(machine)
        access = self._access(token) if callable(self._access) else self._access
        probe = self._probe if allow_probe else None
        if callable(probe):
            # Avoid loading keys twice on normal access. Dispatch is only a hint.
            probe = probe(token) if _selector(token).get("purpose") == "entitlement_probe" else None
        identity = verify_native(token, access, probe=probe)
        elapsed_ms = 0.0
        if "browser_sid" in identity.raw_claims:
            if not identity.browser_session_id or self._check_session is None:
                raise Forbidden("browser_check_required", "Browser sessions require a check")
            started = time.perf_counter()
            self._check_session(token, identity)
            elapsed_ms = (time.perf_counter() - started) * 1000
        expires_at = identity.expires_at + access.config.leeway_seconds
        if identity.purpose == "entitlement_probe":
            if probe is None:
                raise Forbidden("probe_required", "Missing probe verifier")
            return VerifiedResource(
                EntitlementProbe(
                    identity.person_key,
                    identity.audience,
                    expires_at,
                    probe.is_platform_owner_probe(identity),
                    username=identity.username,
                ),
                identity,
            )
        user = native_user(self.authority, identity)
        channel = identity.source["channel"]
        if channel in ("obo", "feishu_bot") and identity.actor is not None:
            return VerifiedResource(
                DelegatedActor(
                    user,
                    identity.client_id,
                    channel,
                    identity.audience,
                    expires_at,
                    identity.actor,
                    issued_at=identity.issued_at,
                ),
                identity,
            )
        require_direct(identity)
        return VerifiedResource(
            VerifiedEmployee(
                user,
                expires_at=expires_at,
                binding=identity.union_id,
                issued_at=identity.issued_at,
                owner_check=lambda: access.is_platform_owner(identity),
            ),
            identity,
            session_check_ms=elapsed_ms,
        )

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        result = await asyncio.to_thread(self.verify, bearer_token(request))
        return result.employee()


class ResourceBrowserVerifier(NativeAccessTokenVerifier):
    """Use a trusted resource verifier for the same signed token during browser exchange.

    The callback must verify the signature and claims for the supplied token. BrowserSSO
    additionally checks the web client and session binding before returning a session.
    """

    def __init__(
        self,
        config: LeapAuthConfig,
        *,
        expected_feishu_tenant: str,
        verify_identity: Callable[[str], NativeIdentity],
        clock: Callable[[], float] = time.perf_counter,
    ):
        super().__init__(
            config,
            expected_feishu_tenant=expected_feishu_tenant,
            required_purpose="access",
            allowed_channels=("feishu_oauth",),
        )
        self._verify_identity = verify_identity
        self._clock = clock
        self.verification_seconds = 0.0

    def verify(self, token: str) -> NativeIdentity:
        identity = self._verify_identity(token)
        if (
            identity.issuer != self.config.issuer
            or identity.feishu_tenant != self.expected_feishu_tenant
            or identity.audience != self.config.audience
        ):
            raise ReauthRequired("browser_identity_contract_mismatch", "Wrong resource")
        require_direct(identity)
        return identity

    async def verify_async(self, token: str) -> NativeIdentity:
        started = self._clock()
        try:
            return await asyncio.to_thread(self.verify, token)
        finally:
            self.verification_seconds = self._clock() - started


class ResourceProvider(Protocol):
    @property
    def authority(self) -> str: ...

    def verify(self, token: str, *, allow_probe: bool = False) -> VerifiedResource: ...

    async def authenticate(self, request: Request) -> VerifiedEmployee: ...


class Resource(Auth):
    """Share one verification per HTTP request, including existing transport callbacks."""

    def __init__(self, provider: ResourceProvider) -> None:
        super().__init__(provider)
        self._resource_provider = provider

    def verify(self, token: str, *, allow_probe: bool = False) -> VerifiedResource:
        """Synchronous compatibility entry for an existing trusted token verifier."""
        state = self._ambient_scope()
        if state is None:
            return self._resource_provider.verify(token, allow_probe=allow_probe)
        if (
            state.auth is not self
            or state.ended
            or not state.credentials_match()
            or bearer_token(state) != token
        ):
            raise ReauthRequired("resource_request_mismatch", "Unexpected request token")
        # A synchronous framework adapter may run in more than one worker thread.
        with state.verification_lock:
            if state.resource is None:
                with state.verification():
                    result = self._resource_provider.verify(token, allow_probe=allow_probe)
                    state.require_open()
                    if isinstance(result.actor, ServiceActor) and result.actor.purpose != "access":
                        raise Forbidden("access_required", "Expected a service access token")
                    if bearer_token(state) != token:
                        raise ReauthRequired(
                            "resource_request_mismatch", "Request credential changed"
                        )
                    state.resource_digest = token_digest(token)
                    # A provider may cache a verified identity. Never reactivate a proof
                    # captured from a previous request, even for the exact same token.
                    state.resource = replace(
                        result, actor=replace(result.actor), request_id=state.request_id
                    )
            proof = state.resource
            if state.ended or not state.credentials_match():
                raise ReauthRequired("resource_request_mismatch", "Unexpected request token")
            if not allow_probe and isinstance(proof.actor, EntitlementProbe):
                raise Forbidden("access_required", "An installation probe cannot authorize access")
            self._check_expiry(proof)
            return proof

    def bind_verified(
        self, proof: VerifiedResource
    ) -> EmployeeActor | DelegatedActor | ServiceActor:
        """Use only the result of verify() on this entry and this request."""
        state = self._active_scope()
        if (
            state is None
            or state.resource is not proof
            or proof.request_id is not state.request_id
            or not state.credentials_match()
        ):
            raise ReauthRequired("resource_request_mismatch", "Expected this request's proof")
        if isinstance(proof.actor, EntitlementProbe):
            raise Forbidden("access_required", "An installation probe cannot authorize access")
        self._check_expiry(proof)
        if isinstance(proof.actor, VerifiedEmployee):
            if state.actor is None:
                self._admit(state, proof.actor)
            return self.current_actor(state)
        return proof.actor

    @property
    def in_request(self) -> bool:
        return self._active_scope() is not None

    @staticmethod
    def _check_expiry(proof: VerifiedResource) -> None:
        expiry = proof.actor.expires_at
        if isinstance(proof.actor, VerifiedEmployee | DelegatedActor):
            from .employment import resolve_employee

            resolve_employee(proof.actor.user, issued_at=proof.actor.issued_at, check_time=True)
        if expiry is not None and time.time() >= expiry:
            raise ReauthRequired("resource_expired", "Resource proof expired")

    async def _resolve(self, request: Request, *, probe: bool) -> VerifiedResource:
        state = self._state(request)
        async with state.lock:
            self._state(request)
            if state.resource is None:
                token = bearer_token(request)
                state.require_open()
                try:
                    await asyncio.to_thread(self.verify, token, allow_probe=probe)
                except asyncio.CancelledError:
                    # A worker verifying the token can outlive its awaiting ASGI task.
                    state.close()
                    raise
            self._state(request)
            proof = state.resource
            if proof is None or not state.credentials_match():
                raise ReauthRequired("resource_required", "Expected a resource proof")
            self._check_expiry(proof)
            return proof

    async def require_actor(
        self, request: Request
    ) -> EmployeeActor | DelegatedActor | ServiceActor:
        result = await self._resolve(request, probe=False)
        return self.bind_verified(result)

    async def require_user(self, request: Request) -> User:
        actor = await self.require_actor(request)
        if not isinstance(actor, EmployeeActor):
            raise Forbidden("direct_employee_required", "Direct employee identity required")
        return actor.user

    async def require_service(self, request: Request) -> ServiceActor:
        """Require a machine acting on its own behalf."""
        return require_proof(await self.require_actor(request), ServiceActor)

    async def require_delegated(self, request: Request) -> DelegatedActor:
        """Require a verified party acting on behalf of an employee."""
        return require_proof(await self.require_actor(request), DelegatedActor)

    async def require_probe(self, request: Request) -> EntitlementProbe:
        result = await self._resolve(request, probe=True)
        if not isinstance(result.actor, EntitlementProbe):
            raise Forbidden("probe_required", "Expected an installation probe")
        return result.actor
