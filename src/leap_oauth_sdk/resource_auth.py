"""Provider dispatch for existing bearer resources and browser routes."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from ._bearer import validate_token
from .browser import BrowserSession, BrowserSSO
from .config import split_endpoint
from .directory import Candidate, LookupResult, SearchPage
from .employee import User, validate_key
from .errors import (
    ConfigurationError,
    Forbidden,
    InvalidResponse,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
)
from .runtime import for_app
from .web_entry import BrowserCredentials, DirectoryCandidate, sakamoto_refresh_credential

RESOURCE_OPERATION = "resource.verify"
RESOURCE_ISSUER_OPERATION = "resource.issuer"
RESOURCE_REGISTRATION_OPERATION = "resource.registration"
DIRECTORY_OPERATIONS = ("directory.search", "directory.lookup")
BROWSER_OPERATIONS = ("web.config", "web.callback", "web.refresh", "web.logout")
ResourceKind = Literal["employee", "service", "bot", "delegated", "probe"]
BrowserGrant = Literal["authorization_code", "refresh_token"]
LogoutScope = Literal["current", "browser"]
DeviceAction = Literal["start", "poll", "revoke"]


@dataclass(frozen=True, slots=True)
class ResourceCredential:
    """The authenticated account and facts needed to authorize a bearer request.

    Providers verify the ticket, its target and any upstream session or delegation.
    Account keys share the application's existing policy namespace. Only a direct
    employee can present an Owner check, and only a probe can present probe evidence.
    """

    user: User
    audience: str
    kind: ResourceKind
    expires_at: int
    client_id: str | None = None
    groups: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    delegated_by: str | None = None
    binding: str | None = field(default=None, repr=False)
    owner_check: Callable[[], bool] | None = field(default=None, repr=False)
    owner_probe_check: Callable[[], bool] | None = field(default=None, repr=False)
    issued_at: int | None = field(default=None, kw_only=True)

    def require_current(self, *, audience: str, allow_probe: bool) -> None:
        if self.audience != audience:
            raise ReauthRequired("resource_audience_mismatch", "Unexpected resource audience")
        if type(self.expires_at) is not int:
            raise InvalidResponse("resource_proof_invalid", "Invalid verification expiry")
        if time.time() >= self.expires_at:
            raise ReauthRequired("resource_expired", "Resource credential expired")
        try:
            if not isinstance(cast(object, self.user), User) or self.kind not in (
                "employee",
                "service",
                "bot",
                "delegated",
                "probe",
            ):
                raise ValueError("Invalid actor")
            if self.client_id is not None:
                validate_key(self.client_id, "client ID")
            if self.binding is not None:
                validate_key(self.binding, "account binding")
            if self.kind == "delegated":
                validate_key(self.delegated_by, "delegated caller")
                validate_key(self.client_id, "delegated client")
            elif self.delegated_by is not None:
                raise ValueError("Unexpected delegated caller")
            if self.owner_check is not None and (
                self.kind != "employee" or not callable(self.owner_check)
            ):
                raise ValueError("Unexpected Owner check")
            if self.owner_probe_check is not None and (
                self.kind != "probe" or not callable(self.owner_probe_check)
            ):
                raise ValueError("Unexpected Owner probe check")
            for collection in (self.groups, self.scopes):
                if not isinstance(cast(object, collection), tuple):
                    raise ValueError("Expected immutable identity attributes")
                for item in collection:
                    validate_key(item)
        except ValueError as exc:
            raise InvalidResponse(
                "resource_proof_invalid", "Invalid resource verification"
            ) from exc
        if self.kind in ("employee", "delegated", "probe"):
            from .employment import resolve_employee

            resolve_employee(self.user, issued_at=self.issued_at, check_time=True)
        if self.kind == "probe" and not allow_probe:
            raise Forbidden("access_required", "An installation probe cannot authorize access")

    @property
    def purpose(self) -> str:
        return "entitlement_probe" if self.kind == "probe" else "access"

    @property
    def principal_type(self) -> str:
        return self.kind if self.kind in ("service", "bot") else "human"

    def _owner_current(self) -> bool:
        from .employment import platform_owner_current

        try:
            self.require_current(audience=self.audience, allow_probe=True)
            return platform_owner_current(self.user, True)
        except (ConfigurationError, OAuthSDKError):
            return False

    def has_owner(self) -> bool:
        return (
            self.kind == "employee"
            and self.owner_check is not None
            and self._owner_current()
            and self.owner_check() is True
        )

    def has_owner_probe(self) -> bool:
        return (
            self.kind == "probe"
            and self.owner_probe_check is not None
            and self._owner_current()
            and self.owner_probe_check() is True
        )


class ResourceAuth:
    """Keep the built-in compatibility projection local to its verified wire path.

    A registered provider implements `resource.verify(token, *, audience, allow_probe)`
    and returns ResourceCredential. It never receives the built-in callable or its
    application-specific settings, JWT selectors or compatibility projections.
    """

    def __init__(self, app_id: str, *, requires: tuple[str, ...] = ()) -> None:
        self.runtime = for_app(
            app_id,
            requires=(
                RESOURCE_OPERATION,
                RESOURCE_ISSUER_OPERATION,
                RESOURCE_REGISTRATION_OPERATION,
                *requires,
            ),
        )

    def issuer(self, default: Callable[[], str | None]) -> str | None:
        built_in = object()

        def sakamoto() -> str | object:
            return built_in

        value = self.runtime.call(RESOURCE_ISSUER_OPERATION, sakamoto)
        if value is built_in:
            return default()
        if not isinstance(value, str):
            raise InvalidResponse("resource_issuer_invalid", "Expected an OAuth issuer")
        return _endpoint(value, "resource_issuer_invalid")

    def registration(self, *, audience: str, resource: str | None) -> ResourceRegistration | None:
        """Verify registration or select the original metadata client."""
        built_in = object()

        def sakamoto(*, audience: str, resource: str | None) -> ResourceRegistration | object:
            return built_in

        with self.runtime.pin():
            result = self.runtime.call(
                RESOURCE_REGISTRATION_OPERATION, sakamoto, audience=audience, resource=resource
            )
            if result is built_in:
                return None
            if (
                not isinstance(result, ResourceRegistration)
                or result.audience != audience
                or result.resource != resource
                or result.issuer != self.issuer(lambda: None)
                or "access" not in result.purposes
            ):
                raise InvalidResponse(
                    "resource_registration_mismatch", "Wrong resource registration"
                )
            return result

    def directory(
        self, *, query: str | None = None, accounts: tuple[str, ...] = (), limit: int = 20
    ) -> tuple[DirectoryAccount, ...] | None:
        """Use the directory contract from a synchronous request worker."""
        with self.runtime.pin():
            pending = self._directory_operation(query, accounts, limit)
            if pending is None:
                return None
            return asyncio.run(self._directory_result(pending, query, accounts, limit))

    async def directory_async(
        self, *, query: str | None = None, accounts: tuple[str, ...] = (), limit: int = 20
    ) -> tuple[DirectoryAccount, ...] | None:
        """Use the directory contract on the request's existing event loop."""
        with self.runtime.pin():
            pending = self._directory_operation(query, accounts, limit)
            if pending is None:
                return None
            return await self._directory_result(pending, query, accounts, limit)

    async def directory_resolve(
        self, key: str, *, by_account: bool, authority: str
    ) -> DirectoryAccount:
        """Resolve the selected Provider's account or locator for a list or grant UI."""
        with self.runtime.pin() as selection:
            provider = selection.provider
            resolve = provider.operations.get("directory.resolve") if provider is not None else None
            if resolve is None:
                raise Retryable(
                    "directory_resolver_unavailable", "Directory resolver is unavailable"
                )
            pending = resolve(validate_key(key), by_account)
            if not isinstance(pending, Awaitable):
                raise InvalidResponse("directory_response_invalid", "Expected directory operation")
            result = await cast(Awaitable[object], pending)
            if (
                not isinstance(result, DirectoryCandidate)
                or not isinstance(cast(object, result.user), User)
                or result.user.authority != authority
                or (result.user.account if by_account else result.locator) != key
            ):
                raise InvalidResponse("directory_response_invalid", "Unexpected directory account")
            self.runtime.require_unscoped_account(result.user.account)
            try:
                return DirectoryAccount(result.user, result.status == "active", result.binding)
            except ValueError as exc:
                raise InvalidResponse(
                    "directory_response_invalid", "Invalid directory account"
                ) from exc

    def _directory_operation(
        self, query: str | None, accounts: tuple[str, ...], limit: int
    ) -> Awaitable[object] | None:
        built_in = object()

        def sakamoto(*args: object) -> object:
            return built_in

        pending: object = (
            self.runtime.call("directory.search", sakamoto, query, limit)
            if query is not None
            else self.runtime.call("directory.lookup", sakamoto, accounts)
        )
        if pending is built_in:
            return None
        if not isinstance(pending, Awaitable):
            raise InvalidResponse("directory_response_invalid", "Expected directory operation")
        return cast(Awaitable[object], pending)

    async def _directory_result(
        self, pending: Awaitable[object], query: str | None, accounts: tuple[str, ...], limit: int
    ) -> tuple[DirectoryAccount, ...]:
        result = await pending
        rows: Sequence[Candidate]
        if query is not None and isinstance(result, SearchPage) and len(result.items) <= limit:
            rows = result.items
        elif query is None and isinstance(result, tuple):
            if not all(isinstance(row, LookupResult) for row in cast(tuple[object, ...], result)):
                raise InvalidResponse("directory_response_invalid", "Expected directory rows")
            lookups = cast(tuple[LookupResult, ...], result)
            if tuple(row.account for row in lookups) != accounts:
                raise InvalidResponse("directory_response_invalid", "Unexpected directory account")
            rows = tuple(row.candidate for row in lookups if row.candidate is not None)
        else:
            raise InvalidResponse("directory_response_invalid", "Invalid directory response")

        verified: list[DirectoryAccount] = []
        seen: set[str] = set()
        for row in rows:
            if (
                not isinstance(cast(object, row), Candidate)
                or not isinstance(cast(object, row.user), User)
                or row.user.account in seen
            ):
                raise InvalidResponse("directory_response_invalid", "Unexpected directory account")
            self.runtime.require_unscoped_account(row.user.account)
            seen.add(row.user.account)
            try:
                verified.append(
                    DirectoryAccount(
                        row.user,
                        row.status == "active",
                        row.binding if isinstance(row, DirectoryCandidate) else None,
                    )
                )
            except ValueError as exc:
                raise InvalidResponse(
                    "directory_response_invalid", "Invalid directory account"
                ) from exc
        return tuple(verified)

    def verify[T](
        self,
        token: str,
        default: Callable[[str], T],
        *,
        audience: str,
        allow_probe: bool = False,
    ) -> ResourceCredential | T:
        with self.runtime.pin() as selection:
            if selection.provider is None:
                return default(token)
            try:
                validate_token(token)
            except ValueError as exc:
                raise ReauthRequired(
                    "resource_bearer_required", "Expected a bearer credential"
                ) from exc

            def sakamoto(value: str, *, audience: str, allow_probe: bool) -> ResourceCredential | T:
                return default(value)

            result = selection.call(
                RESOURCE_OPERATION, sakamoto, token, audience=audience, allow_probe=allow_probe
            )
            if not isinstance(result, ResourceCredential):
                raise InvalidResponse("resource_proof_invalid", "Expected resource verification")
            result.require_current(audience=audience, allow_probe=allow_probe)
            self.runtime.require_unscoped_account(result.user.account)
            return result


@dataclass(frozen=True, slots=True)
class ResourceRegistration:
    issuer: str
    audience: str
    resource: str | None
    purposes: tuple[str, ...] = ("access",)


@dataclass(frozen=True, slots=True)
class DirectoryAccount:
    """Live account attributes used to confirm an exact local grant target."""

    user: User
    active: bool
    binding: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(cast(object, self.user), User) or type(self.active) is not bool:
            raise ValueError("Expected a directory account and activity state")
        if self.binding is not None:
            validate_key(self.binding, "account binding")

    def to_principal(self) -> dict[str, Any]:
        return {
            "subject_id": self.user.account,
            "canonical_subject_id": self.user.account,
            "identity_contract": "provider",
            "principal_type": "human",
            "status": "active" if self.active else "inactive",
            "state": "active" if self.active else "inactive",
            "active": self.active,
            "display_name": self.user.display_name,
            "email": self.user.email,
        }


def _endpoint(value: str, code: str) -> str:
    try:
        validate_key(value, "OAuth endpoint")
        parsed = split_endpoint(value)
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not (
                parsed.scheme == "https"
                or parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            )
        ):
            raise ValueError("Unexpected OAuth endpoint")
    except ValueError as exc:
        raise InvalidResponse(code, "Invalid OAuth endpoint") from exc
    return value


@dataclass(frozen=True, slots=True)
class DeviceReply:
    """Provider device status and JSON body for compatibility with browser clients."""

    status: int
    body: dict[str, Any] = field(repr=False)


async def resource_device[T](
    resource: ResourceAuth,
    default: Callable[[DeviceAction, dict[str, Any]], Awaitable[T]],
    action: DeviceAction,
    payload: dict[str, Any],
) -> T | DeviceReply:
    selection = resource.runtime.snapshot()
    if selection.provider is None:
        return await default(action, payload)

    handler = selection.provider.operations.get("device.request")
    if handler is None:
        raise Retryable("device_login_unavailable", "Device login is unavailable")
    pending = handler(action, payload)
    if not isinstance(pending, Awaitable):
        raise InvalidResponse("device_response_invalid", "Expected device operation")
    result = await cast(Awaitable[object], pending)
    if (
        not isinstance(result, DeviceReply)
        or type(result.status) is not int
        or not 200 <= result.status < 600
        or not isinstance(cast(object, result.body), dict)
    ):
        raise InvalidResponse("device_response_invalid", "Invalid device response")
    return result


class ResourceBrowserAuth:
    """Provider operations for bearer-mode browser routes sharing a resource runtime."""

    def __init__(self, resource: ResourceAuth) -> None:
        self._runtime = resource.runtime

    def config_from(self, source: Callable[[], BrowserSSO | None]) -> dict[str, Any]:
        """Read the current provider's browser config without opening the fallback eagerly."""

        def built_in() -> dict[str, Any]:
            browser = source()
            return browser.browser_config() if browser is not None else {"enabled": False}

        return self.config(built_in)

    async def issue_from(
        self,
        source: Callable[[], BrowserSSO | None],
        *,
        grant: BrowserGrant,
        credential: str,
        verifier: str | None,
        audience: str,
        client_id: str,
        check_session: bool = False,
    ) -> BrowserSession | BrowserCredentials:
        """Issue bearer-mode credentials for an existing browser route."""

        async def built_in() -> BrowserSession:
            if check_session and grant == "refresh_token":
                require_root_refresh(credential)
            browser = _browser_source(source)
            if grant == "authorization_code":
                if verifier is None:
                    raise ReauthRequired("browser_verifier_missing", "Expected a PKCE verifier")
                result = await browser.exchange_code_async(credential, verifier)
            else:
                result = await browser.refresh_async(credential)
            if check_session:
                if "act" in result.context.raw_claims:
                    raise Forbidden(
                        "migration_browser_profile_rejected", "browser actor not allowed"
                    )
                await browser.check_session_async(result.access_token, verified=result.context)
            return result

        return await self.session(
            built_in,
            grant=grant,
            credential=credential,
            verifier=verifier,
            audience=audience,
            client_id=client_id,
        )

    async def logout_from(
        self, source: Callable[[], BrowserSSO | None], token: str, scope: LogoutScope
    ) -> None:
        async def built_in(token: str, scope: LogoutScope) -> None:
            await _browser_source(source).logout_async(token, scope=scope)

        await self.logout(built_in, token, scope)

    def config(self, default: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        fallback: list[dict[str, Any]] = []

        def sakamoto() -> dict[str, Any]:
            config = default()
            fallback.append(config)
            return config

        config = self._runtime.call("web.config", sakamoto)
        if fallback and config is fallback[0]:
            return config
        if not isinstance(cast(object, config), dict) or type(config.get("enabled")) is not bool:
            raise InvalidResponse("browser_config_invalid", "Expected browser configuration")
        if config["enabled"]:
            for field_name in ("issuer", "authorization_endpoint", "redirect_uri", "resource"):
                if not isinstance(config.get(field_name), str):
                    raise InvalidResponse("browser_config_invalid", "Expected browser endpoints")
                _endpoint(config[field_name], "browser_config_invalid")
            try:
                validate_key(config.get("client_id"), "client ID")
            except ValueError as exc:
                raise InvalidResponse("browser_config_invalid", "Invalid browser client") from exc
        return config

    async def session(
        self,
        default: Callable[[], Awaitable[BrowserSession]],
        *,
        grant: BrowserGrant,
        credential: str,
        verifier: str | None,
        audience: str,
        client_id: str,
    ) -> BrowserSession | BrowserCredentials:
        fallback: list[BrowserSession] = []

        async def sakamoto(
            *args: object,
            audience: str = "",
            client_id: str = "",
        ) -> BrowserSession | BrowserCredentials:
            result = await default()
            fallback.append(result)
            return result

        with self._runtime.pin():
            session = await (
                self._runtime.call(
                    "web.callback",
                    sakamoto,
                    credential,
                    verifier,
                    audience=audience,
                    client_id=client_id,
                )
                if grant == "authorization_code"
                else self._runtime.call("web.refresh", sakamoto, credential)
            )
            if fallback and session is fallback[0]:
                return session
            if not isinstance(session, BrowserCredentials):
                raise InvalidResponse("browser_session_invalid", "Expected browser verification")
            session.require_live()
            self._runtime.require_unscoped_account(session.user.account)
            if session.audience != audience or session.client_id != client_id:
                raise ReauthRequired(
                    "browser_identity_contract_mismatch", "Wrong resource or client"
                )
            return session

    async def logout(
        self,
        default: Callable[[str, LogoutScope], Awaitable[None]],
        token: str,
        scope: LogoutScope,
    ) -> None:
        await self._runtime.call("web.logout", default, token, scope)


class InvalidRootRefresh(ValueError):
    """A legacy browser route received a credential outside its root-session format."""


def require_root_refresh(credential: str) -> None:
    if not sakamoto_refresh_credential(credential):
        raise InvalidRootRefresh


def _browser_source(source: Callable[[], BrowserSSO | None]) -> BrowserSSO:
    browser = source()
    if browser is None:
        raise ConfigurationError("Browser SSO is not configured")
    return browser


def browser_account(session: BrowserSession | BrowserCredentials) -> str:
    return session.subject_id if isinstance(session, BrowserSession) else session.user.account


def legacy_browser_payload(
    session: BrowserSession | BrowserCredentials, *, client_id: str
) -> dict[str, Any]:
    """Keep older bearer clients' token and root-session fields during migration."""
    return {
        **session.to_browser_payload(),
        "token": session.access_token,
        "root_session": {"client_id": client_id, "refresh_token": session.refresh_token},
    }
