"""Employee authentication adapters. Select exactly one source at application startup."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from ._bearer import extract_token
from .browser import BrowserSSO
from .browser import require_direct as require_direct
from .cookie_session import (
    CookieRecoveryRequired,
    CookieResolution,
    CookieSessionManager,
    SessionStore,
)
from .directory import SakamotoDirectory
from .employee import Request, User, VerifiedEmployee, validate_setting
from .errors import ConfigurationError, Forbidden, InvalidResponse, ReauthRequired
from .keystone import KeystoneAuth
from .keystone.gateway import IDENTITY_HEADERS
from .native import DirectoryClient, NativeAccessTokenVerifier, NativeIdentity

if TYPE_CHECKING:
    from .facade import EmployeeDirectory


class KeystoneProvider:
    """Only for a backend reachable through a trusted, header-replacing gateway."""

    credential_headers = IDENTITY_HEADERS

    def __init__(
        self, *, authority: str, app_id: str, directory: "EmployeeDirectory | None" = None
    ):
        validate_setting(authority, "authority")
        self._authority = authority
        self._gateway = KeystoneAuth(app_id=app_id)
        self.directory = directory

    @property
    def authority(self) -> str:
        return self._authority

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        identity = self._gateway.require_user(request.scope.get("headers", ()))
        try:
            user = User(
                self.authority,
                identity.username,
                identity.display_name,
                avatar=identity.avatar,
                username=identity.username,
            )
        except ValueError as exc:
            raise InvalidResponse("keystone_account_invalid", "Invalid gateway account") from exc
        return VerifiedEmployee(user, issued_at=int(time.time()))


def bearer_token(request: Request) -> str:
    token = extract_token(request.scope)
    if token is not None:
        return token
    raise ReauthRequired("employee_bearer_required", "Expected a single employee bearer token")


@dataclass(frozen=True, slots=True)
class BrowserCookie:
    """Use the application's existing cookie name and Set-Cookie serialization."""

    sessions: CookieSessionManager
    name: str
    serialize: Callable[[str, int], bytes]

    def __post_init__(self) -> None:
        validate_setting(self.name, "session cookie name")
        if not self.name.isascii() or any(c in self.name for c in " ;=,"):
            raise ConfigurationError("Invalid session cookie name")

    def read(self, request: Request) -> str | None:
        return self._read(request, self.name)

    def _read(self, request: Request, cookie_name: str) -> str | None:
        headers = cast(list[tuple[bytes, bytes]], request.scope.get("headers", ()))
        value: str | None = None
        for key, header in headers:
            if key.lower() != b"cookie":
                continue
            for part in header.split(b";"):
                name, _, raw = part.strip().partition(b"=")
                if name != cookie_name.encode("ascii"):
                    continue
                if value is not None or not raw.isascii():
                    raise ReauthRequired("employee_cookie_invalid", "Invalid session cookie")
                value = raw.decode("ascii")
        return value

    async def resolve(self, request: Request) -> CookieResolution:
        """Trusted adapters can extend this check for local session bindings."""
        value = self.read(request)
        if self.sessions.recovery_enabled:
            recovery = self._read(request, self.name + "_recovery")
            return await self.sessions.resolve_async(value, recovery=recovery)
        return await self.sessions.resolve_async(value)

    def response_cookie(self, resolved: CookieResolution) -> bytes | None:
        if resolved.cookie is None:
            return None
        return self._serialize(resolved.cookie, self.sessions.max_age(resolved.session))

    def recovery_cookie(self, value: str, age: int) -> bytes:
        cookie = self._serialize(value, age)
        if b"httponly" not in {part.strip().lower() for part in cookie.split(b";")[1:]}:
            raise InvalidResponse("employee_cookie_invalid", "Recovery cookie must be HttpOnly")
        return self.name.encode("ascii") + b"_recovery=" + cookie.partition(b"=")[2]

    def _serialize(self, value: str, age: int) -> bytes:
        cookie = self.serialize(value, age)
        if (
            not cookie.startswith(self.name.encode("ascii") + b"=")
            or b"\r" in cookie
            or b"\n" in cookie
        ):
            raise InvalidResponse("employee_cookie_invalid", "Invalid Set-Cookie output")
        return cookie


@dataclass(frozen=True, slots=True)
class StoredBrowser:
    """Read an opaque browser session key. Storage, SID selection and logout belong to the app."""

    sessions: CookieSessionManager
    store: SessionStore
    read_key: Callable[[Request], str | None]

    async def resolve(self, request: Request) -> CookieResolution:
        key = self.read_key(request)
        if not key:
            raise ReauthRequired("browser_session_missing", "Missing session key")
        return await self.sessions.resolve_stored(key, self.store)


def native_user(authority: str, identity: NativeIdentity) -> User:
    try:
        return User(
            authority,
            identity.person_key,
            identity.display.name,
            identity.display.email,
            username=identity.username,
        )
    except ValueError as exc:
        raise InvalidResponse("employee_account_invalid", "Invalid employee account") from exc


class SakamotoProvider:
    """Direct employees only. The configured input determines session checking, never the caller."""

    def __init__(
        self,
        source: NativeAccessTokenVerifier | BrowserSSO | BrowserCookie | StoredBrowser,
        *,
        authority: str,
        client_id: str | None = None,
        directory: DirectoryClient | None = None,
    ) -> None:
        validate_setting(authority, "authority")
        self._authority = authority
        self._source = source
        header = (
            b"cookie" if isinstance(source, (BrowserCookie, StoredBrowser)) else b"authorization"
        )
        self.credential_headers = frozenset({header})
        if isinstance(source, NativeAccessTokenVerifier):
            if not client_id:
                raise ConfigurationError("Employee bearer authentication requires client_id")
            validate_setting(client_id, "client_id")
            self._verifier = source
            self._client_id = client_id
        else:
            if client_id is not None:
                raise ConfigurationError("Browser client_id is already bound by BrowserSSO")
            sso = (
                source.sessions.sso
                if isinstance(source, (BrowserCookie, StoredBrowser))
                else source
            )
            self._verifier = sso.verifier
            self._client_id = sso.client.client_id
        self.directory: SakamotoDirectory | None = None
        if directory is not None:
            config = self._verifier.config
            if (
                directory.config.issuer != config.issuer
                or directory.config.audience != config.audience
            ):
                raise ConfigurationError(
                    "Directory reader must match the employee issuer and audience"
                )
            self.directory = SakamotoDirectory(directory, authority=authority)

    @property
    def authority(self) -> str:
        return self._authority

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        source = self._source
        cookie = None
        session = None
        clear_recovery = None
        sign_in_expiry = None
        if isinstance(source, BrowserCookie):
            try:
                resolved = await source.resolve(request)
            except CookieRecoveryRequired as exc:
                require_direct(exc.context, client_id=self._client_id)
                exc.response_cookie = source.recovery_cookie(exc.recovery, exc.max_age)
                raise
            session = resolved.session
            if resolved.recovered:
                clear_recovery = source.recovery_cookie("", 0)
            identity = resolved.context
            sign_in_expiry = resolved.session.auth_expires_at
            cookie = source.response_cookie(resolved)
        elif isinstance(source, StoredBrowser):
            resolved = await source.resolve(request)
            identity = resolved.context
            sign_in_expiry = resolved.session.auth_expires_at
        elif isinstance(source, BrowserSSO):
            identity = await source.check_session_async(bearer_token(request))
        else:
            identity = await source.verify_async(bearer_token(request))
            if "browser_sid" in identity.raw_claims:
                raise Forbidden(
                    "browser_check_required", "Browser sessions require an online check"
                )
        require_direct(identity, client_id=self._client_id)
        user = native_user(self.authority, identity)
        expires_at = identity.expires_at
        if sign_in_expiry is not None:
            expires_at = min(expires_at, sign_in_expiry)
        return VerifiedEmployee(
            user,
            expires_at=expires_at,
            issued_at=identity.issued_at,
            binding=identity.union_id,
            owner_check=lambda: self._verifier.is_platform_owner(identity),
            set_cookie=cookie,
            cookie_session=session,
            clear_recovery=clear_recovery,
        )
