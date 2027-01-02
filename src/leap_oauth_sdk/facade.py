"""One deployment-defined employee entry, bound to the lifetime of each HTTP request."""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from collections.abc import Callable, Collection, Generator, Mapping, MutableMapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any, Protocol, cast

from ._bearer import header_matches, selected_headers
from .cookie_session import CookieRecoveryRequired, CookieSession
from .directory import GrantTarget, LookupResult, SearchPage, validate_lookup_rows
from .employee import EmployeeProvider, Request, User, VerifiedEmployee, validate_setting
from .errors import (
    ConfigurationError,
    Forbidden,
    InvalidResponse,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
)
from .keystone.middleware import ASGIApp
from .profiles import complete_profile
from .runtime import AppRuntime, for_app

if TYPE_CHECKING:
    from .resource import VerifiedResource


class EmployeeDirectory(Protocol):
    @property
    def authority(self) -> str: ...

    async def search(self, *, query: str, limit: int = 20) -> SearchPage: ...

    async def lookup_many(self, *, accounts: Sequence[str]) -> tuple[LookupResult, ...]: ...

    async def resolve_for_grant(self, *, account: str) -> GrantTarget: ...


@dataclass(frozen=True, slots=True, eq=False)
class EmployeeActor:
    """Live request proof. Keep only the user data for audit or subsequent requests."""

    user: User
    binding: str | None = field(repr=False)
    _expires_at: int | None = field(repr=False)
    _owner_check: Callable[[], bool] | None = field(repr=False)
    _issued_at: int | None = field(default=None, repr=False, kw_only=True)

    def is_current(self) -> bool:
        try:
            self.require_current()
        except (ConfigurationError, OAuthSDKError):
            return False
        return True

    def _request_active(self) -> bool:
        state = _current.get()
        expiry = self._expires_at
        return (
            state is not None
            and not state.ended
            and state.actor is self
            and state.credentials_match()
            and (expiry is None or time.time() < expiry)
        )

    def has_platform_owner(self) -> bool:
        check = self._owner_check
        return self.is_current() and check is not None and check() is True

    def require_current(self) -> None:
        if not self._request_active():
            raise ReauthRequired("employee_not_current", "Employee proof missing or expired")
        from .employment import resolve_employee

        resolve_employee(self.user, issued_at=self._issued_at, check_time=True)


class ResourceActor:
    """Live proof for non-employee identities admitted by Resource."""

    __slots__ = ()
    expires_at: int

    def is_current(self) -> bool:
        state = _current.get()
        return (
            state is not None
            and not state.ended
            and state.resource is not None
            and state.resource.actor is self
            and state.credentials_match()
            and time.time() < self.expires_at
        )

    def require_current(self) -> None:
        if not self.is_current():
            raise ReauthRequired("resource_not_current", "Resource proof missing or expired")


def _header_name(name: object) -> bytes:
    if (
        not isinstance(name, bytes)
        or not name
        or any(c <= 32 or c >= 127 or c == ord(":") for c in name)
    ):
        raise ConfigurationError("Expected an ASCII credential header name in bytes")
    return name.lower()


def _credential_digest(scope: Mapping[str, Any], names: frozenset[bytes]) -> bytes | None:
    headers = selected_headers(scope, names)
    if headers is None:
        return None
    digest = hashlib.sha256()
    for pair in headers:
        for part in pair:
            digest.update(len(part).to_bytes(8))
            digest.update(part)
    return digest.digest()


@dataclass(slots=True)
class _Scope:
    auth: Auth
    scope: Mapping[str, Any] = field(repr=False)
    request_id: object = field(default_factory=object)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    actor: EmployeeActor | None = None
    profile: User | None = field(default=None, repr=False)
    profile_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    resource: VerifiedResource | None = None
    resource_digest: bytes | None = field(default=None, repr=False)
    employee_digest: bytes | None = field(default=None, repr=False)
    rejection: tuple[type[OAuthSDKError], str, str] | None = field(default=None, repr=False)
    verification_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    set_cookie: bytes | None = field(default=None, repr=False)
    cookie_session: CookieSession | None = field(default=None, repr=False)
    recovery_cookie: bytes | None = field(default=None, repr=False)
    started: bool = False
    ended: bool = False
    credentials_changed: bool = False

    def credentials_match(self) -> bool:
        if self.credentials_changed:
            return False
        if self.resource_digest is not None:
            matches = header_matches(self.scope, self.resource_digest)
        elif self.employee_digest is not None:
            current = _credential_digest(self.scope, self.auth.credential_headers)
            matches = self.employee_digest == current
        else:
            return True
        if not matches:
            # Restoring a previously observed header must not reactivate a rejected proof.
            self.credentials_changed = True
        return matches

    def require_open(self) -> None:
        if self.started or self.ended:
            raise Forbidden("employee_response_started", "Authenticate before sending headers")

    @contextmanager
    def verification(self) -> Generator[None]:
        """Called under the entry lock. Siblings share a refusal as well as a success."""
        self.require_open()
        if self.rejection is not None:
            category, code, message = self.rejection
            raise category(code, message)
        try:
            yield
        except asyncio.CancelledError:
            self.close()
            raise
        except OAuthSDKError as exc:
            # Keep only the public error, never a traceback or a rotated Cookie.
            categories = (ReauthRequired, Forbidden, Retryable, InvalidResponse)
            category = next((kind for kind in categories if isinstance(exc, kind)), InvalidResponse)
            self.rejection = (category, exc.code, exc.message)
            raise
        except Exception:
            self.rejection = (Retryable, "verification_unavailable", "Verification failed")
            raise

    def close(self) -> None:
        # Child tasks inherit the same object. A ContextVar reset alone would leave it live.
        self.ended = True
        self.scope = {}
        self.set_cookie = None
        self.actor = None
        self.profile = None
        self.resource = None
        self.resource_digest = None
        self.employee_digest = None
        self.rejection = None
        self.cookie_session = None
        self.recovery_cookie = None


_current: ContextVar[_Scope | None] = ContextVar("leap_employee", default=None)


def _with_refresh(
    message: MutableMapping[str, Any], cookie: bytes, *, recovering: bool = False
) -> MutableMapping[str, Any]:
    # Explicit logout or a replacement login must win over refresh.
    headers: list[tuple[bytes, bytes]] = list(message.get("headers", ()))
    name = cookie.partition(b"=")[0]
    prefixes = (name + b"=",)
    if recovering:
        prefixes += (name.removesuffix(b"_recovery") + b"=",)
    for key, value in headers:
        if key.lower() == b"set-cookie" and value.lstrip().startswith(prefixes):
            return message
    headers.append((b"set-cookie", cookie))
    return {**message, "headers": headers}


class Auth:
    """Bind exactly one provider at startup. Install middleware once per ASGI application."""

    @staticmethod
    def for_app(app: str, *, default: Auth | None = None) -> ApplicationAuth:
        """Route an existing entry or a locally registered auth.entry factory."""
        runtime = for_app(app)

        def local() -> Auth:
            if default is None:
                raise ConfigurationError("A local employee entry is required for Sakamoto")
            return default

        return ApplicationAuth(runtime, runtime.bind("auth.entry", local).current)

    def __init__(self, provider: EmployeeProvider) -> None:
        directory: EmployeeDirectory | None = getattr(provider, "directory", None)
        validate_setting(provider.authority, "authority")
        if directory is not None and provider.authority != directory.authority:
            raise ConfigurationError("Directory and employee authority must match")
        self._provider = provider
        names = getattr(provider, "credential_headers", (b"cookie", b"authorization"))
        if not isinstance(names, (list, tuple, set, frozenset)) or not names:
            raise ConfigurationError("Expected a nonempty collection of credential header names")
        self.credential_headers = frozenset(
            _header_name(name) for name in cast(Collection[object], names)
        )
        self._authority = provider.authority
        self.directory = Directory(self, directory)

    @contextmanager
    def _bind(self, scope: Mapping[str, Any]) -> Generator[_Scope]:
        state = _Scope(self, scope)
        token = _current.set(state)
        try:
            yield state
        finally:
            state.close()
            _current.reset(token)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        """Bind the HTTP lifetime. Routes opt into authentication with require_user."""

        async def wrapped(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return

            outer = _current.get()
            if outer is not None and outer.auth is self and outer.scope is scope:
                await app(scope, receive, send)
                return

            with self._bind(scope) as state:

                async def read() -> MutableMapping[str, Any]:
                    try:
                        message: MutableMapping[str, Any] = await receive()
                    except BaseException:
                        state.close()
                        raise
                    if message["type"] == "http.disconnect":
                        state.close()
                    return message

                async def respond(message: MutableMapping[str, Any]) -> None:
                    if message["type"] == "http.response.start":
                        if not state.credentials_match():
                            state.close()
                        cookie = state.set_cookie
                        state.started = True
                        state.set_cookie = None
                        if cookie is not None:
                            message = _with_refresh(message, cookie)
                        recovery = state.recovery_cookie
                        state.recovery_cookie = None
                        if recovery is not None and (
                            state.actor is not None or message.get("status") == 503
                        ):
                            message = _with_refresh(
                                message, recovery, recovering=state.actor is None
                            )
                    elif message["type"] == "http.response.body" and not message.get("more_body"):
                        state.close()
                    try:
                        await send(message)
                    except BaseException:
                        state.close()
                        raise

                await app(scope, read, respond)

        return wrapped

    @staticmethod
    def _ambient_scope() -> _Scope | None:
        # A closed or different request is distinct from standalone verification.
        return _current.get()

    def _active_scope(self) -> _Scope | None:
        state = self._ambient_scope()
        if state is not None and state.auth is self and not state.ended:
            return state
        return None

    def _state(self, request: Request) -> _Scope:
        state = self._active_scope()
        if state is None or state.scope is not request.scope:
            raise Forbidden(
                "employee_scope_required", "Expected the current HTTP request and entry"
            )
        return state

    async def require_user(self, request: Request) -> User:
        """Authenticate on first use, and reuse only within the same live request."""
        state = self._state(request)
        async with state.lock:
            self._state(request)
            if state.actor is None:
                with state.verification():
                    state.employee_digest = _credential_digest(
                        request.scope, self.credential_headers
                    )
                    if state.employee_digest is None:
                        raise ReauthRequired("employee_headers_invalid", "Invalid request headers")
                    try:
                        proof = await self._provider.authenticate(request)
                    except CookieRecoveryRequired as exc:
                        state.require_open()
                        state.recovery_cookie = exc.response_cookie
                        raise
                    self._admit(state, proof)
            return self.current_actor(request).user

    async def current_user(self, request: Request) -> User:
        """Authenticate, then fill this viewer's own profile once per request."""
        actor = await self.require_employee(request)
        state = self._state(request)
        async with state.profile_lock:
            actor.require_current()
            if state.profile is None:
                lookup = partial(self.directory.lookup_many, request)
                profile = await complete_profile(actor.user, lookup=lookup)
                actor.require_current()
                state.profile = profile
            return state.profile

    async def require_employee(self, request: Request) -> EmployeeActor:
        """Return the live employee proof, rejecting delegated and machine identities."""
        await self.require_user(request)
        return self.current_actor(request)

    def _admit(self, state: _Scope, proof: VerifiedEmployee) -> None:
        state.require_open()
        if not state.credentials_match():
            raise ReauthRequired("employee_request_mismatch", "Request credential changed")
        if proof.user.authority != self._authority:
            raise InvalidResponse("employee_authority_mismatch", "Unexpected authority")
        state.actor = EmployeeActor(
            proof.user,
            proof.binding,
            proof.expires_at,
            proof.owner_check,
            _issued_at=proof.issued_at,
        )
        state.set_cookie = proof.set_cookie
        state.cookie_session = proof.cookie_session
        state.recovery_cookie = proof.clear_recovery

    def current_cookie_session(self, request: Request) -> CookieSession:
        """Read the checked browser session only while its employee proof is current."""
        self.current_actor(request)
        session = self._state(request).cookie_session
        if session is None:
            raise ReauthRequired("employee_cookie_required", "Expected a verified browser cookie")
        return session

    def current_actor(self, request: Request) -> EmployeeActor:
        """For synchronous dependencies and the final check before an application write."""
        actor = self._state(request).actor
        if actor is None:
            raise ReauthRequired("employee_required", "Authenticate this request first")
        actor.require_current()
        return actor


class ApplicationAuth:
    """Dynamic HTTP entry. A request keeps its original Auth instance through completion."""

    def __init__(self, runtime: AppRuntime, select: Callable[[], Auth]) -> None:
        self.runtime = runtime
        self._select = select

    def middleware(self, app: ASGIApp) -> ASGIApp:
        async def wrapped(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            await self._select().middleware(app)(scope, receive, send)

        return self.runtime.middleware(wrapped)

    @property
    def directory(self) -> Directory:
        return self._select().directory

    async def require_employee(self, request: Request) -> EmployeeActor:
        return await self._select().require_employee(request)

    async def current_user(self, request: Request) -> User:
        return await self._select().current_user(request)

    async def require_user(self, request: Request) -> User:
        return (await self.require_employee(request)).user

    def current_actor(self, request: Request) -> EmployeeActor:
        return self._select().current_actor(request)

    async def require_actor(self, request: Request) -> EmployeeActor | ResourceActor:
        from .resource import Resource

        entry = self._select()
        if isinstance(entry, Resource):
            return await entry.require_actor(request)
        return await entry.require_employee(request)


class Directory:
    """Request-bound directory operations. The application still authorizes access."""

    def __init__(self, auth: Auth, client: EmployeeDirectory | None) -> None:
        self._auth = auth
        self._client = client

    def require(self, *operations: str) -> None:
        for name in operations:
            if name not in {"search", "lookup_many", "resolve_for_grant"} or not callable(
                getattr(self._client, name, None)
            ):
                raise ConfigurationError(f"Missing employee directory capability: {name}")

    def _reader(self, request: Request, operation: str) -> tuple[EmployeeActor, EmployeeDirectory]:
        actor = self._auth.current_actor(request)
        if self._client is None or not callable(getattr(self._client, operation, None)):
            raise Forbidden("directory_unavailable", "Employee directory is not configured")
        return actor, self._client

    async def search(self, request: Request, *, query: str, limit: int = 20) -> SearchPage:
        actor, reader = self._reader(request, "search")
        page = await reader.search(query=query, limit=limit)
        actor.require_current()
        if any(item.user.authority != actor.user.authority for item in page.items):
            raise InvalidResponse("directory_authority_mismatch", "Unexpected directory authority")
        return page

    async def lookup_many(
        self, request: Request, *, accounts: Sequence[str]
    ) -> tuple[LookupResult, ...]:
        actor, reader = self._reader(request, "lookup_many")
        rows = await reader.lookup_many(accounts=accounts)
        actor.require_current()
        validate_lookup_rows(rows)
        for row in rows:
            if row.candidate is not None and row.candidate.user.authority != actor.user.authority:
                raise InvalidResponse(
                    "directory_authority_mismatch", "Unexpected directory authority"
                )
        return rows

    async def resolve_for_grant(
        self,
        request: Request,
        *,
        account: str,
        expected_binding: str | None = None,
        require_active: bool = False,
    ) -> GrantTarget:
        actor, reader = self._reader(request, "resolve_for_grant")
        target = await reader.resolve_for_grant(account=account)
        actor.require_current()
        # Apply the SDK's checks to legacy readers that only implement the data fields.
        GrantTarget.require_match(
            target,
            authority=actor.user.authority,
            account=account,
            expected_binding=expected_binding,
            require_active=require_active,
        )
        return target
