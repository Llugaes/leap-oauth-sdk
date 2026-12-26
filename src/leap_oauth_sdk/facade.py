"""One deployment-defined employee entry, bound to the lifetime of each HTTP request."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Generator, Mapping, MutableMapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from ._bearer import header_matches
from .cookie_session import CookieRecoveryRequired, CookieSession
from .directory import GrantTarget, LookupResult, SearchPage
from .employee import EmployeeProvider, Request, User, VerifiedEmployee, validate_key
from .errors import Forbidden, InvalidResponse, OAuthSDKError, ReauthRequired, Retryable
from .keystone.middleware import ASGIApp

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

    def is_current(self) -> bool:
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
        if not self.is_current():
            raise ReauthRequired("employee_not_current", "Employee proof missing or expired")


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


@dataclass(slots=True)
class _Scope:
    auth: Auth
    scope: Mapping[str, Any] = field(repr=False)
    request_id: object = field(default_factory=object)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    actor: EmployeeActor | None = None
    resource: VerifiedResource | None = None
    resource_digest: bytes | None = field(default=None, repr=False)
    rejection: tuple[type[OAuthSDKError], str, str] | None = field(default=None, repr=False)
    verification_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    set_cookie: bytes | None = field(default=None, repr=False)
    cookie_session: CookieSession | None = field(default=None, repr=False)
    recovery_cookie: bytes | None = field(default=None, repr=False)
    started: bool = False
    ended: bool = False

    def credentials_match(self) -> bool:
        return self.resource_digest is None or header_matches(self.scope, self.resource_digest)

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
        self.resource = None
        self.resource_digest = None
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

    def __init__(self, provider: EmployeeProvider) -> None:
        directory: EmployeeDirectory | None = getattr(provider, "directory", None)
        validate_key(provider.authority)
        if directory is not None and provider.authority != directory.authority:
            raise ValueError("Directory and employee authority must match")
        self._provider = provider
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
                    message: MutableMapping[str, Any] = await receive()
                    if message["type"] == "http.disconnect":
                        state.close()
                    return message

                async def respond(message: MutableMapping[str, Any]) -> None:
                    if message["type"] == "http.response.start":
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
                    except OSError:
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
                    try:
                        proof = await self._provider.authenticate(request)
                    except CookieRecoveryRequired as exc:
                        state.require_open()
                        state.recovery_cookie = exc.response_cookie
                        raise
                    self._admit(state, proof)
            return self.current_actor(request).user

    def _admit(self, state: _Scope, proof: VerifiedEmployee) -> None:
        state.require_open()
        if proof.user.authority != self._authority:
            raise InvalidResponse("employee_authority_mismatch", "Unexpected authority")
        state.actor = EmployeeActor(proof.user, proof.binding, proof.expires_at, proof.owner_check)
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
                raise ValueError(f"Missing employee directory capability: {name}")

    def _reader(self, request: Request, operation: str) -> tuple[EmployeeActor, EmployeeDirectory]:
        actor = self._auth.current_actor(request)
        if self._client is None or not callable(getattr(self._client, operation, None)):
            raise Forbidden("directory_unavailable", "Employee directory is not configured")
        return actor, self._client

    async def search(self, request: Request, *, query: str, limit: int = 20) -> SearchPage:
        actor, reader = self._reader(request, "search")
        page = await reader.search(query=query, limit=limit)
        actor.require_current()
        return page

    async def lookup_many(
        self, request: Request, *, accounts: Sequence[str]
    ) -> tuple[LookupResult, ...]:
        actor, reader = self._reader(request, "lookup_many")
        rows = await reader.lookup_many(accounts=accounts)
        actor.require_current()
        return rows

    async def resolve_for_grant(self, request: Request, *, account: str) -> GrantTarget:
        actor, reader = self._reader(request, "resolve_for_grant")
        target = await reader.resolve_for_grant(account=account)
        actor.require_current()
        if target.authority != actor.user.authority or target.account != account:
            raise InvalidResponse("grant_target_mismatch", "Unexpected grant target")
        return target
