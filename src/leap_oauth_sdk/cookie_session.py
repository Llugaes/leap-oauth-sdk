"""Encrypted HttpOnly cookie sessions for services that keep tokens out of the browser.

The cookie holds the access and refresh tokens, encrypted and authenticated with a server
secret. :class:`CookieSessionManager` refreshes shortly before expiry and checks the sign-in
online on every request. Concurrent requests carrying the same old cookie share one refresh
inside the process during the configured reuse window.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from concurrent.futures import Future
from contextlib import AbstractAsyncContextManager, contextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, cast

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .browser import BrowserIdentity, BrowserSession, BrowserSSO, LogoutScope
from .errors import ConfigurationError, InvalidResponse, OAuthSDKError, ReauthRequired, Retryable

DEFAULT_COOKIE_CONTEXT = "leap-oauth-sdk.cookie.v1"
#: Browsers drop cookies above ~4 KiB including name and attributes.
MAX_COOKIE_VALUE_BYTES = 3800
_PAYLOAD_VERSION = 1


class CookieCipher:
    """Authenticated encryption for cookie values.

    The key is ``SHA-256(context + NUL + secret)``. ``context`` separates cookies of different
    purposes that share a secret. ``previous_secrets`` are still accepted for decryption so the
    secret can be rotated without signing everyone out.
    """

    def __init__(
        self,
        secret: str,
        *,
        context: str = DEFAULT_COOKIE_CONTEXT,
        previous_secrets: Sequence[str] = (),
    ) -> None:
        if not context:
            raise ConfigurationError("context is required")
        for value in (secret, *previous_secrets):
            if len(value) < 32:
                raise ConfigurationError("cookie secrets must be at least 32 characters")
        self._fernet = MultiFernet(
            [_fernet(context, value) for value in (secret, *previous_secrets)]
        )

    def encrypt(self, payload: Mapping[str, Any]) -> str:
        data = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        return self._fernet.encrypt(data.encode("utf-8")).decode("ascii")

    def decrypt(
        self, value: str | None, *, max_age_seconds: int | None = None
    ) -> dict[str, Any] | None:
        """Return the payload, or ``None`` when missing, tampered, expired or not an object."""
        if not value:
            return None
        try:
            if max_age_seconds is None:
                raw = self._fernet.decrypt(value.encode("ascii"))
            else:
                raw = self._fernet.decrypt(value.encode("ascii"), ttl=max_age_seconds)
            payload: Any = json.loads(raw)
        except (InvalidToken, ValueError, UnicodeError):
            return None
        return cast(dict[str, Any], payload) if isinstance(payload, dict) else None


@dataclass(frozen=True, slots=True)
class CookieSession:
    """Decrypted cookie contents. ``extra`` carries small business values (CSRF token,
    display name); it is encrypted with the tokens but is not verified identity."""

    subject_id: str
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: int
    auth_expires_at: int | None = None
    extra: Mapping[str, str] = field(default_factory=lambda: {})

    browser_session_id: str | None = field(default=None, kw_only=True, repr=False)

    @classmethod
    def from_browser_session(
        cls, session: BrowserSession, *, extra: Mapping[str, str] | None = None
    ) -> CookieSession:
        return cls(
            subject_id=session.subject_id,
            access_token=session.access_token,
            refresh_token=session.refresh_token,
            expires_at=session.expires_at,
            auth_expires_at=session.auth_expires_at,
            extra=dict(extra or {}),
        )


@dataclass(frozen=True, slots=True)
class CookieResolution:
    """Result of one protected request. When ``cookie`` is not ``None`` the session was
    refreshed or migrated: set it on the response with :meth:`CookieSessionManager.max_age`."""

    context: BrowserIdentity
    session: CookieSession
    cookie: str | None = field(default=None, repr=False)
    recovered: bool = field(default=False, kw_only=True)


@dataclass(frozen=True, slots=True)
class CookieCodec:
    """Map a decrypted application payload to a session and back.

    The encoder receives the verified identity on issue and rewrite. It is absent
    for a direct encode(session) call. Only the manager encrypts the payload.
    """

    decode: Callable[[dict[str, Any]], CookieSession | None]
    encode: Callable[[CookieSession, BrowserIdentity | None], Mapping[str, Any]]


class CookieRecoveryRequired(Retryable):
    """Rotation succeeded but online verification must be retried with this sealed value."""

    def __init__(self, error: Retryable, recovery: str, max_age: int, context: BrowserIdentity):
        super().__init__(error.code, error.message)
        self.recovery = recovery
        self.max_age = max_age
        self.context = context
        self.response_cookie: bytes | None = None


LegacyLoader = Callable[[str], CookieSession | None]


class SessionStore(Protocol):
    """Application storage for opaque SIDs. Values are encrypted, never browser headers.

    load() reads only live rows. rotate() must atomically replace a live row whose
    original payload still matches, without inserting. Signal conflicts with False
    or ReauthRequired. Successful writes may return True or None.
    """

    def lock(self, key: str) -> AbstractAsyncContextManager[object]: ...

    def load(self, key: str) -> str | None | Awaitable[str | None]: ...

    def rotate(
        self, key: str, before: str, payload: str, expires: int
    ) -> bool | None | Awaitable[bool | None]: ...


async def _load_payload(store: SessionStore, key: str) -> str:
    value = store.load(key)
    if isinstance(value, Awaitable):
        value = await value
    if not value:
        raise ReauthRequired("browser_session_missing", "Stored session missing or expired")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class _Prepared:
    payload: str
    session: CookieSession
    verified: BrowserIdentity | None = None
    rewrite: bool = False


class CookieSessionManager:
    """Load, refresh, check and end cookie sessions for one browser client."""

    def __init__(
        self,
        sso: BrowserSSO,
        cipher: CookieCipher,
        *,
        refresh_margin_seconds: int = 60,
        rotation_reuse_seconds: float = 10.0,
        legacy_loader: LegacyLoader | None = None,
        codec: CookieCodec | None = None,
        refresh_when: Callable[[CookieSession], bool] | None = None,
        preserve_session_expiry: bool = False,
        recovery_seconds: int = 0,
        now: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if refresh_margin_seconds < 0 or rotation_reuse_seconds < 0:
            raise ConfigurationError(
                "refresh_margin_seconds and rotation_reuse_seconds must be >= 0"
            )
        if _integer(recovery_seconds) < 0:
            raise ConfigurationError("recovery_seconds must be >= 0")
        self._codec = codec
        self._refresh_when = refresh_when
        self._preserve_expiry = preserve_session_expiry
        self._recovery_seconds = recovery_seconds
        self._sso = sso
        self._cipher = cipher
        self._margin = refresh_margin_seconds
        self._reuse = rotation_reuse_seconds
        self._legacy_loader = legacy_loader
        self._now = now
        self._monotonic = monotonic
        self._pending: set[asyncio.Task[_Prepared]] = set()
        self._lock = threading.Lock()
        self._flights: dict[str, tuple[float, Future[BrowserSession]]] = {}
        self._async_flights: dict[str, tuple[float, asyncio.Future[BrowserSession]]] = {}

    @property
    def sso(self) -> BrowserSSO:
        """The registered browser client that checks these sessions."""
        return self._sso

    # -- encoding ------------------------------------------------------------------------

    @property
    def recovery_enabled(self) -> bool:
        return self._recovery_seconds > 0

    def _seal(self, payload: Mapping[str, Any]) -> str:
        value = self._cipher.encrypt(payload)
        if len(value) > MAX_COOKIE_VALUE_BYTES:
            raise InvalidResponse("browser_cookie_too_large", "session cookie would be too large")
        return value

    def encode(self, session: CookieSession) -> str:
        return self._seal(self._payload(session, None))

    def _payload(
        self, session: CookieSession, context: BrowserIdentity | None
    ) -> Mapping[str, Any]:
        if self._codec:
            return self._codec.encode(session, context)
        payload: dict[str, Any] = {
            "v": _PAYLOAD_VERSION,
            "sub": session.subject_id,
            "at": session.access_token,
            "rt": session.refresh_token,
            "exp": session.expires_at,
            "aexp": session.auth_expires_at,
            "x": dict(session.extra),
        }
        if session.browser_session_id is not None:
            payload["sid"] = session.browser_session_id
        return payload

    def _encode_verified(self, session: CookieSession, context: BrowserIdentity) -> str:
        if self._codec is None:
            return self.encode(session)
        return self._seal(self._codec.encode(session, context))

    def issue(self, session: BrowserSession, *, extra: Mapping[str, str] | None = None) -> str:
        """Cookie value right after :meth:`BrowserSSO.exchange_code`."""
        cookie = CookieSession.from_browser_session(session, extra=extra)
        if self._codec:
            cookie = replace(cookie, browser_session_id=session.context.browser_session_id)
        return self._encode_verified(cookie, session.context)

    def issue_stored(
        self, session: BrowserSession, *, extra: Mapping[str, str] | None = None
    ) -> str:
        """Seal a verified sign-in for server storage. Send only an opaque SID to the browser."""
        self.sso.require_direct_session(session.context)
        stored = replace(
            CookieSession.from_browser_session(session, extra=extra),
            browser_session_id=session.context.browser_session_id,
        )
        self._require_live(stored)
        return self._cipher.encrypt(self._payload(stored, session.context))

    async def resolve_stored(self, key: str, store: SessionStore) -> CookieResolution:
        """Check an existing server-side session, committing rotation before the online check.

        The store's per-key lock must cover every worker that can consume this refresh token.
        A concurrent logout must make a subsequent load or conditional update fail.
        """
        if not isinstance(cast(object, key), str) or not key:
            raise ReauthRequired("browser_session_missing", "Missing session key")
        # The task owns both the lock and the commit. Cancelling a waiter, even repeatedly,
        # must never release the lock while a consumed refresh token is still in the store.
        task = asyncio.create_task(self._prepare_stored(key, store))
        self._pending.add(task)
        task.add_done_callback(self._stored_done)
        try:
            prepared = await asyncio.shield(task)
        except asyncio.CancelledError:
            # Give a graceful shutdown a chance to drain the write. A second cancellation
            # can end this wait, but cannot cancel the owner of the store lock.
            await asyncio.gather(asyncio.shield(task), return_exceptions=True)
            raise
        # A sibling may cross the refresh threshold while this request is online.
        # Only the exact same sign-in can be rechecked, and only once.
        rechecked = False
        while True:
            session = prepared.session
            identity = await self.sso.check_session_async(
                session.access_token, verified=prepared.verified
            )
            self.sso.require_direct_session(identity)
            self._check_binding(session, identity)
            bound = replace(session, browser_session_id=identity.browser_session_id)
            async with store.lock(key):
                current = await _load_payload(store, key)
                self._require_live(bound)
                if current == prepared.payload:
                    if prepared.rewrite or session.browser_session_id is None:
                        await self._persist(store, key, current, bound, identity)
                    break
                successor = self.load(current)
                if successor == bound:
                    break  # A sibling already persisted the same binding.
                if successor is None or not self._same_sign_in(bound, successor):
                    raise ReauthRequired("browser_session_changed", "Stored session changed")
                if rechecked:
                    raise Retryable("browser_session_busy", "Stored session rotated again")
                prepared = _Prepared(current, successor)
                rechecked = True
        self._require_live(bound)
        if identity.expires_at <= self._now():
            raise ReauthRequired("browser_session_expired", "Access token expired")
        return CookieResolution(identity, bound)

    @staticmethod
    def _same_sign_in(before: CookieSession, after: CookieSession) -> bool:
        deadline = before.auth_expires_at
        return (
            after.subject_id == before.subject_id
            and after.browser_session_id == before.browser_session_id
            and after.extra == before.extra
            and (
                deadline is None
                or (after.auth_expires_at is not None and after.auth_expires_at <= deadline)
            )
        )

    def _stored_done(self, task: asyncio.Task[_Prepared]) -> None:
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()  # A disconnected waiter may no longer be observing this task.

    async def _prepare_stored(self, key: str, store: SessionStore) -> _Prepared:
        async with store.lock(key):
            payload = await _load_payload(store, key)
            session, rewrite = self._load_for_request(payload)
            if not self._needs_refresh(session):
                return _Prepared(payload, session, rewrite=rewrite)
            fresh = await self.sso.refresh_async(
                session.refresh_token, expected_subject_id=session.subject_id
            )
            self.sso.require_direct_session(fresh.context)
            updated = self._refreshed(session, fresh, stored=True)
            payload = await self._persist(store, key, payload, updated, fresh.context)
            return _Prepared(payload, updated, fresh.context)

    async def _persist(
        self,
        store: SessionStore,
        key: str,
        before: str,
        session: CookieSession,
        identity: BrowserIdentity,
    ) -> str:
        payload = self._cipher.encrypt(self._payload(session, identity))
        expires = session.auth_expires_at or session.expires_at
        result = store.rotate(key, before, payload, expires)
        if isinstance(result, Awaitable):
            result = await result
        if result is not True and result is not None:
            raise ReauthRequired("browser_session_changed", "Stored session changed")
        return payload

    def load(self, value: str | None) -> CookieSession | None:
        payload = self._cipher.decrypt(value)
        if payload is None or "_leap_rotation" in payload:
            return None
        try:
            if self._codec:
                return self._codec.decode(payload)
            if payload.get("v") != _PAYLOAD_VERSION:
                return None
            extra: Any = payload.get("x") or {}
            auth_expires_at = payload.get("aexp")
            return CookieSession(
                subject_id=_text(payload["sub"]),
                access_token=_text(payload["at"]),
                refresh_token=_text(payload["rt"]),
                expires_at=_integer(payload["exp"]),
                auth_expires_at=None if auth_expires_at is None else _integer(auth_expires_at),
                extra={str(k): str(v) for k, v in cast(dict[Any, Any], extra).items()},
                browser_session_id=_text(payload["sid"]) if "sid" in payload else None,
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            return None

    def max_age(self, session: CookieSession) -> int:
        """Cookie ``Max-Age``: until the root sign-in (or the token) expires."""
        until = session.auth_expires_at or session.expires_at
        return max(1, int(until - self._now()))

    # -- per request ---------------------------------------------------------------------

    def resolve(self, value: str | None, *, recovery: str | None = None) -> CookieResolution:
        session, rewrite, recovered = self._prepare(value, recovery)
        fresh = None
        if not recovered and self._needs_refresh(session):
            fresh = self._refresh_sync(session)
            session = self._refreshed(session, fresh)
            rewrite = True
        with self._checking(value, session, fresh):
            context = self._sso.check_session(session.access_token)
        return self._resolution(context, session, rewrite, recovered)

    async def resolve_async(
        self, value: str | None, *, recovery: str | None = None
    ) -> CookieResolution:
        session, rewrite, recovered = self._prepare(value, recovery)
        fresh = None
        if not recovered and self._needs_refresh(session):
            fresh = await self._refresh_async(session)
            session = self._refreshed(session, fresh)
            rewrite = True
        with self._checking(value, session, fresh):
            context = await self._sso.check_session_async(session.access_token)
        return self._resolution(context, session, rewrite, recovered)

    def logout(
        self, value: str | None, scope: LogoutScope = "browser", *, recovery: str | None = None
    ) -> None:
        """End the sign-in upstream. Clear the cookie only after this returns."""
        session, _, recovered = self._prepare(value, recovery)
        if not recovered and self._needs_refresh(session):
            session = self._refreshed(session, self._refresh_sync(session))
        self._sso.logout(session.access_token, scope)

    async def logout_async(
        self, value: str | None, scope: LogoutScope = "browser", *, recovery: str | None = None
    ) -> None:
        session, _, recovered = self._prepare(value, recovery)
        if not recovered and self._needs_refresh(session):
            session = self._refreshed(session, await self._refresh_async(session))
        await self._sso.logout_async(session.access_token, scope)

    # -- internals -----------------------------------------------------------------------

    def _load_for_request(self, value: str | None) -> tuple[CookieSession, bool]:
        session = self.load(value)
        rewrite = False
        if session is None and value and self._legacy_loader is not None:
            session = self._legacy_loader(value)
            rewrite = session is not None
        if session is None:
            raise ReauthRequired("browser_session_missing", "no valid session cookie")
        self._require_live(session)
        return session, rewrite

    def _require_live(self, session: CookieSession) -> None:
        if session.auth_expires_at is not None and session.auth_expires_at <= self._now():
            raise ReauthRequired("browser_session_expired", "browser sign-in has expired")

    def _needs_refresh(self, session: CookieSession) -> bool:
        if not session.refresh_token:
            return False
        if self._refresh_when is not None:
            return self._refresh_when(session)
        return session.expires_at - self._now() <= self._margin

    def _refreshed(
        self, session: CookieSession, fresh: BrowserSession, *, stored: bool = False
    ) -> CookieSession:
        self._check_binding(session, fresh.context)
        bind_sid = (
            stored
            or self._codec is not None
            or session.browser_session_id is not None
            or self.recovery_enabled
        )
        updated = replace(
            session,
            access_token=fresh.access_token,
            refresh_token=fresh.refresh_token,
            expires_at=fresh.expires_at,
            auth_expires_at=self._deadline(session, fresh.auth_expires_at, stored=stored),
            browser_session_id=fresh.context.browser_session_id if bind_sid else None,
        )
        self._require_live(updated)
        return updated

    def _deadline(
        self, session: CookieSession, deadline: int | None, *, stored: bool = False
    ) -> int | None:
        if deadline is None:
            return session.auth_expires_at
        if (stored or self._preserve_expiry) and session.auth_expires_at is not None:
            return min(deadline, session.auth_expires_at)
        return deadline

    @contextmanager
    def _checking(
        self, value: str | None, session: CookieSession, fresh: BrowserSession | None
    ) -> Generator[None]:
        # Only a *completed* rotation followed by a transient check can be recovered.
        try:
            yield
        except Retryable as exc:
            if not self.recovery_enabled or fresh is None or not value:
                raise
            now = int(self._now())
            until = min(now + self._recovery_seconds, session.expires_at)
            if session.auth_expires_at is not None:
                until = min(until, session.auth_expires_at)
            if until <= now:
                raise
            receipt = self._seal(
                {
                    "_leap_rotation": _flight_key(value),
                    "until": until,
                    "at": session.access_token,
                    "rt": session.refresh_token,
                    "exp": session.expires_at,
                    "aexp": session.auth_expires_at,
                    "sid": session.browser_session_id,
                }
            )
            raise CookieRecoveryRequired(exc, receipt, until - now, fresh.context) from exc

    def _prepare(self, value: str | None, recovery: str | None) -> tuple[CookieSession, bool, bool]:
        session, rewrite = self._load_for_request(value)
        if not self.recovery_enabled or not value or recovery is None:
            return session, rewrite, False
        receipt = self._cipher.decrypt(recovery)
        if not receipt or "_leap_rotation" not in receipt:
            raise ReauthRequired("browser_recovery_invalid", "Invalid recovery cookie")
        if receipt["_leap_rotation"] != _flight_key(value):
            # A new sign-in may have replaced this cookie in a different tab.
            return session, rewrite, False
        if session.browser_session_id is not None and session.browser_session_id != receipt["sid"]:
            raise ReauthRequired("browser_session_changed", "Browser session mismatch")
        if receipt["until"] <= self._now():
            raise ReauthRequired("browser_recovery_expired", "Recovery window expired")
        restored = replace(
            session,
            access_token=receipt["at"],
            refresh_token=receipt["rt"],
            expires_at=receipt["exp"],
            auth_expires_at=self._deadline(session, receipt["aexp"]),
            browser_session_id=receipt["sid"],
        )
        self._require_live(restored)
        return restored, True, True

    def _check_binding(self, session: CookieSession, context: BrowserIdentity) -> None:
        try:
            expected = self._sso.canonical_subject(session.subject_id)
        except (OAuthSDKError, ValueError) as exc:
            raise ReauthRequired(
                "browser_session_subject_changed", "cookie subject mismatch"
            ) from exc
        if context.subject_id != expected:
            raise ReauthRequired("browser_session_subject_changed", "cookie subject mismatch")
        if (
            session.browser_session_id is not None
            and session.browser_session_id != context.browser_session_id
        ):
            raise ReauthRequired("browser_session_changed", "Browser session mismatch")

    def _resolution(
        self, context: BrowserIdentity, session: CookieSession, rewrite: bool, recovered: bool
    ) -> CookieResolution:
        self._check_binding(session, context)
        self._require_live(session)
        if self._codec is not None:
            session = replace(
                session,
                browser_session_id=context.browser_session_id,
                expires_at=context.expires_at,
            )
        if session.subject_id != context.subject_id:
            session = replace(session, subject_id=context.subject_id)
            rewrite = True
        cookie = self._encode_verified(session, context) if rewrite else None
        return CookieResolution(context, session, cookie, recovered=recovered)

    def _refresh_sync(self, session: CookieSession) -> BrowserSession:
        key = _flight_key(session.refresh_token)
        with self._lock:
            self._prune()
            entry = self._flights.get(key)
            owner = entry is None
            future: Future[BrowserSession] = Future() if entry is None else entry[1]
            if owner:
                self._flights[key] = (float("inf"), future)
        if owner:
            try:
                result = self._sso.refresh(
                    session.refresh_token, expected_subject_id=session.subject_id
                )
            except BaseException as exc:
                with self._lock:
                    self._flights.pop(key, None)
                future.set_exception(exc)
                raise
            with self._lock:
                # Keep the result briefly: requests still carrying the old cookie reuse it
                # instead of replaying the spent refresh token.
                self._flights[key] = (self._monotonic() + self._reuse, future)
            future.set_result(result)
        return future.result()

    async def _refresh_async(self, session: CookieSession) -> BrowserSession:
        key = _flight_key(session.refresh_token)
        with self._lock:
            self._prune()
            entry = self._async_flights.get(key)
            if entry is None:
                task = asyncio.ensure_future(
                    self._sso.refresh_async(
                        session.refresh_token, expected_subject_id=session.subject_id
                    )
                )
                self._async_flights[key] = (float("inf"), task)
                task.add_done_callback(lambda done: self._async_done(key, done))
            else:
                task = entry[1]
        return await asyncio.shield(task)

    def _async_done(self, key: str, task: asyncio.Future[BrowserSession]) -> None:
        with self._lock:
            if task.cancelled() or task.exception() is not None:
                self._async_flights.pop(key, None)
            else:
                self._async_flights[key] = (self._monotonic() + self._reuse, task)

    def _prune(self) -> None:
        now = self._monotonic()
        self._flights = {k: v for k, v in self._flights.items() if v[0] > now}
        self._async_flights = {k: v for k, v in self._async_flights.items() if v[0] > now}


def _fernet(context: str, secret: str) -> Fernet:
    digest = hashlib.sha256(context.encode("utf-8") + b"\0" + secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _flight_key(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("expected a non-empty string")
    return value


def _integer(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("expected an integer")
    return value
