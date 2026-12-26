"""Composable browser login and employee entry points.

``BrowserSSO`` and ``CookieSessionManager`` remain the protocol owners.  This module
only assembles them with the existing employee provider so applications use one web
entry for authorization-code login, cookie or bearer renewal, logout, and request
identity verification.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .browser import AuthorizationRequest, BrowserIdentity, BrowserSession, BrowserSSO, LogoutScope
from .cookie_session import CookieResolution, CookieSession, CookieSessionManager
from .employee import User
from .errors import ConfigurationError, ReauthRequired
from .facade import Auth
from .native import DirectoryClient
from .providers import BrowserCookie, SakamotoProvider, StoredBrowser, native_user


@dataclass(frozen=True, slots=True)
class WebSession:
    """A verified browser result and the value an application should persist.

    ``browser_session`` is populated for a code exchange or bearer refresh.  Cookie
    mode returns ``cookie_session`` and only includes ``cookie`` when the encrypted
    value was newly issued or rewritten. Stored mode returns an encrypted
    ``stored_payload`` on issue and persists later rotations via the supplied store.
    The identity is always from the verified
    Sakamoto token and is suitable for constructing the common :class:`User`.
    """

    user: User
    identity: BrowserIdentity
    browser_session: BrowserSession | None = field(default=None, repr=False)
    cookie_session: CookieSession | None = field(default=None, repr=False)
    cookie: str | None = field(default=None, repr=False)
    recovered: bool = False
    stored_payload: str | None = field(default=None, repr=False, kw_only=True)

    @property
    def access_token(self) -> str:
        if self.browser_session is not None:
            return self.browser_session.access_token
        if self.cookie_session is not None:
            return self.cookie_session.access_token
        raise RuntimeError("web session has no token")

    @property
    def refresh_token(self) -> str:
        if self.browser_session is not None:
            return self.browser_session.refresh_token
        if self.cookie_session is not None:
            return self.cookie_session.refresh_token
        raise RuntimeError("web session has no token")

    @property
    def expires_at(self) -> int:
        if self.browser_session is not None:
            return self.browser_session.expires_at
        if self.cookie_session is not None:
            return self.cookie_session.expires_at
        raise RuntimeError("web session has no token")

    @property
    def auth_expires_at(self) -> int | None:
        if self.browser_session is not None:
            return self.browser_session.auth_expires_at
        if self.cookie_session is not None:
            return self.cookie_session.auth_expires_at
        return None

    def to_browser_payload(self) -> dict[str, Any]:
        """Return the existing bearer response shape for bearer-mode callers."""
        if self.browser_session is None:
            raise ValueError("cookie sessions do not expose a browser bearer payload")
        return self.browser_session.to_browser_payload()


class WebAuth:
    """One Sakamoto web entry assembled from existing SDK components.

    Pass a :class:`BrowserSSO` for bearer mode, a :class:`BrowserCookie` for an
    encrypted cookie or a :class:`StoredBrowser` for server-managed sessions.
    The selected source is fixed at construction. The
    resulting :attr:`auth` is the normal request-bound employee verifier and its
    :attr:`Auth.directory` performs the configured directory re-check before a grant.
    """

    def __init__(
        self,
        source: BrowserSSO | BrowserCookie | StoredBrowser,
        *,
        authority: str,
        directory: DirectoryClient | None = None,
    ) -> None:
        provider = SakamotoProvider(source, authority=authority, directory=directory)
        self._source = source
        if isinstance(source, (BrowserCookie, StoredBrowser)):
            self._sso = source.sessions.sso
            self._sessions = source.sessions
        else:
            self._sso = source
            self._sessions = None
        self._auth = Auth(provider)
        self._authority = authority

    @property
    def auth(self) -> Auth:
        """Request-bound employee authentication and directory access."""
        return self._auth

    @property
    def sso(self) -> BrowserSSO:
        """The registered browser client used by this entry."""
        return self._sso

    @property
    def sessions(self) -> CookieSessionManager | None:
        """The manager in cookie and stored modes, or ``None`` for bearer mode."""
        return self._sessions

    @property
    def directory(self):
        """The request-bound employee directory facade."""
        return self._auth.directory

    def start(self, *, explicit: bool = False) -> AuthorizationRequest:
        """Prepare the existing authorization-code + PKCE redirect."""
        return self._sso.start_authorization(explicit=explicit)

    async def start_async(self, *, explicit: bool = False) -> AuthorizationRequest:
        """Async counterpart of :meth:`start` for uniform route setup."""
        return self.start(explicit=explicit)

    def callback(
        self,
        code: str,
        authorization: AuthorizationRequest | str | None = None,
        code_verifier: str | None = None,
        *,
        state: str | None = None,
        expected_state: str | None = None,
        extra: Mapping[str, str] | None = None,
    ) -> WebSession:
        """Exchange a callback code and issue the configured session value.

        Pass the callback's ``state`` together with the
        :class:`AuthorizationRequest` returned by :meth:`start` so the SDK can verify
        the state. Consume the saved request exactly once. The legacy verifier
        remains accepted.  When the application stores state separately, pass
        ``state`` and ``expected_state`` to retain the same check.
        """
        verifier = _callback_values(
            authorization,
            state=state,
            code_verifier=code_verifier,
            expected_state=expected_state,
        )
        browser = self._sso.exchange_code(code, verifier)
        return self._issued(browser, extra=extra)

    async def callback_async(
        self,
        code: str,
        authorization: AuthorizationRequest | str | None = None,
        code_verifier: str | None = None,
        *,
        state: str | None = None,
        expected_state: str | None = None,
        extra: Mapping[str, str] | None = None,
    ) -> WebSession:
        """Async authorization-code exchange with the same state and cookie rules."""
        verifier = _callback_values(
            authorization,
            state=state,
            code_verifier=code_verifier,
            expected_state=expected_state,
        )
        browser = await self._sso.exchange_code_async(code, verifier)
        return self._issued(browser, extra=extra)

    def refresh(
        self,
        value: str,
        *,
        expected_subject_id: str | None = None,
        recovery: str | None = None,
    ) -> WebSession:
        """Refresh a cookie value or bearer refresh token through its original path."""
        if isinstance(self._source, StoredBrowser):
            raise ConfigurationError("Stored sessions require refresh_async(store_key)")
        if self._sessions is not None:
            result = self._sessions.resolve(value, recovery=recovery)
            return self._resolved(result)
        browser = self._sso.refresh(value, expected_subject_id=expected_subject_id)
        return self._issued(browser)

    async def refresh_async(
        self,
        value: str,
        *,
        expected_subject_id: str | None = None,
        recovery: str | None = None,
    ) -> WebSession:
        """In stored mode, pass the application's store key, never a refresh token."""
        if isinstance(self._source, StoredBrowser):
            if recovery is not None or expected_subject_id is not None:
                raise ConfigurationError("Stored refresh requires only a store key")
            result = await self._source.sessions.resolve_stored(value, self._source.store)
            return self._resolved(result)
        if self._sessions is not None:
            result = await self._sessions.resolve_async(value, recovery=recovery)
            return self._resolved(result)
        browser = await self._sso.refresh_async(value, expected_subject_id=expected_subject_id)
        return self._issued(browser)

    def logout(
        self,
        value: str,
        scope: LogoutScope = "browser",
        *,
        recovery: str | None = None,
    ) -> None:
        """End the upstream browser sign-in through its original session path."""
        if isinstance(self._source, StoredBrowser):
            raise ConfigurationError("Stored sessions require logout_async(store_key)")
        if self._sessions is not None:
            self._sessions.logout(value, scope, recovery=recovery)
            return
        self._sso.logout(value, scope)

    async def logout_async(
        self,
        value: str,
        scope: LogoutScope = "browser",
        *,
        recovery: str | None = None,
    ) -> None:
        """In stored mode, pass the store key and retire the local SID after success."""
        if isinstance(self._source, StoredBrowser):
            checked = await self.refresh_async(value, recovery=recovery)
            await self._sso.logout_async(checked.access_token, scope)
            return
        if self._sessions is not None:
            await self._sessions.logout_async(value, scope, recovery=recovery)
            return
        await self._sso.logout_async(value, scope)

    def _issued(
        self, browser: BrowserSession, *, extra: Mapping[str, str] | None = None
    ) -> WebSession:
        if self._sessions is None:
            return WebSession(
                user=native_user(self._authority, browser.context),
                identity=browser.context,
                browser_session=browser,
            )
        stored = isinstance(self._source, StoredBrowser)
        issue = self._sessions.issue_stored if stored else self._sessions.issue
        payload = issue(browser, extra=extra)
        cookie_session = self._sessions.load(payload)
        if cookie_session is None:
            raise RuntimeError("issued browser session could not be loaded")
        return WebSession(
            user=native_user(self._authority, browser.context),
            identity=browser.context,
            cookie_session=cookie_session,
            cookie=None if stored else payload,
            stored_payload=payload if stored else None,
        )

    def _resolved(self, result: CookieResolution) -> WebSession:
        return WebSession(
            user=native_user(self._authority, result.context),
            identity=result.context,
            cookie_session=result.session,
            cookie=result.cookie,
            recovered=result.recovered,
        )


def _callback_values(
    authorization: AuthorizationRequest | str | None,
    *,
    state: str | None,
    code_verifier: str | None,
    expected_state: str | None,
) -> str:
    if isinstance(authorization, AuthorizationRequest):
        if code_verifier is not None or expected_state is not None:
            raise ValueError("Use the saved authorization or separate callback fields")
        expected_state = authorization.state
        code_verifier = authorization.code_verifier
    elif authorization is not None:
        if code_verifier is not None:
            raise ValueError("Supply the verifier only once")
        code_verifier = authorization
    if expected_state is not None or state is not None:
        if not state or not expected_state or state != expected_state:
            raise ReauthRequired("browser_callback_state_mismatch", "authorization state mismatch")
    if not isinstance(code_verifier, str) or not code_verifier:
        raise ReauthRequired("browser_callback_invalid", "authorization code verifier is missing")
    return code_verifier


__all__ = ["WebAuth", "WebSession"]
