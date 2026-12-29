"""Use an existing application's encrypted cookie and local authorization paths."""

from collections.abc import Awaitable, Callable, MutableMapping
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, cast

import httpx

from .browser import BrowserSSO
from .cookie_session import CookieCipher, CookieCodec, CookieSession, CookieSessionManager
from .employee import Request, User
from .errors import ConfigurationError, ReauthRequired, Retryable
from .facade import Auth, Directory, EmployeeActor
from .keystone.middleware import ASGIApp
from .native import DirectoryClient, NativeIdentity
from .providers import BrowserCookie, SakamotoProvider
from .runtime import AppRuntime
from .web import WebAuth
from .web_entry import (
    BrowserCookieAccess,
    BrowserCookieProvider,
    BrowserCredentials,
    DirectoryEntry,
    SiteDirectory,
    sakamoto_refresh_credential,
)


def sakamoto_browser_credentials(
    web: WebAuth,
    *,
    client_id: str,
    check: Callable[[NativeIdentity], Callable[[], bool] | None],
) -> Callable[[str, str], Awaitable[BrowserCredentials]]:
    async def exchange(code: str, verifier: str) -> BrowserCredentials:
        result = await web.callback_async(code, code_verifier=verifier)
        if not sakamoto_refresh_credential(result.refresh_token):
            raise ReauthRequired("browser_refresh_invalid", "Invalid browser refresh credential")
        return BrowserCredentials.from_web_session(
            result,
            client_id=client_id,
            owner_check=check(result.identity),
        )

    return exchange


async def check_sakamoto_browser_session(web: WebAuth, token: str, account: str, sid: str) -> bool:
    identity = await web.sso.check_session_async(token)
    return identity.person_key == account and identity.browser_session_id == sid


def require_sakamoto_resource(
    *,
    issuer: str,
    audience: str,
    resource: str,
    identity_contract: str,
    tenant: str,
    allow_continuous: bool,
    timeout: float,
) -> None:
    try:
        response = httpx.get(
            issuer + "/api/identity/resources/metadata",
            params={"resource": resource},
            timeout=timeout,
            follow_redirects=False,
        )
        response.raise_for_status()
        payload: object = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Invalid resource metadata")
        metadata = cast(dict[str, object], payload)
        contract = metadata.get("sakamoto_identity_contract")
        profiles = {"principal_v1", "feishu_native_v2"} if allow_continuous else {identity_contract}
        purposes = metadata.get("allowed_purposes")
        observed_tenant = metadata.get("feishu_tenant")
        if (
            metadata.get("issuer") != issuer
            or metadata.get("audience") != audience
            or metadata.get("resource") != resource
            or contract not in profiles
            or not isinstance(purposes, list)
            or "access" not in purposes
            or contract == "feishu_native_v2"
            and observed_tenant != tenant
            or allow_continuous
            and observed_tenant not in (None, tenant)
        ):
            raise ValueError("Resource identity metadata mismatch")
    except (httpx.HTTPError, ValueError, RecursionError, TypeError) as exc:
        raise ValueError("Resource identity metadata could not be verified") from exc


@dataclass(frozen=True, slots=True)
class CookieRequest:
    scope: MutableMapping[str, Any]


def cookie_value(request: Request, name: str) -> str | None:
    """Read one exact ASCII cookie value and reject duplicates across headers."""
    value = None
    expected = name.encode("ascii")
    for key, header in cast(list[tuple[bytes, bytes]], request.scope.get("headers", ())):
        if key.lower() != b"cookie":
            continue
        for part in header.split(b";"):
            cookie, _, raw = part.strip().partition(b"=")
            if cookie == expected:
                if value is not None or not raw.isascii():
                    raise ReauthRequired("employee_cookie_invalid", "Invalid session cookie")
                value = raw.decode("ascii")
    return value


class CookieSite:
    """Keep one request-bound cookie proof and directory across a provider switch."""

    def __init__(
        self,
        runtime: AppRuntime,
        *,
        default: Callable[[], Auth | None],
        read: Callable[[Request, str], CookieSession | None],
        save: Callable[[CookieSession, User], bytes],
        audience: str,
        client_id: str,
    ) -> None:
        self._runtime = runtime
        self._default = lru_cache(maxsize=1)(default)
        self._read = read
        self._save = save
        self._audience = audience
        self._client_id = client_id
        self._current: ContextVar[Auth | None] = ContextVar("leap_cookie_site", default=None)

    @staticmethod
    def sakamoto(
        browser: BrowserSSO,
        *,
        cipher: CookieCipher,
        codec: CookieCodec,
        name: str,
        serialize: Callable[[str, int], bytes],
        authority: str,
        directory: DirectoryClient | None,
        recovery_seconds: int,
    ) -> Auth:
        manager = CookieSessionManager(
            browser,
            cipher,
            codec=codec,
            preserve_session_expiry=True,
            recovery_seconds=recovery_seconds,
        )
        return Auth(
            SakamotoProvider(
                BrowserCookie(manager, name, serialize),
                authority=authority,
                directory=directory,
            )
        )

    def _provider(self, session: CookieSession | None, source: str) -> BrowserCookieProvider:
        authority = session.extra["authority"] if session is not None else source

        def access(_request: Request) -> BrowserCookieAccess:
            if session is None:
                raise ReauthRequired("browser_session_missing", "Missing browser session")
            return BrowserCookieAccess(lambda: session, self._save)

        return BrowserCookieProvider(
            self._runtime,
            None,
            access=access,
            authority=authority,
            audience=self._audience,
            client_id=self._client_id,
            directory=SiteDirectory(DirectoryEntry(self._runtime, authority=authority)),
        )

    def middleware(self, app: ASGIApp) -> ASGIApp:
        async def wrapped(
            scope: MutableMapping[str, Any],
            receive: Callable[[], Awaitable[MutableMapping[str, Any]]],
            send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
        ) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            with ExitStack() as stack:
                try:
                    selection = stack.enter_context(self._runtime.pin())
                except (ConfigurationError, Retryable):
                    # The existing application's handler owns the configuration failure response.
                    await app(scope, receive, send)
                    return
                if selection.provider is None:
                    auth = self._default()
                    if auth is None:
                        await app(scope, receive, send)
                        return
                else:
                    try:
                        session = self._read(CookieRequest(scope), selection.name)
                    except ReauthRequired:
                        session = None
                    auth = Auth(self._provider(session, selection.name))
                token = self._current.set(auth)
                try:
                    await auth.middleware(app)(scope, receive, send)
                finally:
                    self._current.reset(token)

        return wrapped

    def _auth(self) -> Auth:
        auth = self._current.get()
        if auth is None:
            raise ReauthRequired("browser_session_missing", "Missing browser session")
        return auth

    @property
    def directory(self) -> Directory:
        return self._auth().directory

    async def require_employee(self, request: Request) -> EmployeeActor:
        return await self._auth().require_employee(request)

    def current_cookie_session(self, request: Request) -> CookieSession:
        return self._auth().current_cookie_session(request)
