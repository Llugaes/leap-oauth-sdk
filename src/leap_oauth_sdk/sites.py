"""Stateful browser adapters. Services own the session store and local authorization."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from .browser import BrowserSSO, LogoutScope
from .config import BrowserClientConfig, LeapAuthConfig
from .cookie_session import CookieCipher, CookieSession, CookieSessionManager, SessionStore
from .employee import Request, User
from .errors import ConfigurationError, Forbidden, OAuthSDKError
from .native import DirectoryClient, NativeIdentity, parse_person_key
from .providers import StoredBrowser, native_user
from .web import WebAuth, WebSession


@dataclass(frozen=True, slots=True)
class BrowserSettings:
    auth: LeapAuthConfig
    client: BrowserClientConfig
    tenant: str
    transport: httpx.AsyncClient = field(repr=False)

    def browser(self) -> BrowserSSO:
        return BrowserSSO(
            self.auth,
            self.client,
            expected_feishu_tenant=self.tenant,
            async_http_client=self.transport,
        )


@dataclass(frozen=True, slots=True)
class SiteIdentity:
    user: User
    platform_owner: bool
    session_id: str | None


@dataclass(frozen=True, slots=True)
class StoredIdentity(SiteIdentity):
    session: CookieSession = field(repr=False)


class StoredSite:
    """Browser login backed by an existing service-owned opaque session ID."""

    def __init__(
        self,
        settings: BrowserSettings,
        *,
        store: SessionStore,
        read_key: Callable[[Request], str | None],
        cipher: CookieCipher,
        directory_url: str,
        directory_token: str,
    ) -> None:
        self.store = store
        self.sso = settings.browser()
        self.cookies = CookieSessionManager(self.sso, cipher)
        self.authority = settings.auth.issuer
        self.web = WebAuth(
            StoredBrowser(self.cookies, store, read_key),
            authority=self.authority,
            directory=DirectoryClient(
                settings.auth,
                lookup_token=directory_token,
                api_base_url=directory_url,
                async_http_client=settings.transport,
            ),
        )

    async def resolve(self, key: str) -> StoredIdentity:
        result = await self.cookies.resolve_stored(key, self.store)
        identity = result.context
        self.sso.require_direct_session(identity)
        return StoredIdentity(
            native_user(self.authority, identity),
            self.sso.verifier.is_platform_owner(identity),
            identity.browser_session_id,
            result.session,
        )


def validate_browser_owner(contract: str, account: str | None) -> None:
    """Validate the default browser profile and optional fixed account at startup."""
    if contract != "feishu_native_v2":
        raise ConfigurationError("invalid_identity_contract")
    if account is not None:
        parse_person_key(account)


class BearerSite:
    """Browser exchange and session validation. Applications decide the role to grant."""

    def __init__(self, settings: BrowserSettings) -> None:
        self.sso = settings.browser()
        self.authority = f"{settings.auth.issuer.rstrip('/')}/feishu/{settings.tenant}"
        self.web = WebAuth(self.sso, authority=self.authority)

    def config(self) -> dict[str, Any]:
        return self.sso.browser_config()

    def _employee(self, identity: NativeIdentity) -> SiteIdentity:
        try:
            self.sso.require_direct_session(identity)
        except OAuthSDKError as exc:
            if exc.code == "browser_identity_contract_mismatch":
                raise
            raise Forbidden("admin_forbidden", "Direct browser session required") from None
        return SiteIdentity(
            native_user(self.authority, identity),
            self.sso.verifier.is_platform_owner(identity),
            identity.browser_session_id,
        )

    def _session(self, result: WebSession) -> tuple[SiteIdentity, dict[str, Any]]:
        return self._employee(result.identity), result.to_browser_payload()

    async def callback(self, code: str, verifier: str) -> tuple[SiteIdentity, dict[str, Any]]:
        return self._session(await self.web.callback_async(code, code_verifier=verifier))

    async def refresh(self, token: str) -> tuple[SiteIdentity, dict[str, Any]]:
        if not token.startswith("brt1."):
            raise ValueError("invalid_browser_refresh")
        return self._session(await self.web.refresh_async(token, expected_subject_id=None))

    async def logout(self, token: str, scope: LogoutScope) -> None:
        await self.web.logout_async(token, scope)

    async def verify(self, token: str) -> SiteIdentity:
        identity = await self.sso.verifier.verify_async(token)
        employee = self._employee(identity)
        await self.sso.check_session_async(token, verified=identity)
        return employee
