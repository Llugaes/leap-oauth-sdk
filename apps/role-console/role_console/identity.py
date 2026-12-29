"""Browser identity and employee directory access for the role console."""

from __future__ import annotations

import hmac
import json
import os
import re
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from leap_oauth_sdk import (
    Auth,
    BrowserClientConfig,
    BrowserCookie,
    BrowserSSO,
    ConfigurationError,
    CookieCipher,
    CookieSession,
    CookieSessionManager,
    EmployeeActor,
    Forbidden,
    LeapAuthConfig,
    OAuthSDKError,
    ReauthRequired,
    SakamotoProvider,
    User,
    WebAuth,
    role_key,
    user_profile,
)
from leap_oauth_sdk.config import split_endpoint
from leap_oauth_sdk.native import DirectoryClient, DirectoryPerson
from leap_oauth_sdk.web_entry import directory_candidate

_SESSION = "__Host-role_console_session"
_PENDING = "__Host-role_console_pending"
_CALLBACK = "/auth/callback"
_PENDING_AGE = 300
_PRIVATE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"{name} is required")
    return value


def _mounted_secret(name: str) -> str:
    path = Path(_required_env(name))
    try:
        with path.open(encoding="utf-8") as handle:
            value = handle.read(16385).strip()
    except (OSError, UnicodeError) as exc:
        raise ConfigurationError(f"Cannot read the secret file configured by {name}") from exc
    if not value or len(value) > 16384 or any(char.isspace() for char in value):
        raise ConfigurationError(f"Invalid secret file configured by {name}")
    return value


@dataclass(frozen=True, slots=True)
class CurrentEmployee:
    """A proof for this request and the final synchronous authorization check."""

    _actor: EmployeeActor = field(repr=False)

    @property
    def user(self) -> User:
        return self._actor.user

    @property
    def platform_owner(self) -> bool:
        return self._actor.has_platform_owner()

    def require_current(self) -> None:
        self._actor.require_current()


@dataclass(frozen=True, slots=True)
class Person:
    """A directory selection. Resolve it before writing a grant."""

    user: User
    fingerprint: str
    departments: tuple[str, ...]
    stored_site_key: str | None = None


class Identity:
    @classmethod
    def from_env(cls, origin: str) -> Identity:
        """Build the registered first-party browser client and file-backed directory reader."""
        address = split_endpoint(origin)
        if (
            address.scheme != "https"
            or not address.hostname
            or address.username is not None
            or address.path not in ("", "/")
            or address.query
            or address.fragment
        ):
            raise ConfigurationError("The console origin must be a dedicated HTTPS origin")
        config = LeapAuthConfig(
            issuer=_required_env("ROLE_CONSOLE_AUTH_ISSUER"),
            audience=_required_env("ROLE_CONSOLE_AUTH_AUDIENCE"),
            jwks_url=os.environ.get("ROLE_CONSOLE_AUTH_JWKS_URL") or None,
        )
        api_base = os.environ.get("ROLE_CONSOLE_AUTH_API_BASE_URL") or None
        for endpoint in (config.issuer, config.resolved_jwks_url, api_base):
            if endpoint is not None and split_endpoint(endpoint).scheme != "https":
                raise ConfigurationError("Authorization and directory endpoints must use HTTPS")
        browser_client = BrowserClientConfig(
            client_id=_required_env("ROLE_CONSOLE_AUTH_CLIENT_ID"),
            redirect_uri=origin.rstrip("/") + _CALLBACK,
            resource=_required_env("ROLE_CONSOLE_AUTH_RESOURCE"),
            api_base_url=api_base,
        )
        tenant = _required_env("ROLE_CONSOLE_AUTH_TENANT")
        authority = f"{config.issuer.rstrip('/')}/feishu/{tenant}"
        stored_site = os.environ.get("ROLE_CONSOLE_SINGLE_TENANT_STORED_SITE")
        if stored_site is not None and stored_site != authority:
            raise ConfigurationError("StoredSite requires an exact single-tenant authority")
        browser = BrowserSSO(config, browser_client, expected_feishu_tenant=tenant)
        directory = DirectoryClient(
            config,
            lookup_token=_mounted_secret("ROLE_CONSOLE_DIRECTORY_TOKEN_FILE"),
            api_base_url=api_base,
        )
        return cls(
            browser,
            directory,
            authority=authority,
            single_tenant_stored_site=stored_site is not None,
            cookie_secret=_mounted_secret("ROLE_CONSOLE_COOKIE_SECRET_FILE"),
        )

    def __init__(
        self,
        sso: BrowserSSO,
        directory: DirectoryClient,
        *,
        authority: str,
        cookie_secret: str,
        single_tenant_stored_site: bool = False,
    ) -> None:
        callback = split_endpoint(sso.client.redirect_uri)
        if callback.scheme != "https" or callback.path != _CALLBACK or not callback.hostname:
            raise ConfigurationError("The browser redirect URI must use HTTPS at /auth/callback")
        hostname = f"[{callback.hostname}]" if ":" in callback.hostname else callback.hostname
        port = f":{callback.port}" if callback.port not in (None, 443) else ""
        self._origin = f"https://{hostname}{port}"
        self._pending = CookieCipher(cookie_secret, context="role-console.authorization.v1")
        cipher = CookieCipher(cookie_secret, context="role-console.session.v1")
        self._sessions = CookieSessionManager(
            sso, cipher, preserve_session_expiry=True, recovery_seconds=60
        )
        cookie = BrowserCookie(self._sessions, _SESSION, self._serialize_session)
        self._auth = Auth(SakamotoProvider(cookie, authority=authority, directory=directory))
        self._web = WebAuth(sso, authority=authority)
        self._directory = directory
        self._authority = authority
        self._stored_site_issuer = sso.config.issuer if single_tenant_stored_site else None
        self._selection_key = hmac.digest(
            cookie_secret.encode(), b"role-console.directory-selection.v1", "sha256"
        )

    def install(self, app: FastAPI) -> None:
        """Install before the application serves requests."""
        app.add_middleware(self._auth.middleware)
        app.add_exception_handler(OAuthSDKError, self._error)
        app.add_api_route("/auth/login", self._login, methods=["GET"], include_in_schema=False)
        app.add_api_route(_CALLBACK, self._callback, methods=["GET"], include_in_schema=False)
        app.add_api_route("/auth/logout", self._logout, methods=["POST"], include_in_schema=False)

    async def current(self, request: Request) -> CurrentEmployee:
        return CurrentEmployee(await self._auth.require_employee(request))

    async def search(self, request: Request, query: str) -> list[Person]:
        actor = await self.current(request)
        try:
            rows = await self._directory.search_async(query)
        except ValueError as exc:
            raise Forbidden("directory_query_invalid", "Invalid employee search") from exc
        actor.require_current()
        return [self._person(row) for row in rows.items if row.status == "active"]

    async def resolve(self, request: Request, account: str, fingerprint: str) -> Person:
        actor = await self.current(request)
        if re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
            raise Forbidden("directory_selection_invalid", "Select the employee again")
        try:
            profile = await self._directory.resolve_async(person_key=account)
        except ValueError as exc:
            raise Forbidden("directory_selection_invalid", "Select the employee again") from exc
        actor.require_current()
        if profile.status != "active":
            raise Forbidden("directory_employee_inactive", "The selected employee is not active")
        person = self._person(profile)
        if not hmac.compare_digest(person.fingerprint, fingerprint):
            raise Forbidden("directory_selection_changed", "Select the employee again")
        return person

    def _person(self, profile: DirectoryPerson) -> Person:
        candidate = directory_candidate(self._authority, profile)
        identity = json.dumps(
            [candidate.user.authority, candidate.user.account, profile.user_id, profile.union_id],
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode()
        fingerprint = hmac.digest(self._selection_key, identity, "sha256").hex()
        # Older StoredSite clients use the verified issuer without the tenant suffix.
        # Derive this additional exact key only for explicitly pinned, single-tenant sites.
        stored_key = None
        if self._stored_site_issuer:
            stored_key = role_key(User(self._stored_site_issuer, candidate.user.account))
        person = user_profile(candidate)
        return Person(person, fingerprint, person.department_path, stored_key)

    @staticmethod
    def _set_cookie(response: Response, name: str, value: str, age: int) -> None:
        response.set_cookie(name, value, max_age=age, secure=True, httponly=True, samesite="lax")

    @classmethod
    def _serialize_session(cls, value: str, age: int) -> bytes:
        response = Response()
        cls._set_cookie(response, _SESSION, value, age)
        return response.headers["set-cookie"].encode("latin-1")

    @staticmethod
    async def _error(_request: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, OAuthSDKError)
        return JSONResponse(
            exc.to_dict(), status_code=exc.status, headers={**_PRIVATE_HEADERS, **exc.headers}
        )

    def _login(self) -> RedirectResponse:
        pending = self._web.start(explicit=True)
        response = RedirectResponse(pending.url, status_code=303, headers=_PRIVATE_HEADERS)
        value = self._pending.encrypt({"state": pending.state, "verifier": pending.code_verifier})
        self._set_cookie(response, _PENDING, value, _PENDING_AGE)
        return response

    async def _callback(self, request: Request) -> Response:
        # Duplicate query parameters are ambiguous across proxies and OAuth parsers.
        values = request.query_params
        states, codes = values.getlist("state"), values.getlist("code")
        saved = self._pending.decrypt(request.cookies.get(_PENDING), max_age_seconds=_PENDING_AGE)
        state = saved.get("state") if saved else None
        verifier = saved.get("verifier") if saved else None
        if (
            not isinstance(state, str)
            or not isinstance(verifier, str)
            or len(states) != 1
            or not states[0].isascii()
            or not hmac.compare_digest(state, states[0])
        ):
            raise ReauthRequired("browser_callback_state_mismatch", "Authorization state mismatch")

        try:
            if len(codes) != 1 or not codes[0] or "error" in values:
                raise ReauthRequired("browser_callback_invalid", "Authorization did not complete")
            result = await self._web.callback_async(
                codes[0], code_verifier=verifier, state=states[0], expected_state=state
            )
            self._web.sso.require_direct_session(result.identity)
            await self._web.sso.check_session_async(result.access_token, verified=result.identity)
            if result.auth_expires_at is not None and result.auth_expires_at <= time.time():
                raise ReauthRequired("browser_session_expired", "Browser sign-in has expired")
            assert result.browser_session is not None
            session = replace(
                CookieSession.from_browser_session(result.browser_session),
                browser_session_id=result.identity.browser_session_id,
            )
            response: Response = RedirectResponse("/", status_code=303, headers=_PRIVATE_HEADERS)
            self._set_cookie(
                response, _SESSION, self._sessions.encode(session), self._sessions.max_age(session)
            )
            self._set_cookie(response, _SESSION + "_recovery", "", 0)
        except OAuthSDKError as exc:
            response = await self._error(request, exc)
        self._set_cookie(response, _PENDING, "", 0)
        return response

    async def _logout(self, request: Request) -> RedirectResponse:
        if request.headers.getlist("origin") != [self._origin]:
            raise Forbidden("logout_origin_invalid", "Logout requires the console origin")
        try:
            await self.current(request)
            session = self._auth.current_cookie_session(request)
        except ReauthRequired:
            pass  # A missing or already invalid session still permits local cleanup.
        else:
            await self._web.sso.logout_async(session.access_token)
        response = RedirectResponse("/", status_code=303, headers=_PRIVATE_HEADERS)
        for name in (_SESSION, _SESSION + "_recovery", _PENDING):
            self._set_cookie(response, name, "", 0)
        return response
