"""Default ASGI web-login adapter for the Sakamoto provider."""

import json
import logging
import os
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass
from threading import Lock
from typing import Any
from urllib.parse import parse_qs

import jwt

from .browser import AuthorizationRequest, BrowserSSO
from .config import BrowserClientConfig, LeapAuthConfig
from .cookie_session import CookieCipher, CookieSessionManager
from .employee import Request, User, validate_setting
from .errors import OAuthSDKError, ReauthRequired
from .keystone.middleware import ASGIApp
from .providers import BrowserCookie
from .resource_declaration import ResourceDeclaration, serve_documents
from .web import WebAuth

_MANIFEST = "/.well-known/sakamoto-client.json"
_CALLBACK = "/auth/callback"
_SESSION = "__Host-web-session"
_FLOW = "__Host-login-flow"
_FLOW_NAME = _FLOW.encode("ascii")
_FLOW_TTL = 300
_MAX_PENDING = 1024
_PRIVATE = "leap.oauth.web_private"
_NO_STORE = ((b"cache-control", b"no-store"), (b"referrer-policy", b"no-referrer"))
_AUTH_ROUTES = {"/login": "GET", _CALLBACK: "GET", "/logout": "POST"}

type _Header = tuple[bytes, bytes]
type _Message = MutableMapping[str, Any]
type _Receive = Callable[[], Awaitable[_Message]]
type _Send = Callable[[_Message], Awaitable[None]]


def _cookie(name: str, value: str, max_age: int) -> bytes:
    return (f"{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax").encode(
        "ascii"
    )


def _session_header(value: str, age: int) -> bytes:
    return _cookie(_SESSION, value, age)


@dataclass(frozen=True, slots=True)
class _Request:
    scope: Mapping[str, Any]

    def header(self, name: bytes) -> bytes | None:
        values = [value for key, value in self.scope.get("headers", ()) if key.lower() == name]
        return values[0] if len(values) == 1 else None

    def flow(self) -> str:
        found: bytes | None = None
        for key, header in self.scope.get("headers", ()):
            if key.lower() != b"cookie":
                continue
            for part in header.split(b";"):
                name, _, value = part.strip().partition(b"=")
                if name != _FLOW_NAME:
                    continue
                if found is not None or not value.isascii():
                    return ""
                found = value
        return found.decode("ascii") if found is not None else ""


@dataclass(frozen=True, slots=True)
class _Reply:
    status: int
    body: bytes = b""
    headers: tuple[_Header, ...] = ()

    @classmethod
    def json(cls, status: int, payload: object, headers: tuple[_Header, ...] = ()) -> "_Reply":
        return cls(
            status,
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            ((b"content-type", b"application/json"), *headers),
        )

    async def send(self, send: _Send, *, head: bool = False) -> None:
        headers = [*_NO_STORE, *self.headers]
        if self.status != 204:
            headers.append((b"content-length", str(len(self.body)).encode("ascii")))
        await send({"type": "http.response.start", "status": self.status, "headers": headers})
        await send({"type": "http.response.body", "body": b"" if head else self.body})


class _DeclarationOnly(OAuthSDKError):
    status = 404


class _BoundCookieCipher(CookieCipher):
    def __init__(self, secret: str, *, issuer: str, client_id: str, tenant: str) -> None:
        super().__init__(secret)
        self._binding = {
            "iss": issuer,
            "aud": client_id,
            "client_id": client_id,
            "feishu_tenant": tenant,
        }

    def decrypt(
        self, value: str | None, *, max_age_seconds: int | None = None
    ) -> dict[str, Any] | None:
        payload = super().decrypt(value, max_age_seconds=max_age_seconds)
        if payload is None or not isinstance(token := payload.get("at"), str):
            return None
        # The old, authenticated cookie contains the original verified access token.
        # Reject a mismatched binding before a refresh or logout sends its credentials.
        # An expired access token is still eligible for refresh. BrowserSSO authenticates
        # the live request with a verified token and an online check.
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.InvalidTokenError:
            return None
        if any(claims.get(key) != expected for key, expected in self._binding.items()):
            return None
        return payload


class WebLogin:
    """An independent browser login entry with request-bound employee verification."""

    def __init__(
        self,
        *,
        origin: str,
        discovery: Callable[[ASGIApp], ASGIApp],
        browser: tuple[WebAuth, BrowserCookie] | None = None,
    ) -> None:
        self._origin = origin.encode("ascii")
        self._discovery = discovery
        self._browser = browser
        self._pending: dict[str, tuple[float, AuthorizationRequest]] = {}
        self._lock = Lock()

    def _private_web(self, request: Request) -> WebAuth:
        scope = request.scope
        if isinstance(scope, MutableMapping):
            scope[_PRIVATE] = True
        if self._browser is None:
            raise _DeclarationOnly("web_login_unavailable", "Web login is not configured")
        return self._browser[0]

    async def require_user(self, request: Request) -> User:
        return await self._private_web(request).auth.require_user(request)

    async def current_user(self, request: Request) -> User:
        return await self._private_web(request).auth.current_user(request)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        if self._browser is None:
            return self._discovery(app)
        web, source = self._browser
        protected = web.auth.middleware(app)

        async def dispatch(scope: MutableMapping[str, Any], receive: _Receive, send: _Send) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            path: str = scope["path"]
            allowed = _AUTH_ROUTES.get(path)
            if allowed is None:

                async def respond(message: MutableMapping[str, Any]) -> None:
                    if message["type"] == "http.response.start" and scope.get(_PRIVATE):
                        headers = [
                            (name, value)
                            for name, value in message.get("headers", ())
                            if name.lower() not in {b"cache-control", b"referrer-policy"}
                        ]
                        message = {**message, "headers": [*headers, *_NO_STORE]}
                    await send(message)

                await protected(scope, receive, respond)
                return
            method = scope["method"]
            try:
                if method != allowed:
                    reply = _Reply.json(
                        405, {"detail": "Method Not Allowed"}, ((b"allow", allowed.encode()),)
                    )
                elif path == "/login":
                    reply = self._start(web)
                elif path == _CALLBACK:
                    reply = await self._callback(web, source.sessions, _Request(scope))
                else:
                    reply = await self._logout(web, source, _Request(scope))
            except OAuthSDKError as exc:
                reply = _Reply.json(
                    exc.status,
                    exc.to_dict(),
                    tuple(
                        (name.lower().encode("ascii"), value.encode("ascii"))
                        for name, value in exc.headers.items()
                    ),
                )
            await reply.send(send, head=method == "HEAD")

        return self._discovery(dispatch)

    def _start(self, web: WebAuth) -> _Reply:
        with self._lock:
            now = time.monotonic()
            expired = [key for key, (limit, _) in self._pending.items() if limit <= now]
            for key in expired:
                del self._pending[key]
            if len(self._pending) >= _MAX_PENDING:
                return _Reply.json(429, {"detail": "Too Many Requests"})
            flow = web.start(explicit=True)
            handle = secrets.token_urlsafe(32)
            self._pending[handle] = (now + _FLOW_TTL, flow)
        return _Reply(
            303,
            headers=(
                (b"location", flow.url.encode("ascii")),
                (b"set-cookie", _cookie(_FLOW, handle, _FLOW_TTL)),
            ),
        )

    def _pop(self, request: _Request) -> tuple[float, AuthorizationRequest] | None:
        with self._lock:
            return self._pending.pop(request.flow(), None)

    async def _callback(
        self, web: WebAuth, sessions: CookieSessionManager, request: _Request
    ) -> _Reply:
        saved = self._pop(request)
        raw_query = request.scope.get("query_string", b"")
        try:
            query = parse_qs(raw_query.decode("ascii"), keep_blank_values=True, max_num_fields=16)
        except ValueError:
            query = {}
        code = query.get("code", [])
        state = query.get("state", [""])
        if (
            saved is None
            or saved[0] <= time.monotonic()
            or any(query.get("error", ()))
            or len(code) != 1
            or not code[0]
            or len(state) != 1
        ):
            return _Reply.json(400, {"detail": "登录未完成，请重新发起"})
        result = await web.callback_async(code[0], saved[1], state=state[0])
        if not result.cookie or result.cookie_session is None:
            return _Reply.json(502, {"detail": "未建立业务会话"})
        sessions.sso.require_direct_session(result.identity)
        max_age = sessions.max_age(result.cookie_session)
        return _Reply(
            303,
            headers=(
                (b"location", b"/me"),
                (b"set-cookie", _cookie(_FLOW, "", 0)),
                (b"set-cookie", _session_header(result.cookie, max_age)),
            ),
        )

    async def _logout(self, web: WebAuth, source: BrowserCookie, request: _Request) -> _Reply:
        if request.header(b"origin") != self._origin:
            return _Reply.json(403, {"detail": "Forbidden"})
        try:
            if value := source.read(request):
                await web.logout_async(value, scope="current")
        except ReauthRequired:
            pass  # The expired or rejected session may still be cleared locally.
        self._pop(request)
        return _Reply(
            204,
            headers=(
                (b"set-cookie", _session_header("", 0)),
                (b"set-cookie", _cookie(_FLOW, "", 0)),
            ),
        )


def sakamoto_web(*, origin: str) -> WebLogin:
    """Build the default adapter from the existing web deployment settings."""
    name = validate_setting(os.environ.get("APP_NAME"), "APP_NAME")
    contact = validate_setting(os.environ.get("APP_CONTACT"), "APP_CONTACT")
    audience, callback = origin + _MANIFEST, origin + _CALLBACK
    tenant = os.environ.get("FEISHU_TENANT")
    if not tenant:
        logging.getLogger(__name__).warning("FEISHU_TENANT is missing; serving declaration only")
        return WebLogin(
            origin=origin,
            discovery=lambda app: serve_documents(
                app,
                {
                    _MANIFEST: {
                        "client_id": audience,
                        "client_name": name,
                        "redirect_uris": [callback],
                        "contacts": [contact],
                        "resources": [],
                    }
                },
            ),
        )

    issuer = validate_setting(os.environ.get("AUTH_ISSUER"), "AUTH_ISSUER").rstrip("/")
    declaration = ResourceDeclaration(
        issuer=issuer,
        origin=origin,
        name=name,
        contacts=(contact,),
        resources=(),
        redirect_uris=(callback,),
    )
    sso = BrowserSSO(
        LeapAuthConfig(issuer=issuer, audience=declaration.client_id),
        BrowserClientConfig(
            client_id=declaration.client_id, redirect_uri=callback, resource=declaration.client_id
        ),
        expected_feishu_tenant=tenant,
    )
    secret = os.environ.get("COOKIE_SECRET", "")
    cipher = _BoundCookieCipher(
        secret, issuer=issuer, client_id=declaration.client_id, tenant=tenant
    )
    cookies = BrowserCookie(CookieSessionManager(sso, cipher), _SESSION, _session_header)
    web = WebAuth(cookies, authority=f"{issuer}/feishu/{tenant}")
    return WebLogin(
        origin=origin,
        discovery=declaration.middleware,
        browser=(web, cookies),
    )
