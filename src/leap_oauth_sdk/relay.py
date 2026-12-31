"""Web-only browser relay. The backend makes no requests to the issuer."""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import os
import re
import secrets
import time
from collections.abc import MutableMapping
from typing import Any
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jwt.utils import base64url_encode

from .cookie_session import MAX_COOKIE_VALUE_BYTES, CookieCipher
from .employee import Request, User, VerifiedEmployee, validate_key, validate_setting
from .errors import ConfigurationError, ReauthRequired, Retryable
from .keystone.middleware import ASGIApp
from .native import parse_person_key
from .relay_store import RelayStore
from .resource_declaration import https_url
from .web_http import Receive, Send, WebReply, WebRequest, web_cookie

_FLOW = "__Host-leap-relay-flow"
_SESSION = "__Host-leap-relay-session"
_RESUME = "__Host-leap-relay-resume"
_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_FLOW_TTL = 300
_SESSION_TTL = 300


def _flow_cookie(value: str, seconds: int) -> bytes:
    return web_cookie(_FLOW, value, seconds).replace(b"SameSite=Lax", b"SameSite=None")


def _read_keys(value: str) -> dict[str, jwt.PyJWK]:
    try:
        keys: dict[str, jwt.PyJWK] = {}
        for item in json.loads(value)["keys"]:
            kid = item["kid"]
            if not isinstance(kid, str) or not kid or kid in keys or "d" in item:
                raise ValueError
            if item.get("use", "sig") != "sig" or item.get("kty") not in ("OKP", "RSA"):
                raise ValueError
            key = jwt.PyJWK.from_dict(item)
            if key.algorithm_name not in ("EdDSA", "RS256"):
                raise ValueError
            keys[kid] = key
        if not keys:
            raise ValueError
        return keys
    except (jwt.PyJWTError, KeyError, ValueError, TypeError, AttributeError):
        raise ConfigurationError("Expected the issuer's pinned public signing JWKS") from None


async def _read_assertion(receive: Receive) -> str:
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            raise ValueError
        body.extend(message.get("body", b""))
        if len(body) > 16384:
            raise ValueError
        if not message.get("more_body", False):
            break
    form = parse_qs(body.decode("ascii"), strict_parsing=True, max_num_fields=1)
    return form["assertion"][0]


class RelayLogin:
    """A single HTTPS application. Ordinary OAuth tokens are never accepted here."""

    def __init__(
        self,
        *,
        origin: str,
        issuer: str,
        tenant: str,
        developer: str,
        secret: str,
        jwks: str,
        store: str,
        success_path: str = "/me",
    ) -> None:
        if https_url(origin)[1] or https_url(issuer)[1] or origin == issuer:
            raise ConfigurationError("Expected distinct HTTPS origins")
        if (
            not re.fullmatch(r"/(?!/)[a-zA-Z0-9_./~-]*", success_path)
            or success_path in {"/login", "/auth/callback", "/logout"}
            or any(part in {".", ".."} for part in success_path.split("/"))
        ):
            raise ConfigurationError("Expected a fixed local path after login")
        if not _NAME.fullmatch(developer) or len(developer) > 64:
            raise ConfigurationError("APP_DEVELOPER must be an exact company username")
        self.origin = origin
        self.issuer = issuer
        self.tenant = validate_setting(tenant, "FEISHU_TENANT")
        self.developer = developer
        self.success_path = success_path
        self._keys = _read_keys(jwks)
        context = "\0".join(("leap.web.relay.v1", issuer, origin, tenant, developer))
        self._cipher = CookieCipher(secret, context=context)
        self._flow_cipher = CookieCipher(secret, context="flow\0" + context)
        self._key = Ed25519PrivateKey.from_private_bytes(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=("request\0" + context).encode(),
            ).derive(secret.encode())
        )
        public = self._key.public_key().public_bytes_raw()
        self.client_id = "leap-web:" + base64url_encode(public).decode("ascii")
        self._store = RelayStore(store)

    @classmethod
    def from_env(
        cls,
        *,
        origin: str,
        success_path: str = "/me",
        store: str | None = None,
    ) -> RelayLogin:
        def setting(name: str) -> str:
            return validate_setting(os.environ.get(name), name)

        return cls(
            origin=origin,
            success_path=success_path,
            issuer=setting("AUTH_ISSUER").rstrip("/"),
            tenant=setting("FEISHU_TENANT"),
            developer=setting("APP_DEVELOPER"),
            secret=setting("COOKIE_SECRET"),
            jwks=setting("LEAP_RELAY_JWKS"),
            store=store or setting("LEAP_RELAY_STORE"),
        )

    def _start(self) -> WebReply:
        now = int(time.time())
        binding = secrets.token_urlsafe(32)
        nonce = hashlib.sha256(binding.encode()).hexdigest()
        signed = jwt.encode(
            {
                "iss": self.client_id,
                "aud": self.issuer,
                "iat": now,
                "exp": now + _FLOW_TTL,
                "nonce": nonce,
                "tenant": self.tenant,
                "developer": self.developer,
                "redirect_uri": self.origin + "/auth/callback",
            },
            self._key,
            algorithm="EdDSA",
            headers={"typ": "leap-web-request+jwt"},
        )
        script = secrets.token_urlsafe(18)
        page = (
            '<!doctype html><html><meta charset="utf-8"><title>Sign in</title>'
            f'<form action="{html.escape(self.issuer)}/api/identity/relay/start" method="post">'
            f'<input type="hidden" name="request" value="{signed}">'
            "<noscript><button>Continue</button></noscript></form>"
            f'<script nonce="{script}">document.forms[0].submit()</script></html>'
        )
        policy = (
            f"default-src 'none'; form-action {self.issuer}; script-src 'nonce-{script}'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        flow = self._flow_cipher.encrypt({"binding": binding, "exp": now + _FLOW_TTL})
        return WebReply(
            200,
            page.encode(),
            (
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-security-policy", policy.encode()),
                (b"referrer-policy", b"origin"),
                (b"set-cookie", _flow_cookie(flow, _FLOW_TTL)),
            ),
        )

    def _verify(self, assertion: str, binding: str) -> dict[str, Any]:
        header = jwt.get_unverified_header(assertion)
        key = self._keys[header["kid"]]
        if header.get("typ") != "leap-web-login+jwt" or header.get("crit"):
            raise ValueError
        claims = jwt.decode(
            assertion,
            key.key,
            algorithms=[key.algorithm_name],
            issuer=self.issuer,
            audience=self.client_id,
            leeway=5,
            options={
                "strict_aud": True,
                "require": [
                    "sub",
                    "iat",
                    "exp",
                    "nonce",
                    "jti",
                    "tenant",
                    "username",
                    "session_exp",
                ],
            },
        )
        # Only iat may be slightly ahead. Preserve strict expiry and not-before times.
        now = int(time.time())
        if (
            any(type(claims[field]) is not int for field in ("iat", "exp", "session_exp"))
            or not claims.get("nbf", 0) <= now < claims["exp"]
            or not claims["iat"] < claims["exp"] <= claims["iat"] + 60
            or not claims["exp"] <= claims["session_exp"] <= claims["iat"] + _SESSION_TTL
            or claims["tenant"] != self.tenant
            or claims.get("redirect_uri") != self.origin + "/auth/callback"
            or claims["nonce"] != hashlib.sha256(binding.encode()).hexdigest()
            or not _NAME.fullmatch(claims["username"])
            or len(claims["username"]) > 64
            or not claims["jti"]
            or type(claims.get("central_owner")) is not bool
            or any(not isinstance(claims.get(k, ""), str) for k in ("name", "email"))
        ):
            raise ValueError
        parse_person_key(claims["sub"])
        if claims.get("binding") is not None:
            validate_key(claims["binding"], "binding")
        claims["session_exp"] = min(claims["session_exp"], now + _SESSION_TTL)
        return claims

    async def _callback(self, request: WebRequest, receive: Receive) -> WebReply:
        if (
            request.header(b"origin") != self.issuer.encode()
            or (request.header(b"content-type") or b"").split(b";")[0]
            != b"application/x-www-form-urlencoded"
        ):
            raise ValueError
        flow = self._flow_cipher.decrypt(request.cookie(_FLOW), max_age_seconds=_FLOW_TTL)
        if not flow or "binding" not in flow or flow["exp"] <= time.time():
            raise ValueError
        claims = self._verify(await _read_assertion(receive), flow["binding"])
        session = await asyncio.to_thread(
            self._store.consume, claims["nonce"], max(flow["exp"], claims["session_exp"])
        )
        if not session:
            raise ValueError
        data = {
            k: claims.get(k)
            for k in (
                "sub",
                "username",
                "name",
                "email",
                "central_owner",
                "binding",
                "session_exp",
            )
        }
        cookie = self._cipher.encrypt({**data, "session": session})
        if len(cookie) > MAX_COOKIE_VALUE_BYTES:
            raise ValueError
        return WebReply(
            303,
            headers=(
                (b"location", self.success_path.encode()),
                (b"set-cookie", _flow_cookie("", 0)),
                # A navigation hint only. No identity or grant can be read from it.
                (b"set-cookie", web_cookie(_RESUME, "1", 8 * 3600)),
                (
                    b"set-cookie",
                    web_cookie(_SESSION, cookie, claims["session_exp"] - int(time.time())),
                ),
            ),
        )

    async def _session(self, request: Request) -> dict[str, Any] | None:
        data = self._cipher.decrypt(
            WebRequest(request.scope).cookie(_SESSION), max_age_seconds=_SESSION_TTL
        )
        if not data or "session" not in data or data["session_exp"] <= time.time():
            return None
        if not await asyncio.to_thread(self._store.active, data["session"]):
            return None
        return data

    async def verified_employee(self, request: Request) -> VerifiedEmployee | None:
        """Read identity, grant binding, expiry and Owner proof from one verified session."""
        data = await self._session(request)
        if not data:
            return None
        user = User(
            f"{self.issuer}/feishu/{self.tenant}",
            data["sub"],
            data["name"],
            data["email"],
            username=data["username"],
        )
        expires_at = data["session_exp"]
        owner = data["central_owner"] is True
        return VerifiedEmployee(
            user=user,
            binding=data.get("binding"),
            expires_at=expires_at,
            owner_check=lambda: owner and time.time() < expires_at,
        )

    async def current_user(self, request: Request) -> User | None:
        employee = await self.verified_employee(request)
        return employee.user if employee else None

    async def require_user(self, request: Request) -> User:
        user = await self.current_user(request)
        if user is None:
            raise ReauthRequired("login_required", "Sign in through /login")
        return user

    async def is_owner(self, request: Request) -> bool:
        data = await self._session(request)
        return data is not None and data["central_owner"] is True

    async def _reply(self, request: WebRequest, receive: Receive) -> WebReply:
        if request.scope["path"] == "/login":
            return self._start()
        if request.scope["path"] == "/auth/callback":
            return await self._callback(request, receive)
        if request.header(b"origin") != self.origin.encode():
            raise ValueError
        data = await self._session(request)
        if data:
            await asyncio.to_thread(self._store.revoke, data["session"])
        return WebReply(
            204,
            headers=(
                (b"set-cookie", web_cookie(_SESSION, "", 0)),
                (b"set-cookie", web_cookie(_RESUME, "", 0)),
                (b"set-cookie", _flow_cookie("", 0)),
            ),
        )

    def middleware(self, app: ASGIApp) -> ASGIApp:
        methods = {"/login": "GET", "/auth/callback": "POST", "/logout": "POST"}

        async def route(scope: MutableMapping[str, Any], receive: Receive, send: Send) -> None:
            method = methods.get(scope.get("path", ""))
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            request = WebRequest(scope)
            if method is None:
                # Only a top-level return to the landing page may repeat SSO. Never
                # redirect an API call or replay a write on an expired session.
                if (
                    scope["method"] == "GET"
                    and scope["path"] == self.success_path
                    and request.header(b"sec-fetch-mode") == b"navigate"
                    and request.header(b"sec-fetch-dest") == b"document"
                    and request.cookie(_RESUME) == "1"
                    and not request.cookie(_SESSION)
                ):
                    await WebReply(
                        303,
                        headers=(
                            (b"location", b"/login"),
                            (b"set-cookie", web_cookie(_RESUME, "", 0)),
                        ),
                    ).send(send)
                    return
                await app(scope, receive, send)
                return
            if scope["method"] != method:
                await WebReply(405, headers=((b"allow", method.encode()),)).send(send)
                return
            try:
                reply = await self._reply(request, receive)
            except Retryable:
                reply = WebReply.json(503, {"error": "relay_store_unavailable"})
            except (jwt.PyJWTError, ValueError, TypeError, KeyError, IndexError, AttributeError):
                reply = WebReply.json(403, {"error": "relay_login_invalid"})
            await reply.send(send)

        return route
