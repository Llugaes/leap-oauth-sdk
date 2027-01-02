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
from collections.abc import Mapping, MutableMapping
from functools import cache
from pathlib import Path
from string import Template
from typing import Any, TypedDict, cast
from urllib.parse import parse_qs

import jwt
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jwt.utils import base64url_encode

from . import relay_actions
from .cookie_session import MAX_COOKIE_VALUE_BYTES, CookieCipher
from .employee import Request, User, VerifiedEmployee, validate_key, validate_setting
from .employment import (
    RelayUser,
    check_native_employment,
    company_role_key,
    employee_digest,
    relay_account,
    resolve_employee,
)
from .errors import ConfigurationError, Forbidden, ReauthRequired, Retryable
from .keystone.middleware import ASGIApp
from .native import parse_person_key
from .relay_box import ConfirmedAction, RelayBox, digest
from .relay_store import RelayStore
from .resource_declaration import https_url
from .runtime import Binding, Dispatch, for_app
from .web_http import Receive, Send, WebReply, WebRequest, web_cookie

_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_FLOW_TTL = 300
_SESSION_TTL = 300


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


@cache
def _login_page() -> Template:
    return Template(Path(__file__).with_name("relay_login.html").read_text("utf-8"))


def _login_error(request: WebRequest, status: int, code: str) -> WebReply:
    if request.scope["path"] != "/auth/callback" or b"text/html" not in (
        request.header(b"accept") or b""
    ):
        return WebReply.json(status, {"error": code})
    nonce = secrets.token_urlsafe(18)
    message = (
        "登录服务暂时不可用，请稍后重试。"
        if status == 503
        else "登录请求已过期或无法验证。请在同一个浏览器中重新登录。"
    )
    page = _login_page().substitute(
        title="登录未完成",
        content=(
            f'<p class="address">{message}</p><a href="/login">重新登录</a>'
            f'<p class="notice">错误代码 <code>{html.escape(code)}</code></p>'
        ),
        nonce=nonce,
        scripts="",
    )
    policy = (
        f"default-src 'none'; style-src 'nonce-{nonce}'; form-action 'none'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    return WebReply(
        status,
        page.encode(),
        (
            (b"content-type", b"text/html; charset=utf-8"),
            (b"content-security-policy", policy.encode()),
        ),
    )


class _DeploymentSettings(TypedDict):
    origin: str
    allow_http: bool
    issuer: str
    tenant: str
    developer: str
    secret: str


def _setting(name: str) -> str:
    return validate_setting(os.environ.get(name), name)


def _deployment_settings(origin: str) -> _DeploymentSettings:
    return _DeploymentSettings(
        origin=origin,
        allow_http=os.environ.get("LEAP_RELAY_ALLOW_HTTP") == "1",
        issuer=_setting("AUTH_ISSUER").rstrip("/"),
        tenant=_setting("FEISHU_TENANT"),
        developer=_setting("APP_DEVELOPER"),
        secret=_setting("COOKIE_SECRET"),
    )


class _Deployment:
    """The same deployment identity at release time and in the running service."""

    def __init__(
        self,
        *,
        origin: str,
        issuer: str,
        tenant: str,
        developer: str,
        secret: str,
        allow_http: bool,
        username_authority: str | None = None,
    ) -> None:
        self.http = origin.startswith("http://") and allow_http is True
        canonical = "https://" + origin[7:] if self.http else origin
        if https_url(canonical)[1] or https_url(issuer)[1] or canonical == issuer:
            raise ConfigurationError("Expected distinct HTTPS origins")
        if not _NAME.fullmatch(developer) or len(developer) > 64:
            raise ConfigurationError("APP_DEVELOPER must be an exact company username")
        self.origin = origin
        self.issuer = issuer
        self.tenant = validate_setting(tenant, "FEISHU_TENANT")
        self.developer = developer
        context = "\0".join(("leap.web.relay.v1", issuer, origin, tenant, developer))
        self.native = username_authority is None
        if username_authority is None:
            self.authority = f"{self.issuer}/feishu/{self.tenant}"
        else:
            self.authority = validate_setting(username_authority, "relay authority")
            context += "\0username\0" + self.authority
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
        self._box = RelayBox(secret, context) if self.http else None

    @property
    def action_box(self) -> RelayBox:
        if self._box is None:
            raise ConfigurationError("Enable an office HTTP deployment to use its secure window")
        return self._box

    @property
    def activation_code(self) -> str:
        """Verify the first deployment from its trusted console, never from its HTTP page."""
        return digest([self.client_id, self.origin, self.action_box.public])[:16]


def deployment_fingerprint(origin: str | None = None) -> str:
    """Return the HTTP deployment's fingerprint without touching login storage."""
    configured = os.environ.get("APP_ORIGIN")
    if origin is not None and configured and origin != configured:
        raise ConfigurationError("--origin 与 APP_ORIGIN 不一致，请核对部署地址")
    origin = origin if origin is not None else configured
    if not origin or not origin.startswith("http://"):
        raise ConfigurationError(
            "仅 HTTP 中转首次登记需要指纹，请用 APP_ORIGIN 或 --origin 指定 http://主机名"
        )
    if os.environ.get("LEAP_WEB_MODE") != "relay" or os.environ.get("LEAP_RELAY_ALLOW_HTTP") != "1":
        raise ConfigurationError("仅适用于 LEAP_WEB_MODE=relay 且 LEAP_RELAY_ALLOW_HTTP=1 的部署")
    return _Deployment(**_deployment_settings(origin)).activation_code


class RelayLogin(_Deployment):
    """One deployment. HTTP requires explicit activation and an HTTPS issuer."""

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
        allow_http: bool = False,
        username_authority: str | None = None,
    ) -> None:
        super().__init__(
            origin=origin,
            issuer=issuer,
            tenant=tenant,
            developer=developer,
            secret=secret,
            allow_http=allow_http,
            username_authority=username_authority,
        )
        if (
            not re.fullmatch(r"/(?!/)[a-zA-Z0-9_./~-]*", success_path)
            or success_path in {"/login", "/auth/callback", "/logout"}
            or any(part in {".", ".."} for part in success_path.split("/"))
        ):
            raise ConfigurationError("Expected a fixed local path after login")
        self.success_path = success_path
        self._keys = _read_keys(jwks)
        self._store = RelayStore(store)
        prefix = "leap-office-" + digest(origin)[:12] + "-" if self.http else "__Host-leap-relay-"
        if not self.native:
            prefix += digest([self.authority, self.issuer, self.tenant])[:16] + "-"
        self._flow, self._resume, self._sid = (
            prefix + part for part in ("flow", "resume", "session")
        )

    def _cookie(self, name: str, value: str, seconds: int) -> bytes:
        if self.http:
            return web_cookie(name, value, seconds).replace(b"; Secure;", b";")
        if name == self._flow:
            return web_cookie(name, value, seconds).replace(b"SameSite=Lax", b"SameSite=None")
        return web_cookie(name, value, seconds)

    async def _action(
        self,
        request: Request,
        *,
        operation: str,
        context: Mapping[str, str],
        payload: object,
        mode: str,
        fields: Mapping[str, str] | None,
        require_session: bool,
    ) -> dict[str, Any]:
        if WebRequest(request.scope).header(b"origin") != self.origin.encode():
            raise Forbidden("invalid_origin", "Expected same-origin approval")
        labels = dict(fields or {})
        relay_actions.check_labels(operation, context, labels, mode)
        session = await self._session(request) if require_session else None
        if require_session and not session:
            raise ReauthRequired("login_required", "Please sign in with your employee account")
        if not require_session and mode != "input":
            raise ValueError("Only credential entry permits a fresh sign-in")
        return {
            "origin": self.origin,
            "tenant": self.tenant,
            "mode": mode,
            "operation": operation,
            "context": dict(context),
            "fields": labels,
            "recipient_hash": digest([session["sub"], session["username"], session.get("binding")])
            if session
            else "",
            "payload_hash": digest([session["session"] if session else None, payload]),
            "box": self.action_box.public,
        }

    async def begin_action(
        self,
        request: Request,
        *,
        operation: str,
        context: Mapping[str, str],
        payload: object,
        mode: str = "confirm",
        fields: Mapping[str, str] | None = None,
        require_session: bool = True,
    ) -> dict[str, str]:
        """Sign the display values and bind the exact business inputs."""
        body = await self._action(
            request,
            operation=operation,
            context=context,
            payload=payload,
            mode=mode,
            fields=fields,
            require_session=require_session,
        )
        now = int(time.time())
        intent = jwt.encode(
            {
                **body,
                "iss": self.client_id,
                "aud": self.issuer,
                "iat": now,
                "exp": now + 120,
                "tx": secrets.token_urlsafe(32),
            },
            self._key,
            algorithm="EdDSA",
            headers={"typ": relay_actions.ACTION_REQUEST},
        )
        if len(intent) > 12000:
            raise ValueError("Confirmation details too long")
        return {"issuer": self.issuer, "intent": intent}

    async def confirm_action(
        self,
        request: Request,
        *,
        grant: object,
        operation: str,
        context: Mapping[str, str],
        payload: object,
        mode: str = "confirm",
        fields: Mapping[str, str] | None = None,
        require_session: bool = True,
    ) -> ConfirmedAction:
        """Consume once across replicas. Recheck permissions at mutation."""
        body = await self._action(
            request,
            operation=operation,
            context=context,
            payload=payload,
            mode=mode,
            fields=fields,
            require_session=require_session,
        )
        try:
            if not isinstance(grant, str) or len(grant) > 64000:
                raise ValueError
            token = self.action_box.open(grant, self.origin)
            header = jwt.get_unverified_header(token)
            if header.get("typ") != relay_actions.APPROVAL or header.get("crit"):
                raise ValueError
            key = self._keys[header["kid"]]
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[key.algorithm_name],
                issuer=self.issuer,
                audience=self.client_id,
                leeway=5,
                options={
                    "strict_aud": True,
                    "require": ["iat", "exp", "tx", "username", "digest", "mode"],
                },
            )
            now = int(time.time())
            if (
                not claims.get("nbf", 0) <= now < claims["exp"]
                or type(claims["iat"]) is not int
                or type(claims["exp"]) is not int
                or not claims["iat"] < claims["exp"] <= claims["iat"] + 90
                or not re.fullmatch(r"[\w-]{43}", claims["tx"], re.ASCII)
                or claims["mode"] != mode
                or type(claims["central_owner"]) is not bool
                or not _NAME.fullmatch(claims["username"])
                or len(claims["username"]) > 64
                or digest(body) != claims["digest"]
            ):
                raise ValueError
            await self._employment(claims)
            if require_session:
                # A new approval can reveal a departure or a role change since sign-in.
                session = await self._session(request)
                if (
                    not session
                    or session["username"] != claims["username"]
                    or session["central_owner"] != claims["central_owner"]
                ):
                    raise Forbidden("employee_changed", "Sign in with the current employee")
            values = (
                self.action_box.inputs(claims["inputs"], claims["tx"]) if mode == "input" else {}
            )
            if values.keys() != body["fields"].keys():
                raise ValueError
            decision = ConfirmedAction(claims, values, self._key)
        except (
            ValueError,
            TypeError,
            AttributeError,
            KeyError,
            InvalidTag,
            UnsupportedAlgorithm,
            jwt.PyJWTError,
        ):
            raise Forbidden(
                "approval_invalid", "The confirmation does not match this request"
            ) from None
        # An intent can produce more than one approval. Consume the original transaction
        # until the last possible approval is unusable, also after browser retries.
        if not await asyncio.to_thread(self._store.consume, "confirm:" + claims["tx"], now + 180):
            raise Forbidden("approval_used", "This confirmation has already been used")
        return decision

    @staticmethod
    def for_app(
        app_id: str, *, origin: str, success_path: str = "/me", store: str | None = None
    ) -> RelaySite:
        """Bind an existing business relay to the same selection as its other endpoints."""
        return RelaySite(app_id, origin=origin, success_path=success_path, store=store)

    @classmethod
    def from_env(
        cls,
        *,
        origin: str,
        success_path: str = "/me",
        store: str | None = None,
    ) -> RelayLogin:
        return cls(
            **_deployment_settings(origin),
            success_path=success_path,
            jwks=_setting("LEAP_RELAY_JWKS"),
            store=store or _setting("LEAP_RELAY_STORE"),
        )

    def _start(self) -> WebReply:
        now = int(time.time())
        binding = secrets.token_urlsafe(32)
        nonce = hashlib.sha256(binding.encode()).hexdigest()
        signed = jwt.encode(
            {
                **({"box": self.action_box.public} if self.http else {}),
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
        issuer = html.escape(self.issuer)
        content = (
            f'<p class="address">{issuer}</p>'
            f'<form method="post" action="{issuer}/api/identity/relay/start" '
            f'data-ttl="{_FLOW_TTL}">'
            f'<input type="hidden" name="request" value="{signed}">'
        )
        if self.http:
            title = "登录内网站点"
            content += (
                '<button type="submit" disabled>使用公司账号登录</button></form>'
                '<p role="status">将打开公司登录窗口，完成后自动返回。</p>'
                "<noscript><p>请启用 JavaScript 后刷新页面。</p></noscript>"
                '<p class="notice">本站使用 HTTP。请核对新窗口的 HTTPS 地址，'
                "仅在新窗口输入凭据或领取密钥。</p>"
            )
            scripts = (
                '<script src="/auth/relay.js"></script>'
                f'<script nonce="{script}">LeapRelay.login(document.forms[0])</script>'
            )
        else:
            title = "正在前往公司登录"
            content += "<noscript><button>继续登录</button></noscript></form>"
            scripts = f'<script nonce="{script}">document.forms[0].submit()</script>'
        page = _login_page().substitute(nonce=script, title=title, content=content, scripts=scripts)
        actions = self.issuer + (" 'self'" if self.http else "")
        local = "'self' " if self.http else ""
        policy = (
            f"default-src 'none'; form-action {actions}; "
            f"script-src {local}'nonce-{script}'; style-src 'nonce-{script}'; "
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
                (b"set-cookie", self._cookie(self._flow, flow, _FLOW_TTL)),
            ),
        )

    def _verify(self, assertion: str, binding: str) -> dict[str, Any]:
        if self.http:
            assertion = self.action_box.open(assertion, self.origin)
        header = jwt.get_unverified_header(assertion)
        key = self._keys[header["kid"]]
        expected_type = "leap-office-login+jwt" if self.http else "leap-web-login+jwt"
        if header.get("typ") != expected_type or header.get("crit"):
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
        if self.native:
            parse_person_key(claims["sub"])
        elif claims["sub"] != claims["username"] or claims.get("binding") is not None:
            raise ValueError
        if claims.get("binding") is not None:
            validate_key(claims["binding"], "binding")
        claims["session_exp"] = min(
            claims["session_exp"], now + (120 if self.http else _SESSION_TTL)
        )
        return claims

    async def _callback(self, request: WebRequest, receive: Receive) -> WebReply:
        if (
            request.header(b"origin") != (self.origin if self.http else self.issuer).encode()
            or (request.header(b"content-type") or b"").split(b";")[0]
            != b"application/x-www-form-urlencoded"
        ):
            raise ValueError
        flow = self._flow_cipher.decrypt(request.cookie(self._flow), max_age_seconds=_FLOW_TTL)
        if not flow or "binding" not in flow or flow["exp"] <= time.time():
            raise ValueError
        claims = self._verify(await _read_assertion(receive), flow["binding"])
        await self._employment(claims)
        session = await asyncio.to_thread(
            self._store.consume, claims["nonce"], max(flow["exp"], claims["session_exp"])
        )
        if not session:
            raise ValueError
        data = {
            k: claims.get(k)
            for k in (
                "sub",
                "iat",
                "employment",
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
                (b"set-cookie", self._cookie(self._flow, "", 0)),
                # A navigation hint only. No identity or grant can be read from it.
                (b"set-cookie", self._cookie(self._resume, "1", 8 * 3600)),
                (
                    b"set-cookie",
                    self._cookie(self._sid, cookie, claims["session_exp"] - int(time.time())),
                ),
            ),
        )

    async def _employment(self, data: dict[str, Any]) -> None:
        authority = self.authority
        binding = relay_account(authority, data["username"], data.get("employment"))
        if not self.native:
            # A login adapter can identify an employee, never nominate a central Owner.
            if binding is not None or data.get("employment") is not None:
                raise Forbidden("employment_proof_invalid", "Use independent employment evidence")
            account, _ = await asyncio.to_thread(
                resolve_employee,
                User(authority, data["username"], username=data["username"]),
                issued_at=data.get("iat"),
                check_time=True,
            )
            if account is None:
                raise Forbidden("company_source_untrusted", "Expected a trusted company username")
            if data["central_owner"] is not False:
                raise Forbidden("employee_owner_invalid", "Owner requires an independent roster")
            return
        if binding is None:
            # Old native sessions are valid only for an uninterrupted first employment.
            if data.get("employment") is not None or os.getenv("LEAP_EMPLOYEE_TRUST") is not None:
                await asyncio.to_thread(
                    check_native_employment,
                    self.issuer,
                    self.tenant,
                    data.get("sub", data["username"]),
                    data["username"],
                    data.get("iat", 0),
                    data.get("employment"),
                )
            return
        employee, revision = binding
        current = await asyncio.to_thread(
            self._store.observe_employee,
            employee_digest(employee.scope, employee.username),
            revision,
            employee.generation,
            owner=data["central_owner"],
        )
        if not current:
            raise Forbidden("employment_proof_stale", "A newer employment decision was observed")

    async def _session(self, request: Request, *, logout: bool = False) -> dict[str, Any] | None:
        data = self._cipher.decrypt(
            WebRequest(request.scope).cookie(self._sid), max_age_seconds=_SESSION_TTL
        )
        if not data or "session" not in data or data["session_exp"] <= time.time():
            return None
        if not await asyncio.to_thread(self._store.active, data["session"]):
            return None
        if logout:
            return data
        await self._employment(data)
        user = self._employee(data)
        account, policy = await asyncio.to_thread(
            resolve_employee, user, issued_at=data.get("iat"), check_time=True
        )
        if account is not None and policy is not None and data["central_owner"]:
            from .shared import role_key

            data["central_owner"] = policy.owners.get(company_role_key(account)) == role_key(user)
        return data

    def _employee(self, data: dict[str, Any]) -> User:
        authority = self.authority
        binding = relay_account(authority, data["username"], data.get("employment"))
        if binding:
            return RelayUser(
                authority,
                data["sub"],
                data["name"],
                data["email"],
                username=data["username"],
                employment=binding[0],
                employment_expires=data["session_exp"],
                employment_subject=(authority, data["sub"]),
            )
        return User(
            authority,
            data["sub"],
            data["name"],
            data["email"],
            username=data["username"],
        )

    async def verified_employee(self, request: Request) -> VerifiedEmployee | None:
        """Read identity, grant binding, expiry and Owner proof from one verified session."""
        data = await self._session(request)
        if not data:
            return None
        user = self._employee(data)
        expires_at = data["session_exp"]
        owner = data["central_owner"] is True
        return VerifiedEmployee(
            user=user,
            binding=data.get("binding"),
            issued_at=data.get("iat"),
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
        if request.scope["path"] == "/auth/relay.js":
            return WebReply(
                200,
                Path(__file__).with_name("relay.js").read_bytes(),
                (
                    (b"content-type", b"text/javascript; charset=utf-8"),
                    (b"x-content-type-options", b"nosniff"),
                ),
            )
        if request.header(b"origin") != self.origin.encode():
            raise ValueError
        return await self.logout(request)

    async def logout(self, request: Request) -> WebReply:
        if WebRequest(request.scope).header(b"origin") != self.origin.encode():
            return WebReply.json(403, {"error": "invalid_origin"})
        data = await self._session(request, logout=True)
        if data:
            await asyncio.to_thread(self._store.revoke, data["session"])
        return WebReply(
            204,
            headers=(
                (b"set-cookie", self._cookie(self._sid, "", 0)),
                (b"set-cookie", self._cookie(self._resume, "", 0)),
                (b"set-cookie", self._cookie(self._flow, "", 0)),
            ),
        )

    def middleware(self, app: ASGIApp) -> ASGIApp:
        methods = {"/login": "GET", "/auth/callback": "POST", "/logout": "POST"}

        if self.http:
            methods["/auth/relay.js"] = "GET"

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
                    and request.cookie(self._resume) == "1"
                    and not request.cookie(self._sid)
                ):
                    await WebReply(
                        303,
                        headers=(
                            (b"location", b"/login"),
                            (b"set-cookie", self._cookie(self._resume, "", 0)),
                        ),
                    ).send(send)
                    return
                await app(scope, receive, send)
                return
            if scope["method"] != method:
                await WebReply(405, headers=((b"allow", method.encode()),)).send(send)
                return
            try:
                if self.http and (
                    request.header(b"host") != self.origin[7:].encode() or scope["scheme"] != "http"
                ):
                    raise ValueError
                reply = await self._reply(request, receive)
            except Forbidden as exc:
                reply = _login_error(request, 403, exc.code)
            except Retryable:
                reply = _login_error(request, 503, "relay_store_unavailable")
            except (
                InvalidTag,
                jwt.PyJWTError,
                ValueError,
                TypeError,
                KeyError,
                IndexError,
                AttributeError,
            ):
                reply = _login_error(request, 403, "relay_login_invalid")
            await reply.send(send)

        return route


class RelaySite:
    """Keep the selected relay, handler and session bound to one request revision."""

    def __init__(self, app_id: str, *, origin: str, success_path: str, store: str | None):
        self.origin = origin
        self.success_path = success_path
        self._runtime = for_app(app_id, requires=("web.relay",))

        def build(selected: Dispatch) -> RelayLogin:
            entry = cast(
                object,
                selected.call(
                    "web.relay",
                    RelayLogin.from_env,
                    origin=origin,
                    success_path=success_path,
                    store=store,
                ),
            )
            if (
                not isinstance(entry, RelayLogin)
                or entry.origin != origin
                or entry.success_path != success_path
                or entry.native != (selected.provider is None)
            ):
                raise ConfigurationError("Relay does not match the selected provider")
            return entry

        self._site = Binding(self._runtime, build)
        self._site.current()

    @property
    def issuer(self) -> str:
        return self._site.current().issuer

    @property
    def tenant(self) -> str:
        return self._site.current().tenant

    @property
    def authority(self) -> str:
        return self._site.current().authority

    @property
    def native(self) -> bool:
        return self._site.current().native

    @property
    def http(self) -> bool:
        return self._site.current().http

    @property
    def activation_code(self) -> str:
        return self._site.current().activation_code

    def middleware(self, app: ASGIApp) -> ASGIApp:
        handlers = Binding(self._runtime, lambda _: self._site.current().middleware(app))

        async def handle(scope: MutableMapping[str, Any], receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            try:
                route = handlers.current()
            except (ConfigurationError, Retryable):
                await WebReply.json(503, {"error": "relay_unavailable"}).send(send)
                return
            await route(scope, receive, send)

        return self._runtime.middleware(handle)

    async def verified_employee(self, request: Request) -> VerifiedEmployee | None:
        with self._runtime.pin():
            entry = self._site.current()
            employee = await entry.verified_employee(request)
            if entry.native or employee is None:
                return employee
            from dataclasses import replace

            def is_owner() -> bool:
                return (
                    employee.expires_at is not None
                    and time.time() < employee.expires_at
                    and self._runtime.is_central_owner(employee.user)
                )

            return replace(employee, owner_check=is_owner)

    async def current_user(self, request: Request) -> User | None:
        return await self._site.current().current_user(request)

    async def require_user(self, request: Request) -> User:
        return await self._site.current().require_user(request)

    async def is_owner(self, request: Request) -> bool:
        employee = await self.verified_employee(request)
        return bool(employee and employee.owner_check and employee.owner_check())

    async def logout(self, request: Request) -> WebReply:
        return await self._site.current().logout(request)

    async def begin_action(self, request: Request, **options: Any) -> dict[str, str]:
        return await self._site.current().begin_action(request, **options)

    async def confirm_action(self, request: Request, **options: Any) -> ConfirmedAction:
        with self._runtime.pin():
            entry = self._site.current()
            decision = await entry.confirm_action(request, **options)
            if not entry.native and options.get("require_session", True):
                proof = await self.verified_employee(request)
                if proof is None or proof.user.username != decision.username:
                    raise Forbidden("employee_changed", "Sign in with the current employee")
                if proof.owner_check and proof.owner_check():
                    await asyncio.to_thread(self._runtime.refresh_roles_for_write)
                    decision.central_owner = proof.owner_check()
            return decision
