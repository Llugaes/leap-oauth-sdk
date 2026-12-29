"""单进程网页示例。首次登录自动登记，见 README 的「新业务接入网页登录」。"""

import logging
import os
import secrets
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from leap_oauth_sdk import (
    AuthorizationRequest,
    BrowserClientConfig,
    BrowserCookie,
    BrowserSSO,
    CookieCipher,
    CookieSessionManager,
    LeapAuthConfig,
    OAuthSDKError,
    ReauthRequired,
    WebAuth,
)

ORIGIN = os.environ["APP_ORIGIN"].rstrip("/")
MANIFEST = "/.well-known/sakamoto-client.json"
CLIENT = ORIGIN + MANIFEST
CALLBACK = ORIGIN + "/auth/callback"
SESSION = "__Host-web-session"
FLOW = "__Host-login-flow"
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def session_header(value: str, age: int) -> bytes:
    cookie = f"{SESSION}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax"
    return cookie.encode("ascii")


def create_app():
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    name = os.environ["APP_NAME"]
    contact = os.environ["APP_CONTACT"]

    @api.api_route(MANIFEST, methods=["GET", "HEAD"])
    async def manifest():
        return {
            "client_id": CLIENT,
            "client_name": name,
            "redirect_uris": [CALLBACK],
            "contacts": [contact],
            "resources": [],
        }

    # 兼容旧部署的纯声明模式。新业务一次配置完成，首次授权时自动登记。
    tenant = os.environ.get("FEISHU_TENANT")
    if not tenant:
        logging.getLogger(__name__).warning(
            "缺少 FEISHU_TENANT，仅提供应用声明。请配置可信租户后启用登录。"
        )
        return api

    issuer = os.environ["AUTH_ISSUER"].rstrip("/")
    sso = BrowserSSO(
        LeapAuthConfig(issuer=issuer, audience=CLIENT),
        BrowserClientConfig(client_id=CLIENT, redirect_uri=CALLBACK, resource=CLIENT),
        expected_feishu_tenant=tenant,
    )
    sessions = CookieSessionManager(sso, CookieCipher(os.environ["COOKIE_SECRET"]))
    web = WebAuth(
        BrowserCookie(sessions, SESSION, session_header), authority=f"{issuer}/feishu/{tenant}"
    )
    pending: dict[str, tuple[float, AuthorizationRequest]] = {}

    @api.exception_handler(OAuthSDKError)
    async def auth_error(request: Request, exc: OAuthSDKError):
        return JSONResponse(
            exc.to_dict(), status_code=exc.status, headers={**NO_STORE, **exc.headers}
        )

    @api.get("/login")
    async def login():
        now = time.monotonic()
        for key, (expires, _) in list(pending.items()):
            if expires <= now:
                del pending[key]
        if len(pending) >= 1024:
            raise HTTPException(429)
        flow = web.start(explicit=True)
        handle = secrets.token_urlsafe(32)
        pending[handle] = (now + 300, flow)
        response = RedirectResponse(flow.url, status_code=303, headers=NO_STORE)
        response.set_cookie(FLOW, handle, max_age=300, secure=True, httponly=True, samesite="lax")
        return response

    @api.get("/auth/callback")
    async def callback(request: Request, code: str = "", state: str = "", error: str = ""):
        saved = pending.pop(request.cookies.get(FLOW, ""), None)
        if not saved or saved[0] <= time.monotonic() or error or not code:
            raise HTTPException(400, "登录未完成，请重新发起", headers=NO_STORE)
        result = await web.callback_async(code, saved[1], state=state)
        if not result.cookie or not result.cookie_session:
            raise HTTPException(502, "未建立业务会话", headers=NO_STORE)
        response = RedirectResponse("/me", status_code=303, headers=NO_STORE)
        response.delete_cookie(FLOW, secure=True, httponly=True)
        value = session_header(result.cookie, sessions.max_age(result.cookie_session))
        response.raw_headers.append((b"set-cookie", value))
        return response

    @api.get("/me")
    async def me(request: Request):
        user = await web.auth.require_user(request)
        return JSONResponse({"account": user.account, "name": user.display_name}, headers=NO_STORE)

    @api.post("/logout")
    async def logout(request: Request):
        if request.headers.get("origin") != ORIGIN:
            raise HTTPException(403)
        if value := request.cookies.get(SESSION):
            try:
                await web.logout_async(value, scope="current")
            except ReauthRequired:
                pass  # 本站会话已失效，仍可清除它。
        response = Response(status_code=204, headers=NO_STORE)
        response.delete_cookie(SESSION, secure=True, httponly=True)
        response.delete_cookie(FLOW, secure=True, httponly=True)
        return response

    return web.auth.middleware(api)


app = create_app()
