"""无框架依赖的 ASGI HTTP 包装器。"""

import json
from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from typing import Any

from ..errors import OAuthSDKError
from .identity import KeystoneUser

type _Message = MutableMapping[str, Any]
type _Receive = Callable[[], Awaitable[_Message]]
type _Send = Callable[[_Message], Awaitable[None]]
type ASGIApp = Callable[[_Message, _Receive, _Send], Awaitable[None]]


def protect_http(
    app: ASGIApp,
    require_user: Callable[[Iterable[tuple[bytes, bytes]]], KeystoneUser],
) -> ASGIApp:
    async def protected(scope: _Message, receive: _Receive, send: _Send) -> None:
        if scope["type"] == "lifespan":
            await app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            raise ValueError("Unsupported ASGI scope")

        try:
            user = require_user(scope.get("headers", ()))
        except OAuthSDKError as exc:
            body = json.dumps(exc.to_dict()).encode()
            headers = [
                (b"content-type", b"application/json"),
                (b"cache-control", b"no-store"),
                (b"content-length", str(len(body)).encode()),
            ]
            if exc.status == 401:
                headers.append((b"www-authenticate", b"Bearer"))
            await send({"type": "http.response.start", "status": exc.status, "headers": headers})
            if scope.get("method") == "HEAD":
                body = b""
            await send({"type": "http.response.body", "body": body})
            return

        # 上游可能复用 lifespan state，员工身份只放进当前请求的副本。
        state = dict(scope.get("state", {}))
        state["keystone_user"] = user
        await app({**scope, "state": state}, receive, send)

    return protected
