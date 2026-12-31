"""Internal ASGI messages shared by the two web login transports."""

import json
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any

WEB_NO_STORE = ((b"cache-control", b"no-store"), (b"referrer-policy", b"no-referrer"))

type _Header = tuple[bytes, bytes]
type _Message = MutableMapping[str, Any]
type Receive = Callable[[], Awaitable[_Message]]
type Send = Callable[[_Message], Awaitable[None]]


def web_cookie(name: str, value: str, max_age: int) -> bytes:
    return (f"{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax").encode(
        "ascii"
    )


@dataclass(frozen=True, slots=True)
class WebRequest:
    scope: Mapping[str, Any]

    def header(self, name: bytes) -> bytes | None:
        values = [value for key, value in self.scope.get("headers", ()) if key.lower() == name]
        return values[0] if len(values) == 1 else None

    def cookie(self, key_name: str) -> str:
        found: bytes | None = None
        for key, header in self.scope.get("headers", ()):
            if key.lower() != b"cookie":
                continue
            for part in header.split(b";"):
                name, _, value = part.strip().partition(b"=")
                if name != key_name.encode("ascii"):
                    continue
                if found is not None or not value.isascii():
                    return ""
                found = value
        return found.decode("ascii") if found is not None else ""


@dataclass(frozen=True, slots=True)
class WebReply:
    status: int
    body: bytes = b""
    headers: tuple[_Header, ...] = ()

    @classmethod
    def json(cls, status: int, payload: object, headers: tuple[_Header, ...] = ()) -> "WebReply":
        return cls(
            status,
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            ((b"content-type", b"application/json"), *headers),
        )

    async def send(self, send: Send, *, head: bool = False) -> None:
        headers = [(k, v) for k, v in WEB_NO_STORE if not any(key == k for key, _ in self.headers)]
        headers.extend(self.headers)
        if self.status != 204:
            headers.append((b"content-length", str(len(self.body)).encode("ascii")))
        await send({"type": "http.response.start", "status": self.status, "headers": headers})
        await send({"type": "http.response.body", "body": b"" if head else self.body})
