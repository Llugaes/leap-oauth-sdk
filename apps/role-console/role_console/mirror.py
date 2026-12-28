"""同步 v1 角色镜像，写入由远端执行原子版本比较。"""

from __future__ import annotations

import hashlib
import time
from urllib.parse import urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import ConfigurationError
from leap_oauth_sdk.shared import verify_roles

from .roster import has_retired_roles, rules_from_verified

_MAX_BYTES = 65_536
_MISSING = b'{"detail":"missing_document"}'
_JOSE = "application/jose"


class MirrorError(Exception):
    """镜像操作失败，错误消息不含请求或响应内容。"""


class Mirror:
    def __init__(
        self, url: str, key: Ed25519PrivateKey, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        try:
            if not isinstance(url, str) or any(
                char in "\\?#" or not char.isprintable() or char.isspace() for char in url
            ):
                raise ValueError
            parts = urlsplit(url)
            if (
                parts.scheme != "https"
                or not parts.hostname
                or "@" in parts.netloc
                or parts.port == 0
                or not parts.path.endswith("/roles.jws")
            ):
                raise ValueError
            self._url = httpx.URL(url)
        except (ValueError, httpx.InvalidURL):
            raise MirrorError("mirror_invalid_url") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise MirrorError("mirror_invalid_key")
        self._key = key
        self._public_key = key.public_key().public_bytes_raw()
        self._client = httpx.Client(
            transport=transport, follow_redirects=False, trust_env=False, timeout=12
        )

    def close(self) -> None:
        self._client.close()

    def _revision(self, data: bytes, *, now: int = 0) -> int:
        try:
            doc = verify_roles(data, self._public_key, app="console", now=now)
        except ConfigurationError:
            raise MirrorError("mirror_invalid_document") from None
        if doc.revision < 2 or (now and doc.effective_at > now):
            raise MirrorError("mirror_invalid_document")
        return doc.revision

    def read(self) -> bytes | None:
        """读取并验证已安装名单，过期的前序名单仍可用于比较。"""
        try:
            with self._client.stream(
                "GET",
                self._url,
                headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity"},
            ) as response:
                status = response.status_code
                if status not in (200, 404):
                    raise MirrorError("mirror_read_rejected")
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise MirrorError("mirror_invalid_response")
                cache_control = response.headers.get("Cache-Control", "").lower().split(",")
                if status == 200 and (
                    response.headers.get("Content-Type") != _JOSE
                    or "no-store" not in {directive.strip() for directive in cache_control}
                ):
                    raise MirrorError("mirror_invalid_response")
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > _MAX_BYTES:
                        raise MirrorError("mirror_document_too_large")
                    body.extend(chunk)
        except httpx.HTTPError:
            raise MirrorError("mirror_read_unavailable") from None

        raw = bytes(body)
        if status == 404:
            if raw == _MISSING:
                return None
            raise MirrorError("mirror_read_rejected")
        self._revision(raw)
        return raw

    def publish(self, previous: bytes | None, data: bytes) -> None:
        """发布未过期的下一版，只有读回目标原字节才确认成功。"""
        if not isinstance(data, bytes) or (
            previous is not None and not isinstance(previous, bytes)
        ):
            raise MirrorError("mirror_invalid_document")
        self._revision(data)
        if has_retired_roles(rules_from_verified(data)):
            raise MirrorError("mirror_retired_roles")
        current = self.read()
        if current is not None and current == data:
            return
        if current != previous:
            raise MirrorError("mirror_revision_conflict")
        previous_revision = self._revision(current) if current is not None else 1
        now = int(time.time())
        if self._revision(data, now=now) != previous_revision + 1:
            raise MirrorError("mirror_revision_conflict")
        proof = jwt.encode(
            {
                "iss": "leap-config-publisher",
                "aud": "leap-config-replica-v1",
                "iat": now - 10,
                "exp": now + 95,
                "sub": "roles",
                "previous": hashlib.sha256(current).hexdigest() if current is not None else "",
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            self._key,
            algorithm="EdDSA",
        )
        try:
            with self._client.stream(
                "PUT",
                self._url,
                content=data,
                headers={"Content-Type": _JOSE, "X-Leap-Publish": proof},
            ) as response:
                status = response.status_code
                if status == 409:
                    raise MirrorError("mirror_revision_conflict")
                if status not in (204, 408) and not 500 <= status < 600:
                    raise MirrorError("mirror_write_rejected")
        except httpx.TransportError:
            # 写入可能已经提交。只读回终态，由调用方决定是否重试。
            pass
        if self.read() != data:
            raise MirrorError("mirror_write_unconfirmed")
