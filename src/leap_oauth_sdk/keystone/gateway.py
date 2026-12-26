"""按应用识别已由网关认证的员工。后端必须限制为仅可信网关可达。"""

from collections.abc import Iterable, Mapping

from ..errors import ConfigurationError, Forbidden, InvalidResponse, ReauthRequired
from .identity import KeystoneUser, decode_user
from .middleware import ASGIApp, protect_http

_APP = b"x-keystone-app"
_USER = b"x-keystone-user"
_PRINCIPAL = b"x-access-principal"
_AGENT = b"x-keystone-agent-id"
IDENTITY_HEADERS = frozenset({_APP, _USER, _PRINCIPAL, _AGENT})


def _validate_app_id(value: object) -> str:
    if not isinstance(value, str) or not value or "," in value:
        raise ConfigurationError("Expected a non-empty Keystone app_id")
    if not value.isascii() or not value.isprintable() or " " in value:
        raise ConfigurationError("Invalid Keystone app_id")
    return value


def _identity_headers(raw_headers: Iterable[tuple[bytes, bytes]]) -> dict[bytes, bytes]:
    if isinstance(raw_headers, Mapping):
        raise TypeError("Expected raw ASGI header pairs, not a mapping")
    headers: dict[bytes, bytes] = {}
    for key, value in raw_headers:
        name = key.lower()
        if name not in IDENTITY_HEADERS:
            continue
        if name in headers:
            raise InvalidResponse("keystone_duplicate_header", "Duplicate gateway identity header")
        headers[name] = value
    return headers


class KeystoneAuth:
    """一个实例绑定一个预期 App ID。仅接受员工入口的规范请求头。"""

    def __init__(self, *, app_id: str) -> None:
        self._app_id = _validate_app_id(app_id)

    def require_user(self, raw_headers: Iterable[tuple[bytes, bytes]]) -> KeystoneUser:
        """读取 ASGI scope['headers']，拒绝重复头、错应用和非员工请求。"""
        headers = _identity_headers(raw_headers)
        if _AGENT in headers or headers.get(_PRINCIPAL) not in (None, b"user", b"human"):
            if _USER in headers:
                raise InvalidResponse("keystone_identity_conflict", "Conflicting gateway identity")
            raise Forbidden("keystone_employee_required", "Employee identity required")
        if _USER not in headers:
            raise ReauthRequired("keystone_user_missing", "Missing gateway user")
        if not headers.get(_APP):
            raise InvalidResponse("keystone_app_missing", "Missing gateway app")
        if headers[_APP] != self._app_id.encode("ascii"):
            raise Forbidden("keystone_app_mismatch", "Unexpected gateway app")
        return decode_user(headers[_USER], self._app_id)

    def protect(self, app: ASGIApp) -> ASGIApp:
        """保护整个 HTTP 子应用，将本次员工身份写入 request.state.keystone_user。"""
        return protect_http(app, self.require_user)
