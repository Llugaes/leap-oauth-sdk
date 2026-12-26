"""Keystone 员工资料。只提取已约定的身份和展示字段。"""

import base64
import json
import unicodedata
from dataclasses import dataclass
from typing import Never, cast

from ..errors import InvalidResponse

_MAX_USER_HEADER_BYTES = 16 * 1024
# 禁止主动覆盖文字方向，避免账号在成员页面和审计记录中产生歧义。
_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


@dataclass(frozen=True, slots=True)
class KeystoneUser:
    app_id: str
    username: str
    display_name: str | None = None
    avatar: str | None = None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(_: str) -> Never:
    raise ValueError("non-JSON number")


def _text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or any(
        c in _BIDI_CONTROLS or unicodedata.category(c) in {"Cc", "Cs", "Zl", "Zp"} for c in value
    ):
        raise ValueError("invalid text")
    return value


def decode_user(encoded: bytes, app_id: str) -> KeystoneUser:
    try:
        if not encoded or len(encoded) > _MAX_USER_HEADER_BYTES:
            raise ValueError("invalid header length")
        raw = base64.urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
        # 回编码同时排除填充、非 URL 字母表、被解码器忽略的字符及非规范尾位。
        if base64.urlsafe_b64encode(raw).rstrip(b"=") != encoded:
            raise ValueError("non-canonical encoding")
        return parse_profile(raw, app_id)
    except (ValueError, RecursionError):
        raise InvalidResponse("keystone_invalid_user", "Invalid gateway user header") from None


def parse_profile(raw: bytes, app_id: str) -> KeystoneUser:
    """The standalone userinfo endpoint and gateway carry the same profile fields."""
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
        if not isinstance(data, dict):
            raise ValueError("expected object")
        fields = cast(dict[str, object], data)
        username = _text(fields.get("username"))
        if not username or username != username.strip():
            raise ValueError("invalid username")
        return KeystoneUser(
            app_id=app_id,
            username=username,
            display_name=_text(fields.get("display_name")),
            avatar=_text(fields.get("avatar")),
        )
    except (ValueError, RecursionError):
        raise InvalidResponse("keystone_invalid_user", "Invalid employee profile") from None
