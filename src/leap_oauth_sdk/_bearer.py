"""Strict ASGI bearer extraction and request binding shared by SDK transports."""

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from typing import Any, cast


def token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def validate_token(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Expected a nonempty ASCII bearer token")
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code >= 0x7F or ch == ",":
            raise ValueError("Bearer token must contain printable ASCII without spaces or commas")
    return value


def selected_headers(
    scope: Mapping[str, Any], names: frozenset[bytes]
) -> list[tuple[bytes, bytes]] | None:
    """Keep the order and multiplicity of selected ASGI headers. Reject malformed pairs."""
    raw_headers: Any = scope.get("headers", ())
    if isinstance(raw_headers, (bytes, bytearray, str, Mapping)):
        return None
    matches: list[tuple[bytes, bytes]] = []
    try:
        for pair in raw_headers:
            if not isinstance(pair, (tuple, list)):
                return None
            items = cast(Sequence[object], pair)
            if len(items) != 2:
                return None
            raw_name, raw_value = items
            if not isinstance(raw_name, bytes) or not isinstance(raw_value, bytes):
                return None
            name = raw_name.lower()
            if name in names:
                matches.append((name, raw_value))
    except TypeError:
        return None
    return matches


def extract_token(scope: Mapping[str, Any]) -> str | None:
    matches = selected_headers(scope, frozenset({b"authorization"}))
    if matches is None or len(matches) != 1:
        return None
    try:
        header = matches[0][1].decode("ascii")
    except UnicodeDecodeError:
        return None
    if len(header) <= 7 or header[:7].lower() != "bearer ":
        return None
    token = header[7:]
    try:
        return validate_token(token)
    except ValueError:
        return None


def header_matches(scope: Mapping[str, Any], expected_digest: bytes) -> bool:
    header_token = extract_token(scope)
    if header_token is None:
        return False
    return hmac.compare_digest(token_digest(header_token), expected_digest)
