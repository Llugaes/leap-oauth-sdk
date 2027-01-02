"""Shared validation of signed configuration documents."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import NoReturn, cast

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ConfigurationError

_MAX_MANIFEST_BYTES = 64 * 1024
_ED25519_PUBLIC_KEY_BYTES = 32
_ED25519_SIGNATURE_BYTES = 64
_ALGORITHM = "EdDSA"
_HEADER_KEYS = frozenset({"alg", "typ"})
_B64URL_SEGMENT_RE = re.compile(rb"[A-Za-z0-9_-]+")
_JWS = jwt.PyJWS(algorithms=[_ALGORITHM])


def decode_document(
    data: bytes, public_key: bytes, *, typ: str, max_bytes: int = _MAX_MANIFEST_BYTES
) -> dict[str, object]:
    """Verify a bounded, canonical JWS in one specific signing domain."""
    raw_data = _require_bytes(data, "Signed manifest data must be bytes")
    if not raw_data or len(raw_data) > max_bytes:
        raise ConfigurationError("Signed manifest size is invalid")
    verifying_key = _load_public_key(public_key)

    header_bytes, payload_bytes, signature_bytes = _split_compact_jws(raw_data)
    _validate_header(header_bytes, typ)
    if len(signature_bytes) != _ED25519_SIGNATURE_BYTES:
        raise ConfigurationError("Signed manifest signature is invalid")

    try:
        verified_payload: object = _JWS.decode(
            raw_data,
            key=verifying_key,
            algorithms=[_ALGORITHM],
        )
    except Exception:
        raise ConfigurationError("Signed manifest signature verification failed") from None
    if verified_payload != payload_bytes:
        raise ConfigurationError("Signed manifest signature verification failed")

    return _parse_json_object(payload_bytes, section="payload")


def _require_bytes(value: object, message: str) -> bytes:
    if not isinstance(value, bytes):
        raise ConfigurationError(message)
    return value


def _load_public_key(public_key: object) -> Ed25519PublicKey:
    raw_key = _require_bytes(public_key, "Public key must be a 32-byte Ed25519 key")
    if len(raw_key) != _ED25519_PUBLIC_KEY_BYTES:
        raise ConfigurationError("Public key must be a 32-byte Ed25519 key")
    try:
        return Ed25519PublicKey.from_public_bytes(raw_key)
    except Exception:
        raise ConfigurationError("Public key is not a valid Ed25519 key") from None


def _split_compact_jws(data: bytes) -> tuple[bytes, bytes, bytes]:
    parts = data.split(b".")
    if len(parts) != 3:
        raise ConfigurationError("Signed manifest must be a compact JWS")
    return (
        _decode_b64url_segment(parts[0]),
        _decode_b64url_segment(parts[1]),
        _decode_b64url_segment(parts[2]),
    )


def _decode_b64url_segment(segment: bytes) -> bytes:
    if _B64URL_SEGMENT_RE.fullmatch(segment) is None or len(segment) % 4 == 1:
        raise ConfigurationError("Signed manifest encoding is invalid")
    padded = segment + b"=" * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except (ValueError, binascii.Error):
        raise ConfigurationError("Signed manifest encoding is invalid") from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=") != segment:
        raise ConfigurationError("Signed manifest encoding is invalid")
    return decoded


def _reject_json_constant(_value: str) -> NoReturn:
    raise ConfigurationError("Signed manifest contains an invalid JSON constant")


def _parse_unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("Signed manifest contains duplicate JSON keys")
        result[key] = value
    return result


def _parse_json_object(raw: bytes, *, section: str) -> dict[str, object]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigurationError(f"Signed manifest {section} is not valid UTF-8") from None
    try:
        parsed: object = json.loads(
            text,
            object_pairs_hook=_parse_unique_object,
            parse_constant=_reject_json_constant,
        )
    except ConfigurationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise ConfigurationError(f"Signed manifest {section} is not valid JSON") from None
    if type(parsed) is not dict:
        raise ConfigurationError(f"Signed manifest {section} must be a JSON object")
    return cast(dict[str, object], parsed)


def _validate_header(header_bytes: bytes, typ: str) -> None:
    header = _parse_json_object(header_bytes, section="header")
    if header.keys() != _HEADER_KEYS or header["alg"] != _ALGORITHM or header["typ"] != typ:
        raise ConfigurationError("Signed manifest header is not allowed")
