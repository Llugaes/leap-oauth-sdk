"""Strict Ed25519 JWS verification and parsing for signed provider manifests."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import NoReturn, cast

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ConfigurationError

__all__ = ["Manifest", "verify_manifest"]

_MAX_MANIFEST_BYTES = 64 * 1024
_ED25519_PUBLIC_KEY_BYTES = 32
_ED25519_SIGNATURE_BYTES = 64
_ALGORITHM = "EdDSA"
_HEADER_TYP = "leap-provider-v1"
_HEADER_KEYS = frozenset({"alg", "typ"})
_PAYLOAD_KEYS = frozenset(
    {
        "revision",
        "provider",
        "apps",
        "minimum_sdk_version",
        "effective_at",
        "expires_at",
    }
)
_B64URL_SEGMENT_RE = re.compile(rb"[A-Za-z0-9_-]+")
_IDENTIFIER_RE = re.compile(r"[a-z][a-z0-9._-]{0,79}", re.ASCII)
_VERSION_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.dev(0|[1-9][0-9]*))?",
    re.ASCII,
)
_JWS = jwt.PyJWS(algorithms=[_ALGORITHM])

type _ParsedVersion = tuple[int, int, int, int, int]


@dataclass(frozen=True, slots=True)
class Manifest:
    """Verified provider manifest fields returned to the integration layer."""

    revision: int
    provider: str
    effective_at: int
    expires_at: int


def verify_manifest(
    data: bytes,
    public_key: bytes,
    *,
    app: str,
    sdk_version: str,
    now: int,
) -> Manifest:
    """Verify a compact Ed25519 JWS manifest and enforce every schema invariant."""
    raw_data = _require_bytes(data, "Signed manifest data must be bytes")
    if not raw_data or len(raw_data) > _MAX_MANIFEST_BYTES:
        raise ConfigurationError("Signed manifest size is invalid")
    expected_app = _require_identifier(app, "Application identifier is invalid")
    current_version = _parse_version(sdk_version, "SDK version is invalid")
    current_time = _require_non_negative_int(
        now,
        "Current timestamp must be a non-negative integer",
    )
    verifying_key = _load_public_key(public_key)

    header_bytes, payload_bytes, signature_bytes = _split_compact_jws(raw_data)
    _validate_header(header_bytes)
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

    payload = _parse_json_object(payload_bytes, section="payload")
    return _validate_payload(
        payload,
        expected_app=expected_app,
        current_version=current_version,
        current_time=current_time,
    )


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


def _validate_header(header_bytes: bytes) -> None:
    header = _parse_json_object(header_bytes, section="header")
    if header.keys() != _HEADER_KEYS or header["alg"] != _ALGORITHM or header["typ"] != _HEADER_TYP:
        raise ConfigurationError("Signed manifest header is not allowed")


def _validate_payload(
    payload: dict[str, object],
    *,
    expected_app: str,
    current_version: _ParsedVersion,
    current_time: int,
) -> Manifest:
    if payload.keys() != _PAYLOAD_KEYS:
        raise ConfigurationError("Signed manifest payload fields are invalid")

    revision = _require_int(
        payload["revision"],
        "Signed manifest revision must be a positive integer",
    )
    if revision < 1:
        raise ConfigurationError("Signed manifest revision must be a positive integer")

    provider = _require_identifier(payload["provider"], "Signed manifest provider is invalid")
    apps = _validate_apps(payload["apps"])
    if expected_app not in apps:
        raise ConfigurationError("Application is not authorized by signed manifest")

    min_version = _parse_version(
        payload["minimum_sdk_version"],
        "Signed manifest minimum_sdk_version is invalid",
    )
    if current_version < min_version:
        raise ConfigurationError("SDK version does not satisfy manifest minimum_sdk_version")

    effective_at = _require_non_negative_int(
        payload["effective_at"],
        "Signed manifest effective_at must be a non-negative integer",
    )
    expires_at = _require_non_negative_int(
        payload["expires_at"],
        "Signed manifest expires_at must be a non-negative integer",
    )
    if expires_at <= effective_at:
        raise ConfigurationError("Signed manifest validity window is invalid")
    if current_time >= expires_at:
        raise ConfigurationError("Signed manifest has expired")

    return Manifest(
        revision=revision,
        provider=provider,
        effective_at=effective_at,
        expires_at=expires_at,
    )


def _validate_apps(raw_apps: object) -> frozenset[str]:
    if type(raw_apps) is not list or not raw_apps:
        raise ConfigurationError("Signed manifest apps must be a non-empty list")
    apps: set[str] = set()
    for item in cast(list[object], raw_apps):
        app_name = _require_identifier(item, "Signed manifest apps contains an invalid entry")
        if app_name in apps:
            raise ConfigurationError("Signed manifest apps contains duplicate entries")
        apps.add(app_name)
    return frozenset(apps)


def _require_identifier(value: object, message: str) -> str:
    if not isinstance(value, str) or _IDENTIFIER_RE.fullmatch(value) is None:
        raise ConfigurationError(message)
    return value


def _require_int(value: object, message: str) -> int:
    if type(value) is not int:
        raise ConfigurationError(message)
    return value


def _require_non_negative_int(value: object, message: str) -> int:
    number = _require_int(value, message)
    if number < 0:
        raise ConfigurationError(message)
    return number


def _parse_version(value: object, message: str) -> _ParsedVersion:
    if not isinstance(value, str):
        raise ConfigurationError(message)
    match = _VERSION_RE.fullmatch(value)
    if match is None:
        raise ConfigurationError(message)
    try:
        major = int(match[1])
        minor = int(match[2])
        patch = int(match[3])
        dev = match[4]
        if dev is None:
            return (major, minor, patch, 1, 0)
        return (major, minor, patch, 0, int(dev))
    except ValueError:
        raise ConfigurationError(message) from None
