"""Strict Ed25519 JWS verification and parsing for signed provider manifests."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import cast

from ._signed_document import decode_document
from .errors import ConfigurationError

__all__ = ["Manifest", "verify_manifest"]

_HEADER_TYP = "leap-provider-v1"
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
_IDENTIFIER_RE = re.compile(r"[a-z][a-z0-9._-]{0,79}", re.ASCII)
_VERSION_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.dev(0|[1-9][0-9]*))?",
    re.ASCII,
)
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
    payload = decode_document(data, public_key, typ=_HEADER_TYP)
    return _validate_payload(
        payload,
        expected_app=_require_identifier(app, "Application identifier is invalid"),
        current_version=_parse_version(sdk_version, "SDK version is invalid"),
        current_time=_require_non_negative_int(
            now, "Current timestamp must be a non-negative integer"
        ),
    )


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
