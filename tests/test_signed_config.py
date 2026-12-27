"""Unit tests for strict Ed25519-signed provider manifest verification."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from leap_oauth_sdk import signed_config
from leap_oauth_sdk.errors import ConfigurationError
from leap_oauth_sdk.signed_config import Manifest, verify_manifest

_DEFAULT_NOW = 1_700_000_500
_USE_VALID = object()


def _b64url(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _generate_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private_key, public_bytes


def _default_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "revision": 3,
        "provider": "sakamoto",
        "apps": ["example", "sample"],
        "minimum_sdk_version": "0.6.0.dev7",
        "effective_at": 1_700_000_000,
        "expires_at": 1_700_003_600,
    }
    payload.update(overrides)
    return payload


def _encode_manifest(
    private_key: Ed25519PrivateKey,
    payload: dict[str, Any] | None = None,
    *,
    headers: dict[str, Any] | None = None,
) -> bytes:
    token = jwt.encode(
        _default_payload() if payload is None else payload,
        private_key,
        algorithm="EdDSA",
        headers={"typ": "leap-provider-v1"} if headers is None else headers,
    )
    return token.encode("ascii")


def _sign_raw_jws(
    private_key: Ed25519PrivateKey,
    header_bytes: bytes,
    payload_bytes: bytes,
) -> bytes:
    signing_input = _b64url(header_bytes) + b"." + _b64url(payload_bytes)
    signature = private_key.sign(signing_input)
    return signing_input + b"." + _b64url(signature)


def _canonical_header_bytes() -> bytes:
    return b'{"alg":"EdDSA","typ":"leap-provider-v1"}'


def test_verify_manifest_happy_path_and_frozen_manifest() -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key)

    manifest = verify_manifest(
        token,
        public_key,
        app="example",
        sdk_version="0.6.0.dev7",
        now=_DEFAULT_NOW,
    )

    assert manifest == Manifest(
        revision=3,
        provider="sakamoto",
        effective_at=1_700_000_000,
        expires_at=1_700_003_600,
    )
    assert [f.name for f in dataclasses.fields(Manifest)] == [
        "revision",
        "provider",
        "effective_at",
        "expires_at",
    ]
    assert signed_config.__all__ == ["Manifest", "verify_manifest"]
    public_defined = [
        name
        for name, obj in vars(signed_config).items()
        if not name.startswith("_") and getattr(obj, "__module__", None) == signed_config.__name__
    ]
    assert public_defined == ["Manifest", "verify_manifest"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        manifest.revision = 4  # type: ignore[misc]

    # Header key ordering from sort_headers=False is also accepted.
    unsorted_token = jwt.encode(
        _default_payload(),
        private_key,
        algorithm="EdDSA",
        headers={"typ": "leap-provider-v1"},
        sort_headers=False,
    ).encode("ascii")
    assert (
        verify_manifest(
            unsorted_token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )
        == manifest
    )


def test_verify_manifest_allows_future_effective_and_valid_boundaries() -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(
        private_key,
        _default_payload(revision=1, effective_at=2_000_000_000, expires_at=2_000_000_001),
    )

    future = verify_manifest(
        token,
        public_key,
        app="sample",
        sdk_version="0.6.0",
        now=1_900_000_000,
    )
    assert future.effective_at == 2_000_000_000
    assert future.expires_at == 2_000_000_001

    at_effective = verify_manifest(
        token,
        public_key,
        app="sample",
        sdk_version="0.6.0",
        now=2_000_000_000,
    )
    assert at_effective == future

    epoch_token = _encode_manifest(
        private_key,
        _default_payload(effective_at=0, expires_at=1),
    )
    epoch_manifest = verify_manifest(
        epoch_token,
        public_key,
        app="example",
        sdk_version="0.6.0.dev7",
        now=0,
    )
    assert epoch_manifest.effective_at == 0
    assert epoch_manifest.expires_at == 1


def test_verify_manifest_allows_identifier_boundaries() -> None:
    private_key, public_key = _generate_keypair()
    max_ident = "a" + ("b0._-" * 15) + "z9_-"
    assert len(max_ident) == 80
    token = _encode_manifest(
        private_key,
        _default_payload(provider="a", apps=["a", max_ident]),
    )

    manifest = verify_manifest(
        token,
        public_key,
        app=max_ident,
        sdk_version="0.6.0.dev7",
        now=_DEFAULT_NOW,
    )
    assert manifest.provider == "a"


def test_verify_manifest_exact_64kib_accepted_and_over_64kib_rejected() -> None:
    private_key, public_key = _generate_keypair()
    header_b64 = _b64url(_canonical_header_bytes())
    overhead = len(header_b64) + 2 + 86
    target_b64_len = 65536 - overhead
    assert target_b64_len % 4 == 2
    target_payload_len = (target_b64_len // 4) * 3 + 1

    apps = [f"a{i:04d}" for i in range(6000)]
    payload = _default_payload(apps=apps)
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    pad_needed = target_payload_len - len(encoded)
    assert pad_needed > 20
    extra_count, remainder = divmod(pad_needed, 10)
    # Each ',"x000000"' adds 10 bytes; final ',"z000..."' adds 4 + len(zeros) bytes.
    for i in range(extra_count - 1):
        apps.append(f"x{i:06d}")
    last_app = "z" + ("0" * (6 + remainder))
    assert len(last_app) <= 80
    apps.append(last_app)
    payload["apps"] = apps

    exact_payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    assert len(exact_payload_bytes) == target_payload_len
    exact_token = _sign_raw_jws(private_key, _canonical_header_bytes(), exact_payload_bytes)
    assert len(exact_token) == 65536

    manifest = verify_manifest(
        exact_token,
        public_key,
        app="a0000",
        sdk_version="0.6.0.dev7",
        now=_DEFAULT_NOW,
    )
    assert manifest.revision == 3

    apps[-1] = apps[-1] + "0"
    payload["apps"] = apps
    over_payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    over_token = _sign_raw_jws(private_key, _canonical_header_bytes(), over_payload_bytes)
    assert len(over_token) == 65537
    with pytest.raises(ConfigurationError):
        verify_manifest(
            over_token,
            public_key,
            app="a0000",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize(
    ("minimum", "current", "should_pass"),
    [
        ("0.6.0.dev0", "0.6.0.dev0", True),
        ("0.6.0.dev7", "0.6.0.dev7", True),
        ("0.6.0.dev7", "0.6.0.dev10", True),
        ("0.6.0.dev2", "0.6.0.dev10", True),
        ("0.6.0.dev9", "0.6.0.dev10", True),
        ("0.6.0.dev7", "0.6.0", True),
        ("0.6.0.dev999", "0.6.0", True),
        ("0.6.0", "0.6.0", True),
        ("0.6.0", "0.6.1.dev0", True),
        ("0.6.0", "0.7.0.dev0", True),
        ("0.2.0", "0.10.0", True),
        ("2.0.0", "10.0.0", True),
        ("0.6.0", "0.6.0.dev7", False),
        ("0.6.0", "0.6.0.dev999", False),
        ("0.6.0.dev10", "0.6.0.dev2", False),
        ("0.6.0.dev10", "0.6.0.dev7", False),
        ("0.6.0.dev10", "0.6.0.dev9", False),
        ("0.6.0.dev1", "0.6.0.dev0", False),
        ("0.6.1.dev0", "0.6.0", False),
        ("0.10.0", "0.2.0", False),
        ("1.0.0.dev0", "0.99.99", False),
    ],
)
def test_version_comparison_semantics(
    minimum: str,
    current: str,
    should_pass: bool,
) -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key, _default_payload(minimum_sdk_version=minimum))

    if should_pass:
        manifest = verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version=current,
            now=_DEFAULT_NOW,
        )
        assert manifest.provider == "sakamoto"
    else:
        with pytest.raises(ConfigurationError):
            verify_manifest(
                token,
                public_key,
                app="example",
                sdk_version=current,
                now=_DEFAULT_NOW,
            )


@pytest.mark.parametrize(
    "bad_version",
    [
        "",
        "0.6",
        "0.6.0.0",
        "0.6.0.1",
        "0.6.0a1",
        "0.6.0b1",
        "0.6.0rc1",
        "0.6.0.post1",
        "0.6.0+local",
        "1!0.6.0",
        "v0.6.0",
        "0.6.0-dev7",
        "0.6.0dev7",
        "0.6.0.DEV7",
        "0.6.0.dev",
        "0.6.0.dev-1",
        "0.6.0.dev+1",
        "01.6.0",
        "0.06.0",
        "0.6.00",
        "0.6.0.dev07",
        " 0.6.0",
        "0.6.0 ",
        "0.6.0\n",
        "０.６.０",
        "1" + ("0" * 5000) + ".0.0",
        123,
        True,
        None,
    ],
)
def test_rejects_unsupported_versions(bad_version: Any) -> None:
    private_key, public_key = _generate_keypair()
    valid_token = _encode_manifest(private_key)
    with pytest.raises(ConfigurationError):
        verify_manifest(
            valid_token,
            public_key,
            app="example",
            sdk_version=bad_version,
            now=_DEFAULT_NOW,
        )

    bad_payload_token = _encode_manifest(
        private_key,
        _default_payload(minimum_sdk_version=bad_version),
    )
    with pytest.raises(ConfigurationError):
        verify_manifest(
            bad_payload_token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize(
    "mutator",
    [
        lambda t: t + b"\n",
        lambda t: t + b"\r\n",
        lambda t: t + b" ",
        lambda t: t + b"\t",
        lambda t: b" " + t,
        lambda t: b"\n" + t,
        lambda t: t.replace(b".", b". ", 1),
        lambda t: t + b"==",
        lambda t: t.split(b".")[0] + b"." + t.split(b".")[1],
        lambda t: t + b".extra",
        lambda t: t.split(b".")[0] + b".." + t.split(b".")[2],
        lambda t: t[:-1] + b"+",
        lambda t: t[:-1] + b"/",
        lambda t: t[:-1] + b"\x80",
        lambda t: t.split(b".")[0] + b"." + t.split(b".")[1] + b"." + _b64url(b"\x00" * 63),
        lambda t: t.split(b".")[0] + b"." + t.split(b".")[1] + b"." + _b64url(b"\x00" * 65),
        lambda t: b"",
    ],
)
def test_rejects_whitespace_padding_and_malformed_jws_framing(mutator: Any) -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key)

    with pytest.raises(ConfigurationError):
        verify_manifest(
            mutator(token),
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


def test_rejects_padded_and_non_canonical_base64url_segments() -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key)
    header_b64, payload_b64, sig_b64 = token.split(b".")

    # Signature is 64 bytes -> 86 base64url chars -> needs '==' if padded.
    padded_sig = header_b64 + b"." + payload_b64 + b"." + sig_b64 + b"=="
    with pytest.raises(ConfigurationError):
        verify_manifest(
            padded_sig,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # Flip an unused trailing bit in the last base64url char of signature (len % 4 == 2).
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last_idx = alphabet.index(sig_b64[-1:])
    malleated_last = alphabet[last_idx ^ 1 : (last_idx ^ 1) + 1]
    malleated_sig = sig_b64[:-1] + malleated_last
    assert base64.urlsafe_b64decode(malleated_sig + b"==") == base64.urlsafe_b64decode(
        sig_b64 + b"=="
    )
    with pytest.raises(ConfigurationError):
        verify_manifest(
            header_b64 + b"." + payload_b64 + b"." + malleated_sig,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


def test_rejects_wrong_key_tampering_and_algorithm_confusion() -> None:
    private_key, public_key = _generate_keypair()
    other_private_key, other_public_key = _generate_keypair()
    token = _encode_manifest(private_key)

    # Wrong public key.
    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            other_public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # Different signer.
    other_token = _encode_manifest(other_private_key)
    with pytest.raises(ConfigurationError):
        verify_manifest(
            other_token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # Tampered signature byte.
    header_b64, payload_b64, sig_b64 = token.split(b".")
    sig_bytes = bytearray(base64.urlsafe_b64decode(sig_b64 + b"=="))
    sig_bytes[0] ^= 0x01
    tampered_sig = header_b64 + b"." + payload_b64 + b"." + _b64url(bytes(sig_bytes))
    with pytest.raises(ConfigurationError):
        verify_manifest(
            tampered_sig,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # Tampered payload with original signature.
    alt_payload = json.dumps(_default_payload(revision=99), separators=(",", ":")).encode("utf-8")
    tampered_payload = header_b64 + b"." + _b64url(alt_payload) + b"." + sig_b64
    with pytest.raises(ConfigurationError):
        verify_manifest(
            tampered_payload,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # HS256 algorithm confusion using raw 32-byte public key as HMAC secret.
    hs_header = _b64url(b'{"alg":"HS256","typ":"leap-provider-v1"}')
    hs_payload = _b64url(json.dumps(_default_payload(), separators=(",", ":")).encode("utf-8"))
    hs_signing_input = hs_header + b"." + hs_payload
    hs_sig = hmac.new(public_key, hs_signing_input, hashlib.sha256).digest()
    hs_token = hs_signing_input + b"." + _b64url(hs_sig)
    with pytest.raises(ConfigurationError):
        verify_manifest(
            hs_token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # alg=none unsigned token.
    none_header = _b64url(b'{"alg":"none","typ":"leap-provider-v1"}')
    none_token = none_header + b"." + hs_payload + b"." + _b64url(b"\x00" * 64)
    with pytest.raises(ConfigurationError):
        verify_manifest(
            none_token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # PEM-encoded public key must be rejected (only raw 32-byte Ed25519 key is accepted).
    pem_public_key = private_key.public_key().public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            pem_public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )

    # Ed448 signatures and Ed448 raw public keys must be rejected.
    ed448_private = Ed448PrivateKey.generate()
    ed448_public = ed448_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed448_token = jwt.encode(
        _default_payload(),
        ed448_private,
        algorithm="EdDSA",
        headers={"typ": "leap-provider-v1"},
    ).encode("ascii")
    for candidate_key in (ed448_public, public_key):
        with pytest.raises(ConfigurationError):
            verify_manifest(
                ed448_token,
                candidate_key,
                app="example",
                sdk_version="0.6.0.dev7",
                now=_DEFAULT_NOW,
            )


@pytest.mark.parametrize(
    "header_bytes",
    [
        b'{"alg":"EdDSA"}',
        b'{"typ":"leap-provider-v1"}',
        b'{"alg":"EdDSA","typ":"JWT"}',
        b'{"alg":"EdDSA","typ":"LEAP-PROVIDER-V1"}',
        b'{"alg":"EdDSA","typ":123}',
        b'{"alg":"EdDSA","typ":true}',
        b'{"alg":"EdDSA","typ":null}',
        b'{"alg":"eddsa","typ":"leap-provider-v1"}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","kid":"k1"}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","jwk":{"kty":"OKP"}}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","jku":"https://example.test/jwks"}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","x5u":"https://example.test/cert"}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","x5c":["abc"]}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","crit":["b64"],"b64":false}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","cty":"application/json"}',
        b'{"alg":"EdDSA","typ":"leap-provider-v1","extra":true}',
        b'{"alg":"EdDSA","alg":"EdDSA","typ":"leap-provider-v1"}',
        b'{"typ":"other","t\\u0079p":"leap-provider-v1","alg":"EdDSA"}',
        b'\xef\xbb\xbf{"alg":"EdDSA","typ":"leap-provider-v1"}',
        b'["EdDSA","leap-provider-v1"]',
        b"\xff\xfe",
        b"{invalid",
    ],
)
def test_rejects_disallowed_or_malformed_headers(header_bytes: bytes) -> None:
    private_key, public_key = _generate_keypair()
    payload_bytes = json.dumps(_default_payload(), separators=(",", ":")).encode("utf-8")
    token = _sign_raw_jws(private_key, header_bytes, payload_bytes)

    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize(
    "payload_bytes",
    [
        (
            b'{"revision":1,"revision":2,"provider":"sakamoto","apps":["example"],'
            b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            b'"expires_at":1700003600}'
        ),
        (
            b'{"revision":1,"provider":"other","pro\\u0076ider":"sakamoto","apps":["example"],'
            b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            b'"expires_at":1700003600}'
        ),
        (
            b'\xef\xbb\xbf{"revision":1,"provider":"sakamoto","apps":["example"],'
            b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            b'"expires_at":1700003600}'
        ),
        (
            b'{"revision":NaN,"provider":"sakamoto","apps":["example"],'
            b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            b'"expires_at":1700003600}'
        ),
        (
            b'{"revision":Infinity,"provider":"sakamoto","apps":["example"],'
            b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            b'"expires_at":1700003600}'
        ),
        b"[]",
        b'"not-an-object"',
        b"123",
        b"null",
        b"{broken",
        b"\xff\xfe",
        b"[" * 2000 + b"]" * 2000,
        (
            b'{"revision":'
            + (b"9" * 5000)
            + b',"provider":"sakamoto","apps":["example"],'
            + b'"minimum_sdk_version":"0.6.0.dev7","effective_at":1700000000,'
            + b'"expires_at":1700003600}'
        ),
    ],
)
def test_rejects_malformed_and_duplicate_key_payload_json(payload_bytes: bytes) -> None:
    private_key, public_key = _generate_keypair()
    token = _sign_raw_jws(private_key, _canonical_header_bytes(), payload_bytes)

    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize(
    "missing_key",
    [
        "revision",
        "provider",
        "apps",
        "minimum_sdk_version",
        "effective_at",
        "expires_at",
    ],
)
def test_rejects_missing_payload_field(missing_key: str) -> None:
    private_key, public_key = _generate_keypair()
    payload = _default_payload()
    del payload[missing_key]
    token = _encode_manifest(private_key, payload)

    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize("extra_field", [{"extra": 1}, {"exp": 1_800_000_000}, {"nbf": 0}])
def test_rejects_extra_payload_fields(extra_field: dict[str, Any]) -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key, _default_payload(**extra_field))

    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"revision": 0},
        {"revision": -1},
        {"revision": True},
        {"revision": False},
        {"revision": 1.0},
        {"revision": "1"},
        {"revision": None},
        {"provider": ""},
        {"provider": "Sakamoto"},
        {"provider": "1sakamoto"},
        {"provider": "-sakamoto"},
        {"provider": "_sakamoto"},
        {"provider": ".sakamoto"},
        {"provider": "saka/moto"},
        {"provider": "saka moto"},
        {"provider": "sakamoto\n"},
        {"provider": "såkåmoto"},
        {"provider": "a" * 81},
        {"provider": 123},
        {"provider": True},
        {"provider": None},
        {"apps": []},
        {"apps": "example"},
        {"apps": {"example": True}},
        {"apps": ["example", "example"]},
        {"apps": ["example", "Example"]},
        {"apps": ["example", "1bad"]},
        {"apps": ["example", ""]},
        {"apps": ["example", "a" * 81]},
        {"apps": ["example", 123]},
        {"apps": ["example", True]},
        {"apps": ["example", None]},
        {"effective_at": True},
        {"effective_at": False},
        {"effective_at": 1_700_000_000.0},
        {"effective_at": "1700000000"},
        {"effective_at": -1},
        {"expires_at": True},
        {"expires_at": False},
        {"expires_at": 1_700_003_600.0},
        {"expires_at": "1700003600"},
        {"expires_at": -1},
        {"effective_at": 1_700_003_600, "expires_at": 1_700_003_600},
        {"effective_at": 1_700_003_601, "expires_at": 1_700_003_600},
    ],
)
def test_rejects_invalid_payload_field_values(overrides: dict[str, Any]) -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key, _default_payload(**overrides))

    with pytest.raises(ConfigurationError):
        verify_manifest(
            token,
            public_key,
            app="example",
            sdk_version="0.6.0.dev7",
            now=_DEFAULT_NOW,
        )


def test_rejects_expired_manifest_and_app_mismatch() -> None:
    private_key, public_key = _generate_keypair()
    token = _encode_manifest(private_key)

    # Exact expiry boundary and past expiry.
    for expired_now in (1_700_003_600, 1_700_003_601):
        with pytest.raises(ConfigurationError):
            verify_manifest(
                token,
                public_key,
                app="example",
                sdk_version="0.6.0.dev7",
                now=expired_now,
            )

    # App not in apps or wrong case / invalid identifier.
    for bad_app in ("other", "Example", "EXAMPLE", "", "1example", "a" * 81):
        with pytest.raises(ConfigurationError):
            verify_manifest(
                token,
                public_key,
                app=bad_app,
                sdk_version="0.6.0.dev7",
                now=_DEFAULT_NOW,
            )


@pytest.mark.parametrize(
    ("data_arg", "key_arg", "app_arg", "ver_arg", "now_arg"),
    [
        ("not-bytes", _USE_VALID, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (bytearray(b"a.b.c"), _USE_VALID, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (None, _USE_VALID, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, b"", "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, b"\x01" * 31, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, b"\x01" * 33, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, b"\x00" * 32, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, bytearray(32), "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, "0" * 32, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, None, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, _USE_VALID, 123, "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, _USE_VALID, b"example", "0.6.0.dev7", _DEFAULT_NOW),
        (_USE_VALID, _USE_VALID, "example", 123, _DEFAULT_NOW),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", True),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", False),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", 1_700_000_500.0),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", "1700000500"),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", -1),
        (_USE_VALID, _USE_VALID, "example", "0.6.0.dev7", None),
    ],
)
def test_rejects_invalid_caller_arguments(
    data_arg: Any,
    key_arg: Any,
    app_arg: Any,
    ver_arg: Any,
    now_arg: Any,
) -> None:
    private_key, public_key = _generate_keypair()
    valid_token = _encode_manifest(private_key)
    effective_data = valid_token if data_arg is _USE_VALID else data_arg
    effective_key = public_key if key_arg is _USE_VALID else key_arg

    with pytest.raises(ConfigurationError):
        verify_manifest(
            effective_data,
            effective_key,
            app=app_arg,
            sdk_version=ver_arg,
            now=now_arg,
        )


def test_error_messages_never_leak_inputs_or_chained_causes() -> None:
    private_key, public_key = _generate_keypair()
    sentinel = "CANARY_SECRET_9f8e7d"

    cases: list[tuple[Any, Any, Any, Any, Any]] = [
        (f"{sentinel}.b.c".encode("ascii"), public_key, "example", "0.6.0.dev7", _DEFAULT_NOW),
        (
            _encode_manifest(private_key),
            sentinel.encode("ascii"),
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (_encode_manifest(private_key), public_key, sentinel, "0.6.0.dev7", _DEFAULT_NOW),
        (_encode_manifest(private_key), public_key, "example", sentinel, _DEFAULT_NOW),
        (
            _sign_raw_jws(
                private_key,
                f'{{"alg":"EdDSA","typ":"{sentinel}"}}'.encode("ascii"),
                b"{}",
            ),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (
            _sign_raw_jws(
                private_key,
                _canonical_header_bytes(),
                f'{{"{sentinel}":1}}'.encode("ascii"),
            ),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (
            _encode_manifest(private_key, _default_payload(provider=sentinel)),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (
            _encode_manifest(private_key, _default_payload(apps=[sentinel])),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (
            _encode_manifest(private_key, _default_payload(minimum_sdk_version=sentinel)),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
        (
            _sign_raw_jws(
                private_key,
                _canonical_header_bytes(),
                f"{{not-json-{sentinel}".encode("ascii"),
            ),
            public_key,
            "example",
            "0.6.0.dev7",
            _DEFAULT_NOW,
        ),
    ]

    for data_arg, key_arg, app_arg, ver_arg, now_arg in cases:
        with pytest.raises(ConfigurationError) as exc_info:
            verify_manifest(
                data_arg,
                key_arg,
                app=app_arg,
                sdk_version=ver_arg,
                now=now_arg,
            )
        assert sentinel not in str(exc_info.value)
        assert exc_info.value.__cause__ is None
