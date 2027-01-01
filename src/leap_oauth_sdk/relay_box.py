"""Sealed browser messages. Only the registered deployment can open a proof."""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import re
import secrets
import time
from typing import Any, cast

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ConfigurationError


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode(text: object) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if encode(data) != text:
        raise ValueError
    return data


def digest(data: object) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def _suite() -> Any:
    # Older direct/HTTPS installations do not need HPKE.
    try:
        hpke = importlib.import_module("cryptography.hazmat.primitives.hpke")
    except ImportError:
        raise ConfigurationError("HTTP relay requires cryptography >= 49") from None
    return hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)


def seal(proof: str, public: str, origin: str) -> str:
    key = X25519PublicKey.from_public_bytes(decode(public))
    return encode(_suite().encrypt(proof.encode("ascii"), key, origin.encode("ascii")))


def delivery_key(value: str) -> rsa.RSAPublicKey:
    raw = decode(value)
    if len(raw) > 320:
        raise ValueError
    key = serialization.load_der_public_key(raw)
    if (
        not isinstance(key, rsa.RSAPublicKey)
        or key.key_size != 2048
        or key.public_numbers().e != 65537
    ):
        raise ValueError
    return key


class RelayBox:
    def __init__(self, secret: str, context: str) -> None:
        self._hpke = _suite()
        seed = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=("relay-box\0" + context).encode()
        ).derive(secret.encode())
        self._key = X25519PrivateKey.from_private_bytes(seed)
        self.public = encode(self._key.public_key().public_bytes_raw())

    def open(self, assertion: str, origin: str) -> str:
        return bytes(
            self._hpke.decrypt(decode(assertion), self._key, origin.encode("ascii"))
        ).decode("ascii")

    def inputs(self, value: str, tx: str) -> dict[str, str]:
        # The HTTPS window binds the encrypted values to this exact request.
        public, iv, ciphertext = map(decode, value.split("."))
        context = ("leap-input-v1:" + tx).encode("ascii")
        if len(iv) != 12:
            raise ValueError
        shared = self._key.exchange(X25519PublicKey.from_public_bytes(public))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=iv, info=context).derive(shared)
        fields = json.loads(AESGCM(key).decrypt(iv, ciphertext, context))
        if not isinstance(fields, dict):
            raise ValueError
        values = cast(dict[str, object], fields)
        if not all(isinstance(item, str) and 0 < len(item) <= 8192 for item in values.values()):
            raise ValueError
        return cast(dict[str, str], values)


class ConfirmedAction:
    """One verified employee decision, bound to a single operation and recipient."""

    def __init__(
        self, claims: dict[str, Any], inputs: dict[str, str], key: Ed25519PrivateKey
    ) -> None:
        self.username: str = claims["username"]
        self.secrets = inputs
        self.central_owner = claims["central_owner"] is True
        self._claims = claims
        self._signer = key
        self._recipient = delivery_key(claims["recipient"]) if claims["mode"] == "deliver" else None

    def deliver_secret(self, secret: str, receipt: str = "") -> str:
        """Only the confirming HTTPS window can open this short-lived response."""
        key, self._recipient = self._recipient, None
        now = int(time.time())
        if key is None or self._claims["exp"] <= now or not secret:
            raise ValueError("Missing or expired secret delivery approval")
        tx = self._claims["tx"]
        context = tx.encode("ascii")
        payload = json.dumps({"secret": secret, "receipt": receipt}).encode()
        data_key = AESGCM.generate_key(bit_length=256)
        iv = secrets.token_bytes(12)
        wrapped = key.encrypt(
            data_key,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=context,
            ),
        )
        return jwt.encode(
            {
                "iss": self._claims["aud"],
                "aud": self._claims["iss"],
                "tx": tx,
                "iat": now,
                "exp": min(self._claims["exp"], now + 60),
                "iv": encode(iv),
                "key": encode(wrapped),
                "blob": encode(AESGCM(data_key).encrypt(iv, payload, context)),
            },
            self._signer,
            algorithm="EdDSA",
            headers={"typ": "leap-web-delivery+jwt"},
        )
