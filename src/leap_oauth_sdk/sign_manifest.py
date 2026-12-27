"""Sign an offline provider selection document. Private signing keys stay off application hosts."""

import argparse
import json
import time
from pathlib import Path
from typing import Any, cast

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__
from .errors import ConfigurationError
from .signed_config import verify_manifest


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ConfigurationError("Duplicate configuration field")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path)
    parser.add_argument("--key", required=True, type=Path, help="Ed25519 private key (PEM)")
    parser.add_argument("--out", required=True, type=Path, help="New compact JWS file")
    args = parser.parse_args()
    key = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigurationError("Expected an Ed25519 signing key")
    decoded: object = json.loads(args.document.read_bytes(), object_pairs_hook=_unique)
    if not isinstance(decoded, dict):
        raise ConfigurationError("Expected an object")
    doc = cast(dict[str, Any], decoded)
    apps = doc.get("apps")
    if not isinstance(apps, list) or not apps:
        raise ConfigurationError("Expected a nonempty list of applications")
    public = key.public_key().public_bytes_raw()
    encoded = jwt.encode(doc, key, algorithm="EdDSA", headers={"typ": "leap-provider-v1"})
    raw = encoded.encode("ascii")
    verify_manifest(raw, public, app=doc["apps"][0], sdk_version=__version__, now=int(time.time()))
    with args.out.open("xb") as file:
        file.write(raw)
    print("LEAP_AUTH_PUBLIC_KEY=" + public.hex())


if __name__ == "__main__":
    main()
