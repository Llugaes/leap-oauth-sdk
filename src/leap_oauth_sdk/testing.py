"""Opt-in, in-memory fixtures for tests. No credentials or proofs are manufactured."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable, Generator, Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from weakref import WeakValueDictionary


class MemorySessionStore:
    """Single-loop test double for the encrypted session store, with an injectable clock."""

    def __init__(self, *, now: Callable[[], float] = time.time) -> None:
        self._rows: dict[str, tuple[str, int]] = {}
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        self._now = now

    def lock(self, key: str) -> asyncio.Lock:
        return self._locks.setdefault(key, asyncio.Lock())

    def issue(self, key: str, payload: str, expires: int) -> None:
        self._rows[key] = payload, expires

    def load(self, key: str) -> str | None:
        row = self._rows.get(key)
        if row is None or row[1] <= self._now():
            return None
        return row[0]

    def rotate(self, key: str, before: str, payload: str, expires: int) -> bool:
        if self.load(key) != before:
            return False
        self._rows[key] = payload, expires
        return True

    def delete(self, key: str) -> None:
        self._rows.pop(key, None)


@contextmanager
def employee_trust(
    scope: str,
    authorities: Iterable[str],
    *,
    roles_revision: int = 1,
    generations: Mapping[str, int] | None = None,
    blocked: Iterable[str] = (),
    blocked_subjects: Iterable[tuple[str, str]] = (),
) -> Generator[None]:
    """Install a temporary signed company policy for an isolated test process."""
    import jwt
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from .employment import employee_digest, subject_digest

    signer = Ed25519PrivateKey.generate()
    employees = {
        employee_digest(scope, name): {"generation": value, "since": 0, "status": "active"}
        for name, value in (generations or {}).items()
        if value != 0
    }
    deny = {"generation": 1, "since": 0, "status": "disabled"}
    for name in blocked:
        employees[employee_digest(scope, name)] = deny
    subjects: dict[str, str] = {}
    for authority, subject in blocked_subjects:
        key = subject_digest(authority, subject)
        subjects[key] = key
        employees[key] = deny
    doc = {
        "scope": scope,
        "revision": 1,
        "effective_at": int(time.time()),
        "roles_revision": roles_revision,
        "employees": employees,
        "subjects": subjects,
        "owners": {},
    }
    previous = {k: os.environ.get(k) for k in ("LEAP_EMPLOYEE_TRUST", "LEAP_AUTH_CACHE_DIR")}
    with TemporaryDirectory(prefix="leap-employment-") as directory:
        path = Path(directory).resolve() / "employment.jws"
        path.write_bytes(
            jwt.encode(
                doc, signer, algorithm="EdDSA", headers={"typ": "leap-employment-v1"}
            ).encode()
        )
        settings = {
            "scope": scope,
            "authorities": list(authorities),
            "location": str(path),
            "public_key": signer.public_key().public_bytes_raw().hex(),
        }
        try:
            os.environ["LEAP_AUTH_CACHE_DIR"] = directory
            os.environ["LEAP_EMPLOYEE_TRUST"] = json.dumps(settings)
            yield
        finally:
            for key, old in previous.items():
                if old is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = old
