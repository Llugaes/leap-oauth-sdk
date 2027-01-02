"""Bounded signed configuration transport, durable high-water mark and activation."""

from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

import httpx

from .errors import ConfigurationError, Retryable
from .signed_config import Manifest

_LOG = logging.getLogger(__name__)
_LIMIT = 65536
type _CacheRow = tuple[bytes | None, bytes, object]


@dataclass(frozen=True, slots=True)
class Schedule:
    current: Manifest | None
    latest: Manifest
    remote: bool = False

    @property
    def revision(self) -> int:
        return self.latest.revision

    def active(self, now: int) -> Manifest:
        choice = self.latest if now >= self.latest.effective_at else self.current
        if choice is None or not choice.effective_at <= now < choice.expires_at:
            raise Retryable("auth_config_expired", "No active signed provider configuration")
        return choice


class _Document(Protocol):
    @property
    def revision(self) -> int: ...
    @property
    def provider(self) -> str: ...
    @property
    def effective_at(self) -> int: ...
    @property
    def expires_at(self) -> int | None: ...


@dataclass(frozen=True, slots=True)
class SignedFeed[T: _Document]:
    """Transport and high-water storage shared by expiring and durable feeds."""

    _prefix = b""
    _limit = _LIMIT
    _slot = 1
    location: str
    public_key: bytes
    cache_dir: Path
    poll_seconds: int = 300

    def __post_init__(self) -> None:
        if len(self.public_key) != 32 or not self.cache_dir.is_absolute():
            raise ConfigurationError("Invalid provider verification key or cache directory")
        if not 0 <= self.poll_seconds <= 86400:
            raise ConfigurationError("Invalid provider poll interval")
        if not Path(self.location).is_absolute():
            url = urlsplit(self.location)
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username is not None
                or url.fragment
            ):
                raise ConfigurationError("Expected HTTPS URL or absolute local manifest path")

    def _fetch(self) -> bytes:
        if Path(self.location).is_absolute():
            with Path(self.location).open("rb") as stream:
                return stream.read(self._limit + 1)
        with httpx.stream(
            "GET",
            self.location,
            timeout=4,
            trust_env=False,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity", "Cache-Control": "no-cache"},
        ) as response:
            response.raise_for_status()
            raw = bytearray()
            for chunk in response.iter_raw(chunk_size=8192):
                raw.extend(chunk)
                if len(raw) > self._limit:
                    raise ConfigurationError("Provider configuration too large")
            return bytes(raw)

    def _verify(self, data: bytes, app: str, now: int) -> T:
        raise NotImplementedError

    def _validate_update(self, old: T, new: T) -> None:
        """Durable feeds can additionally enforce continuity across revisions."""

    def _load(
        self, app: str, check: Callable[[str], None], *, force: bool, cache_only: bool
    ) -> tuple[T | None, T, int, bool]:
        try:
            self.cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            namespace = hashlib.sha256(self._prefix + self.public_key + app.encode()).hexdigest()
            with closing(sqlite3.connect(self.cache_dir / (namespace + ".sqlite3"))) as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS schedule("
                    "id INTEGER PRIMARY KEY, previous BLOB, newest BLOB, checked INTEGER)"
                )
                return self._read(db, app, check, force, cache_only)
        except (OSError, sqlite3.Error):
            raise Retryable("auth_config_storage", "Provider cache unavailable") from None

    def _cached(self, db: sqlite3.Connection, app: str) -> _CacheRow | None:
        return db.execute(
            "SELECT previous, newest, checked FROM schedule WHERE id=?", (self._slot,)
        ).fetchone()

    def _read(
        self,
        db: sqlite3.Connection,
        app: str,
        check: Callable[[str], None],
        force: bool,
        cache_only: bool,
    ) -> tuple[T | None, T, int, bool]:
        def verify(raw: bytes, now: int) -> T:
            return self._verify(raw, app, now)

        now = int(time.time())
        row = self._cached(db, app)
        data = None
        fresh = False
        if row is not None and isinstance(row[2], int) and 0 <= now - row[2] < self.poll_seconds:
            expiry = verify(row[1], 0).expires_at
            fresh = expiry is None or now < expiry
        if fresh and not force and row is not None and isinstance(row[2], int):
            # One atomic read already contains the complete signed state.
            return (verify(row[0], 0) if row[0] else None, verify(row[1], 0), int(row[2]), False)
        if not cache_only and (force or not fresh):
            try:
                data = self._fetch()
            except (OSError, httpx.HTTPError, ConfigurationError):
                _LOG.warning("Provider configuration download failed for %s", app)

        # Re-read after IO under a writer lock. A slower poller must not undo a newer update.
        db.execute("BEGIN IMMEDIATE")
        before, latest, checked = self._cached(db, app) or (None, None, None)
        now = int(time.time())
        # Keep the signed revision floor even after expiry. active() enforces the time window.
        head = verify(latest, 0) if latest is not None else None
        previous = verify(before, 0) if before is not None else None
        if data is not None:
            try:
                incoming = verify(data, now)
                check(incoming.provider)
                if head and incoming.revision > head.revision:
                    self._validate_update(head, incoming)
                if head and incoming.revision <= head.revision and data != latest:
                    raise ConfigurationError("Stale or conflicting provider revision")
            except ConfigurationError:
                if not head:
                    raise
                _LOG.warning("Rejected provider configuration update for %s", app)
            else:
                if not head or incoming.revision > head.revision:
                    if head and head.effective_at <= now:
                        previous, before = head, latest
                    head, latest = incoming, data
                # A clock rollback must not reactivate a withdrawn durable role on restart.
                if head.expires_at is None and type(checked) is int and checked > now:
                    raise Retryable("auth_config_clock", "Role sync clock moved backwards")
                checked = now
                db.execute(
                    "INSERT OR REPLACE INTO schedule VALUES(?,?,?,?)",
                    (self._slot, before, latest, now),
                )
        if head is None or type(checked) is not int:
            raise Retryable("auth_config_unavailable", "Cannot load signed provider configuration")
        db.commit()
        return previous, head, checked, data is not None and data == latest


@dataclass(frozen=True, slots=True)
class PublicConfig(SignedFeed[Manifest]):
    """Read from a local absolute path or a fixed HTTPS object. No secrets in manifests."""

    _slot = 2

    def _cached(self, db: sqlite3.Connection, app: str) -> _CacheRow | None:
        row = super(PublicConfig, self)._cached(db, app)
        if row is not None or self._slot == 1:
            return row

        # Old SDKs used slot 1 for both shared and per-app documents. Read through
        # to the verified floor until the first successful fetch in the new slot.
        legacy = db.execute("SELECT previous, newest, checked FROM schedule WHERE id=1").fetchone()
        if legacy is not None:
            try:
                self._verify(legacy[1], app, 0)
            except ConfigurationError:
                # Ignore a verified document for the other scope, never a damaged cache.
                other = "shared" if self._slot == 2 else app
                PublicConfig._verify(self, legacy[1], other, 0)
                return None
        return legacy

    @classmethod
    def from_env(cls) -> PublicConfig | None:
        location = os.environ.get("LEAP_AUTH_MANIFEST")
        key = os.environ.get("LEAP_AUTH_PUBLIC_KEY")
        if location is None and key is None:
            return None
        if not location or not key:
            raise ConfigurationError("Both provider manifest and verification key are required")
        try:
            public = bytes.fromhex(key)
            interval = int(os.getenv("LEAP_AUTH_POLL_SECONDS", "300"))
        except ValueError:
            raise ConfigurationError("Invalid provider configuration") from None
        cache = Path(os.getenv("LEAP_AUTH_CACHE_DIR", str(Path.home() / ".cache" / "leap-auth")))
        return cls(location, public, cache, interval)

    def _verify(self, data: bytes, app: str, now: int) -> Manifest:
        from . import __version__
        from .signed_config import verify_manifest

        return verify_manifest(data, self.public_key, app=app, sdk_version=__version__, now=now)

    def read(self, app: str, check: Callable[[str], None], *, force: bool) -> Schedule:
        current, latest, _, remote = self._load(app, check, force=force, cache_only=False)
        return Schedule(current, latest, remote)

    def read_cached(self, app: str) -> Schedule:
        """Open only a previously verified schedule, rechecking its signatures."""
        current, latest, _, _ = self._load(app, lambda _: None, force=False, cache_only=True)
        return Schedule(current, latest)
