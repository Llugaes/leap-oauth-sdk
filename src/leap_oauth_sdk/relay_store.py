"""Atomic browser login completion and logout across application processes."""

import hashlib
import importlib
import secrets
import sqlite3
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .errors import ConfigurationError, Retryable


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class RelayStore:
    """Keep nonce digests, expiry and the highest signed employment decision."""

    def __init__(self, location: str) -> None:
        self.location = location
        self._postgres = location.startswith(("postgresql://", "postgres://"))
        if self._postgres:
            try:
                self._driver = importlib.import_module("psycopg")
            except ImportError:
                raise ConfigurationError("Install psycopg for the shared relay store") from None
        elif not Path(location).is_absolute():
            raise ConfigurationError("LEAP_RELAY_STORE needs an absolute file or PostgreSQL URL")
        with self._open() as conn:
            # Two pods may start at the same time, including on the very first rollout.
            if self._postgres:
                conn.execute("SELECT pg_advisory_xact_lock(1179533156, 731)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS leap_web_relay ("
                " nonce TEXT PRIMARY KEY, session_hash TEXT UNIQUE, expires BIGINT NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS leap_web_expiry ON leap_web_relay(expires)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS leap_relay_employee ("
                " digest TEXT PRIMARY KEY, revision BIGINT NOT NULL,"
                " generation BIGINT NOT NULL, owner INTEGER NOT NULL, changed BIGINT NOT NULL)"
            )

    @contextmanager
    def _open(self) -> Generator[Any]:
        try:
            if self._postgres:
                conn = self._driver.connect(self.location, connect_timeout=4)
            else:
                conn = sqlite3.connect(self.location, timeout=4)
            try:
                with conn:
                    yield conn
            finally:
                conn.close()
        except Exception:
            raise Retryable("relay_store_unavailable", "Login store is unavailable") from None

    def _sql(self, statement: str) -> str:
        return statement.replace("?", "%s") if self._postgres else statement

    def consume(self, nonce: str, expires: int) -> str | None:
        session = secrets.token_urlsafe(32)
        with self._open() as conn:
            conn.execute(
                self._sql("DELETE FROM leap_web_relay WHERE expires <= ?"), (int(time.time()),)
            )
            row = conn.execute(
                self._sql(
                    "INSERT INTO leap_web_relay(nonce, session_hash, expires) VALUES (?, ?, ?)"
                    " ON CONFLICT(nonce) DO NOTHING"
                ),
                (_digest(nonce), _digest(session), expires),
            )
            return session if row.rowcount == 1 else None

    def observe_employee(self, key: str, revision: int, generation: int, *, owner: bool) -> bool:
        """Fence older signed sessions after any worker has seen a newer decision."""
        with self._open() as conn:
            row = conn.execute(
                self._sql(
                    "SELECT revision,generation,owner,changed FROM leap_relay_employee"
                    " WHERE digest=?"
                ),
                (key,),
            ).fetchone()
            if row is not None and row[0] >= revision:
                # A newer global revision may only concern other employees.
                return revision >= row[3] and tuple(row[1:3]) == (generation, int(owner))
            row = conn.execute(
                self._sql(
                    "INSERT INTO leap_relay_employee(digest,revision,generation,owner,changed)"
                    " VALUES (?,?,?,?,0) ON CONFLICT(digest) DO UPDATE"
                    " SET changed=CASE WHEN excluded.owner!=leap_relay_employee.owner"
                    " OR excluded.generation!=leap_relay_employee.generation"
                    " THEN excluded.revision ELSE leap_relay_employee.changed END,"
                    " revision=excluded.revision,generation=excluded.generation,"
                    " owner=excluded.owner"
                    " WHERE (excluded.revision>leap_relay_employee.revision"
                    " AND excluded.generation>=leap_relay_employee.generation)"
                    " OR (excluded.revision=leap_relay_employee.revision"
                    " AND excluded.generation=leap_relay_employee.generation"
                    " AND excluded.owner=leap_relay_employee.owner)"
                ),
                (key, revision, generation, int(owner)),
            )
            return row.rowcount == 1

    def active(self, session: str) -> bool:
        with self._open() as conn:
            row = conn.execute(
                self._sql("SELECT 1 FROM leap_web_relay WHERE session_hash = ? AND expires > ?"),
                (_digest(session), int(time.time())),
            )
            return row.fetchone() is not None

    def revoke(self, session: str) -> None:
        with self._open() as conn:
            # Keep the consumed nonce until even the last assertion has expired.
            conn.execute(
                self._sql("UPDATE leap_web_relay SET session_hash = NULL WHERE session_hash = ?"),
                (_digest(session),),
            )
