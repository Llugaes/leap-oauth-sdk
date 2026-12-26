"""Opt-in, in-memory fixtures for tests. No credentials or proofs are manufactured."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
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
