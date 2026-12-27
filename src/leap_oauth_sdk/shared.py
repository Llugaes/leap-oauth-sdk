"""Opt-in distribution for a single installed provider and independent business roles."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from ._signed_document import decode_document
from .employee import User
from .errors import ConfigurationError, Retryable
from .public_config import PublicConfig, Schedule
from .signed_config import Manifest

_LOG = logging.getLogger(__name__)
_DIGEST = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[a-z][a-z0-9._-]{0,79}")


@dataclass(frozen=True, slots=True)
class SharedTrust:
    """Deployment-owned trust, never learned from the files being verified."""

    location: str
    public_key: bytes
    roles_key: bytes
    poll_seconds: int = 60
    cache_dir: Path | None = None

    def __post_init__(self) -> None:
        if self.public_key == self.roles_key:
            raise ConfigurationError("Provider and roles require separate keys")
        if not self.poll_seconds:
            raise ConfigurationError("Shared configuration requires periodic refresh")
        if not Path(self.location).is_absolute():
            url = urlsplit(self.location)
            if url.query or url.fragment or url.scheme != "https" or not url.hostname:
                raise ConfigurationError("Expected an HTTPS or absolute configuration directory")

    def sources(self) -> tuple[PublicConfig, PublicConfig]:
        base = self.location.rstrip("/")
        cache = self.cache_dir
        if cache is None:
            configured = os.getenv("LEAP_AUTH_CACHE_DIR")
            cache = Path(configured) if configured else Path.home() / ".cache" / "leap-auth"
        return (
            _SelectionSource(f"{base}/provider.jws", self.public_key, cache, self.poll_seconds),
            _RolesSource(f"{base}/roles.jws", self.roles_key, cache, self.poll_seconds),
        )


@dataclass(frozen=True, slots=True)
class Roles:
    """Business membership only. Never a credential or proof of platform privileges."""

    central_owner: bool
    central_developer: bool
    owner: bool
    developer: bool


def role_key(user: User) -> str:
    """Exact scoped account fingerprint. Not a secret and not an authentication method."""
    pair = json.dumps([user.authority, user.account], ensure_ascii=True)
    return hashlib.sha256(pair.encode()).hexdigest()


def _keys(value: object) -> frozenset[str]:
    if not isinstance(value, list):
        raise ConfigurationError("Expected a role member list")
    entries = cast(list[object], value)
    result: set[str] = set()
    for key in entries:
        if not isinstance(key, str) or not _DIGEST.fullmatch(key) or key in result:
            raise ConfigurationError("Invalid or duplicate role key")
        result.add(key)
    return frozenset(result)


@dataclass(frozen=True, slots=True)
class RolePolicy(Manifest):
    owners: frozenset[str]
    developers: frozenset[str]
    app_owners: frozenset[str]
    app_developers: frozenset[str]
    exclusions: frozenset[str]


def verify_roles(data: bytes, public_key: bytes, *, app: str, now: int) -> RolePolicy:
    """A separately signed roster, scoped to a provider with independent app overlays."""
    doc = decode_document(data, public_key, typ="leap-roles-v1")
    if doc.keys() != {
        "revision",
        "provider",
        "effective_at",
        "expires_at",
        "owners",
        "developers",
        "apps",
    }:
        raise ConfigurationError("Invalid role policy fields")
    if doc["provider"] != "sakamoto":
        raise ConfigurationError("Role policy provider mismatch")
    revision, start, end = doc["revision"], doc["effective_at"], doc["expires_at"]
    if (
        type(revision) is not int
        or revision < 1
        or type(start) is not int
        or start < 0
        or type(end) is not int
        or end <= max(now, start)
    ):
        raise ConfigurationError("Invalid or expired role policy")
    owners, developers = _keys(doc["owners"]), _keys(doc["developers"])
    apps = doc["apps"]
    if not isinstance(apps, dict):
        raise ConfigurationError("Invalid application role table")
    local_owners = local_developers = excluded = frozenset[str]()
    for name, overlay in cast(dict[str, object], apps).items():
        if not _NAME.fullmatch(name) or not isinstance(overlay, dict):
            raise ConfigurationError("Invalid application role entry")
        rules = cast(dict[str, object], overlay)
        if rules.keys() != {"owners", "developers", "exclude_developers"}:
            raise ConfigurationError("Invalid application role fields")
        extra = (
            _keys(rules["owners"]),
            _keys(rules["developers"]),
            _keys(rules["exclude_developers"]),
        )
        if name == app:
            local_owners, local_developers, excluded = extra
    # An empty roster grants nothing and can be long lived. Bound all added privileges.
    if (owners or developers or apps) and end - start > 7 * 86400:
        raise ConfigurationError("Role policy lifetime exceeds seven days")
    return RolePolicy(
        revision,
        "sakamoto",
        start,
        end,
        owners,
        developers,
        local_owners,
        local_developers,
        excluded,
    )


def resolve_roles(
    user: User,
    policy: RolePolicy | None,
    *,
    platform_owner: bool,
    local_owner: bool,
    local_developer: bool,
    exclude_developer: bool,
) -> Roles:
    key = role_key(user)
    central_owner = platform_owner is True or (policy is not None and key in policy.owners)
    central_developer = policy is not None and key in policy.developers
    owner = (
        central_owner or local_owner is True or (policy is not None and key in policy.app_owners)
    )
    developer = local_developer is True or (policy is not None and key in policy.app_developers)
    if central_developer and exclude_developer is False and policy and key not in policy.exclusions:
        developer = True
    return Roles(central_owner, central_developer, owner, developer)


class _SelectionSource(PublicConfig):
    def _verify(self, data: bytes, app: str, now: int) -> Manifest:
        manifest = super()._verify(data, "shared", now)
        # With an offline startup default, accepting a different issuer would allow downgrade.
        if manifest.provider != "sakamoto" or manifest.revision <= 1:
            raise ConfigurationError("Unsupported shared provider or reserved revision")
        return manifest


class _RolesSource(PublicConfig):
    def _verify(self, data: bytes, app: str, now: int) -> RolePolicy:
        return verify_roles(data, self.public_key, app=app, now=now)


class SharedState:
    """Two independently monotonic schedules. Network IO never holds the request lock."""

    def __init__(self, app: str, trust: SharedTrust, short_lived: bool) -> None:
        self.app = app
        self.trust = trust
        self.short_lived = short_lived
        self.selection, self.roster = trust.sources()
        self._schedules: dict[PublicConfig, Schedule] = {}
        self._floor: dict[PublicConfig, int] = {}
        self._lock = threading.Lock()

    def update(self, *, force: bool, cache_only: bool = False) -> None:
        for source in (self.selection, self.roster):
            try:
                if cache_only:
                    schedule = source.read_cached(self.app)
                else:
                    schedule = source.read(self.app, self._check, force=force)
            except (ConfigurationError, Retryable):
                if not cache_only:
                    _LOG.warning("Shared %s unavailable for %s", type(source).__name__, self.app)
                continue
            with self._lock:
                current = self._schedules.get(source)
                if current and (
                    schedule.revision < current.revision
                    or (schedule.revision == current.revision and schedule.latest != current.latest)
                ):
                    continue
                self._schedules[source] = schedule

    @staticmethod
    def _check(provider: str) -> None:
        if provider != "sakamoto":
            raise ConfigurationError("Shared provider is not installed")

    def _active(self, source: PublicConfig) -> tuple[Manifest | None, str]:
        with self._lock:
            schedule = self._schedules.get(source)
            if schedule is not None:
                try:
                    selected = schedule.active(int(time.time()))
                except Retryable:
                    return None, "unavailable"
                if selected.revision >= self._floor.get(source, 0):
                    self._floor[source] = selected.revision
                    remote = schedule.remote and selected is schedule.latest
                    return selected, "remote" if remote else "cache"
            return None, "unavailable"

    def current(self) -> tuple[int, str]:
        selected, source = self._active(self.selection)
        if selected is None:
            return 1, "seed"
        return selected.revision, source

    def policy(self) -> RolePolicy | None:
        selected, _ = self._active(self.roster)
        return selected if isinstance(selected, RolePolicy) else None
