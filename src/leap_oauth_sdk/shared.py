"""Opt-in distribution for a single installed provider and independent business roles."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from ._signed_document import decode_document
from .accounts import employee_aliases
from .employee import User
from .employment import company_owner, platform_owner_current
from .errors import ConfigurationError, Retryable
from .public_config import PublicConfig, Schedule, SignedFeed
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
    roles_location: str | None = field(default=None, kw_only=True)
    roles_version: int = field(default=2, kw_only=True)
    roles_max_stale_seconds: int | None = field(default=None, kw_only=True)
    # Prefer the current roster over legacy platform proofs. Business code decides
    # whether to use Owner membership when authorizing a request.
    central_owners: bool = field(default=False, kw_only=True)
    single_tenant_authority: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        if type(self.central_owners) is not bool:
            raise ConfigurationError("Invalid central owners setting")
        if self.single_tenant_authority is not None and (
            not self.single_tenant_authority
            or self.single_tenant_authority != self.single_tenant_authority.strip()
        ):
            raise ConfigurationError("Invalid single-tenant authority")
        if self.public_key == self.roles_key:
            raise ConfigurationError("Provider and roles require separate keys")
        if not self.poll_seconds:
            raise ConfigurationError("Shared configuration requires periodic refresh")
        if type(self.roles_version) is not int or self.roles_version not in (1, 2):
            raise ConfigurationError("Invalid roles version")
        if self.roles_max_stale_seconds is not None and (
            self.roles_version != 2
            or type(self.roles_max_stale_seconds) is not int
            or self.roles_max_stale_seconds < 0
        ):
            raise ConfigurationError("Invalid roles offline limit")
        for location in (self.location, self.roles_location):
            if location is None or Path(location).is_absolute():
                continue
            url = urlsplit(location)
            if (
                url.query
                or url.fragment
                or url.scheme != "https"
                or not url.hostname
                or url.username is not None
            ):
                raise ConfigurationError("Expected an HTTPS or absolute configuration directory")

    def sources(self) -> tuple[PublicConfig, PublicConfig | _RolesV2Source]:
        base = self.location.rstrip("/")
        roles = (self.roles_location or self.location).rstrip("/")
        cache = self.cache_dir
        if cache is None:
            configured = os.getenv("LEAP_AUTH_CACHE_DIR")
            cache = Path(configured) if configured else Path.home() / ".cache" / "leap-auth"
        selection = _SelectionSource(
            f"{base}/provider.jws", self.public_key, cache, self.poll_seconds
        )
        if self.roles_version == 2:
            return selection, _RolesV2Source(
                f"{roles}/roles-v2.jws",
                self.roles_key,
                cache,
                self.poll_seconds,
                max_stale=self.roles_max_stale_seconds,
            )
        return selection, _RolesSource(
            f"{roles}/roles.jws", self.roles_key, cache, self.poll_seconds
        )


@dataclass(frozen=True, slots=True)
class Roles:
    """Merged business roles. The legacy central_developer field is always false."""

    central_owner: bool
    central_developer: bool
    owner: bool
    developer: bool


def role_key(user: User) -> str:
    """Exact scoped account fingerprint. Not a secret and not an authentication method."""
    pair = json.dumps([user.authority, user.account], ensure_ascii=True)
    return hashlib.sha256(pair.encode()).hexdigest()


def role_keys(user: User) -> tuple[str, ...]:
    """Exact fingerprints in this authority for current and pre-migration grants."""
    return tuple(role_key(User(user.authority, key)) for key in employee_aliases(user))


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


@dataclass(frozen=True, slots=True)
class RolePolicyV2:
    revision: int
    provider: str
    effective_at: int
    owners: frozenset[str]
    developers: frozenset[str]
    app_owners: frozenset[str]
    app_developers: frozenset[str]
    exclusions: frozenset[str]

    @property
    def expires_at(self) -> None:
        return None


def _role_members(
    doc: dict[str, object], app: str
) -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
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
    return owners, developers, local_owners, local_developers, excluded


def verify_roles(data: bytes, public_key: bytes, *, app: str, now: int) -> RolePolicy:
    """Verify the v1 roster, including its legacy application fields."""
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
    owners, developers, local_owners, local_developers, excluded = _role_members(doc, app)
    # An empty roster grants nothing and can be long lived. Bound all added privileges.
    if (owners or developers or doc["apps"]) and end - start > 7 * 86400:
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


def verify_roles_v2(data: bytes, public_key: bytes, *, app: str, now: int) -> RolePolicyV2:
    """Verify a long-lived roster without imposing an expiry on its grants."""
    if type(app) is not str or not _NAME.fullmatch(app):
        raise ConfigurationError("Invalid application identifier")
    if type(now) is not int or now < 0:
        raise ConfigurationError("Invalid current time")
    doc = decode_document(data, public_key, typ="leap-roles-v2")
    if doc.keys() != {"revision", "provider", "effective_at", "owners", "developers", "apps"}:
        raise ConfigurationError("Invalid role policy fields")
    revision, start = doc["revision"], doc["effective_at"]
    if (
        doc["provider"] != "sakamoto"
        or type(revision) is not int
        or revision < 1
        or type(start) is not int
        or start < 0
    ):
        raise ConfigurationError("Invalid role policy")
    return RolePolicyV2(revision, "sakamoto", start, *_role_members(doc, app))


def resolve_roles(
    user: User,
    policy: RolePolicy | RolePolicyV2 | None,
    *,
    platform_owner: bool,
    local_owner: bool,
    local_developer: bool,
    exclude_developer: bool,
) -> Roles:
    central_owner = (
        platform_owner_current(user, platform_owner is True) if policy is None else False
    )
    if policy is not None:
        match = company_owner(user, revision=policy.revision, owners=policy.owners)
        if match is None:
            match = platform_owner is True or any(key in policy.owners for key in role_keys(user))
        central_owner = central_owner or match
    # Old documents still require strict validation. Neither their Dev entries nor
    # the legacy exclude_developer argument can change a local developer grant.
    owner = central_owner or local_owner is True
    return Roles(central_owner, False, owner, local_developer is True)


class _StrictSelectionSource(PublicConfig):
    """Deployments with installed alternatives must never fall back to the startup seed."""

    _prefix = b"leap-shared-strict-v1\0"
    _slot = 1

    def _verify(self, data: bytes, app: str, now: int) -> Manifest:
        manifest = super()._verify(data, "shared", now)
        if manifest.revision <= 1:
            raise ConfigurationError("Reserved shared revision")
        return manifest


class _SelectionSource(PublicConfig):
    _slot = 3

    def _verify(self, data: bytes, app: str, now: int) -> Manifest:
        manifest = super()._verify(data, "shared", now)
        # With an offline startup default, accepting a different issuer would allow downgrade.
        if manifest.provider != "sakamoto" or manifest.revision <= 1:
            raise ConfigurationError("Unsupported shared provider or reserved revision")
        return manifest


class _RolesSource(PublicConfig):
    _slot = 1

    def _verify(self, data: bytes, app: str, now: int) -> RolePolicy:
        return verify_roles(data, self.public_key, app=app, now=now)


@dataclass(frozen=True, slots=True)
class _RolesV2Schedule:
    current: RolePolicyV2 | None
    latest: RolePolicyV2
    checked: int
    max_stale: int | None
    remote: bool = False

    @property
    def revision(self) -> int:
        return self.latest.revision

    def active(self, now: int) -> RolePolicyV2:
        if now < self.checked or (
            self.max_stale is not None and now - self.checked > self.max_stale
        ):
            raise Retryable("auth_roles_stale", "Role policy synchronization is stale")
        choice = self.latest if now >= self.latest.effective_at else self.current
        if choice is None or now < choice.effective_at:
            raise Retryable("auth_roles_unavailable", "No active role policy")
        return choice


@dataclass(frozen=True, slots=True)
class _RolesV2Source(SignedFeed[RolePolicyV2]):
    _prefix = b"leap-roles-v2\0"
    max_stale: int | None = field(default=None, kw_only=True)

    def _verify(self, data: bytes, app: str, now: int) -> RolePolicyV2:
        return verify_roles_v2(data, self.public_key, app=app, now=now)

    def read(self, app: str, check: Callable[[str], None], *, force: bool) -> _RolesV2Schedule:
        current, latest, checked, remote = self._load(app, check, force=force, cache_only=False)
        return _RolesV2Schedule(current, latest, checked, self.max_stale, remote)

    def read_cached(self, app: str) -> _RolesV2Schedule:
        current, latest, checked, _ = self._load(app, lambda _: None, force=False, cache_only=True)
        return _RolesV2Schedule(current, latest, checked, self.max_stale)


class SharedState:
    """Two independently monotonic schedules. Network IO never holds the request lock."""

    def __init__(self, app: str, trust: SharedTrust, short_lived: bool) -> None:
        self.app = app
        self.trust = trust
        self.short_lived = short_lived
        self.selection, self.roster = trust.sources()
        self._schedules: dict[PublicConfig, Schedule] = {}
        self._floor: dict[PublicConfig, int] = {}
        self._roles_v2: _RolesV2Schedule | None = None
        self._roles_v2_floor = 0
        self._lock = threading.Lock()

    def strict_selection(self) -> PublicConfig:
        source = self.selection
        return _StrictSelectionSource(
            source.location, source.public_key, source.cache_dir, source.poll_seconds
        )

    def update(self, *, force: bool, cache_only: bool = False, roles_only: bool = False) -> None:
        sources = (self.roster,) if roles_only else (self.selection, self.roster)
        for source in sources:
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
                if isinstance(source, _RolesV2Source):
                    assert isinstance(schedule, _RolesV2Schedule)
                    self._accept_roles_v2(schedule)
                    continue
                assert isinstance(schedule, Schedule)
                current = self._schedules.get(source)
                if current and (
                    schedule.revision < current.revision
                    or (schedule.revision == current.revision and schedule.latest != current.latest)
                ):
                    continue
                self._schedules[source] = schedule

    def _accept_roles_v2(self, schedule: _RolesV2Schedule) -> bool:
        # Caller holds _lock; concurrent pollers cannot replace a newer schedule.
        current = self._roles_v2
        if current and (
            schedule.revision < current.revision
            or (
                schedule.revision == current.revision
                and (schedule.latest != current.latest or schedule.checked < current.checked)
            )
        ):
            return False
        self._roles_v2 = schedule
        return True

    def refresh_roles_for_write(self) -> None:
        if not self.trust.central_owners:
            return
        if not isinstance(self.roster, _RolesV2Source):
            raise Retryable("auth_roles_unavailable", "Central owner roster is unavailable")
        try:
            schedule = self.roster.read(self.app, self._check, force=True)
            if not schedule.remote or schedule.active(int(time.time())) != schedule.latest:
                raise Retryable("auth_roles_unavailable", "Fresh active role policy is unavailable")
            with self._lock:
                if schedule.latest.revision < self._roles_v2_floor or not self._accept_roles_v2(
                    schedule
                ):
                    raise Retryable(
                        "auth_roles_unavailable", "Fresh active role policy is unavailable"
                    )
                self._roles_v2_floor = schedule.latest.revision
        except ConfigurationError as exc:
            raise Retryable(
                "auth_roles_unavailable", "Fresh active role policy is unavailable"
            ) from exc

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

    def policy(self) -> RolePolicy | RolePolicyV2 | None:
        if isinstance(self.roster, _RolesV2Source):
            with self._lock:
                if self._roles_v2 is None:
                    return None
                try:
                    selected = self._roles_v2.active(int(time.time()))
                except Retryable:
                    return None
                if selected.revision < self._roles_v2_floor:
                    return None
                self._roles_v2_floor = selected.revision
                return selected
        selected, _ = self._active(self.roster)
        return selected if isinstance(selected, RolePolicy) else None
