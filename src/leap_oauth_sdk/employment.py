"""Verified company names and the signed exceptions to continuous employment.

Only trusted adapters authenticate employees. This module scopes those results
and checks the revocation record. A company account alone is never a grant.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import cast

from ._signed_document import decode_document
from .employee import User
from .errors import ConfigurationError, Forbidden, Retryable
from .public_config import SignedFeed

_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
# Only this feed holds historical revocations. Keep the much smaller
# default limit on provider selection and role manifests.
_EMPLOYMENT_LIMIT = 2 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _name(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 64 and _NAME.fullmatch(value) is not None


def _digest(*parts: str | int) -> str:
    return hashlib.sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()


def employee_digest(scope: str, username: str) -> str:
    return _digest("employee", scope, username)


def subject_digest(authority: str, subject: str) -> str:
    return _digest("subject", authority, subject)


@dataclass(frozen=True, slots=True)
class CompanyAccount:
    """An employee's business lookup key and current permission generation."""

    scope: str
    username: str
    generation: int = 0

    def __post_init__(self) -> None:
        if not _name(self.scope) or not _name(self.username):
            raise ValueError("Invalid company scope or username")
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError("Invalid grant generation")

    @property
    def access_key(self) -> str:
        """Flat ACLs may use this for explicit grants. History follows username."""
        if self.generation == 0:
            return self.username
        return f"employment:{self.generation}:{self.username}"


def company_role_key(account: CompanyAccount) -> str:
    return _digest("owner", account.scope, account.username, account.generation)


@dataclass(frozen=True, slots=True)
class Employment:
    generation: int
    status: str
    since: int


@dataclass(frozen=True, slots=True)
class EmploymentPolicy:
    scope: str
    revision: int
    effective_at: int
    roles_revision: int
    employees: Mapping[str, Employment]
    subjects: Mapping[str, str]
    owners: Mapping[str, str]

    @property
    def provider(self) -> str:
        return self.scope

    @property
    def expires_at(self) -> None:
        return None


def _integer(value: object, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ConfigurationError("Invalid employment revision or time")
    return value


def _entries(raw: object) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ConfigurationError("Expected an employment mapping")
    return cast(dict[str, object], raw)


def _key(value: object) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError("Invalid employment fingerprint")
    return value


def verify_employment(data: bytes, public_key: bytes, *, scope: str, now: int) -> EmploymentPolicy:
    doc = decode_document(data, public_key, typ="leap-employment-v1", max_bytes=_EMPLOYMENT_LIMIT)
    if (
        doc.keys()
        != {
            "scope",
            "revision",
            "effective_at",
            "roles_revision",
            "employees",
            "subjects",
            "owners",
        }
        or doc["scope"] != scope
        or not _name(scope)
    ):
        raise ConfigurationError("Invalid employment document or company scope")
    effective = _integer(doc["effective_at"])
    if now and effective > now:
        raise ConfigurationError("Employment document is not yet active")
    employees: dict[str, Employment] = {}
    for digest, raw in _entries(doc["employees"]).items():
        entry = _entries(raw)
        if entry.keys() != {"generation", "status", "since"}:
            raise ConfigurationError("Invalid employment fields")
        status = entry["status"]
        since = _integer(entry["since"])
        if status not in ("active", "disabled", "conflict") or since > effective:
            raise ConfigurationError("Invalid employment state")
        employees[_key(digest)] = Employment(
            _integer(entry["generation"], 1), cast(str, status), since
        )
    subjects = {_key(k): _key(v) for k, v in _entries(doc["subjects"]).items()}
    owners = {_key(k): _key(v) for k, v in _entries(doc["owners"]).items()}
    if not employees.keys() >= set(subjects.values()) or len(set(owners.values())) != len(owners):
        raise ConfigurationError("Inconsistent employee references")
    return EmploymentPolicy(
        scope,
        _integer(doc["revision"], 1),
        effective,
        _integer(doc["roles_revision"], 1),
        MappingProxyType(employees),
        MappingProxyType(subjects),
        MappingProxyType(owners),
    )


@lru_cache(maxsize=4)
def _verified_copy(data: bytes, key: bytes, scope: str) -> EmploymentPolicy:
    # The result and all of its children are immutable. Never cache the time check.
    return verify_employment(data, key, scope=scope, now=0)


class _EmploymentFeed(SignedFeed[EmploymentPolicy]):
    _limit = _EMPLOYMENT_LIMIT
    _prefix = b"leap-employment-v1\0"

    def _verify(self, data: bytes, app: str, now: int) -> EmploymentPolicy:
        policy = _verified_copy(data, self.public_key, app)
        if now and policy.effective_at > now:
            raise ConfigurationError("Employment document is not yet active")
        return policy

    def _validate_update(self, old: EmploymentPolicy, new: EmploymentPolicy) -> None:
        if new.roles_revision < old.roles_revision or new.effective_at < old.effective_at:
            raise ConfigurationError("Employment policy cannot roll back")
        for key, before in old.employees.items():
            after = new.employees.get(key)
            if (
                after is None
                or after.generation < before.generation
                or after.since < before.since
                or (
                    before.status == "active"
                    and after.status != "active"
                    and after.generation == before.generation
                )
            ):
                raise ConfigurationError("Employment history cannot be forgotten")
        if any(new.subjects.get(k) != v for k, v in old.subjects.items()):
            raise ConfigurationError("An old subject cannot be reassigned")

    def current(self, scope: str, *, force: bool = False) -> EmploymentPolicy:
        _, policy, checked, remote = self._load(
            scope, lambda _: None, force=force, cache_only=False
        )
        now = int(time.time())
        if (force and not remote) or not policy.effective_at <= now or not 0 <= now - checked <= 60:
            raise Retryable("employment_unavailable", "Current employment evidence is unavailable")
        return policy


@dataclass(frozen=True, slots=True)
class _Trust:
    scope: str
    authorities: frozenset[str]
    feed: _EmploymentFeed | None


@lru_cache(maxsize=8)
def _parse_trust(raw: str, cache: str) -> _Trust:
    try:
        config = _entries(json.loads(raw))
        expected = {"scope", "authorities", "location"}
        if config.get("location") != "relay":
            expected.add("public_key")
        if config.keys() != expected:
            raise ValueError
        scope = config["scope"]
        sources = config["authorities"]
        location, key = config["location"], config.get("public_key")
        if not isinstance(scope, str) or not _name(scope) or not isinstance(sources, list):
            raise ValueError
        values = cast(list[object], sources)
        if not values or any(
            not isinstance(v, str) or not v or v.strip() != v or not v.isprintable() for v in values
        ):
            raise ValueError
        if len(set(values)) != len(values) or not isinstance(location, str):
            raise ValueError
        if location == "relay":
            return _Trust(scope, frozenset(cast(list[str], sources)), None)
        if not isinstance(key, str):
            raise ValueError
        feed = _EmploymentFeed(
            location, bytes.fromhex(key), Path(cache), 0 if Path(location).is_absolute() else 15
        )
    except (ValueError, TypeError, RecursionError):
        raise ConfigurationError("Invalid LEAP_EMPLOYEE_TRUST") from None
    return _Trust(scope, frozenset(cast(list[str], sources)), feed)


def _trust() -> _Trust | None:
    raw = os.getenv("LEAP_EMPLOYEE_TRUST")
    if raw is None:
        return None
    cache = os.getenv("LEAP_AUTH_CACHE_DIR") or str(Path.home() / ".cache" / "leap-auth")
    return _parse_trust(raw, cache)


def company_scope(authority: str) -> str | None:
    trust = _trust()
    return trust.scope if trust and authority in trust.authorities else None


def employment_policy(*, force: bool = False) -> EmploymentPolicy | None:
    trust = _trust()
    if trust is None:
        return None
    if not trust.feed:
        raise Retryable("employment_unavailable", "Only current relay proof is available")
    return trust.feed.current(trust.scope, force=force)


@dataclass(frozen=True, slots=True)
class RelayUser(User):
    """The verified relay session is the authority for this one employee only."""

    employment: CompanyAccount | None = None
    employment_expires: int = 0
    employment_subject: tuple[str, str] | None = None


def relay_account(
    authority: str, username: str, claim: object
) -> tuple[CompanyAccount, int] | None:
    """Validate a signed assertion or the same fields from an authenticated cookie."""
    trust = _trust()
    if trust is None or trust.feed is not None:
        if trust is None and claim is not None:
            _require_legacy_generation(claim)
        return None
    if authority not in trust.authorities or not isinstance(claim, dict):
        raise Forbidden("employment_proof_missing", "Relay employee evidence required")
    entry = cast(dict[str, object], claim)
    revision, generation = entry.get("revision"), entry.get("generation")
    if (
        entry.keys() != {"scope", "revision", "generation"}
        or entry.get("scope") != trust.scope
        or type(revision) is not int
        or revision <= 0
        or type(generation) is not int
        or generation < 0
        or not _name(username)
    ):
        raise Forbidden("employment_proof_invalid", "Unexpected relay employee evidence")
    return CompanyAccount(trust.scope, username, generation), revision


def resolve_employee(
    user: User, *, issued_at: int | None = None, check_time: bool = False
) -> tuple[CompanyAccount | None, EmploymentPolicy | None]:
    if not isinstance(cast(object, user), User):
        raise TypeError("Expected employee data from a verified adapter")
    trust = _trust()
    if trust is None:
        return None, None
    if user.authority not in trust.authorities:
        raise Forbidden("company_source_untrusted", "Employee source is outside the company scope")
    if trust.feed is None:
        if (
            isinstance(user, RelayUser)
            and user.employment
            and user.employment.scope == trust.scope
            and user.employment.username == user.username
            and user.employment_subject == (user.authority, user.account)
            and time.time() < user.employment_expires
        ):
            return user.employment, None
        raise Forbidden("employment_proof_missing", "Expected a current relay employee")
    if (
        check_time
        and issued_at is not None
        and (type(issued_at) is not int or issued_at > time.time() + 5)
    ):
        raise Forbidden("employment_proof_invalid", "Unexpected sign-in time")
    policy = trust.feed.current(trust.scope)
    previous = policy.subjects.get(subject_digest(user.authority, user.account))
    name = user.username
    if name is None:
        if previous is not None or employee_digest(trust.scope, user.account) in policy.employees:
            raise Forbidden("company_name_required", "Recheck the employee after an account change")
        return None, policy
    if not _name(name):
        raise Forbidden("company_name_invalid", "Expected the exact verified company username")
    digest = employee_digest(trust.scope, name)
    if previous is not None and previous != digest:
        raise Forbidden("company_name_conflict", "Employee binding changed")
    entry = policy.employees.get(digest)
    if entry:
        if entry.status != "active":
            raise Forbidden(f"employee_{entry.status}", "Employee access is suspended")
        if check_time and entry.since and (type(issued_at) is not int or issued_at <= entry.since):
            raise Forbidden("employment_proof_stale", "Employee verification predates the change")
    return CompanyAccount(trust.scope, name, entry.generation if entry else 0), policy


def company_account(user: User) -> CompanyAccount | None:
    """Project verified employee data. Missing evidence never falls back to an ID."""
    return resolve_employee(user)[0]


def _require_legacy_generation(claim: object) -> None:
    if not isinstance(claim, Mapping):
        raise Forbidden("employment_proof_invalid", "Invalid employment evidence")
    generation = cast(Mapping[str, object], claim).get("generation")
    if type(generation) is not int or generation != 0:
        raise Forbidden("employment_configuration_required", "Configure employee trust first")


def check_native_employment(
    issuer: str,
    tenant: str,
    subject: str,
    username: str | None,
    issued_at: int,
    claim: object = None,
) -> CompanyAccount | None:
    if _trust() is None:
        if claim is not None:
            _require_legacy_generation(claim)
        return None
    user = User(f"{issuer.rstrip('/')}/feishu/{tenant}", subject, username=username)
    account, policy = resolve_employee(user, issued_at=issued_at, check_time=True)
    if claim is None and account and account.generation:
        raise Forbidden("employment_proof_stale", "Sign in again after a change of employment")
    if claim is not None:
        if not isinstance(claim, Mapping) or account is None or policy is None:
            raise Forbidden("employment_proof_invalid", "Invalid employment evidence")
        fields = cast(Mapping[str, object], claim)
        revision, generation = fields.get("revision"), fields.get("generation")
        if (
            fields.get("scope") != account.scope
            or type(revision) is not int
            or revision <= 0
            or type(generation) is not int
            or generation < 0
        ):
            raise Forbidden("employment_proof_invalid", "Invalid employment evidence")
        if revision > policy.revision:
            raise Retryable("employment_unavailable", "A more recent employment policy is required")
        if generation != account.generation:
            raise Forbidden("employment_proof_stale", "Employee permission generation changed")
    return account


def platform_owner_current(user: User, asserted: bool) -> bool:
    """Respect a signed Owner claim only while its company binding remains valid."""
    account, policy = resolve_employee(user)
    if not asserted or account is None or policy is None:
        return asserted
    primary = policy.owners.get(company_role_key(account))
    if primary is None:
        return False
    if user.account == account.username:
        return True
    from .shared import role_key

    return role_key(user) == primary


def company_owner(user: User, *, revision: int, owners: frozenset[str]) -> bool | None:
    """Resolve the new signed Owner binding against the very same v2 roster."""
    account, policy = resolve_employee(user)
    if policy is None:
        return None
    if policy.roles_revision != revision or not owners.issuperset(policy.owners.values()):
        return False
    if account is None:
        return None
    from .shared import role_key

    primary = policy.owners.get(company_role_key(account))
    if primary is None:
        # A legacy Owner without a verified name can still present the exact original
        # subject, but cannot claim another employee's newly bound roster entry.
        original = role_key(user)
        return (
            account.generation == 0
            and original in owners
            and original not in policy.owners.values()
        )
    return user.account == account.username or role_key(user) == primary
