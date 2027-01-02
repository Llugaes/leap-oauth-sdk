"""One-off account review from two trusted directory exports. No login-time lookup."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .directory import Candidate
from .employee import User, validate_key
from .employment import company_account, company_role_key, company_scope
from .errors import Forbidden
from .shared import role_key


@dataclass(frozen=True, slots=True)
class AccountMatch:
    previous: str
    replacement: str | None
    status: Literal["matched", "missing", "ambiguous", "inactive", "unverified_email"]


@dataclass(frozen=True, slots=True)
class EmployeeMigration:
    """One exact account and its corresponding scoped role fingerprint."""

    previous: str
    previous_role_key: str
    replacement: str | None
    replacement_role_key: str | None
    status: Literal["matched", "missing", "ambiguous", "inactive", "unverified_username"]


def plan_employee_migration(
    accounts: Iterable[str], *, authority: str, directory: Iterable[Candidate]
) -> tuple[EmployeeMigration, ...]:
    """Plan a same-authority migration using a complete trusted directory snapshot.

    Match the historical account exactly. A destination already held by another
    row or grant needs review. Both keys are included for idempotent updates of
    account-indexed grants and fingerprint-indexed roles in one transaction.
    """
    validate_key(authority, "authority")
    if isinstance(accounts, str):
        raise ValueError("Expected a collection of exact account keys")
    keys = dict.fromkeys(validate_key(key) for key in accounts)
    rows = tuple(directory)
    if any(row.user.authority != authority for row in rows):
        raise ValueError("Unexpected directory authority")
    by_account = {row.user.account: row for row in rows}
    by_username = {row.user.username: row for row in rows if row.user.username is not None}
    historical = Counter(row.user.account for row in rows)
    destinations = Counter(
        row.user.username.casefold() for row in rows if row.user.username is not None
    )
    occupied = {key.casefold() for key in (*keys, *by_account)}

    def match(key: str) -> EmployeeMigration:
        digest = role_key(User(authority, key))
        row = by_account.get(key) or by_username.get(key)
        if row is None:
            return EmployeeMigration(key, digest, None, None, "missing")
        target = row.user.username
        if historical[row.user.account] != 1 or (
            key in by_username and by_username[key] is not row
        ):
            return EmployeeMigration(key, digest, None, None, "ambiguous")
        if row.status != "active":
            return EmployeeMigration(key, digest, None, None, "inactive")
        if target is None:
            return EmployeeMigration(key, digest, None, None, "unverified_username")
        if (
            destinations[target.casefold()] != 1
            or key != target
            and target.casefold() in occupied
            or key != row.user.account
            and row.user.account in keys
        ):
            return EmployeeMigration(key, digest, None, None, "ambiguous")
        return EmployeeMigration(key, digest, target, role_key(User(authority, target)), "matched")

    return tuple(match(key) for key in keys)


def plan_company_migration(
    accounts: Iterable[str],
    *,
    before: Iterable[Candidate],
    after: Iterable[Candidate],
    old_authority: str,
    new_authority: str,
) -> tuple[EmployeeMigration, ...]:
    """Read-only review. No email matching, implicit merges or grants after a departure."""
    scope = company_scope(old_authority)
    if old_authority == new_authority or not scope or company_scope(new_authority) != scope:
        raise ValueError("Expected distinct trusted sources in the same company")
    sources = tuple(before)
    previous = plan_employee_migration(accounts, authority=old_authority, directory=sources)
    original = {row.user.username: row.user for row in sources if row.user.username}
    rows = tuple(after)
    if any(row.user.authority != new_authority for row in rows):
        raise ValueError("Unexpected target authority")
    by_name = {row.user.username: row for row in rows}
    names = Counter(row.user.username.casefold() for row in rows if row.user.username)
    accounts_in_use = Counter(row.user.account.casefold() for row in rows)

    def match(row: EmployeeMigration) -> EmployeeMigration:
        if row.status != "matched" or row.replacement is None:
            return row
        name = row.replacement
        target = by_name.get(name)

        def unresolved(status: Literal["inactive", "ambiguous", "missing"]) -> EmployeeMigration:
            return EmployeeMigration(row.previous, row.previous_role_key, None, None, status)

        if names[name.casefold()] > 1:
            return unresolved("ambiguous")
        if not target:
            return unresolved("missing")
        if target.status != "active":
            return unresolved("inactive")
        if accounts_in_use[target.user.account.casefold()] != 1:
            return unresolved("ambiguous")
        try:
            old = company_account(original[name])
            new = company_account(target.user)
        except Forbidden:
            return unresolved("ambiguous")
        if old is None or old != new:
            return unresolved("ambiguous")
        if old.generation:
            return unresolved("inactive")
        return EmployeeMigration(
            row.previous, row.previous_role_key, old.username, company_role_key(old), "matched"
        )

    return tuple(match(row) for row in previous)


def _mailbox(row: Candidate) -> str | None:
    email = row.user.email
    if not isinstance(email, str) or not email.isprintable() or any(c.isspace() for c in email):
        return None
    local, _, domain = email.partition("@")
    if not local or not domain or "@" in domain:
        return None
    return email


def plan_accounts(
    accounts: Iterable[str],
    *,
    before: Iterable[Candidate],
    after: Iterable[Candidate],
    old_authority: str,
    new_authority: str,
) -> tuple[AccountMatch, ...]:
    """Review grants against complete, authoritative snapshots, never partial search pages.

    Match exact corporate mailboxes only. Even inactive rows and case variants
    participate in duplicate detection. Callers must review unresolved grants
    and move data within the appropriate old/new authority namespaces.
    """
    if isinstance(accounts, str):
        raise ValueError("Expected a collection of exact account keys")
    if validate_key(old_authority) == validate_key(new_authority):
        raise ValueError("Expected distinct directory authorities")
    old, new = tuple(before), tuple(after)
    for authority, rows in ((old_authority, old), (new_authority, new)):
        if any(row.user.authority != authority for row in rows):
            raise ValueError("Unexpected directory authority")
    old_keys = Counter(row.user.account for row in old)
    new_keys = Counter(row.user.account.casefold() for row in new)
    old_mail = Counter(email.casefold() for row in old if (email := _mailbox(row)))
    new_mail = Counter(email.casefold() for row in new if (email := _mailbox(row)))
    sources = {row.user.account: row for row in old}
    targets = {_mailbox(row): row for row in new}

    def match(key: str) -> AccountMatch:
        source = sources.get(key)
        if source is None:
            return AccountMatch(key, None, "missing")
        if old_keys[key] != 1:
            return AccountMatch(key, None, "ambiguous")
        if source.status != "active":
            return AccountMatch(key, None, "inactive")
        email = _mailbox(source)
        if not email:
            return AccountMatch(key, None, "unverified_email")
        if old_mail[email.casefold()] != 1 or new_mail[email.casefold()] > 1:
            return AccountMatch(key, None, "ambiguous")
        target = targets.get(email)
        if target is None:
            return AccountMatch(key, None, "missing")
        if new_keys[target.user.account.casefold()] != 1:
            return AccountMatch(key, None, "ambiguous")
        if target.status != "active":
            return AccountMatch(key, None, "inactive")
        return AccountMatch(key, target.user.account, "matched")

    return tuple(match(validate_key(key)) for key in dict.fromkeys(accounts))
