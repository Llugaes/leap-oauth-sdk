"""One-off account review from two trusted directory exports. No login-time lookup."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .directory import Candidate
from .employee import validate_key


@dataclass(frozen=True, slots=True)
class AccountMatch:
    previous: str
    replacement: str | None
    status: Literal["matched", "missing", "ambiguous", "inactive", "unverified_email"]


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
