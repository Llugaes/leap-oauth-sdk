"""Display-only employee data, scoped to the caller's current directory and request."""

import asyncio
from collections.abc import Sequence
from dataclasses import replace
from itertools import batched
from typing import Protocol

import httpx

from .directory import Candidate, LookupResult, validate_lookup_rows
from .employee import User
from .errors import OAuthSDKError


class ProfileLookup(Protocol):
    async def __call__(self, *, accounts: tuple[str, ...]) -> Sequence[LookupResult]: ...


def _text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip() or None


def user_profile(value: User | Candidate) -> User:
    """Normalize a login or directory result, preserving the exact identity."""
    user = value.user if isinstance(value, Candidate) else value
    path = user.department_path
    if isinstance(value, Candidate):
        path = value.department_path or tuple(d.name for d in value.departments if d.name) or path
    return replace(
        user,
        display_name=_text(user.display_name),
        email=_text(user.email),
        avatar=_text(user.avatar),
        department_path=tuple(name for part in path or () if (name := _text(part))),
    )


def _fill(user: User, candidate: Candidate | None) -> User:
    if candidate is None or candidate.user.authority != user.authority:
        return user
    details = user_profile(candidate)
    return replace(
        user,
        display_name=user.display_name or details.display_name,
        email=user.email or details.email,
        avatar=user.avatar or details.avatar,
        department_path=user.department_path or details.department_path,
    )


async def complete_profiles(
    users: Sequence[User | Candidate], *, lookup: ProfileLookup | None = None
) -> tuple[User, ...]:
    """Fill missing names and email addresses. Never infer an account or an entitlement.

    Provide a lookup bound to one directory and the viewer of this response. No results are
    retained between calls. A failed batch leaves the original employees in the same order.
    """
    profiles = tuple(user_profile(user) for user in users)
    if lookup is None or len({user.authority for user in profiles}) != 1:
        return profiles

    needed = dict.fromkeys(
        user.account for user in profiles if not user.display_name or not user.email
    )
    found: dict[str, Candidate] = {}
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 2.0
    for accounts in batched(needed, 100):
        if loop.time() >= deadline:
            break
        try:
            async with asyncio.timeout_at(deadline):
                rows = await lookup(accounts=accounts)
                validate_lookup_rows(rows)
        except (OAuthSDKError, ValueError, httpx.HTTPError, OSError):
            break
        # Ignore ambiguous results, including a mix of found and not_found for one key.
        seen: set[str] = set()
        for row in rows:
            if row.account not in accounts:
                continue
            if row.account in seen:
                found.pop(row.account, None)
                continue
            seen.add(row.account)
            if row.state == "found" and row.candidate is not None:
                if row.candidate.user.account == row.account:
                    found[row.account] = row.candidate
    return tuple(_fill(user, found.get(user.account)) for user in profiles)


async def complete_profile(user: User | Candidate, *, lookup: ProfileLookup | None = None) -> User:
    """Return one display profile. Directory failure never replaces a valid login."""
    (result,) = await complete_profiles((user,), lookup=lookup)
    return result
