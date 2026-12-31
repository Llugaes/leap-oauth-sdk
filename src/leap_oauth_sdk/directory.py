"""Provider-neutral employee directory types and Sakamoto async directory adapter."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import cast

from .employee import User, validate_key, validate_setting
from .errors import Forbidden, InvalidResponse
from .native import DirectoryBatchResult, DirectoryClient, DirectoryDepartment, DirectoryPerson


def _nonempty_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_str(value: object) -> bool:
    return isinstance(value, str)


def _validate_departments(departments: object) -> None:
    if not isinstance(departments, tuple):
        raise ValueError("departments must be a tuple of DirectoryDepartment")
    for part in cast(tuple[object, ...], departments):
        if not isinstance(part, DirectoryDepartment):
            raise ValueError("Expected a DirectoryDepartment")
        if not _nonempty_text(part.id) or part.id != part.id.strip():
            raise ValueError("Invalid department id")
        if part.name is not None and not _is_str(part.name):
            raise ValueError("Invalid department name")


def _validate_search(query: object, limit: object) -> tuple[str, int]:
    if (
        not isinstance(query, str)
        or not query.strip()
        or not query.isprintable()
        or isinstance(limit, bool)
        or not isinstance(limit, int)
    ):
        raise ValueError("search requires a printable query and integer limit")
    return query, limit


def _validate_accounts(accounts: object) -> tuple[str, ...]:
    if isinstance(accounts, (str, bytes, bytearray)) or not isinstance(accounts, Sequence):
        raise ValueError("accounts must be a sequence of account strings")
    values = cast(Sequence[object], accounts)
    if len(values) > 100:
        raise ValueError("Expected at most 100 accounts")
    items: list[str] = []
    for item in values:
        if not isinstance(item, str):
            raise ValueError("each account must be a string")
        items.append(item)
    return tuple(items)


@dataclass(frozen=True, slots=True)
class Candidate:
    """One directory employee profile for display or selection, never a grant by itself."""

    user: User
    status: str
    department_path: tuple[str, ...] = ()
    departments: tuple[DirectoryDepartment, ...] = field(default=(), kw_only=True, compare=False)

    def __post_init__(self) -> None:
        validate_key(self.status, "status")
        if cast(object, self.department_path) is None:
            object.__setattr__(self, "department_path", ())
        if cast(object, self.departments) is None:
            object.__setattr__(self, "departments", ())
        if any(not _nonempty_text(part) for part in self.department_path):
            raise ValueError("department_path entries must be nonempty strings")
        _validate_departments(self.departments)


@dataclass(frozen=True, slots=True)
class SearchPage:
    """One page of directory search candidates."""

    items: tuple[Candidate, ...]
    has_more: bool


@dataclass(frozen=True, slots=True)
class LookupResult:
    """One row from a batch account lookup."""

    account: str
    state: str
    candidate: Candidate | None = None

    def __post_init__(self) -> None:
        if not _is_str(self.account):
            raise ValueError("Expected account to be a string")
        validate_key(self.state, "state")
        if self.state == "found":
            if self.candidate is None:
                raise ValueError("found lookup result requires a candidate")
            if self.candidate.user.account != self.account:
                raise ValueError("lookup result account must match candidate account")
        elif self.candidate is not None:
            raise ValueError("non-found lookup result must not include a candidate")


def validate_lookup_rows(rows: object) -> None:
    if not isinstance(rows, Sequence) or not all(
        isinstance(row, LookupResult) for row in cast(Sequence[object], rows)
    ):
        raise InvalidResponse("directory_rows_invalid", "Expected directory lookup results")


@dataclass(frozen=True, slots=True)
class GrantTarget:
    """Freshly resolved grant target bound to one provider authority and account."""

    authority: str
    account: str
    binding: str | None = field(default=None, repr=False)
    status: str = field(default="unknown", kw_only=True, compare=False, repr=False)
    username: str | None = field(default=None, kw_only=True, compare=False)

    def __post_init__(self) -> None:
        validate_key(self.authority, "authority")
        validate_key(self.account, "account")
        if self.binding is not None:
            validate_key(self.binding, "binding")
        validate_key(self.status, "status")
        if self.username is not None:
            validate_key(self.username, "username")

    def require_match(
        self,
        *,
        authority: str,
        account: str,
        expected_binding: str | None = None,
        require_active: bool = False,
    ) -> None:
        validate_key(authority, "authority")
        validate_key(account, "account")
        if expected_binding is not None:
            validate_key(expected_binding, "expected_binding")
        if not isinstance(cast(object, require_active), bool):
            raise ValueError("require_active must be a bool")
        if self.authority != authority or self.account != account:
            raise InvalidResponse("grant_target_mismatch", "Unexpected grant target")
        status: object = getattr(self, "status", "unknown")
        if not isinstance(status, str) or status not in ("active", "inactive", "unknown"):
            raise InvalidResponse("grant_target_status_invalid", "Unexpected grant target status")
        if status == "inactive":
            raise Forbidden("grant_target_inactive", "Grant target is inactive")
        if require_active and status != "active":
            raise Forbidden("grant_target_active_required", "Active grant target is required")
        if expected_binding is not None and getattr(self, "binding", None) != expected_binding:
            raise Forbidden("grant_target_binding_mismatch", "Grant target binding does not match")


class SakamotoDirectory:
    """Async Sakamoto employee directory adapter over :class:`DirectoryClient`."""

    def __init__(self, client: DirectoryClient, *, authority: str) -> None:
        self._client = client
        self._authority = validate_setting(authority, "authority")

    @property
    def authority(self) -> str:
        return self._authority

    async def search(self, *, query: str, limit: int = 20) -> SearchPage:
        validated_query, validated_limit = _validate_search(query, limit)
        result = await self._client.search_async(validated_query, limit=validated_limit)
        return SearchPage(
            items=tuple(_candidate(self._authority, person) for person in result.items),
            has_more=result.has_more,
        )

    async def lookup_many(self, *, accounts: Sequence[str]) -> tuple[LookupResult, ...]:
        keys = _validate_accounts(accounts)
        rows = await self._client.batch_async(keys)
        return tuple(self._lookup_result(row) for row in rows)

    async def resolve_for_grant(self, *, account: str) -> GrantTarget:
        exact_account = validate_key(account, "account")
        grant = await self._client.resolve_for_grant_async(person_key=exact_account)
        if grant.person_key != exact_account:
            raise InvalidResponse(
                "native_directory_response_invalid",
                "resolved grant account does not match requested account",
            )
        raw_status: object = getattr(grant, "status", "unknown")
        if raw_status == "inactive":
            raise Forbidden("native_person_inactive", "inactive person cannot receive a grant")
        if not isinstance(raw_status, str) or raw_status not in ("active", "unknown"):
            raise InvalidResponse(
                "native_directory_response_invalid",
                "native directory returned an invalid grant status",
            )
        try:
            return GrantTarget(
                authority=self._authority,
                account=grant.person_key,
                binding=grant.union_id,
                username=getattr(grant, "username", None),
                status=raw_status,
            )
        except ValueError as exc:
            raise InvalidResponse(
                "native_directory_response_invalid",
                "native directory returned an invalid grant target",
            ) from exc

    def _lookup_result(self, row: DirectoryBatchResult) -> LookupResult:
        # The native client already verifies the key, batch completeness and state.
        if row.state != "found" and row.person is not None:
            raise InvalidResponse(
                "native_directory_response_invalid",
                "non-found batch result must not include a person",
            )
        candidate = _candidate(self.authority, row.person) if row.person is not None else None
        return LookupResult(row.person_key, row.state, candidate)


def _candidate(authority: str, person: DirectoryPerson) -> Candidate:
    try:
        user = User(
            authority=authority,
            account=person.person_key,
            username=person.username,
            display_name=person.name,
            email=person.email,
            avatar=person.avatar_url,
        )
        department_names = tuple(
            name
            for part in person.department_path
            if part.name is not None and (name := part.name.strip())
        )
        return Candidate(
            user=user,
            status=person.status,
            department_path=department_names,
            departments=person.department_path,
        )
    except ValueError as exc:
        raise InvalidResponse(
            "native_directory_response_invalid",
            "native directory returned an invalid candidate",
        ) from exc


__all__ = [
    "Candidate",
    "DirectoryDepartment",
    "GrantTarget",
    "LookupResult",
    "SakamotoDirectory",
    "SearchPage",
]
