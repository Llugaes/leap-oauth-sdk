"""Result models shared by directory and member adapters."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, cast


@dataclass(frozen=True, slots=True)
class PrincipalCandidate:
    """One picker row. ``subject_id`` is ``None`` for a directory user not yet bound to a
    verified account. The configured directory adapter validates the selection."""

    source: Literal["principal", "directory"]
    key: str
    subject_id: str | None
    display_name: str | None = None
    email: str | None = None
    department: str | None = None
    status: str | None = None
    directory_user_id: str | None = None
    directory_user: Mapping[str, Any] | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Safe shape for the admin page; send it back unchanged when the admin picks it."""
        data: dict[str, Any] = {
            "source": self.source,
            "key": self.key,
            "subject_id": self.subject_id,
            "display_name": self.display_name,
            "email": self.email,
            "department": self.department,
            "status": self.status,
            "directory_user_id": self.directory_user_id,
        }
        if self.directory_user is not None:
            data["directory_user"] = dict(self.directory_user)
        return data

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PrincipalCandidate:
        """Rebuild a pick posted back by the page. Nothing in it is trusted: subjects are
        validated and directory users are resolved by the authorization server."""
        source = value.get("source")
        if source not in ("principal", "directory"):
            raise PrincipalSelectionError({"?": "candidate_source_invalid"})
        directory_user = value.get("directory_user")
        return cls(
            source=source,
            key=_text(value.get("key")) or "",
            subject_id=_text(value.get("subject_id")),
            directory_user_id=_text(value.get("directory_user_id")),
            directory_user=(
                cast(Mapping[str, Any], directory_user)
                if isinstance(directory_user, Mapping)
                else None
            ),
        )


@dataclass(frozen=True, slots=True)
class PickerResult:
    query: str
    candidates: tuple[PrincipalCandidate, ...]
    directory_has_more: bool = False
    #: ``False`` when the directory search failed; Principal matches are still returned.
    directory_available: bool = True


@dataclass(frozen=True, slots=True)
class PrincipalStatus:
    """Validation result for one submitted subject."""

    subject_id: str
    canonical_subject_id: str | None
    state: str
    active: bool
    principal_type: str | None = None
    status: str | None = None
    display_name: str | None = None
    email: str | None = None
    department: str | None = None

    @property
    def effective_subject_id(self) -> str:
        return self.canonical_subject_id or self.subject_id


class PrincipalSelectionError(Exception):
    """The admin picked someone who cannot be stored (inactive, not human, unknown).

    ``rejected`` maps each refused subject or directory user id to a reason code.
    """

    code = "principal_selection_invalid"
    status = 422
    retryable = False

    def __init__(self, rejected: Mapping[str, str]) -> None:
        super().__init__("selection contains principals that cannot be stored")
        self.rejected = dict(rejected)
        self.message = "selection contains principals that cannot be stored"

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": self.message,
            "retryable": False,
            "rejected": self.rejected,
        }


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
