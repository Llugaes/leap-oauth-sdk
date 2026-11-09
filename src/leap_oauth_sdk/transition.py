"""恢复材料的纯数据对照；不验票、不挂请求入口。

仅供既有恢复工具使用，随恢复依赖复核退出，不作为新业务公开 API。
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from .errors import Forbidden
from .native import parse_person_key


def _exact_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and not any(unicodedata.category(char) == "Cc" for char in value)
    )


@dataclass(frozen=True, slots=True)
class MigrationIdentityMap:
    """A frozen, issuer/tenant-scoped bijection from verified migration material.

    The owner must bind ``revision`` to the same authoritative storage-format state
    used by the grant transaction. A caller-supplied HTTP value is never a valid map.
    """

    issuer: str
    feishu_tenant: str
    revision: str
    legacy_to_person: Mapping[str, str] = field(repr=False)
    _person_to_legacy: Mapping[str, str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        namespace = (self.issuer, self.feishu_tenant, self.revision)
        if not all(_exact_text(value) for value in namespace):
            raise ValueError("mapping namespace and revision must be exact nonempty strings")
        forward = dict(self.legacy_to_person)
        reverse: dict[str, str] = {}
        for legacy, person in forward.items():
            if not _exact_text(legacy) or not legacy.startswith("usr_") or len(legacy) <= 4:
                raise ValueError("mapping requires exact legacy human subjects")
            parse_person_key(person)
            if person in reverse:
                raise ValueError("mapping must be one-to-one; resolve duplicates before activation")
            reverse[person] = legacy
        object.__setattr__(self, "legacy_to_person", MappingProxyType(forward))
        object.__setattr__(self, "_person_to_legacy", MappingProxyType(reverse))

    def person_key(self, legacy_subject: str) -> str:
        person = self.legacy_to_person.get(legacy_subject)
        if person is None:
            raise Forbidden(
                "migration_identity_unmapped", "verified identity has no migration mapping"
            )
        return person

    def canonical_subject(self, subject: str) -> str:
        """Normalize an existing stored session subject, with no display-ID lookup."""
        if subject.startswith("feishu:user_id:"):
            parse_person_key(subject)
            return subject
        return self.person_key(subject)

    def storage_subject(self, person_key: str, identity_contract: str) -> str:
        """Select exactly one key format from the grant transaction's current state."""
        parse_person_key(person_key)
        if identity_contract == "feishu_native_v2":
            return person_key
        if identity_contract != "principal_v1":
            raise ValueError("storage identity contract must be principal_v1 or feishu_native_v2")
        legacy = self._person_to_legacy.get(person_key)
        if legacy is None:
            raise Forbidden("migration_identity_unmapped", "identity has no legacy storage key")
        return legacy
