import pytest

from leap_oauth_sdk import Forbidden

from .conftest import ISSUER

PERSON = "feishu:user_id:Exact-User"


def mapping(values=None, **kw):
    from leap_oauth_sdk.transition import MigrationIdentityMap

    return MigrationIdentityMap(
        issuer=ISSUER,
        feishu_tenant="tenant-1",
        revision="mapping-1",
        legacy_to_person={"usr_1": PERSON} if values is None else values,
        **kw,
    )


def test_single_storage_format_uses_exact_reverse_map_and_never_falls_back():
    ids = mapping()
    assert ids.storage_subject(PERSON, "principal_v1") == "usr_1"
    assert ids.storage_subject(PERSON, "feishu_native_v2") == PERSON
    with pytest.raises(Forbidden):
        ids.storage_subject("feishu:user_id:exact-user", "principal_v1")
    with pytest.raises(ValueError):
        ids.storage_subject(PERSON, "both")
    with pytest.raises(Forbidden):
        ids.person_key("usr_1 ")
    with pytest.raises(Forbidden):
        ids.person_key("USR_1")


@pytest.mark.parametrize(
    "values",
    [
        {"usr_1": PERSON, "usr_2": PERSON},
        {"usr_1 ": PERSON},
        {"machine_1": PERSON},
        {"usr_1": "same@example.com"},
        {"usr_1": "feishu:user_id: Exact-User"},
    ],
)
def test_mapping_rejects_ambiguous_or_noncanonical_input(values):
    with pytest.raises(ValueError):
        mapping(values)
