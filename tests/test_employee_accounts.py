from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import pytest

from leap_oauth_sdk import Candidate, OAuthSDKError, User, employee_subject, role_key
from leap_oauth_sdk.account_migration import plan_employee_migration
from leap_oauth_sdk.accounts import employee_account, employee_aliases
from leap_oauth_sdk.keystone import KeystoneUser
from leap_oauth_sdk.native import grant_matches
from leap_oauth_sdk.providers import native_user
from leap_oauth_sdk.web_entry import directory_candidate

from .test_native_directory import client, profile
from .test_platform_owner import native
from .test_roles_v2 import runtime

pytest_plugins = ("tests.test_roles_v2",)


def test_old_and_signed_native_accounts_keep_their_protocol_keys(key):
    _, old = native(key)
    assert employee_aliases(old) == (old.person_key,)
    _, identity = native(key, username="employee.one")
    user = native_user("issuer/feishu/tenant", identity)
    assert user.account == old.person_key == identity.person_key
    assert employee_account(identity) == employee_account(user) == "employee.one"
    assert employee_aliases(user) == ("employee.one", old.person_key)
    assert grant_matches("employee.one", None, identity)
    assert grant_matches(old.person_key, None, identity)
    assert not grant_matches("employee.one", "wrong-union", identity)
    assert not grant_matches("employee.one", None, old)
    assert employee_aliases(KeystoneUser("app", "Exact.Name")) == ("Exact.Name",)
    assert employee_aliases(User("authority", "uid", email="guess@example.com")) == ("uid",)
    with pytest.raises(TypeError):
        employee_aliases(identity.raw_claims)
    with pytest.raises(TypeError):
        employee_aliases(SimpleNamespace(username="untrusted", account="old"))


def test_verified_original_grant_cannot_survive_a_rehire(key):
    from leap_oauth_sdk.testing import employee_trust

    verifier, old = native(key, username="employee.one")
    authority = f"{old.issuer}/feishu/{old.feishu_tenant}"
    with employee_trust("spec", (authority,), generations={"employee.one": 1}):
        assert not verifier.is_platform_owner(old)
        assert not grant_matches(old.person_key, None, old)
        assert not grant_matches("employee.one", None, old)
        assert not grant_matches("employment:1:employee.one", None, old)
        _, current = native(
            key,
            username="employee.one",
            employment={"scope": "spec", "generation": 1, "revision": 1},
        )
        assert grant_matches("employment:1:employee.one", None, current)
        assert not grant_matches(old.person_key, None, current)
        assert not grant_matches("employee.one", None, current)


def test_employee_subject_survives_renewal_without_username(key):
    _, named = native(key, username="employee.one")
    _, original = native(key)
    users = [native_user("issuer/tenant", item) for item in (named, original, named)]
    assert [employee_account(user) for user in users] == [
        "employee.one",
        original.person_key,
        "employee.one",
    ]
    assert {employee_subject(item) for item in (original, named, *users)} == {original.person_key}
    assert employee_subject(KeystoneUser("app", "Exact.Name")) == "Exact.Name"
    assert employee_subject(replace(users[0], account="other")) != original.person_key
    with pytest.raises(TypeError):
        employee_subject(named.raw_claims)


@pytest.mark.parametrize("value", [None, [], "Case", " user", "x@example.com", "feishu:user_id:o"])
def test_invalid_native_username_cannot_become_an_account(key, value):
    with pytest.raises(OAuthSDKError):
        native(key, username=value)


def test_directory_account_binding_is_explicit_and_exact():
    def handler(request):
        assert request.headers["X-Leap-Directory-Fields"] == "username"
        return httpx.Response(200, json={"person": profile(username="employee.one")})

    reader = client(handler)
    person = reader.resolve(user_id="u1")
    grant = reader.resolve_for_grant(user_id="u1")
    expected = ("employee.one", person.person_key)
    assert employee_aliases(person) == employee_aliases(grant) == expected
    candidate = directory_candidate("authority", person)
    assert employee_aliases(candidate) == expected
    assert employee_subject(candidate) == employee_subject(grant) == person.person_key
    assert person.to_dict()["username"] == "employee.one"


def test_both_role_fingerprints_are_scoped_and_revocable(setup, key):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    _, identity = native(key, username="employee.one")
    authority = f"{identity.issuer.rstrip('/')}/feishu/{identity.feishu_tenant}"
    user = native_user(authority, identity)
    central = replace(trust, central_owners=True)
    for revision, account in enumerate(employee_aliases(user), start=2):
        write(revision, owners=[role_key(User(authority, account))])
        rt = runtime(central)
        assert rt.is_native_owner(identity)
        assert rt.is_central_owner(user)
        assert rt.roles(user).central_owner
        assert not rt.is_central_owner(replace(user, authority=authority + "-other"))
        assert not rt.is_native_owner(replace(identity, username="other"))
    write(4, owners=[])
    rt.refresh()
    assert not rt.is_native_owner(identity)


def test_migration_scopes_fingerprints_and_reports_unresolved_rows():
    old = User("tenant", "feishu:user_id:old", username="employee.one")
    row = Candidate(old, "active")
    missing = replace(
        old, account="feishu:user_id:missing", username=None, email="other@example.com"
    )
    matched, pending = plan_employee_migration(
        [old.account, missing.account],
        authority="tenant",
        directory=[row, Candidate(missing, "active")],
    )
    assert matched.replacement == "employee.one"
    assert matched.previous_role_key == role_key(old)
    assert matched.replacement_role_key == role_key(User("tenant", "employee.one"))
    (rerun,) = plan_employee_migration([matched.replacement], authority="tenant", directory=[row])
    assert rerun.previous == rerun.replacement == matched.replacement
    assert rerun.previous_role_key == rerun.replacement_role_key == matched.replacement_role_key
    assert pending.status == "unverified_username" and pending.replacement_role_key is None
    duplicate = Candidate(replace(old, account="feishu:user_id:other"), "inactive")
    for accounts, directory in (
        ([old.account], [row, duplicate]),
        ([old.account, old.username], [row]),
    ):
        result = plan_employee_migration(accounts, authority="tenant", directory=directory)
        assert all(item.status == "ambiguous" and item.replacement is None for item in result)
    with pytest.raises(ValueError):
        plan_employee_migration([old.account], authority="other", directory=[row])
