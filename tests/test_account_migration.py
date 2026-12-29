import pytest

from leap_oauth_sdk import User, role_key
from leap_oauth_sdk.account_migration import plan_accounts
from leap_oauth_sdk.directory import Candidate


def person(authority, account, email="person@example.test", status="active"):
    return Candidate(User(authority, account, display_name="Same Name", email=email), status)


old = person("old", "feishu:user_id:42")
new = person("new", "Exact.Name2")


def plan(before, after):
    return plan_accounts(
        [old.user.account, old.user.account, "former"],
        before=before,
        after=after,
        old_authority="old",
        new_authority="new",
    )


def test_exact_trusted_username_replaces_existing_role_and_signed_roster_keys():
    match, former = plan([old], [person("new", "person", "other@example.test"), new])
    assert former.replacement is None
    assert match.status == "matched"
    assert match.replacement == "Exact.Name2"
    grants = {old.user.account: {"read", "publish"}}
    grants[match.replacement] = grants.pop(match.previous)
    assert grants == {"Exact.Name2": {"read", "publish"}}
    assert role_key(User("new", match.replacement)) == role_key(new.user)
    assert role_key(old.user) != role_key(new.user)
    assert role_key(User("old", match.replacement)) != role_key(new.user)


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        ([], [new], "missing"),
        ([old], [], "missing"),
        ([old, old], [new], "ambiguous"),
        ([old, person("old", "collision")], [new], "ambiguous"),
        ([old], [new, person("new", "collision", "PERSON@example.test")], "ambiguous"),
        ([old], [new, person("new", new.user.account, "second@example.test")], "ambiguous"),
        ([old], [new, person("new", "exact.name2", "other@example.test")], "ambiguous"),
        ([old], [person("new", old.user.account, "somebody@example.test")], "missing"),
        ([old], [person("new", new.user.account, status="unknown")], "inactive"),
        ([person("old", old.user.account, status="inactive")], [new], "inactive"),
        ([person("old", old.user.account, None)], [new], "unverified_email"),
        ([person("old", old.user.account, " person@example.test")], [new], "unverified_email"),
    ],
)
def test_never_guess_a_grant(before, after, reason):
    row = plan(before, after)[0]
    assert row.status == reason
    assert row.replacement is None


def test_mixed_authorities_rejected():
    with pytest.raises(ValueError):
        plan_accounts("one", before=[old], after=[new], old_authority="old", new_authority="new")
    with pytest.raises(ValueError):
        plan([old], [new, old])
    with pytest.raises(ValueError):
        plan_accounts([], before=[], after=[], old_authority="issuer", new_authority="issuer")
