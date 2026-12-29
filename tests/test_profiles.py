import asyncio
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from leap_oauth_sdk import (
    AppAccess,
    Auth,
    Candidate,
    DirectoryDepartment,
    Forbidden,
    GrantTarget,
    InvalidResponse,
    KeystoneProvider,
    LookupResult,
    ReauthRequired,
    Retryable,
    SearchPage,
    User,
    complete_profile,
    complete_profiles,
    for_app,
    role_key,
    user_profile,
)
from leap_oauth_sdk.client_compat import directory_user, exact_directory_rows
from leap_oauth_sdk.principals import PrincipalCandidate

from .test_employee import call
from .test_keystone import headers
from .test_native_directory import client, profile

STAFF = User("office", "Case.Name2")


def found(person):
    return LookupResult(person.account, "found", Candidate(person, "active"))


def test_unbound_legacy_candidate_displays_but_is_not_a_validated_principal():
    pick = PrincipalCandidate(
        "directory", "pending.key", None, display_name="Lee", directory_user_id="original"
    )
    row = pick.to_dict()
    assert row["subject_id"] is None
    assert directory_user("office", pick.key, row).label == "Lee"
    with pytest.raises(ValueError):
        exact_directory_rows([pick.key], [row])


def test_legacy_principal_and_directory_rows_preserve_identity_and_ignore_wrong_bindings():
    row = {
        "subject_id": STAFF.account,
        "principal": {"display_name": " Lee "},
        "directory_user": {"email": " member@example.org ", "department": None},
    }
    rows = exact_directory_rows(["missing", STAFF.account], [row])
    assert rows == {STAFF.account: row}
    person = directory_user("office", STAFF.account, rows[STAFF.account])
    assert person.display_name == "Lee" and person.email == "member@example.org"
    assert not person.department_path
    row["department_path"] = ["Team", None, " "]
    assert directory_user("office", STAFF.account, row).department_path == ("Team",)
    assert directory_user("office", STAFF.account.lower(), row).email is None
    row["principal"]["authority"] = "unrelated"
    assert directory_user("office", STAFF.account, row) == STAFF


@pytest.mark.parametrize(
    "rows",
    [None, [None], [{}], [{"subject_id": "case.name2"}], [{"subject_id": STAFF.account}] * 2],
)
def test_legacy_batch_rejects_an_ambiguous_or_unrequested_row(rows):
    with pytest.raises(ValueError):
        exact_directory_rows([STAFF.account], rows)


async def test_other_authority_is_rejected_before_presenting_directory_choices():
    other = replace(STAFF, authority="unrelated", display_name="Wrong")

    async def search(**kwargs):
        return SearchPage((Candidate(other, "active"),), False)

    async def lookup(**kwargs):
        return (found(other),)

    directory = SimpleNamespace(authority="office", search=search, lookup_many=lookup)
    auth = Auth(KeystoneProvider(authority="office", app_id="reports", directory=directory))

    async def route(req, send):
        assert await auth.current_user(req) == STAFF
        with pytest.raises(InvalidResponse):
            await auth.directory.lookup_many(req, accounts=[STAFF.account])
        with pytest.raises(InvalidResponse):
            await auth.directory.search(req, query="Lee")

    await call(auth, headers(STAFF.account), route)


@pytest.mark.parametrize("rows", [None, [{}], "not a list"])
async def test_broken_display_response_keeps_verified_employee(rows):
    async def lookup(**kwargs):
        return rows

    assert await complete_profile(STAFF, lookup=lookup) == STAFF


def test_label_does_not_rewrite_account_and_directory_names_are_optional():
    assert user_profile(STAFF).label == "Case.Name2"
    user = replace(STAFF, display_name="  ", email=" mail@example.org ", avatar=" ")
    assert user_profile(user) == User("office", "Case.Name2", email="mail@example.org")
    assert user_profile(user).label == "mail@example.org"
    row = Candidate(
        replace(user, display_name=" Lee "),
        "active",
        departments=(DirectoryDepartment("2", None), DirectoryDepartment("1", " Team ")),
    )
    person = user_profile(row)
    assert person.label == "Lee" and person.department_path == ("Team",)
    assert user_profile(Candidate(STAFF, "active", None, departments=None)).department_path == ()
    assert role_key(person) == role_key(STAFF)


@pytest.mark.parametrize("path", [None, [], "omitted"])
def test_native_search_resolve_and_grant_when_organization_is_absent(path):
    row = profile(department_path=path, status="active")
    if path == "omitted":
        del row["department_path"]

    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json={"items": [row], "has_more": False})
        return httpx.Response(200, json={"person": row})

    reader = client(handler)
    assert reader.search("Example").items[0].department_path == ()
    assert reader.resolve(user_id="u1").department_path == ()
    assert reader.resolve_for_grant(user_id="u1").union_id == "on_1"


async def test_exact_batch_handles_order_gaps_duplicates_and_case_without_aliasing():
    users = [replace(STAFF, account=f"person{i}") for i in range(102)]
    users += [STAFF, STAFF, replace(STAFF, account="case.name2")]
    calls = []

    async def lookup(*, accounts):
        calls.append(accounts)
        rows = [found(User("office", key, "Lee", key + "@example.org")) for key in accounts]
        if STAFF.account in accounts:
            rows += [
                LookupResult("person100", "conflict"),
                found(User("office", "person101", "Other")),
            ]
        return rows[::-1]

    result = await complete_profiles(users, lookup=lookup)
    assert [len(batch) for batch in calls] == [100, 4]
    assert [item.account for item in result] == [item.account for item in users]
    assert result[0].email == "person0@example.org"
    assert result[100:102] == tuple(users[100:102])
    assert result[102] == result[103] and result[103].email == "Case.Name2@example.org"
    assert result[104].email == "case.name2@example.org"


async def test_incomplete_response_retains_only_exact_matches_and_existing_display_fields():
    users = [STAFF, replace(STAFF, account="Missing"), User("office", "Third", "Known")]

    async def lookup(*, accounts):
        return [
            found(User("another", STAFF.account, "Wrong")),
            found(User("office", "missing", "Wrong")),
            found(User("office", "Third", "New", "t@example.org")),
        ]

    results = await complete_profiles(users, lookup=lookup)
    assert results[:2] == tuple(users[:2])
    assert results[2] == replace(users[2], email="t@example.org")
    assert await complete_profile(STAFF) == STAFF
    assert await complete_profiles([], lookup=lookup) == ()


async def test_complete_or_mixed_authority_profiles_do_not_query_an_unrelated_directory():
    async def lookup(*, accounts):
        pytest.fail("unexpected directory request")

    complete = replace(STAFF, display_name="Lee", email="lee@example.org")
    assert await complete_profile(complete, lookup=lookup) == complete
    mixed = (STAFF, replace(STAFF, authority="another"))
    assert await complete_profiles(mixed, lookup=lookup) == mixed


@pytest.mark.parametrize(
    "error", [Retryable("busy", "Busy"), TimeoutError(), httpx.ReadTimeout("x")]
)
async def test_lookup_failure_keeps_login_and_does_not_invent_email_or_department(error):
    async def lookup(*, accounts):
        raise error

    person = await complete_profile(STAFF, lookup=lookup)
    assert person.label == STAFF.account
    assert person.email is None and not person.department_path


async def test_stored_or_bearer_site_enriches_only_eligible_directory_rows():
    access = AppAccess.existing("site-profile", features=("stored",))
    state = "inactive"

    async def lookup(*, accounts):
        assert accounts == (STAFF.account,)
        user = replace(STAFF, email="employee@example.org")
        return (LookupResult(STAFF.account, "found", Candidate(user, state)),)

    reader = SimpleNamespace(authority=STAFF.authority, lookup_many=lookup)
    site = SimpleNamespace(authority=STAFF.authority, directory=reader)
    assert await access.site_profile(site, STAFF, require_active=True) == STAFF
    assert (await access.site_profile(site, STAFF)).email == "employee@example.org"
    state = "active"
    assert (
        await access.site_profile(site, STAFF, require_active=True)
    ).email == "employee@example.org"
    reader.authority = "other"
    assert await access.site_profile(site, STAFF) == STAFF
    assert await access.site_profile(SimpleNamespace(), STAFF) == STAFF
    assert await access.site_profile(SimpleNamespace(authority=STAFF.authority), STAFF) == STAFF


async def test_web_profile_extension_and_original_login_only_entry():
    async def login(req):
        return STAFF

    async def current(req):
        return replace(STAFF, email="member@example.org")

    entry = SimpleNamespace(require_user=login)
    access = AppAccess(for_app("portal"), lambda: entry, kind="web", target="https://site.test")
    assert await access.current_user(None) == STAFF
    entry.current_user = current
    assert (await access.current_user(None)).email == "member@example.org"
    assert await access.require_user(None) == STAFF


async def test_username_only_gateway_profile_is_request_scoped_and_never_proof_of_grant():
    seen = []

    async def lookup(*, accounts):
        assert accounts == (STAFF.account,)
        seen.append(accounts)
        await asyncio.sleep(0)
        if len(seen) == 2:
            return (LookupResult(STAFF.account, "not_found"),)
        return (found(replace(STAFF, display_name="Lee", email="other@example.org")),)

    async def resolve(*, account):
        return GrantTarget("office", account, status="inactive")

    directory = SimpleNamespace(authority="office", lookup_many=lookup, resolve_for_grant=resolve)
    auth = Auth(KeystoneProvider(authority="office", app_id="reports", directory=directory))
    access = AppAccess(for_app("profiles"), lambda: auth, kind="web", target="https://site.test")

    async def route(req, send):
        assert await access.require_user(req) == STAFF
        assert not seen
        first, second = await asyncio.gather(access.current_user(req), access.current_user(req))
        assert first is second and len(seen) == 1
        assert first.account == STAFF.account and first.label == "Lee"
        assert first.email == "other@example.org" and first.department_path == ()
        assert auth.current_actor(req).user.email is None
        with pytest.raises(Forbidden):
            await auth.directory.resolve_for_grant(req, account=STAFF.account, require_active=True)

    async def another(req, send):
        assert await access.current_user(req) == STAFF and len(seen) == 2

    await call(auth, headers(STAFF.account), route)
    await call(auth, headers(STAFF.account), another)


async def test_profile_lookup_cannot_block_proof_or_cross_request_visibility():
    started = asyncio.Event()
    release = asyncio.Event()

    async def lookup(*, accounts):
        started.set()
        await release.wait()
        return (found(replace(STAFF, display_name="Lee")),)

    directory = SimpleNamespace(authority="office", lookup_many=lookup)
    auth = Auth(KeystoneProvider(authority="office", app_id="reports", directory=directory))

    async def route(req, send):
        pending = asyncio.create_task(auth.current_user(req))
        await asyncio.wait_for(started.wait(), 1)
        try:
            assert await asyncio.wait_for(auth.require_user(req), 1) == STAFF
            assert not pending.done()
        finally:
            release.set()
        assert (await pending).display_name == "Lee"

    await call(auth, headers(STAFF.account), route)
    partial = User("office", "Another.User", email="member@example.org")
    people = await complete_profiles((STAFF, Candidate(partial, "active")), lookup=lookup)
    assert people[0].display_name == "Lee"
    assert people[1].email == "member@example.org" and people[1].display_name is None


async def test_profile_lookup_never_revives_a_request_whose_credential_changed():
    pairs = headers(STAFF.account)

    async def lookup(*, accounts):
        pairs[:] = headers("Different")
        return (found(replace(STAFF, display_name="Lee")),)

    directory = SimpleNamespace(authority="office", lookup_many=lookup)
    auth = Auth(KeystoneProvider(authority="office", app_id="reports", directory=directory))

    async def route(req, send):
        with pytest.raises(ReauthRequired):
            await auth.current_user(req)

    await call(auth, pairs, route)
