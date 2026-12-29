from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from leap_oauth_sdk import AppAccess, LeapAuthConfig, OAuthSDKError, User, role_key
from leap_oauth_sdk.native import DirectoryClient

from .test_roles_v2 import runtime

pytest_plugins = ("tests.test_roles_v2",)

ISSUER = "https://identity.example.test"
AUTHORITY = ISSUER + "/feishu/tenant"
ACCOUNT = "feishu:user_id:person:1"


def make_case(setup, handler):
    trust, _, _, write, _, _ = setup
    tenant_key = role_key(User(AUTHORITY, ACCOUNT))
    alias_key = role_key(User(ISSUER, ACCOUNT))
    write(2, owners=[tenant_key, alias_key])
    rt = runtime(replace(trust, central_owners=True))
    transport = httpx.MockTransport(handler)
    reader = DirectoryClient(
        LeapAuthConfig(issuer=ISSUER, audience="alpha"),
        lookup_token="synthetic",
        http_client=httpx.Client(transport=transport),
        async_http_client=httpx.AsyncClient(transport=transport),
    )
    return rt, reader, write


async def test_owner_accounts_verify_the_signed_alias_of_an_existing_site(setup):
    rt, reader, write = make_case(
        setup,
        lambda _: httpx.Response(
            200,
            json={
                "revision": rt.configuration_status()["roles_revision"],
                "authority": AUTHORITY,
                "accounts": [ACCOUNT],
            },
        ),
    )
    access = AppAccess.existing("existing-site", features=("stored",))
    access.runtime = rt
    site = SimpleNamespace(authority=ISSUER, directory_authority=AUTHORITY, directory_client=reader)
    assert await access.site_owner_accounts(site) == ({ACCOUNT}, True)
    write(3, owners=[role_key(User(AUTHORITY, ACCOUNT))])
    rt.refresh()
    assert await access.site_owner_accounts(site) == (set(), False)


def test_signed_tenant_and_legacy_alias_sync_and_async(setup):
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/feishu/users/central-owners"
        assert not request.url.query
        assert request.headers["authorization"] == "Bearer synthetic"
        return httpx.Response(
            200, json={"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT]}
        )

    rt, reader, _ = make_case(setup, handler)
    assert rt.central_owner_accounts(reader, authority=AUTHORITY) == frozenset({ACCOUNT})


@pytest.mark.asyncio
async def test_async_same_contract(setup):
    rt, reader, _ = make_case(
        setup,
        lambda _: httpx.Response(
            200, json={"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT]}
        ),
    )
    assert await rt.central_owner_accounts_async(reader, authority=AUTHORITY) == frozenset(
        {ACCOUNT}
    )


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"revision": True, "authority": AUTHORITY, "accounts": [ACCOUNT]},
        {"revision": 0, "authority": AUTHORITY, "accounts": [ACCOUNT]},
        {"revision": 2, "authority": AUTHORITY + "x", "accounts": [ACCOUNT]},
        {"revision": 2, "authority": AUTHORITY, "accounts": []},
        {"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT, ACCOUNT]},
        {"revision": 2, "authority": AUTHORITY, "accounts": [""]},
        {"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT], "other": 1},
        {"revision": 3, "authority": AUTHORITY, "accounts": [ACCOUNT]},
        {"revision": 2, "authority": AUTHORITY, "accounts": ["feishu:user_id:other"]},
    ],
)
def test_invalid_response_fails_closed(setup, body):
    rt, reader, _ = make_case(setup, lambda _: httpx.Response(200, json=body))
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=AUTHORITY)


def test_rejects_other_authority_missing_tenant_and_roster_change(setup):
    rt, reader, write = make_case(
        setup,
        lambda _: httpx.Response(
            200, json={"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT]}
        ),
    )
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=ISSUER + "/feishu/other")
    write(3, owners=[role_key(User(ISSUER, ACCOUNT))])
    rt.refresh()
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=AUTHORITY)


def test_race_rechecks_signed_roster_after_network(setup):
    state = {}

    def handler(_):
        state["write"](3, owners=[])
        state["runtime"].refresh()
        return httpx.Response(
            200, json={"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT]}
        )

    rt, reader, write = make_case(setup, handler)
    state.update(runtime=rt, write=write)
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=AUTHORITY)


def test_disabled_and_missing_roster_fail_without_request(setup, tmp_path):
    trust, _, _, _, _, _ = setup
    reader = DirectoryClient(
        LeapAuthConfig(issuer=ISSUER, audience="alpha"),
        lookup_token="synthetic",
        http_client=httpx.Client(
            transport=httpx.MockTransport(lambda _: pytest.fail("unexpected request"))
        ),
    )
    with pytest.raises(OAuthSDKError):
        runtime(trust).central_owner_accounts(reader, authority=AUTHORITY)
    (tmp_path / "roles-v2.jws").unlink()
    with pytest.raises(OAuthSDKError):
        runtime(replace(trust, central_owners=True)).central_owner_accounts(
            reader, authority=AUTHORITY
        )


def test_refresh_for_write_applies_revocation_and_regrant(setup):
    trust, user, key, write, _, _ = setup
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_central_owner(user)
    write(3, owners=[])
    rt.refresh_roles_for_write()
    assert not rt.is_central_owner(user, platform_owner=True)
    write(4, owners=[key])
    rt.refresh_roles_for_write()
    assert rt.is_central_owner(user)


def test_refresh_for_write_rejects_offline_bad_signature_rollback_and_future(setup, tmp_path):
    trust, user, _, write, clock, other = setup
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_central_owner(user)
    original = (tmp_path / "roles-v2.jws").read_bytes()
    (tmp_path / "roles-v2.jws").unlink()
    with pytest.raises(OAuthSDKError):
        rt.refresh_roles_for_write()
    assert rt.is_central_owner(user)
    write(3, key_for_signing=other)
    with pytest.raises(OAuthSDKError):
        rt.refresh_roles_for_write()
    write(3, owners=[])
    rt.refresh_roles_for_write()
    (tmp_path / "roles-v2.jws").write_bytes(original)
    with pytest.raises(OAuthSDKError):
        rt.refresh_roles_for_write()
    write(4, effective_at=clock[0] + 10)
    with pytest.raises(OAuthSDKError):
        rt.refresh_roles_for_write()
    assert not rt.is_central_owner(user)


def test_refresh_for_write_disabled_and_v1(setup):
    trust, _, _, _, _, _ = setup
    runtime(trust).refresh_roles_for_write()
    with pytest.raises(OAuthSDKError):
        runtime(replace(trust, central_owners=True, roles_version=1)).refresh_roles_for_write()


def test_multiple_accounts_exact_signed_set_and_aliases(setup):
    second = "feishu:user_id:person:2"
    body = {"revision": 2, "authority": AUTHORITY, "accounts": [ACCOUNT, second]}
    rt, reader, write = make_case(setup, lambda _: httpx.Response(200, json=body))
    tenant = [role_key(User(AUTHORITY, item)) for item in body["accounts"]]
    alias = role_key(User(ISSUER, ACCOUNT))
    write(3, owners=[*tenant, alias])
    body["revision"] = 3
    assert rt.central_owner_accounts(reader, authority=AUTHORITY) == frozenset(body["accounts"])
    write(4, owners=[*tenant, alias, role_key(User(ISSUER, "feishu:user_id:extra"))])
    body["revision"] = 4
    rt.refresh()
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=AUTHORITY)
    write(5, owners=[tenant[0], alias])
    body["revision"] = 5
    rt.refresh()
    with pytest.raises(OAuthSDKError):
        rt.central_owner_accounts(reader, authority=AUTHORITY)


def test_refresh_for_write_rejects_same_revision_conflict(setup):
    trust, user, _, write, _, _ = setup
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_central_owner(user)
    write(2, owners=[])
    with pytest.raises(OAuthSDKError):
        rt.refresh_roles_for_write()
    assert rt.is_central_owner(user)
