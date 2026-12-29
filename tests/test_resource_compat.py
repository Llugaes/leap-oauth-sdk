from contextlib import asynccontextmanager
from dataclasses import replace
from time import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import jwt
import pytest

from leap_oauth_sdk import (
    AppAccess,
    Forbidden,
    InvalidResponse,
    LeapAuthConfig,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
    User,
)
from leap_oauth_sdk.directory import LookupResult, SearchPage
from leap_oauth_sdk.native import DirectoryBatchResult, DirectoryPerson, DirectorySearchResult
from leap_oauth_sdk.resource_auth import (
    InvalidRootRefresh,
    ResourceBrowserAuth,
    ResourceCredential,
    legacy_browser_payload,
)
from leap_oauth_sdk.resource_compat import (
    NativeDirectoryEntry,
    browser_session_response,
    check_browser_session,
    verify_legacy_resource,
    verify_native_resource,
)
from leap_oauth_sdk.web_entry import BrowserCredentials, DirectoryCandidate

from . import test_native, test_resource_auth
from .conftest import SigningKey
from .test_resource_auth import AUDIENCE, USER

resource_provider_fixture = test_resource_auth.provider
vector_clock = test_native.vector_clock


async def test_resource_browser_reuses_original_session_check_and_root_refresh(
    resource_provider_fixture,
):
    auth, _ = resource_provider_fixture
    browser = ResourceBrowserAuth(auth)
    original = SimpleNamespace(
        exchange_code_async=AsyncMock(),
        refresh_async=AsyncMock(),
        check_session_async=AsyncMock(),
        logout_async=AsyncMock(),
    )
    verified = SimpleNamespace(
        access_token="local-signed-access", context=SimpleNamespace(raw_claims={})
    )
    original.refresh_async.return_value = verified
    issue = dict(grant="refresh_token", verifier=None, audience=AUDIENCE, client_id="legacy")
    with pytest.raises(InvalidRootRefresh):
        await browser.issue_from(lambda: original, credential="opaque", check_session=True, **issue)
    original.refresh_async.assert_not_called()

    result = await browser.issue_from(
        lambda: original, credential="brt1.local", check_session=True, **issue
    )
    assert result is verified
    original.refresh_async.assert_awaited_once_with("brt1.local")
    original.check_session_async.assert_awaited_once_with(
        verified.access_token, verified=verified.context
    )
    await browser.logout_from(lambda: original, verified.access_token, "browser")
    original.logout_async.assert_awaited_once_with(verified.access_token, scope="browser")


async def test_resource_browser_opaque_refresh_does_not_open_the_original_client(
    resource_provider_fixture,
):
    _, use = resource_provider_fixture
    now = int(time())
    creds = BrowserCredentials(
        USER,
        "opaque-access",
        "opaque-rotated",
        now + 100,
        now + 200,
        "opaque-session",
        "opaque-client",
        "opaque-binding",
        audience=AUDIENCE,
    )
    refresh = AsyncMock(return_value=creds)
    browser = ResourceBrowserAuth(use(**{"web.refresh": refresh}))

    def unavailable():
        pytest.fail("selected Provider opened the original browser client")

    result = await browser.issue_from(
        unavailable,
        grant="refresh_token",
        credential="opaque",
        verifier=None,
        audience=AUDIENCE,
        client_id="opaque-client",
        check_session=True,
    )
    refresh.assert_awaited_once_with("opaque")
    assert result is creds
    assert legacy_browser_payload(result, client_id="opaque-client")["root_session"] == {
        "client_id": "opaque-client",
        "refresh_token": "opaque-rotated",
    }


async def test_selector_directory_rejects_wrong_authority_or_locator(resource_provider_fixture):
    _, use = resource_provider_fixture
    entry = AsyncMock(return_value=DirectoryCandidate(USER, "active", locator="directory-key"))
    auth = use(**{"directory.resolve": entry})
    resolved = await auth.directory_resolve(
        "directory-key", authority=USER.authority, by_account=False
    )
    assert resolved.user == USER and resolved.active
    with pytest.raises(InvalidResponse):
        await auth.directory_resolve("wrong", authority=USER.authority, by_account=False)
    entry.return_value = DirectoryCandidate(User("wrong-authority", USER.account), "active")
    with pytest.raises(InvalidResponse):
        await auth.directory_resolve(USER.account, authority=USER.authority, by_account=True)


async def test_missing_optional_directory_resolver(resource_provider_fixture):
    _, use = resource_provider_fixture
    auth = use()
    with pytest.raises(Retryable) as missing_resolver:
        await auth.directory_resolve(USER.account, authority=USER.authority, by_account=True)
    assert missing_resolver.value.code == "directory_resolver_unavailable"


def test_original_browser_session_check_uses_only_its_bearer(monkeypatch):
    def session(request):
        assert request.method == "POST"
        assert request.url == "https://issuer.example/api/identity/browser/session"
        assert request.headers["authorization"] == "Bearer local-access"
        assert "Cookie" not in request.headers
        assert request.extensions["timeout"]["read"] == 3
        return httpx.Response(401)

    with httpx.Client(
        transport=httpx.MockTransport(session), cookies={"private": "cookie"}
    ) as client:
        response = browser_session_response(
            "local-access", issuer="https://issuer.example/", timeout=3, client=client
        )
    assert response.status_code == 401
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: response)
    with pytest.raises(ReauthRequired) as revoked:
        check_browser_session(
            "local-access",
            issuer="https://issuer.example/",
            subject_id="person",
            audience="resource",
            timeout=3,
        )
    assert revoked.value.code == "browser_session_revoked"


@pytest.mark.parametrize(
    "legacy_account",
    ["feishu:user_id:historical", "FEISHU:user_id:historical"],
)
async def test_existing_flat_grants_exclude_foreign_native_accounts(
    resource_provider_fixture,
    legacy_account,
):
    auth, use = resource_provider_fixture
    access = AppAccess.existing(auth.runtime.app, features=("resource",))
    now = int(time())
    employee = replace(USER, account=legacy_account)
    candidate = DirectoryCandidate(employee, "active", locator="valid-locator")
    creds = BrowserCredentials(
        employee,
        "opaque-access",
        "opaque-refresh",
        now + 60,
        now + 120,
        "opaque-session",
        "opaque-client",
        "opaque-binding",
        audience=AUDIENCE,
    )

    def verify(token, *, audience, allow_probe):
        user = employee if token == "collision" else USER
        return ResourceCredential(user, audience, "employee", now + 60)

    use(
        **{
            "resource.verify": verify,
            "directory.search": AsyncMock(return_value=SearchPage((candidate,), False)),
            "directory.lookup": AsyncMock(
                return_value=(LookupResult(legacy_account, "found", candidate),)
            ),
            "directory.resolve": AsyncMock(return_value=candidate),
            "web.refresh": AsyncMock(return_value=creds),
        }
    )

    def no_fallback(*args):
        pytest.fail("the default provider was called")

    live = access.resource.verify("opaque", no_fallback, audience=AUDIENCE)
    assert live.user == USER
    with pytest.raises(Forbidden, match="native directory") as denied:
        access.resource.verify("collision", no_fallback, audience=AUDIENCE)
    assert denied.value.code == "account_namespace_conflict"
    with pytest.raises(Forbidden):
        await access.resource.directory_async(query="historical employee")
    with pytest.raises(Forbidden):
        await access.resource.directory_async(accounts=(legacy_account,))
    with pytest.raises(Forbidden):
        await access.resource.directory_resolve(
            "valid-locator", authority=USER.authority, by_account=False
        )
    with pytest.raises(Forbidden):
        await access.resource_browser.issue_from(
            no_fallback,
            grant="refresh_token",
            credential="refresh-token",
            verifier=None,
            audience=AUDIENCE,
            client_id="opaque-client",
        )


async def test_native_directory_keeps_existing_reader_and_binding(resource_provider_fixture):
    auth, use = resource_provider_fixture
    AppAccess.existing(auth.runtime.app, features=("resource",))
    person = DirectoryPerson(
        "feishu:user_id:historical",
        "historical",
        "union",
        "Display",
        "staff@example.test",
        None,
        (),
        "active",
    )
    client = SimpleNamespace(
        search_async=AsyncMock(return_value=DirectorySearchResult((person,), False)),
        batch_async=AsyncMock(
            return_value=(
                DirectoryBatchResult(person.person_key, "found", person),
                DirectoryBatchResult("not-found", "not_found"),
            )
        ),
        resolve_async=AsyncMock(return_value=person),
    )

    @asynccontextmanager
    async def directory():
        yield client

    entry = NativeDirectoryEntry(auth.runtime, authority=USER.authority, source=directory)
    found = await entry.find("Display", 5)
    assert found.items[0].user.account == person.person_key
    assert not found.has_more
    results = await entry.profiles([person.person_key, "not-found"])
    assert [row.state for row in results] == ["found", "not_found"]
    by_key = await entry.find_one(person.person_key, by_account=True)
    assert by_key.locator == person.user_id and by_key.binding == person.union_id
    client.resolve_async.assert_awaited_once_with(person_key=person.person_key)
    await entry.find_one(person.user_id, by_account=False)
    client.resolve_async.assert_awaited_with(user_id=person.user_id)

    client.resolve_async.reset_mock()
    use(**{"directory.resolve": AsyncMock(return_value=by_key)})
    with pytest.raises(Forbidden, match="native directory"):
        await entry.find_one(person.user_id, by_account=False)
    client.resolve_async.assert_not_called()


@pytest.mark.parametrize(
    ("claim", "value", "expected"),
    [
        ("aud", "different", "access_token_bad_audience"),
        ("iss", "https://different.example", "access_token_bad_issuer"),
        ("exp", 1, "access_token_expired"),
        ("nbf", int(time()) + 500, "access_token_not_yet_valid"),
    ],
)
def test_legacy_bearer_retains_registered_claim_errors(claim, value, expected):
    key = "synthetic-compatibility-test-key-long"
    issuer = "https://issuer.example.test"
    now = int(time())
    claims = {
        "aud": AUDIENCE,
        "iss": issuer,
        "sub": "local-subject",
        "jti": "local-proof",
        "exp": now + 60,
        "iat": now,
        "nbf": now,
    }
    valid = jwt.encode(claims, key, algorithm="HS256")
    bad = jwt.encode({**claims, claim: value}, key, algorithm="HS256")
    settings = dict(key=key, algorithm="HS256", audience=AUDIENCE, issuer=issuer, leeway=0)
    assert verify_legacy_resource(valid, **settings) == claims
    with pytest.raises(ReauthRequired) as error:
        verify_legacy_resource(bad, **settings)
    assert error.value.code == expected


def test_browser_session_network_failure_stays_retryable():
    def unavailable(request):
        raise httpx.ConnectError("temporary", request=request)

    with (
        httpx.Client(transport=httpx.MockTransport(unavailable)) as client,
        pytest.raises(Retryable) as error,
    ):
        browser_session_response(
            "local-signed-access",
            issuer="https://issuer.example",
            timeout=3,
            client=client,
        )
    assert error.value.code == "browser_session_unavailable"


def test_native_resource_preserves_access_and_probe_separation(vector_clock):
    vectors = test_native.VECTORS
    config = LeapAuthConfig(issuer=vectors["issuer"], audience=vectors["audience"])
    key = SigningKey("native-vector-key")
    private_rows = {row["id"]: row for row in vectors["token_vectors"]}

    def issue(vector_id):
        row = private_rows[vector_id]
        return jwt.encode(row["claims"], key.private_key, algorithm="EdDSA", headers=row["header"])

    def verify(token, allow_probe):
        return verify_native_resource(
            token,
            config,
            tenant=vectors["expected_feishu_tenant"],
            jwks={"keys": [key.jwk]},
            allow_probe=allow_probe,
        )

    access = issue("valid_access")
    assert verify(access, False).purpose == "access"
    assert verify(access, True).purpose == "access"
    probe = issue("valid_probe_endpoint")
    assert verify(probe, True).purpose == "entitlement_probe"
    with pytest.raises(OAuthSDKError):
        verify(probe, False)
