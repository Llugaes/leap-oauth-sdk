from dataclasses import replace
from time import time

import pytest

from leap_oauth_sdk import CookieSession, Forbidden, InvalidResponse, ReauthRequired, User
from leap_oauth_sdk.browser import AuthorizationRequest, BrowserSession
from leap_oauth_sdk.directory import GrantTarget, LookupResult, SearchPage
from leap_oauth_sdk.employee import VerifiedEmployee
from leap_oauth_sdk.native import DirectoryDepartment, DirectoryPerson
from leap_oauth_sdk.web import WebSession
from leap_oauth_sdk.web_entry import (
    BrowserCookieAccess,
    BrowserCookieProof,
    BrowserCookieProvider,
    BrowserCredentials,
    BrowserEntry,
    DirectoryCandidate,
    DirectoryEntry,
    account_key,
    directory_candidate,
    sakamoto_cookie_access_expiry,
    sakamoto_refresh_credential,
)

USER = User("workforce", "employee-42")
AUDIENCE = "dashboard"
CLIENT = "browser-client"


class Dispatch:
    def __init__(self, **operations):
        self.operations = operations

    def call(self, operation, default, /, *args, **kwargs):
        return self.operations.get(operation, default)(*args, **kwargs)


class BuiltIn:
    authority = USER.authority

    async def authenticate(self, request):
        return request


@pytest.fixture
def credentials():
    now = int(time())
    return BrowserCredentials(
        USER,
        "opaque-access",
        "opaque-renewal",
        now + 120,
        now + 300,
        "browser-id",
        CLIENT,
        binding="directory-binding",
        owner_check=lambda: True,
        audience=AUDIENCE,
    )


@pytest.fixture
def original(credentials):
    return CookieSession(
        USER.account,
        credentials.access_token,
        credentials.refresh_token,
        credentials.expires_at,
        credentials.auth_expires_at,
        {"csrf": "prior-value"},
        browser_session_id=credentials.session_id,
    )


@pytest.mark.parametrize("provider_selected", [False, True])
async def test_browser_entry_forwards_login_and_logout(credentials, provider_selected):
    auth_request = AuthorizationRequest("https://issuer.test/login", "state", "verifier")
    revoked = []

    def start(explicit):
        assert explicit is True
        return auth_request

    async def exchange(code, verifier):
        assert (code, verifier) == ("code", "verifier")
        return credentials

    async def exchange_provider(code, verifier, *, audience, client_id):
        assert (audience, client_id) == (AUDIENCE, CLIENT)
        return await exchange(code, verifier)

    async def logout(token, scope):
        revoked.append((token, scope))

    def wrong_default(*args, **kwargs):
        pytest.fail("unexpected backend")

    dispatch = (
        Dispatch(
            **{
                "web.start": start,
                "web.callback": exchange_provider,
                "web.logout": logout,
            }
        )
        if provider_selected
        else Dispatch()
    )
    browser = BrowserEntry(dispatch)
    fallback_start = wrong_default if provider_selected else start
    assert browser.start(fallback_start, explicit=True) is auth_request
    result = await browser.callback(
        wrong_default if provider_selected else exchange,
        "code",
        code_verifier="verifier",
        audience=AUDIENCE,
        client_id=CLIENT,
    )
    assert result is credentials
    assert result.to_browser_payload() == {
        "access_token": "opaque-access",
        "token_type": "Bearer",
        "expires_at": credentials.expires_at,
        "refresh_token": "opaque-renewal",
    }
    assert "opaque-access" not in repr(result) and "opaque-renewal" not in repr(result)
    await browser.logout(
        wrong_default if provider_selected else logout, "opaque-access", scope="browser"
    )
    assert revoked == [("opaque-access", "browser")]


@pytest.mark.parametrize(
    ("changes", "error", "code"),
    [
        ({"access_token": "bad bearer"}, InvalidResponse, "browser_credentials_invalid"),
        ({"refresh_token": "bad,renewal"}, InvalidResponse, "browser_credentials_invalid"),
        ({"session_id": ""}, InvalidResponse, "browser_credentials_invalid"),
        ({"binding": " "}, InvalidResponse, "browser_credentials_invalid"),
        ({"owner_check": True}, InvalidResponse, "browser_credentials_invalid"),
        ({"expires_at": True}, InvalidResponse, "browser_expiry_invalid"),
        ({"auth_expires_at": "soon"}, InvalidResponse, "browser_expiry_invalid"),
        ({"expires_at": 1}, ReauthRequired, "browser_session_expired"),
        ({"auth_expires_at": 1}, ReauthRequired, "browser_session_expired"),
        ({"audience": "other"}, ReauthRequired, "browser_target_mismatch"),
        ({"client_id": "other"}, ReauthRequired, "browser_target_mismatch"),
    ],
)
async def test_browser_callback_rejects_invalid_result(credentials, changes, error, code):
    async def exchange(code, verifier):
        return replace(credentials, **changes)

    with pytest.raises(error) as raised:
        await BrowserEntry(Dispatch()).callback(
            exchange,
            "code",
            code_verifier="verifier",
            audience=AUDIENCE,
            client_id=CLIENT,
        )
    assert raised.value.code == code


def cookie_provider(dispatch, load, writes):
    def save(session, user):
        writes.append((session, user))
        return b"sid=rotation"

    storage = BrowserCookieAccess(load, save)
    return BrowserCookieProvider(
        dispatch,
        BuiltIn(),
        access=lambda request: storage,
        audience=AUDIENCE,
        client_id=CLIENT,
    )


async def test_only_the_builtin_provider_can_return_its_original_employee_proof():
    verified = VerifiedEmployee(USER, set_cookie=b"sid=builtin")
    writes = []
    builtin = cookie_provider(Dispatch(), lambda: None, writes)
    assert await builtin.authenticate(verified) is verified

    async def wrong_contract(load, *, audience, client_id):
        return verified

    provider = cookie_provider(Dispatch(**{"web.cookie": wrong_contract}), lambda: None, writes)
    with pytest.raises(InvalidResponse) as raised:
        await provider.authenticate(verified)
    assert raised.value.code == "browser_session_invalid"
    assert writes == []


@pytest.mark.parametrize("rotate", [False, True])
async def test_cookie_proof_preserves_root_expiry_and_csrf(credentials, original, rotate):
    writes = []
    if rotate:
        credentials = replace(
            credentials,
            access_token="rotated",
            refresh_token="new-renewal",
            expires_at=credentials.auth_expires_at + 60,
            auth_expires_at=credentials.auth_expires_at + 120,
        )

    async def open_cookie(load, *, audience, client_id):
        assert (load(), audience, client_id) == (original, AUDIENCE, CLIENT)
        return BrowserCookieProof(credentials, original)

    provider = cookie_provider(Dispatch(**{"web.cookie": open_cookie}), lambda: original, writes)
    verified = await provider.authenticate(object())
    assert verified.user == USER and verified.binding == "directory-binding"
    assert verified.owner_check() is True
    saved = verified.cookie_session
    assert saved.extra == original.extra
    assert saved.browser_session_id == original.browser_session_id
    assert saved.auth_expires_at == original.auth_expires_at
    assert verified.expires_at == (original.auth_expires_at if rotate else original.expires_at)
    assert saved.access_token == ("rotated" if rotate else original.access_token)
    assert saved.refresh_token == ("new-renewal" if rotate else original.refresh_token)
    assert writes == ([(saved, USER)] if rotate else [])
    assert verified.set_cookie == (b"sid=rotation" if rotate else None)


@pytest.mark.parametrize(
    ("changes", "stored", "different"),
    [
        ({}, None, False),
        ({}, {}, True),
        ({"user": User(USER.authority, "employee-99")}, {}, False),
        ({"session_id": "different"}, {}, False),
        ({"user": User("outside", USER.account)}, {}, False),
        ({"audience": "outside"}, {}, False),
        ({"client_id": "outside"}, {}, False),
        ({}, {"auth_expires_at": None}, False),
        ({}, {"auth_expires_at": 1}, False),
    ],
)
async def test_cookie_proof_cannot_change_session(
    credentials, original, changes, stored, different
):
    writes = []
    before = replace(original, **stored) if stored is not None else None

    async def open_cookie(load, *, audience, client_id):
        observed = original if different or before is None else before
        return BrowserCookieProof(replace(credentials, **changes), observed)

    if different:
        before = replace(original, refresh_token="concurrent-rotation")
    provider = cookie_provider(Dispatch(**{"web.cookie": open_cookie}), lambda: before, writes)
    with pytest.raises(ReauthRequired) as raised:
        await provider.authenticate(object())
    assert raised.value.code == "browser_session_mismatch"
    assert writes == []


def test_original_role_keys_and_cookie_codec_are_preserved():
    fallback = Dispatch()
    account = "feishu:user_id:KnownEmployee"
    assert account_key(fallback, account) == account
    assert account_key(fallback, "binding-9", kind="binding") == "binding-9"
    with pytest.raises(ValueError):
        account_key(fallback, "employee-42")
    with pytest.raises(ValueError):
        account_key(fallback, "not\nan identifier", kind="binding")
    provider = Dispatch(**{"identity.key": lambda value, kind: value})
    assert account_key(provider, USER.account) == USER.account
    rewriting = Dispatch(**{"identity.key": lambda value, kind: "wrong"})
    with pytest.raises(ValueError, match="changed the role key"):
        account_key(rewriting, USER.account)
    assert sakamoto_cookie_access_expiry("e30.e30.", 99, native_payload=False) == 0
    assert sakamoto_cookie_access_expiry("", 99, native_payload=False) == 0
    with pytest.raises(ReauthRequired, match="invalid migration access token"):
        sakamoto_cookie_access_expiry("not-a-jwt", 99, native_payload=False)
    assert sakamoto_cookie_access_expiry("opaque-token", 99, native_payload=True) == 99
    assert sakamoto_refresh_credential("brt1.synthetic")
    assert not sakamoto_refresh_credential("opaque-renewal")


def test_builtin_browser_session_projection(sso, browser_key, browser_claims):
    claims = browser_claims(browser_sid="original-session")
    token = browser_key.sign(claims)
    identity = sso.verifier.verify(token)
    session = BrowserSession(token, "brt1.synthetic", claims["exp"], claims["exp"], identity)
    value = BrowserCredentials.from_web_session(
        WebSession(USER, identity, session),
        client_id=CLIENT,
    )
    assert value.session_id == "original-session" and value.access_token == token
    assert value.audience == claims["aud"] and value.auth_expires_at == claims["exp"]


async def test_directory_checks_authority_exact_account_and_grant_status():
    entry = DirectoryEntry(Dispatch(), authority=USER.authority)
    person = DirectoryPerson(
        USER.account,
        "legacy-id",
        "binding-9",
        "Employee",
        None,
        None,
        (DirectoryDepartment("team-id", "Team"), DirectoryDepartment("unit-id", None)),
        "active",
    )
    candidate = directory_candidate(USER.authority, person)
    assert isinstance(candidate, DirectoryCandidate)
    assert candidate.user.account == USER.account and candidate.locator == "legacy-id"
    assert candidate.department_path == ("Team",)
    assert candidate.departments == person.department_path
    assert candidate.binding == "binding-9"

    async def search(query, limit):
        assert (query, limit) == ("Employee", 3)
        return SearchPage((candidate,), True)

    async def lookup(accounts):
        assert accounts == (USER.account, "missing")
        return (
            LookupResult(USER.account, "found", candidate),
            LookupResult("missing", "not_found"),
        )

    async def resolve(value, by_account):
        return candidate

    async def grant(account):
        return GrantTarget(USER.authority, account, "binding-9", status="active")

    assert (await entry.search(search, query="Employee", limit=3)).items == (candidate,)
    assert await entry.lookup_many(lookup, accounts=[USER.account, "missing", USER.account]) == (
        LookupResult(USER.account, "found", candidate),
        LookupResult("missing", "not_found"),
    )
    with pytest.raises(ValueError, match="at most 100"):
        await entry.lookup_many(lookup, accounts=[USER.account] * 101)
    assert await entry.resolve(resolve, USER.account, by_account=True) is candidate
    assert await entry.resolve(resolve, "legacy-id", by_account=False) is candidate
    target = await entry.grant(grant, account=USER.account)
    target.require_match(
        authority=USER.authority,
        account=USER.account,
        expected_binding="binding-9",
        require_active=True,
    )

    async def foreign_search(query, limit):
        return SearchPage((replace(candidate, user=User("different", USER.account)),), False)

    async def wrong_lookup(accounts):
        return (LookupResult("different", "not_found"),)

    async def wrong_grant(account):
        return GrantTarget(USER.authority, "different", status="active")

    async def inactive_grant(account):
        return GrantTarget(USER.authority, account, status="inactive")

    with pytest.raises(InvalidResponse, match="Unexpected directory authority"):
        await entry.search(foreign_search, query="Employee", limit=3)
    with pytest.raises(InvalidResponse, match="Unexpected directory accounts"):
        await entry.lookup_many(wrong_lookup, accounts=[USER.account])
    with pytest.raises(InvalidResponse, match="Unexpected resolved account"):
        await entry.resolve(resolve, "different", by_account=False)
    with pytest.raises(InvalidResponse, match="Unexpected grant target"):
        await entry.grant(wrong_grant, account=USER.account)
    with pytest.raises(Forbidden, match="Grant target is inactive"):
        await entry.grant(inactive_grant, account=USER.account)
