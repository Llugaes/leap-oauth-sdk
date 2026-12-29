import asyncio
from dataclasses import replace
from time import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import AppAccess, AppRuntime, Auth, CookieSession, Provider, PublicConfig, User
from leap_oauth_sdk.config import BrowserClientConfig
from leap_oauth_sdk.directory import GrantTarget, LookupResult
from leap_oauth_sdk.employee import VerifiedEmployee
from leap_oauth_sdk.errors import ConfigurationError, InvalidResponse, ReauthRequired
from leap_oauth_sdk.site_compat import (
    CookieRequest,
    CookieSite,
    check_sakamoto_browser_session,
    cookie_value,
    require_sakamoto_resource,
    sakamoto_browser_credentials,
)
from leap_oauth_sdk.sites import BearerSite, BrowserSettings, BrowserTarget, stored_session_key
from leap_oauth_sdk.web import WebAuth
from leap_oauth_sdk.web_entry import BrowserCookieProof, BrowserCredentials, DirectoryCandidate

from .conftest import AUDIENCE, SESSION_URL, TOKEN_URL


@pytest.fixture
def selection(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    manifest = tmp_path / "provider.jws"
    runtime = AppRuntime("alpha")
    now = int(time())

    def for_app(app_id, *, requires):
        assert app_id == runtime.app
        runtime.require(*requires)
        return runtime

    monkeypatch.setattr("leap_oauth_sdk.existing.for_app", for_app)

    def publish(name, revision):
        manifest.write_text(
            jwt.encode(
                dict(
                    apps=["alpha"],
                    revision=revision,
                    provider=name,
                    minimum_sdk_version="0.6.1",
                    effective_at=now - 1,
                    expires_at=now + 120,
                ),
                key,
                algorithm="EdDSA",
                headers={"typ": "leap-provider-v1"},
            )
        )
        runtime.refresh()

    def configure(operations):
        runtime.configure(
            PublicConfig(str(manifest), key.public_key().public_bytes_raw(), tmp_path, 0),
            providers=(Provider("replacement", operations),),
        )
        publish("sakamoto", 1)
        return publish

    yield runtime, configure
    runtime.configure(None)


async def test_cookie_and_directory_use_the_verified_authority(selection):
    runtime, configure = selection
    user = User("employee-directory", "same-account")
    expires = int(time()) + 90
    original = CookieSession(
        user.account,
        "access",
        "refresh",
        expires,
        expires,
        {"authority": user.authority},
        browser_session_id="session",
    )
    credentials = BrowserCredentials(
        user,
        "access",
        "refresh",
        expires,
        expires,
        "session",
        "browser",
        audience="console",
    )
    cookie_calls = []
    directory_calls = []
    found = []

    async def prove(load, *, audience, client_id):
        cookie_calls.append((load(), audience, client_id))
        return BrowserCookieProof(credentials, original)

    async def lookup(accounts):
        directory_calls.append(accounts)
        return (LookupResult(user.account, "found", DirectoryCandidate(user, "active")),)

    def unexpected(*args):
        pytest.fail("A switched request used the prior provider")

    switch = configure({"web.cookie": prove, "directory.lookup": lookup})
    switch("replacement", 2)

    def read(request, source):
        if (cookie_value(request, "sid"), source) == ("replacement-cookie", "replacement"):
            return original
        return None

    site = CookieSite(
        runtime,
        default=unexpected,
        read=read,
        save=unexpected,
        audience="console",
        client_id="browser",
    )

    async def app(scope, receive, send):
        request = CookieRequest(scope)
        try:
            actor = await site.require_employee(request)
        except ReauthRequired as error:
            found.append(error.code)
            return
        (row,) = await site.directory.lookup_many(request, accounts=[actor.user.account])
        found.append(row.candidate.user)

    def request(value):
        return site.middleware(app)(
            {"type": "http", "headers": [(b"cookie", b"sid=" + value)]},
            unexpected,
            unexpected,
        )

    await request(b"legacy-cookie")
    await request(b"replacement-cookie")
    credentials = replace(credentials, user=User("other-directory", user.account))
    await request(b"replacement-cookie")
    assert found == ["browser_session_missing", user, "browser_session_mismatch"]
    assert cookie_calls == [(original, "console", "browser")] * 2
    assert directory_calls == [(user.account,)]


def test_public_bearer_target_does_not_construct_default_provider(selection):
    runtime, configure = selection
    client = BrowserClientConfig("browser", "https://app.test/callback", "https://app.test/admin")
    calls = []

    def old_settings():
        calls.append("sakamoto")
        return BrowserSettings.from_values(
            issuer="https://sakamoto.test",
            audience="console",
            client_id=client.client_id,
            redirect_uri=client.redirect_uri,
            resource=client.resource,
            tenant="tenant-a",
        )

    def factory(settings):
        assert settings.client is client
        calls.append("replacement")
        return "new-provider"

    switch = configure({"web.bearer": factory, "web.owner": lambda *_args: None})
    access = AppAccess.existing("alpha", features=("bearer",))
    switch("replacement", 2)
    binding = access.bearer_site(BrowserTarget(client, old_settings))
    assert binding.current() == "new-provider"
    assert binding.current() == "new-provider"
    assert calls == ["replacement"]
    switch("sakamoto", 3)
    fallback = binding.current()
    assert isinstance(fallback, BearerSite)
    assert fallback.authority == "https://sakamoto.test/feishu/tenant-a"
    assert fallback.config()["issuer"] == "https://sakamoto.test"
    assert binding.current() is fallback
    assert calls == ["replacement", "sakamoto"]
    assert stored_session_key("sakamoto", "opaque-sid") == "opaque-sid"
    assert stored_session_key("replacement", "opaque-sid") != "opaque-sid"


@pytest.mark.parametrize("missing", ["web.bearer", "web.owner"])
def test_incomplete_bearer_provider_never_constructs_either_factory(selection, missing):
    runtime, configure = selection

    def unexpected(*_args):
        pytest.fail("An incomplete selected provider must fail before construction")

    operations = {name: unexpected for name in ("web.bearer", "web.owner") if name != missing}
    switch = configure(operations)
    switch("replacement", 2)
    assert runtime.snapshot().name == "replacement"

    access = AppAccess.existing("alpha", features=("bearer",))
    binding = access.bearer_site(unexpected)
    with pytest.raises(ConfigurationError, match=f"Missing provider operations: {missing}"):
        binding.current()


async def test_cookie_proof_and_directory_survive_switch_only_inside_the_original_request(
    selection,
):
    runtime, configure = selection
    entered, resume = asyncio.Event(), asyncio.Event()
    old = User("replacement-directory", "same-account")
    new = User("sakamoto-directory", old.account)
    expiry = int(time()) + 90
    sessions = {
        user.authority: CookieSession(
            user.account,
            "access",
            "refresh",
            expiry,
            expiry,
            {"authority": user.authority, "csrf": user.authority},
            browser_session_id=user.authority,
        )
        for user in (old, new)
    }
    actors = []
    traces = []

    def rows(user, accounts):
        assert accounts == (user.account,)
        traces.append(("directory", user.authority))
        return (LookupResult(user.account, "found", DirectoryCandidate(user, "active")),)

    class BuiltIn:
        authority = new.authority

        @property
        def directory(self):
            return self

        async def authenticate(self, request):
            assert cookie_value(request, "sid") == "fallback"
            traces.append(("verify", self.authority))
            return VerifiedEmployee(new, expires_at=expiry, cookie_session=sessions[self.authority])

        async def lookup_many(self, *, accounts):
            return rows(new, tuple(accounts))

    def default():
        traces.append(("construct", new.authority))
        return Auth(BuiltIn())

    async def verify(load, *, audience, client_id):
        original = load()
        assert original is sessions[old.authority]
        traces.append(("verify", old.authority))
        return BrowserCookieProof(
            BrowserCredentials(
                old,
                "rotated",
                "refresh",
                expiry,
                expiry,
                old.authority,
                client_id,
                audience=audience,
            ),
            original,
        )

    async def lookup(accounts):
        return rows(old, accounts)

    def read(request, source):
        assert (cookie_value(request, "sid"), source) == ("selected", "replacement")
        return sessions[old.authority]

    def save(session, user):
        assert user == old
        assert session.access_token == "rotated"
        assert session.extra == sessions[old.authority].extra
        return b"sid=rotated"

    switch = configure({"web.cookie": verify, "directory.lookup": lookup})
    switch("replacement", 2)
    site = CookieSite(
        runtime, default=default, read=read, save=save, audience="console", client_id="browser"
    )

    async def app(scope, receive, send):
        request = CookieRequest(scope)
        actor = await site.require_employee(request)
        actors.append(actor)
        if actor.user == old:
            entered.set()
            await resume.wait()
        assert actor.is_current()
        session = site.current_cookie_session(request)
        assert session.browser_session_id == actor.user.authority
        (row,) = await site.directory.lookup_many(request, accounts=(actor.user.account,))
        assert row.candidate.user == actor.user
        await send({"type": "http.response.start", "status": 200, "headers": []})
        assert actor.is_current()
        await send({"type": "http.response.body", "body": b"ok"})
        assert not actor.is_current()

    async def request(cookie):
        response = []

        async def receive():
            pytest.fail("No request body expected")

        async def send(message):
            response.append(message)

        await site.middleware(app)(
            {"type": "http", "headers": [(b"cookie", b"sid=" + cookie)]},
            receive,
            send,
        )
        return response

    async with asyncio.timeout(5), asyncio.TaskGroup() as pending:
        prior = pending.create_task(request(b"selected"))
        await entered.wait()
        assert not actors[0].is_current()
        switch("sakamoto", 3)
        fallback = await request(b"fallback")
        resume.set()

    assert [actor.user for actor in actors] == [old, new]
    assert all(not actor.is_current() for actor in actors)
    assert traces == [
        ("verify", old.authority),
        ("construct", new.authority),
        ("verify", new.authority),
        ("directory", new.authority),
        ("directory", old.authority),
    ]
    assert prior.result()[0]["headers"] == [(b"set-cookie", b"sid=rotated")]
    assert fallback[0]["headers"] == []


@pytest.mark.parametrize(
    "cookies",
    [
        [(b"Cookie", b"sid=first; sid=second")],
        [(b"cookie", b"sid=first"), (b"Cookie", b"sid=second")],
        [(b"cookie", b"sid=\xff")],
    ],
)
async def test_malformed_cookie_reaches_the_handler_without_verifying(selection, cookies):
    runtime, configure = selection

    def unexpected(*_args, **_kwargs):
        pytest.fail("A malformed cookie is not a proof and must not open a provider session")

    switch = configure({"web.cookie": unexpected})
    switch("replacement", 2)

    def read(request, source):
        assert source == "replacement"
        return cookie_value(request, "sid")

    site = CookieSite(
        runtime,
        default=unexpected,
        read=read,
        save=unexpected,
        audience="console",
        client_id="browser",
    )
    checked = []

    async def app(scope, receive, send):
        request = CookieRequest(scope)
        with pytest.raises(ReauthRequired) as malformed:
            cookie_value(request, "sid")
        assert malformed.value.code == "employee_cookie_invalid"
        with pytest.raises(ReauthRequired) as denied:
            await site.require_employee(request)
        checked.append(denied.value.code)

    await site.middleware(app)({"type": "http", "headers": cookies}, unexpected, unexpected)
    assert checked == ["browser_session_missing"]


async def test_cookie_directory_rejects_same_account_from_another_authority(selection):
    runtime, configure = selection
    user = User("replacement-directory", "same-account")
    foreign = User("sakamoto-directory", user.account)
    expiry = int(time()) + 90
    previous = CookieSession(
        user.account,
        "token",
        "renewal",
        expiry,
        expiry,
        {"authority": user.authority},
        browser_session_id="session",
    )

    async def verify(load, *, audience, client_id):
        assert load() is previous
        return BrowserCookieProof(
            BrowserCredentials(
                user, "token", "renewal", expiry, expiry, "session", client_id, audience=audience
            ),
            previous,
        )

    async def lookup(accounts):
        assert accounts == (foreign.account,)
        return (LookupResult(foreign.account, "found", DirectoryCandidate(foreign, "active")),)

    async def grant(account):
        assert account == foreign.account
        return GrantTarget(foreign.authority, account, status="active")

    def unexpected(*_args):
        pytest.fail("The replaced provider must not be used")

    switch = configure({"web.cookie": verify, "directory.lookup": lookup, "directory.grant": grant})
    switch("replacement", 2)
    site = CookieSite(
        runtime,
        default=unexpected,
        read=lambda *_args: previous,
        save=unexpected,
        audience="console",
        client_id="browser",
    )
    rejected = []

    async def app(scope, receive, send):
        request = CookieRequest(scope)
        assert (await site.require_employee(request)).user == user
        with pytest.raises(InvalidResponse) as denied:
            await site.directory.lookup_many(request, accounts=(user.account,))
        rejected.append(denied.value.code)
        with pytest.raises(InvalidResponse) as denied:
            await site.directory.resolve_for_grant(request, account=user.account)
        rejected.append(denied.value.code)

    await site.middleware(app)({"type": "http", "headers": []}, unexpected, unexpected)
    assert rejected == ["directory_authority_mismatch", "grant_target_mismatch"]


@pytest.mark.parametrize("case", ["websocket", "unconfigured", "invalid-selection", "missing-file"])
async def test_cookie_site_leaves_unavailable_auth_to_the_application(selection, tmp_path, case):
    runtime, configure = selection
    constructed = []

    def default():
        constructed.append("default")
        return None

    def unexpected(*_args):
        pytest.fail("The handler does not use and must not load cookie credentials")

    if case == "invalid-selection":
        switch = configure({"web.cookie": unexpected})
        switch("replacement", 2)
        assert runtime.snapshot().name == "replacement"
        runtime.require("directory.lookup")
    if case == "missing-file":
        public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        runtime.configure(PublicConfig(str(tmp_path / "absent.jws"), public_key, tmp_path, 0))

    site = CookieSite(
        runtime,
        default=default,
        read=unexpected,
        save=unexpected,
        audience="console",
        client_id="browser",
    )
    scope_type = "websocket" if case == "websocket" else "http"
    seen = []

    async def app(scope, receive, send):
        assert receive is send is unexpected
        with pytest.raises(ReauthRequired) as denied:
            await site.require_employee(CookieRequest(scope))
        seen.append((scope["type"], denied.value.code))

    await site.middleware(app)({"type": scope_type, "headers": []}, unexpected, unexpected)
    assert seen == [(scope_type, "browser_session_missing")]
    assert constructed == (["default"] if case == "unconfigured" else [])


@pytest.mark.parametrize(
    ("changes", "continuous", "status", "valid"),
    [
        ({}, False, 200, True),
        ({"sakamoto_identity_contract": "principal_v1", "feishu_tenant": None}, True, 200, True),
        ({"sakamoto_identity_contract": "principal_v1"}, False, 200, False),
        ({"feishu_tenant": "wrong"}, True, 200, False),
        ({"resource": "https://wrong.test"}, False, 200, False),
        ({"allowed_purposes": ["refresh"]}, False, 200, False),
        (None, True, 200, False),
        ({}, True, 503, False),
    ],
)
def test_sakamoto_resource_metadata_requires_the_registered_profile(
    respx_mock, changes, continuous, status, valid
):
    issuer = "https://sakamoto.test"
    resource = "https://app.test/admin"
    route = respx_mock.get(
        f"{issuer}/api/identity/resources/metadata", params={"resource": resource}
    )
    metadata = {
        "issuer": issuer,
        "resource": resource,
        "audience": "console",
        "feishu_tenant": "tenant-a",
        "sakamoto_identity_contract": "feishu_native_v2",
        "allowed_purposes": ["access"],
    }
    route.mock(
        return_value=httpx.Response(status, json=[] if changes is None else metadata | changes)
    )
    arguments = dict(
        issuer=issuer,
        resource=resource,
        audience="console",
        tenant="tenant-a",
        identity_contract="feishu_native_v2",
        allow_continuous=continuous,
        timeout=1,
    )
    if valid:
        require_sakamoto_resource(**arguments)
    else:
        with pytest.raises(ValueError, match="Resource identity metadata could not be verified"):
            require_sakamoto_resource(**arguments)
    assert route.call_count == 1


async def test_sakamoto_browser_callback_and_online_session_keep_exact_account_and_sid(
    respx_mock,
    sso,
    browser_client,
    token_response,
):
    authority = "sakamoto-directory"
    account = "feishu:user_id:UserOne"
    payload = token_response(refresh_token="brt1.synthetic")
    route = respx_mock.post(TOKEN_URL)
    route.mock(
        side_effect=[
            httpx.Response(200, json=payload),
            httpx.Response(200, json=payload | {"refresh_token": "old-refresh"}),
        ]
    )
    session = respx_mock.post(SESSION_URL).respond(
        200,
        json={"active": True, "subject_id": account, "audience": AUDIENCE},
    )
    web = WebAuth(sso, authority=authority)
    checked = []

    def owner_check(identity):
        checked.append(identity.person_key)
        return lambda: True

    exchange = sakamoto_browser_credentials(
        web, client_id=browser_client.client_id, check=owner_check
    )
    credentials = await exchange("test-code", "test-verifier")
    assert credentials.user == User(authority, account, "User One", "user@example.com")
    assert credentials.session_id == "bsid-1" and credentials.owner_check() is True
    assert await check_sakamoto_browser_session(web, credentials.access_token, account, "bsid-1")
    assert not await check_sakamoto_browser_session(
        web,
        credentials.access_token,
        account.lower(),
        "bsid-1",
    )
    assert not await check_sakamoto_browser_session(
        web,
        credentials.access_token,
        account,
        "other-session",
    )
    with pytest.raises(ReauthRequired) as denied:
        await exchange("test-code", "test-verifier")
    assert denied.value.code == "browser_refresh_invalid"
    assert checked == [account]
    assert route.call_count == 2 and session.call_count == 3
