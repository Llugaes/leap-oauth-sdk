import asyncio
import time
from types import SimpleNamespace

import httpx
import pytest
import respx

from leap_oauth_sdk import (
    Auth,
    BrowserCookie,
    CookieCipher,
    CookieSession,
    CookieSessionManager,
    Forbidden,
    InvalidResponse,
    KeystoneProvider,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
    SakamotoProvider,
    User,
)
from leap_oauth_sdk.employee import VerifiedEmployee

from .conftest import AUDIENCE, SESSION_URL, TOKEN_URL
from .test_keystone import APP, headers


def bearer(token):
    return (b"authorization", b"Bearer " + token.encode())


async def call(auth, pairs, route=None, *, events=None, scope_type="http"):
    out = events if events is not None else []
    scope = {"type": scope_type, "headers": pairs}

    async def send(event):
        out.append(event)

    async def app(scope, receive, send):
        req = SimpleNamespace(scope=scope)
        if route is not None:
            return await route(req, send)
        return await auth.require_user(req)

    return await auth.middleware(app)(scope, None, send)


def direct(sso):
    return Auth(SakamotoProvider(sso.verifier, authority="local", client_id=sso.client.client_id))


def gateway():
    return Auth(KeystoneProvider(authority="company", app_id="reports"))


async def test_same_route_new_client_no_platform_specific_dto():
    class OtherProvider:
        authority = "company"

        async def authenticate(self, request):
            return VerifiedEmployee(User(self.authority, "Case.User", "Same Name"))

    async def verify(auth):
        actors = []

        async def route(req, send):
            user = await auth.require_user(req)
            actor = auth.current_actor(req)
            assert actor.user == user == User("company", "Case.User", "Same Name")
            assert actor.is_current() and not actor.has_platform_owner()
            assert not hasattr(user, "is_current")
            actors.append(actor)

        await call(auth, headers("Case.User", display_name="Same Name", is_owner=True), route)
        assert not actors[0].is_current()

    await verify(gateway())
    await verify(Auth(OtherProvider()))


async def test_scope_request_entry_and_child_lifetime():
    auth = gateway()
    wrong = gateway()
    req = SimpleNamespace(scope={"type": "http", "headers": headers()})
    with pytest.raises(Forbidden):
        await auth.require_user(req)

    async def route(req, send):
        with pytest.raises(ReauthRequired):
            auth.current_actor(req)
        user = await auth.require_user(req)
        actor = auth.current_actor(req)
        assert await asyncio.to_thread(actor.is_current)
        assert actor.binding is None
        assert await auth.require_user(req) is user
        with pytest.raises(Forbidden):
            wrong.current_actor(req)
        with pytest.raises(Forbidden):
            auth.current_actor(SimpleNamespace(scope=dict(req.scope)))
        release = asyncio.Event()

        async def copied_context():
            await release.wait()
            with pytest.raises(Forbidden):
                await auth.require_user(req)
            return actor.is_current()

        child = asyncio.create_task(copied_context())
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body"})
        release.set()
        assert not await child
        assert not actor.is_current()
        with pytest.raises(ReauthRequired):
            actor.require_current()

    await call(auth, headers(), route)


@pytest.mark.parametrize("exc", [RuntimeError, asyncio.CancelledError])
async def test_request_exception_clears_proof(exc):
    auth = gateway()
    actors = []

    async def route(req, send):
        await auth.require_user(req)
        actors.append(auth.current_actor(req))
        raise exc()

    with pytest.raises(exc):
        await call(auth, headers(), route)
    assert not actors[0].is_current()
    with pytest.raises(Forbidden):
        await call(auth, headers(), scope_type="websocket")


async def test_single_source_even_with_alternative_credentials(sso, browser_key, browser_claims):
    token = bearer(browser_key.sign(browser_claims()))
    with pytest.raises(ReauthRequired):
        await call(gateway(), [token])
    with pytest.raises(InvalidResponse):
        await call(gateway(), [*headers(), APP, token])
    with pytest.raises(Forbidden):
        await call(gateway(), [(APP[0], b"wrong"), headers()[1]])
    with pytest.raises(OAuthSDKError):
        await call(gateway(), [*headers(), (b"x-keystone-agent-id", b"bot")])
    for pairs in [[], [token, token], [(b"authorization", b"Bearer \xff")]]:
        with pytest.raises(ReauthRequired):
            await call(direct(sso), [*pairs, *headers()])


@pytest.mark.parametrize(
    "changes",
    [
        {"client_id": "other"},
        {"purpose": "entitlement_probe"},
        {"aud": "other"},
        {"feishu_tenant": "other"},
        {"source": {"channel": "feishu_oauth", "exchange_channel": "obo"}},
        {"act": {"type": "obo", "sub": "web-example"}},
        {"parent_jti": "parent"},
        {"browser_sid": "requires-online-check"},
    ],
)
async def test_direct_employee_rejects(sso, browser_key, browser_claims, changes):
    token = browser_key.sign(browser_claims(**changes))
    with pytest.raises(OAuthSDKError):
        await call(direct(sso), [bearer(token), *headers()])


async def test_proof_rechecks_expiry_and_platform_owner(
    sso, browser_key, browser_claims, monkeypatch
):
    auth = direct(sso)
    claims = browser_claims(sakamoto_platform_owner=True)
    claims["person"]["union_id"] = "binding-1"

    async def route(req, send):
        user = await auth.require_user(req)
        actor = auth.current_actor(req)
        assert user == User("local", claims["sub"], "User One", "user@example.com")
        assert actor.has_platform_owner()
        assert actor.binding == "binding-1"
        assert "binding-1" not in repr(actor)
        monkeypatch.setattr(time, "time", lambda: claims["exp"])
        assert not actor.is_current() and not actor.has_platform_owner()
        with pytest.raises(ReauthRequired):
            await auth.require_user(req)

    await call(auth, [bearer(browser_key.sign(claims))], route)


def test_no_silent_configuration_fallback(sso):
    with pytest.raises(ValueError):
        SakamotoProvider(sso.verifier, authority="local")
    with pytest.raises(ValueError):
        SakamotoProvider(sso, authority="local", client_id="other")
    with pytest.raises(ValueError):
        KeystoneProvider(authority=" ", app_id="app")
    with pytest.raises(ValueError, match="resolve_for_grant"):
        gateway().directory.require("resolve_for_grant")


ACTIVE = {"active": True, "subject_id": "feishu:user_id:UserOne", "audience": AUDIENCE}


@respx.mock
async def test_browser_online_once_per_request_even_concurrent_then_revoked(
    sso, browser_key, browser_claims
):
    auth = Auth(SakamotoProvider(sso, authority="local"))
    session = respx.post(SESSION_URL).mock(
        side_effect=[
            httpx.Response(200, json=ACTIVE),
            httpx.Response(401),
            httpx.Response(503),
        ]
    )
    pair = bearer(browser_key.sign(browser_claims(browser_sid="bsid-1")))

    async def route(req, send):
        users = await asyncio.gather(auth.require_user(req), auth.require_user(req))
        assert users[0] is users[1]

    await call(auth, [pair], route)
    assert session.call_count == 1
    with pytest.raises(ReauthRequired):
        await call(auth, [pair])
    with pytest.raises(Retryable):
        await call(auth, [pair])
    assert session.call_count == 3


@respx.mock
async def test_cookie_proof_expires_with_earlier_sign_in(
    sso, browser_key, browser_claims, monkeypatch
):
    manager = CookieSessionManager(sso, CookieCipher("a" * 32))
    claims = browser_claims(browser_sid="bsid-1", sakamoto_platform_owner=True)
    deadline = int(time.time()) + 10
    assert claims["exp"] > deadline
    session = CookieSession(
        claims["sub"], browser_key.sign(claims), "refresh", claims["exp"], auth_expires_at=deadline
    )
    cookie = BrowserCookie(manager, "admin", lambda value, age: b"admin=" + value.encode())
    auth = Auth(SakamotoProvider(cookie, authority="local"))
    respx.post(SESSION_URL).respond(200, json=ACTIVE)

    async def route(req, send):
        await auth.require_user(req)
        actor = auth.current_actor(req)
        assert actor.has_platform_owner()
        monkeypatch.setattr(time, "time", lambda: deadline)
        assert not actor.has_platform_owner()
        with pytest.raises(ReauthRequired):
            actor.require_current()

    await call(auth, [(b"cookie", b"admin=" + manager.encode(session).encode())], route)


@respx.mock
async def test_existing_rotating_cookie_written_once(sso, token_response):
    manager = CookieSessionManager(sso, CookieCipher("a" * 32))
    old = manager.encode(
        CookieSession(
            ACTIVE["subject_id"],
            "old-access",
            "old-refresh",
            int(time.time()) - 1,
            extra={"csrf": "preserved"},
        )
    )

    def serialize(value, age):
        return f"admin={value}; HttpOnly; Secure; Path=/admin; Max-Age={age}".encode()

    provider = SakamotoProvider(BrowserCookie(manager, "admin", serialize), authority="local")
    auth = Auth(provider)
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rotated"))
    online = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    pair = (b"cookie", b"other=one; admin=" + old.encode())
    with pytest.raises(ReauthRequired):
        await call(auth, [pair, pair])
    with pytest.raises(ReauthRequired):
        await call(auth, [])
    events = []

    async def route(req, send):
        user = await auth.require_user(req)
        assert user is await auth.require_user(req)
        await send({"type": "http.response.start", "headers": [(b"x-other", b"signed")]})

    peer_events = []
    await asyncio.gather(
        call(auth, [pair], route, events=events),
        call(auth, [pair], route, events=peer_events),
    )
    assert refresh.call_count == 1 and online.call_count == 2
    first, updated = events[0]["headers"]
    assert first == (b"x-other", b"signed")
    assert updated[0] == b"set-cookie" and b"HttpOnly; Secure; Path=/admin" in updated[1]
    cookie = updated[1].split(b";")[0]
    await call(auth, [(b"cookie", cookie)], route, events=events)
    assert events[1]["headers"] == [first]
    other = peer_events[0]["headers"][1][1].split(b";")[0]
    await call(auth, [(b"cookie", other)], route, events=peer_events)
    assert peer_events[1]["headers"] == [first]
    assert refresh.call_count == 1 and online.call_count == 4


async def test_disconnect_revokes_before_app_returns():
    auth = gateway()

    async def disconnect():
        return {"type": "http.disconnect"}

    async def app(scope, receive, send):
        request = SimpleNamespace(scope=scope)
        await auth.require_user(request)
        actor = auth.current_actor(request)
        assert actor.is_current()
        await receive()
        assert not actor.is_current()

    await auth.middleware(app)({"type": "http", "headers": headers()}, disconnect, None)


async def test_stream_ends_and_no_authentication_after_response_headers():
    auth = gateway()

    async def streaming(req, send):
        await auth.require_user(req)
        actor = auth.current_actor(req)
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "more_body": True})
        assert auth.current_actor(req) is actor
        await send({"type": "http.response.body"})
        assert not actor.is_current()

    async def too_late(req, send):
        await send({"type": "http.response.start", "status": 200})
        with pytest.raises(Forbidden):
            await auth.require_user(req)

    await call(auth, headers(), streaming)
    await call(auth, headers(), too_late)


async def test_no_refresh_over_explicit_logout():
    class Provider:
        authority = "local"

        async def authenticate(self, request):
            return VerifiedEmployee(User("local", "A"), set_cookie=b"app=updated; Secure")

    auth = Auth(Provider())
    cleared = (b"Set-Cookie", b"app=; Max-Age=0")
    events = []

    async def route(req, send):
        await auth.require_user(req)
        await send({"type": "http.response.start", "headers": [cleared]})

    await call(auth, [], route, events=events)
    assert events[0]["headers"] == [cleared]


async def test_directory_requires_proof_and_rechecks_after_await(
    config, sso, browser_key, browser_claims, monkeypatch
):
    from leap_oauth_sdk.native import DirectoryClient

    from .test_native_directory import profile

    person = profile()
    claims = browser_claims()
    key = person["person_key"]
    calls = []

    def handler(request):
        calls.append(request.method)
        if request.method == "GET":
            return httpx.Response(200, json={"items": [person], "has_more": False})
        if "batch" in request.url.path:
            return httpx.Response(
                200, json={"results": [{"person_key": key, "state": "found", "person": person}]}
            )
        if len(calls) == 4:
            monkeypatch.setattr(time, "time", lambda: claims["exp"])
        return httpx.Response(200, json={"person": person})

    async def route(req, send):
        directory = auth.directory
        with pytest.raises(ReauthRequired):
            await directory.search(req, query="test")
        assert not calls
        await auth.require_user(req)
        page = await directory.search(req, query="test")
        assert page.items[0].user.authority == "local"
        assert page.items[0].user.account == key
        assert page.items[0].department_path == ("Data",)
        rows = await directory.lookup_many(req, accounts=[key])
        assert rows[0].candidate == page.items[0]
        target = await directory.resolve_for_grant(req, account=key)
        assert target.authority == "local" and target.binding == person["union_id"]
        with pytest.raises(ReauthRequired):
            await directory.resolve_for_grant(req, account=key)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        directory = DirectoryClient(config, lookup_token="synthetic", async_http_client=client)
        auth = Auth(
            SakamotoProvider(
                sso.verifier, authority="local", client_id=sso.client.client_id, directory=directory
            )
        )
        auth.directory.require("search", "lookup_many", "resolve_for_grant")
        await call(auth, [bearer(browser_key.sign(claims))], route)

    assert calls == ["GET", "POST", "POST", "POST"]


async def test_mismatched_authorities_and_capabilities_fail_closed(sso):
    from leap_oauth_sdk import GrantTarget, LeapAuthConfig
    from leap_oauth_sdk.native import DirectoryClient

    with pytest.raises(ValueError, match="issuer"):
        SakamotoProvider(
            sso,
            authority="local",
            directory=DirectoryClient(
                LeapAuthConfig(issuer="https://different.example.com", audience=AUDIENCE),
                lookup_token="synthetic",
            ),
        )

    class PartialDirectory:
        authority = "local"

        async def resolve_for_grant(self, *, account):
            return GrantTarget("local", "Other")

    class Provider:
        directory = PartialDirectory()
        authority = "local"

        async def authenticate(self, request):
            return VerifiedEmployee(User("local", "Owner"))

    provider = Provider()
    auth = Auth(provider)
    with pytest.raises(ValueError, match="lookup_many"):
        auth.directory.require("lookup_many")
    auth.directory.require("resolve_for_grant")

    async def route(req, send):
        await auth.require_user(req)
        with pytest.raises(InvalidResponse):
            await auth.directory.resolve_for_grant(req, account="Selected")

    await call(auth, [], route)
    provider.authority = "another"
    with pytest.raises(ValueError, match="authority"):
        Auth(provider)
    provider.directory = None
    with pytest.raises(InvalidResponse):
        await call(Auth(provider), [])

    gateway_auth = gateway()

    async def no_directory(req, send):
        await gateway_auth.require_user(req)
        with pytest.raises(Forbidden):
            await gateway_auth.directory.resolve_for_grant(req, account="Selected")

    await call(gateway_auth, headers(), no_directory)
