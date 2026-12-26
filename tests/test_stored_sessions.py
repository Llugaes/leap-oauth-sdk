"""Use real signed tokens, ciphertext, and the same store across simulated restarts."""

import asyncio
import time
from dataclasses import replace

import httpx
import pytest
import respx

from leap_oauth_sdk import (
    Auth,
    BrowserSession,
    CookieCipher,
    CookieSession,
    CookieSessionManager,
    Forbidden,
    InvalidResponse,
    ReauthRequired,
    Retryable,
    SakamotoProvider,
    StoredBrowser,
    WebAuth,
)
from leap_oauth_sdk.testing import MemorySessionStore

from .conftest import LOGOUT_URL, SESSION_URL, TOKEN_URL
from .test_cookie_session import ACTIVE, SECRET
from .test_employee import bearer, call


@pytest.fixture
def cookies(sso):
    return CookieSessionManager(sso, CookieCipher(SECRET))


@pytest.fixture
def store():
    return MemorySessionStore()


@pytest.fixture
def existing(store, cookies, browser_key, browser_claims):
    def seed(*, near_expiry=False, key="row", **changes):
        now = int(time.time())
        token = browser_key.sign(browser_claims(browser_sid="bsid-1"))
        old = CookieSession(
            ACTIVE["subject_id"],
            token,
            "old-refresh",
            now + (1 if near_expiry else 240),
            now + 1200,
            {"csrf": "old-csrf"},
        )
        old = replace(old, **changes)
        payload = cookies.encode(old)
        store.issue(key, payload, now + 1200)
        return payload

    return seed


@respx.mock
async def test_stored_first_check_binds_only_after_success(cookies, existing, store):
    old = existing()
    online = respx.post(SESSION_URL).mock(
        side_effect=[
            httpx.Response(503),
            httpx.Response(200, json=ACTIVE),
            httpx.Response(200, json=ACTIVE),
        ]
    )
    with pytest.raises(Retryable):
        await cookies.resolve_stored("row", store)
    assert store.load("row") == old
    result = await cookies.resolve_stored("row", store)
    assert result.cookie is None and not result.recovered
    assert result.session.browser_session_id == "bsid-1"
    assert result.session.extra == {"csrf": "old-csrf"}
    bound = store.load("row")
    assert bound != old and cookies.load(bound) == result.session
    assert await cookies.resolve_stored("row", store) == result
    assert store.load("row") == bound and online.call_count == 3


@respx.mock
async def test_simultaneous_first_bind_keeps_both_requests_live(cookies, existing, store):
    existing()
    both = asyncio.Barrier(2)

    async def concurrent(request):
        await asyncio.wait_for(both.wait(), 3)
        return httpx.Response(200, json=ACTIVE)

    respx.post(SESSION_URL).mock(side_effect=concurrent)
    first, second = await asyncio.gather(
        cookies.resolve_stored("row", store), cookies.resolve_stored("row", store)
    )
    assert first.session == second.session == cookies.load(store.load("row"))


@pytest.mark.parametrize("status", [401, 403, 503])
@respx.mock
async def test_rotated_before_online_failure_and_restart(
    status, cookies, existing, store, sso, token_response
):
    old = cookies.load(existing(near_expiry=True))
    fresh = token_response(refresh_token="rotated")
    refresh = respx.post(TOKEN_URL).respond(200, json=fresh)
    check = respx.post(SESSION_URL).respond(status)
    with pytest.raises({401: ReauthRequired, 403: Forbidden, 503: Retryable}[status]):
        await cookies.resolve_stored("row", store)
    current = cookies.load(store.load("row"))
    assert current.refresh_token == "rotated"
    assert current.auth_expires_at == old.auth_expires_at
    assert current.extra == old.extra and current.browser_session_id == "bsid-1"
    restarted = CookieSessionManager(sso, CookieCipher(SECRET))
    if status == 503:
        check.respond(200, json=ACTIVE)
        assert (await restarted.resolve_stored("row", store)).session == current
    else:
        with pytest.raises({401: ReauthRequired, 403: Forbidden}[status]):
            await restarted.resolve_stored("row", store)
    assert refresh.call_count == 1 and check.call_count == 2


@respx.mock
async def test_same_row_one_rotation_each_request_online(cookies, existing, store, token_response):
    existing(near_expiry=True)
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response("new"))
    check = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    results = await asyncio.gather(*(cookies.resolve_stored("row", store) for _ in range(9)))
    assert refresh.call_count == 1 and check.call_count == len(results)
    assert all(r.session.refresh_token == "new" and r.cookie is None for r in results)


@respx.mock
async def test_multiple_cancellations_during_commit(cookies, existing, store, token_response):
    existing(near_expiry=True)
    started = asyncio.Event()
    finish = asyncio.Event()
    committed = asyncio.Event()

    async def rotate(*args):
        started.set()
        await finish.wait()
        assert store.rotate(*args)
        committed.set()

    class AsyncStore:
        lock = store.lock

        async def load(self, key):
            return store.load(key)

    database = AsyncStore()
    database.rotate = rotate
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response("new"))
    check = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    task = asyncio.create_task(cookies.resolve_stored("row", database))
    await asyncio.wait_for(started.wait(), 3)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    finish.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait_for(committed.wait(), 3)
    assert (await cookies.resolve_stored("row", database)).session.refresh_token == "new"
    assert refresh.call_count == check.call_count == 1


@pytest.mark.parametrize("stage", ["refresh", "online"])
@respx.mock
async def test_logout_during_rotation_or_online_cannot_resurrect(
    cookies, existing, store, token_response, stage
):
    existing(near_expiry=True)

    async def revoke(request):
        store.delete("row")
        return httpx.Response(200, json=token_response("new") if stage == "refresh" else ACTIVE)

    refresh = respx.post(TOKEN_URL).respond(200, json=token_response("new"))
    online = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    (refresh if stage == "refresh" else online).mock(side_effect=revoke)
    with pytest.raises(ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert store.load("row") is None
    with pytest.raises(ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert refresh.call_count == 1 and online.call_count == (stage == "online")


@pytest.mark.parametrize("near_expiry", [True, False])
@pytest.mark.parametrize(
    "changes",
    [{"browser_session_id": "other"}, {"subject_id": "feishu:user_id:other"}],
)
@respx.mock
async def test_refuse_to_switch_stored_identity(
    cookies, existing, store, token_response, near_expiry, changes
):
    before = existing(near_expiry=near_expiry, **changes)
    respx.post(TOKEN_URL).respond(200, json=token_response("new"))
    respx.post(SESSION_URL).respond(200, json=ACTIVE)
    with pytest.raises(ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert store.load("row") == before


@respx.mock
async def test_deadline_during_check_and_replacement_are_not_overwritten(sso, existing, store):
    now = int(time.time())
    cookies = CookieSessionManager(sso, CookieCipher(SECRET), now=lambda: now)
    original = existing(auth_expires_at=now + 1)

    async def expire(request):
        nonlocal now
        now += 1
        return httpx.Response(200, json=ACTIVE)

    check = respx.post(SESSION_URL).mock(side_effect=expire)
    with pytest.raises(ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert store.load("row") == original
    existing()

    async def replace_row(request):
        existing(subject_id="feishu:user_id:other")
        return httpx.Response(200, json=ACTIVE)

    check.mock(side_effect=replace_row)
    with pytest.raises(ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert cookies.load(store.load("row")).subject_id == "feishu:user_id:other"


def test_issue_stored_requires_bound_direct_session_and_accepts_large_payload(
    cookies, sso, token_response
):
    data = token_response()
    context = sso.verifier.verify(data["access_token"])
    session = BrowserSession(
        data["access_token"], "rt", context.expires_at, data["auth_expires_at"], context
    )
    extra = {"long": "a" * 4000}
    with pytest.raises(InvalidResponse):
        cookies.issue(session, extra=extra)
    issued = cookies.issue_stored(session, extra=extra)
    assert cookies.load(issued).browser_session_id == "bsid-1"
    assert cookies.load(issued).extra == extra
    with pytest.raises(ReauthRequired):
        cookies.issue_stored(replace(session, context=replace(context, raw_claims={})))
    with pytest.raises(ReauthRequired):
        cookies.issue_stored(replace(session, context=replace(context, issuer="other")))
    with pytest.raises(Forbidden):
        cookies.issue_stored(replace(session, context=replace(context, actor={"type": "obo"})))
    with pytest.raises(Forbidden):
        cookies.issue_stored(replace(session, context=replace(context, status="inactive")))


@respx.mock
async def test_stored_entry_uses_only_sid_and_does_not_return_tokens(
    cookies, store, existing, token_response
):
    existing(near_expiry=True)
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response("rotated"))
    online = respx.post(SESSION_URL).respond(200, json=ACTIVE)

    def read_key(request):
        return "row" if dict(request.scope["headers"]).get(b"cookie") == b"sid=old" else None

    source = StoredBrowser(cookies, store, read_key)
    entry = Auth(SakamotoProvider(source, authority="company"))

    async def route(req, send):
        actor = await entry.require_employee(req)
        assert actor.user.account == ACTIVE["subject_id"]
        assert actor.user is await entry.require_user(req)
        with pytest.raises(ReauthRequired):
            entry.current_cookie_session(req)
        req.scope["headers"].append(bearer("unrelated"))
        actor.require_current()
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body"})

    events = []
    await call(entry, [(b"cookie", b"sid=old")], route, events=events)
    assert not events[0].get("headers")
    with pytest.raises(ReauthRequired):
        await call(entry, [bearer(token_response()["access_token"])])
    assert cookies.load(store.load("row")).refresh_token == "rotated"
    assert refresh.call_count == online.call_count == 1


@respx.mock
async def test_bound_legacy_record_is_migrated_after_a_successful_online_check(
    sso, cookies, store, existing
):
    legacy = cookies.load(existing(browser_session_id="bsid-1"))
    manager = CookieSessionManager(sso, CookieCipher(SECRET), legacy_loader=lambda value: legacy)
    store.issue("row", "legacy", legacy.auth_expires_at)
    respx.post(SESSION_URL).respond(200, json=ACTIVE)
    assert (await manager.resolve_stored("row", store)).session == legacy
    assert cookies.load(store.load("row")) == legacy


@pytest.mark.parametrize("recheck", [200, 401, 503])
@respx.mock
async def test_rotation_while_checking_revalidates_the_new_access_token(
    sso, store, existing, token_response, recheck
):
    now = int(time.time())
    manager = CookieSessionManager(sso, CookieCipher(SECRET), now=lambda: now)
    existing(browser_session_id="bsid-1", expires_at=now + 61)
    fresh = token_response("rotated", jti="successor")
    refresh = respx.post(TOKEN_URL).respond(200, json=fresh)
    tokens = []

    async def online(request):
        nonlocal now
        tokens.append(request.headers["authorization"])
        if len(tokens) == 1:
            now += 2
            sibling = await manager.resolve_stored("row", store)
            assert sibling.session.refresh_token == "rotated"
        elif len(tokens) == 3:
            return httpx.Response(recheck, json=ACTIVE)
        return httpx.Response(200, json=ACTIVE)

    respx.post(SESSION_URL).mock(side_effect=online)
    if recheck == 200:
        checked = await manager.resolve_stored("row", store)
        assert checked.session == manager.load(store.load("row"))
    else:
        with pytest.raises({401: ReauthRequired, 503: Retryable}[recheck]):
            await manager.resolve_stored("row", store)
    assert refresh.call_count == 1
    assert tokens[0] != tokens[1] and tokens[1:] == ["Bearer " + fresh["access_token"]] * 2


@respx.mock
async def test_web_entry_binds_callback_refresh_logout_to_the_same_store(
    cookies, store, token_response
):
    web = WebAuth(StoredBrowser(cookies, store, lambda req: "row"), authority="company")
    assert web.sessions is cookies and web.sso is cookies.sso
    saved = web.start()
    exchange = respx.post(TOKEN_URL).respond(200, json=token_response())
    online = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    logout = respx.post(LOGOUT_URL).respond(200, json={})
    with pytest.raises(ReauthRequired):
        await web.callback_async("code", saved, state="wrong")
    issued = await web.callback_async("code", saved, state=saved.state, extra={"csrf": "old"})
    assert issued.cookie is None and issued.browser_session is None
    assert issued.stored_payload and issued.stored_payload not in repr(issued)
    assert cookies.load(issued.stored_payload) == issued.cookie_session
    with pytest.raises(ValueError):
        issued.to_browser_payload()
    store.issue("row", issued.stored_payload, issued.auth_expires_at)

    async def route(req, send):
        assert (await web.auth.require_employee(req)).user == issued.user

    await call(web.auth, [(b"cookie", b"sid=old")], route)
    checked = await web.refresh_async("row")
    assert checked.cookie_session.extra == {"csrf": "old"}
    assert checked.stored_payload is checked.cookie is None
    with pytest.raises(ReauthRequired):
        await web.refresh_async("missing")
    with pytest.raises(ValueError):
        web.refresh("row")
    with pytest.raises(ValueError):
        web.logout("row")
    await web.logout_async("row", scope="current")
    assert logout.calls.last.request.headers["authorization"] == "Bearer " + issued.access_token
    assert exchange.call_count == 1 and online.call_count == 3
    store.delete("row")
    with pytest.raises(ReauthRequired):
        await call(web.auth, [(b"cookie", b"sid=old")], route)


@pytest.mark.parametrize("change", ["deadline", "browser", "extra", "twice"])
@respx.mock
async def test_rechecking_does_not_follow_a_different_or_unstable_session(
    cookies, existing, store, change
):
    now = int(time.time())
    existing(browser_session_id="bsid-1", auth_expires_at=now + 500)
    calls = 0

    async def swap(request):
        nonlocal calls
        calls += 1
        new = dict(browser_session_id="bsid-1", auth_expires_at=now + 500)
        if change == "deadline":
            new.update(auth_expires_at=now + 600)
        if change == "browser":
            new.update(browser_session_id="different")
        if change == "extra":
            new.update(extra={"csrf": "replacement"})
        existing(refresh_token="rotated-" + str(calls), **new)
        return httpx.Response(200, json=ACTIVE)

    respx.post(SESSION_URL).mock(side_effect=swap)
    with pytest.raises(Retryable if change == "twice" else ReauthRequired):
        await cookies.resolve_stored("row", store)
    assert calls == (2 if change == "twice" else 1)
    assert cookies.load(store.load("row")).refresh_token == "rotated-" + str(calls)


@respx.mock
async def test_failed_conditional_commit_cannot_authorize_or_create_a_new_session(
    cookies, store, existing, token_response, monkeypatch
):
    before = existing(near_expiry=True)
    respx.post(TOKEN_URL).respond(200, json=token_response("rotated"))
    check = respx.post(SESSION_URL).respond(200, json=ACTIVE)

    def unavailable(*args):
        raise Retryable("store_unavailable", "Store unavailable")

    monkeypatch.setattr(store, "rotate", unavailable)
    with pytest.raises(Retryable) as failure:
        await cookies.resolve_stored("row", store)
    assert failure.value.unavailable and not failure.value.requires_login
    assert not check.called and store.load("row") == before


def test_memory_fixture_never_reinserts_an_expired_or_deleted_row(clock):
    store = MemorySessionStore(now=clock)
    store.issue("key", "active", 1001)
    assert store.load("key") == "active"
    clock.now = 1001
    assert store.load("key") is None
    assert not store.rotate("key", "active", "late", 1002)
    store.delete("key")
    assert not store.rotate("key", "active", "late", 1002)
