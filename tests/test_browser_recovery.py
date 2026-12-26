"""Application cookie formats and browser recovery across worker boundaries."""

import time
from dataclasses import replace

import pytest
import respx

from leap_oauth_sdk import (
    Auth,
    BrowserCookie,
    CookieCipher,
    CookieCodec,
    CookieRecoveryRequired,
    CookieSession,
    CookieSessionManager,
    ReauthRequired,
    Retryable,
    SakamotoProvider,
)

from .conftest import LOGOUT_URL, SESSION_URL, TOKEN_URL
from .test_cookie_session import ACTIVE, SECRET
from .test_employee import call


def app_manager(sso, **options):
    def decode(payload):
        if payload.get("version") != "previous":
            return None
        return CookieSession(
            payload["account"],
            payload["proof"],
            payload.get("refresh", ""),
            payload.get("expiry", 0),
            auth_expires_at=payload["deadline"],
            browser_session_id=payload.get("sid"),
            extra={"csrf": payload["csrf"]},
        )

    def encode(session, identity):
        return {
            "version": "previous",
            "account": session.subject_id,
            "proof": session.access_token,
            "refresh": session.refresh_token,
            "expiry": session.expires_at,
            "deadline": session.auth_expires_at,
            "sid": session.browser_session_id,
            "csrf": session.extra["csrf"],
        }

    return CookieSessionManager(
        sso,
        CookieCipher(SECRET),
        codec=CookieCodec(decode, encode),
        preserve_session_expiry=True,
        recovery_seconds=300,
        **options,
    )


def old_session(**changes):
    now = int(time.time())
    original = CookieSession(
        ACTIVE["subject_id"],
        "old-access",
        "old-refresh",
        now - 1,
        auth_expires_at=now + 600,
        browser_session_id="bsid-1",
        extra={"csrf": "existing"},
    )
    return replace(original, **changes)


@respx.mock
def test_codec_round_trip_without_intermediate_default_format(sso, token_response):
    manager = app_manager(sso)
    previous = old_session()
    old = manager.encode(previous)
    assert manager.load(old) == previous
    assert manager.load(CookieCipher(SECRET).encrypt({"version": "previous"})) is None
    respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    respx.post(SESSION_URL).respond(200, json=ACTIVE)
    result = manager.resolve(old)
    payload = CookieCipher(SECRET).decrypt(result.cookie)
    assert payload["version"] == "previous" and payload["refresh"] == "rt-2"
    assert payload["csrf"] == "existing" and payload["deadline"] == previous.auth_expires_at
    assert manager.load(result.cookie) == result.session


@respx.mock
async def test_access_only_still_verifies_and_public_refresh_policy(sso, token_response):
    manager = app_manager(sso, refresh_when=lambda session: True)
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response())
    check = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    token = token_response()["access_token"]
    old = old_session(refresh_token="", access_token=token, expires_at=0)
    assert (await manager.resolve_async(manager.encode(old))).cookie is None
    assert check.call_count == 1 and not refresh.called
    await manager.resolve_async(
        manager.encode(replace(old, refresh_token="valid", expires_at=int(time.time()) + 200))
    )
    assert refresh.call_count == 1
    with pytest.raises(ReauthRequired):
        await manager.resolve_async(manager.encode(replace(old, browser_session_id="other")))


def browser(sso, **options):
    def serialize(value, age):
        return f"app={value}; HttpOnly; Secure; Path=/admin; Max-Age={age}".encode()

    return Auth(
        SakamotoProvider(
            BrowserCookie(app_manager(sso, **options), "app", serialize), authority="local"
        )
    )


async def run_request(auth, pairs, *, status=200, explicit=()):
    events = []

    async def route(request, send):
        if status == 503:
            with pytest.raises(Retryable) as exc:
                await auth.require_user(request)
            assert "rt-2" not in str(exc.value.to_dict())
            with pytest.raises(ReauthRequired):
                auth.current_cookie_session(request)
        else:
            await auth.require_user(request)
            assert auth.current_cookie_session(request).extra["csrf"] == "existing"
        await send({"type": "http.response.start", "status": status, "headers": list(explicit)})

    await call(auth, pairs, route, events=events)
    return [value for key, value in events[0]["headers"] if key == b"set-cookie"]


@respx.mock
async def test_retry_after_rotation_uses_browser_receipt_in_new_worker(sso, token_response):
    old = app_manager(sso).encode(old_session()).encode()
    pair = (b"cookie", b"app=" + old)
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    check = respx.post(SESSION_URL).respond(503)
    (receipt,) = await run_request(browser(sso), [pair], status=503)
    assert receipt.startswith(b"app_recovery=") and b"rt-2" not in receipt
    assert b"HttpOnly; Secure; Path=/admin;" in receipt
    retry = [pair, (b"cookie", receipt.split(b";")[0])]
    # Repeat the outage with an empty process cache. The retry cannot extend its lifetime.
    assert await run_request(browser(sso), retry, status=503) == []
    check.respond(200, json=ACTIVE)
    renewed, clear = await run_request(browser(sso), retry)
    assert clear.startswith(b"app_recovery=") and b"Max-Age=0" in clear
    value = renewed.split(b";")[0].partition(b"=")[2].decode()
    assert app_manager(sso).load(value).refresh_token == "rt-2"
    assert refresh.call_count == 1 and check.call_count == 3
    check.respond(200, json=dict(ACTIVE, active=False))
    with pytest.raises(ReauthRequired):
        await run_request(browser(sso), retry)
    assert refresh.call_count == 1


@respx.mock
async def test_receipt_is_bound_to_the_originating_cookie_and_logout_wins(sso, token_response):
    manager = app_manager(sso)
    one = (b"cookie", b"app=" + manager.encode(old_session()).encode())
    other = (b"cookie", b"app=" + manager.encode(old_session(refresh_token="other")).encode())
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    check = respx.post(SESSION_URL).respond(503)
    auth = browser(sso)
    (receipt,) = await run_request(auth, [one], status=503)
    deleted = (b"set-cookie", b"app=; Max-Age=0")
    assert await run_request(auth, [one], status=503, explicit=[deleted]) == [deleted[1]]
    check.respond(200, json=ACTIVE)
    recovery = (b"cookie", receipt.split(b";")[0])
    with pytest.raises(ReauthRequired):
        await run_request(browser(sso), [recovery])
    with pytest.raises(ReauthRequired):
        await run_request(browser(sso), [one, recovery, recovery])
    await run_request(browser(sso), [other, recovery])
    assert refresh.call_count == 2


@respx.mock
async def test_online_failure_without_rotation_cannot_issue_recovery(sso, token_response):
    manager = app_manager(sso)
    session = old_session(
        access_token=token_response()["access_token"], expires_at=int(time.time()) + 280
    )
    pair = (b"cookie", b"app=" + manager.encode(session).encode())
    respx.post(SESSION_URL).respond(503)
    assert await run_request(browser(sso), [pair], status=503) == []


@respx.mock
async def test_recovery_is_never_offered_for_mismatched_sid(sso, token_response):
    pair = (b"cookie", b"app=" + app_manager(sso).encode(old_session()).encode())
    respx.post(TOKEN_URL).respond(200, json=token_response(browser_sid="wrong"))
    check = respx.post(SESSION_URL).respond(503)
    with pytest.raises(ReauthRequired):
        await run_request(browser(sso), [pair])
    assert not check.called


@respx.mock
def test_sync_recovery_is_sealed_short_lived_and_never_consumes_spent_credentials(
    sso, token_response
):
    start = int(time.time())
    deadline = start + 45
    manager = app_manager(sso, now=lambda: start)
    old = manager.encode(old_session(auth_expires_at=deadline))
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    check = respx.post(SESSION_URL).respond(503)
    with pytest.raises(CookieRecoveryRequired) as failure:
        manager.resolve(old)
    error = failure.value
    assert error.max_age == 45
    assert error.recovery not in str(error.to_dict()) + str(error) + repr(error)
    assert manager.load(error.recovery) is None
    with pytest.raises(ReauthRequired):
        manager.resolve(old, recovery=error.recovery[:-5] + "XXXXX")

    check.respond(200, json=ACTIVE)
    restored = app_manager(sso, now=lambda: start + 15).resolve(old, recovery=error.recovery)
    assert restored.session.auth_expires_at == deadline
    assert restored.session.refresh_token == "rt-2"
    assert restored.recovered and restored.cookie
    assert refresh.call_count == 1 and check.call_count == 2


@respx.mock
def test_expired_receipt_and_expired_upstream_deadline_fail_closed(sso, token_response):
    start = int(time.time())
    manager = app_manager(sso, now=lambda: start)
    old = manager.encode(old_session())
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response())
    check = respx.post(SESSION_URL).respond(503)
    with pytest.raises(CookieRecoveryRequired) as failure:
        manager.resolve(old)
    with pytest.raises(ReauthRequired, match="Recovery window"):
        app_manager(sso, now=lambda: start + 301).resolve(old, recovery=failure.value.recovery)
    assert refresh.call_count == 1
    refresh.respond(200, json=dict(token_response(), auth_expires_at=start))
    with pytest.raises(ReauthRequired):
        app_manager(sso, now=lambda: start).resolve(old)
    assert check.call_count == 1


@respx.mock
def test_recovery_requires_opt_in_and_a_completed_rotation(sso, token_response):
    with pytest.raises(ValueError):
        CookieSessionManager(sso, CookieCipher(SECRET), recovery_seconds=-1)
    manager = CookieSessionManager(sso, CookieCipher(SECRET))
    old = manager.encode(old_session())
    refresh = respx.post(TOKEN_URL).respond(200, json=token_response())
    respx.post(SESSION_URL).respond(503)
    with pytest.raises(Retryable) as failed:
        manager.resolve(old)
    assert not isinstance(failed.value, CookieRecoveryRequired)
    refresh.respond(503)
    enabled = app_manager(sso)
    with pytest.raises(Retryable) as failed:
        enabled.resolve(enabled.encode(old_session()))
    assert not isinstance(failed.value, CookieRecoveryRequired)


@respx.mock
async def test_new_login_wins_on_successful_recovery_and_401_does_not_write(sso, token_response):
    manager = app_manager(sso)
    cookie = (b"cookie", b"app=" + manager.encode(old_session()).encode())
    respx.post(TOKEN_URL).respond(200, json=token_response())
    check = respx.post(SESSION_URL).respond(503)
    (receipt,) = await run_request(browser(sso), [cookie], status=503)
    check.respond(200, json=ACTIVE)
    explicit = (b"set-cookie", b"app=replacement; HttpOnly")
    headers = await run_request(
        browser(sso), [cookie, (b"cookie", receipt.split(b";")[0])], explicit=[explicit]
    )
    assert headers[0] == explicit[1] and len(headers) == 2
    assert headers[1].startswith(b"app_recovery=") and b"Max-Age=0" in headers[1]

    check.respond(503)
    events = []
    auth = browser(sso)

    async def route(request, send):
        with pytest.raises(Retryable):
            await auth.require_user(request)
        await send({"type": "http.response.start", "status": 401})

    await call(auth, [cookie], route, events=events)
    assert not events[0].get("headers")


@respx.mock
async def test_short_access_deadline_and_logout_using_recovery(sso, token_response):
    now = int(time.time())
    manager = app_manager(sso, now=lambda: now)
    old = manager.encode(old_session())
    new = token_response(exp=now + 20)
    refresh = respx.post(TOKEN_URL).respond(200, json=new)
    respx.post(SESSION_URL).respond(503)
    logout = respx.post(LOGOUT_URL).respond(200, json={})
    with pytest.raises(CookieRecoveryRequired) as failure:
        await manager.resolve_async(old)
    assert failure.value.max_age == 20
    receipt = failure.value.recovery
    await app_manager(sso).logout_async(old, recovery=receipt)
    app_manager(sso).logout(old, recovery=receipt)
    assert refresh.call_count == 1 and logout.call_count == 2
    for request, _ in logout.calls:
        assert request.headers["authorization"] == "Bearer " + new["access_token"]


@respx.mock
async def test_browser_recovery_requires_http_only(sso, token_response):
    from leap_oauth_sdk import InvalidResponse

    manager = app_manager(sso)
    cookie = (b"cookie", b"app=" + manager.encode(old_session()).encode())
    respx.post(TOKEN_URL).respond(200, json=token_response())
    respx.post(SESSION_URL).respond(503)
    source = BrowserCookie(manager, "app", lambda value, age: f"app={value}; Secure".encode())
    auth = Auth(SakamotoProvider(source, authority="local"))
    with pytest.raises(InvalidResponse, match="HttpOnly"):
        await run_request(auth, [cookie])
