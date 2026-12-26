"""Regression tests for the composed browser web entry."""

import pytest
import respx

from leap_oauth_sdk import BrowserCookie, CookieCipher, CookieSessionManager, ReauthRequired
from leap_oauth_sdk.web import WebAuth, WebSession

from .conftest import LOGOUT_URL, SESSION_URL, TOKEN_URL

SECRET = "s" * 32


def cookie_web(sso, *, margin: int = 60) -> WebAuth:
    manager = CookieSessionManager(sso, CookieCipher(SECRET), refresh_margin_seconds=margin)

    def serialize(value: str, age: int) -> bytes:
        return f"session={value}; HttpOnly; Secure; Path=/; Max-Age={age}".encode()

    return WebAuth(BrowserCookie(manager, "session", serialize), authority="local")


@respx.mock
def test_bearer_web_lifecycle_uses_browser_sso(sso, token_response) -> None:
    web = WebAuth(sso, authority="local")
    assert web.auth is web.auth
    assert web.sso is sso
    assert web.sessions is None
    assert web.directory is web.auth.directory
    authorization = web.start()
    exchange = respx.post(TOKEN_URL).respond(200, json=token_response())

    session = web.callback("one-time-code", authorization, state=authorization.state)

    assert exchange.call_count == 1
    assert session.user.account == "feishu:user_id:UserOne"
    assert session.browser_session is not None
    assert session.cookie is None
    assert session.to_browser_payload()["token_type"] == "Bearer"
    assert session.access_token
    assert session.refresh_token
    assert session.expires_at > 0

    respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    refreshed = web.refresh(session.refresh_token, expected_subject_id=session.identity.subject_id)
    assert refreshed.browser_session is not None
    assert refreshed.refresh_token == "rt-2"

    logout = respx.post(LOGOUT_URL).respond(200, json={})
    web.logout(refreshed.access_token, "current")
    assert logout.call_count == 1

    empty = WebSession(user=session.user, identity=session.identity)
    for name in ("access_token", "refresh_token", "expires_at"):
        with pytest.raises(RuntimeError, match="no token"):
            getattr(empty, name)
    assert empty.auth_expires_at is None


@respx.mock
def test_callback_state_is_checked_before_exchange(sso, token_response) -> None:
    web = WebAuth(sso, authority="local")
    authorization = web.start()

    with pytest.raises(ReauthRequired, match="state"):
        web.callback(
            "code",
            state="other",
            code_verifier=authorization.code_verifier,
            expected_state=authorization.state,
        )

    with pytest.raises(ReauthRequired, match="state"):
        web.callback("code", authorization)

    assert not respx.calls


@respx.mock
def test_callback_accepts_legacy_verifier_and_rejects_expected_state_mismatch(
    sso, token_response
) -> None:
    web = WebAuth(sso, authority="local")
    authorization = web.start()

    with pytest.raises(ReauthRequired, match="state"):
        web.callback(
            "code",
            code_verifier=authorization.code_verifier,
            expected_state="other",
        )

    respx.post(TOKEN_URL).respond(200, json=token_response())
    session = web.callback("code", code_verifier=authorization.code_verifier)
    assert session.browser_session is not None


@respx.mock
def test_cookie_payload_cannot_be_exposed_as_bearer_payload(sso, token_response) -> None:
    web = cookie_web(sso)
    authorization = web.start()
    with pytest.raises(ReauthRequired, match="state"):
        web.callback("code", authorization)

    respx.post(TOKEN_URL).respond(200, json=token_response())
    session = web.callback("code", authorization, state=authorization.state)
    with pytest.raises(ValueError, match="cookie sessions"):
        session.to_browser_payload()


@respx.mock
def test_cookie_web_callback_and_refresh_keep_encrypted_session(sso, token_response) -> None:
    web = cookie_web(sso, margin=3600)
    authorization = web.start()
    respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-1"))

    issued = web.callback(
        "code", authorization, state=authorization.state, extra={"csrf": "csrf-1"}
    )

    assert issued.cookie is not None
    assert issued.cookie_session is not None
    assert issued.cookie_session.extra["csrf"] == "csrf-1"

    respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))
    respx.post(SESSION_URL).respond(
        200,
        json={
            "active": True,
            "subject_id": "feishu:user_id:UserOne",
            "audience": "example-service",
        },
    )
    renewed = web.refresh(issued.cookie)

    assert renewed.cookie is not None
    assert renewed.cookie_session is not None
    assert renewed.cookie_session.refresh_token == "rt-2"
    assert renewed.user == issued.user

    revoke = respx.post(LOGOUT_URL).respond(200, json={})
    web.logout(renewed.cookie or issued.cookie, "current")
    assert revoke.call_count == 1


@respx.mock
async def test_async_web_lifecycle_and_logout(sso, token_response) -> None:
    web = cookie_web(sso)
    authorization = await web.start_async()
    respx.post(TOKEN_URL).respond(200, json=token_response())
    issued = await web.callback_async("code", authorization, state=authorization.state)

    assert issued.cookie is not None
    respx.post(SESSION_URL).respond(
        200,
        json={
            "active": True,
            "subject_id": "feishu:user_id:UserOne",
            "audience": "example-service",
        },
    )
    renewed = await web.refresh_async(issued.cookie)
    assert renewed.cookie_session is not None
    assert renewed.user == issued.user
    logout = respx.post(LOGOUT_URL).respond(200, json={})
    await web.logout_async(renewed.cookie or issued.cookie)
    assert logout.call_count == 1


@respx.mock
async def test_async_bearer_refresh_uses_expected_subject(sso, token_response) -> None:
    web = WebAuth(sso, authority="local")
    respx.post(TOKEN_URL).respond(200, json=token_response(refresh_token="rt-2"))

    refreshed = await web.refresh_async("rt-1", expected_subject_id="feishu:user_id:UserOne")

    assert refreshed.browser_session is not None
    assert refreshed.refresh_token == "rt-2"


def test_never_accept_unpaired_state_or_duplicate_verifier(sso):
    web = WebAuth(sso, authority="local")
    pending = web.start()
    for actual, expected in ((pending.state, None), (None, pending.state), ("", "")):
        with pytest.raises(ReauthRequired, match="state"):
            web.callback(
                "code",
                code_verifier=pending.code_verifier,
                state=actual,
                expected_state=expected,
            )
    with pytest.raises(ValueError):
        web.callback("code", pending, state=pending.state, code_verifier="another")
    with pytest.raises(ValueError):
        web.callback("code", pending.code_verifier, code_verifier="another")
    with pytest.raises(ReauthRequired):
        web.callback("code")


@respx.mock
async def test_begin_before_upgrade_and_exchange_with_saved_verifier(sso, token_response):
    pending = sso.start_authorization()
    web = WebAuth(sso, authority="local")
    exchange = respx.post(TOKEN_URL).respond(200, json=token_response())
    session = await web.callback_async(
        "code",
        code_verifier=pending.code_verifier,
        state=pending.state,
        expected_state=pending.state,
    )
    assert session.user.account == "feishu:user_id:UserOne"
    assert exchange.call_count == 1
