"""Offline contract for an independently hosted web application."""

import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from leap_oauth_sdk import Auth, Forbidden, InvalidResponse, ReauthRequired, Retryable, User
from leap_oauth_sdk.keystone import KeystoneWeb

from .test_employee import call


async def no_session(request):
    return None


def web(handler, **options):
    return KeystoneWeb(
        issuer="https://sso.test/",
        client_id="app",
        client_secret="client-secret",
        authority="directory",
        load_session=options.pop("load_session", no_session),
        transport=httpx.MockTransport(handler),
        **options,
    )


@pytest.mark.parametrize("redirect", [None, "https://app.test/callback"])
async def test_independent_login_redeems_state_once_and_reuses_local_session(redirect):
    paths = []
    session = None

    def mock(request):
        paths.append(request.url.path)
        assert request.url.host == "backend.test"
        if request.url.path == "/oauth/token":
            assert request.method == "POST"
            assert (
                request.headers["authorization"]
                == "Basic " + base64.b64encode(b"app:client-secret").decode()
            )
            assert parse_qs(request.content.decode()) == {
                "grant_type": ["authorization_code"],
                "code": ["once"],
                "code_verifier": [attempt.code_verifier],
                **expected,
            }
            return httpx.Response(200, json={"access_token": "access", "token_type": "Bearer"})
        assert request.method == "GET" and request.headers["authorization"] == "Bearer access"
        return httpx.Response(
            200,
            json={
                "username": "Alex.2",
                "display_name": "Alex",
                "avatar": "icon",
                "is_admin": True,
                "email": "not-the-login@example.org",
            },
        )

    async def read(request):
        return session

    provider = web(
        mock, redirect_uri=redirect, backchannel="https://backend.test", load_session=read
    )
    entry = Auth(provider)
    attempt = provider.start()
    assert attempt.state != provider.start().state
    expected = {} if redirect is None else {"redirect_uri": [redirect]}
    url = urlsplit(attempt.url)
    assert url.netloc == "sso.test" and url.path == "/oauth/authorize"
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(attempt.code_verifier.encode()).digest()
    ).rstrip(b"=")
    assert parse_qs(url.query) == {
        "response_type": ["code"],
        "client_id": ["app"],
        "state": [attempt.state],
        "scope": ["profile"],
        "code_challenge": [challenge.decode()],
        "code_challenge_method": ["S256"],
        **expected,
    }
    assert "client-secret" not in repr(provider) + attempt.url
    pending = [attempt]

    def consume():
        return pending.pop() if pending else None

    user = await provider.callback_async("once", state=attempt.state, consume=consume)
    assert user == User("directory", "Alex.2", "Alex", avatar="icon")
    with pytest.raises(ReauthRequired):
        provider.callback("once", state=attempt.state, consume=consume)

    async def protected(request, send):
        assert await entry.require_user(request) == user
        assert not entry.current_actor(request).has_platform_owner()

    with pytest.raises(ReauthRequired):
        await call(entry, [(b"x-keystone-user", b"untrusted")], protected)
    session = user, int(time.time()) + 90
    await call(entry, [], protected)
    session = user, 1
    with pytest.raises(ReauthRequired):
        await call(entry, [], protected)
    session = User("another", "Alex.2"), int(time.time()) + 10
    with pytest.raises(ReauthRequired):
        await call(entry, [], protected)
    assert paths == ["/oauth/token", "/oauth/userinfo"]


def test_callback_denial_or_wrong_browser_does_not_exchange():
    provider = web(lambda _: pytest.fail("No exchange expected"))
    attempt = provider.start()
    with pytest.raises(Forbidden):
        provider.callback(None, state=attempt.state, consume=lambda: attempt, error="access_denied")
    for state in ("", "wrong", "员工"):
        with pytest.raises(ReauthRequired):
            provider.callback("code", state=state, consume=lambda: attempt)


@pytest.mark.parametrize(
    "response,error",
    [
        (httpx.Response(403), Forbidden),
        (httpx.Response(401), ReauthRequired),
        (httpx.Response(503), Retryable),
        (httpx.Response(302, headers={"Location": "https://other.test"}), InvalidResponse),
        (httpx.Response(200, text="not json"), InvalidResponse),
        (httpx.Response(200, json={"access_token": "bad\nvalue"}), InvalidResponse),
        (
            httpx.Response(200, json={"access_token": "secret", "token_type": "other"}),
            InvalidResponse,
        ),
        (httpx.ConnectError("synthetic"), Retryable),
    ],
)
def test_exchange_errors_stay_local(response, error):
    def mock(request):
        assert request.url.host == "sso.test" and request.url.path == "/oauth/token"
        if isinstance(response, Exception):
            raise response
        return response

    provider = web(mock)
    attempt = provider.start()
    with pytest.raises(error) as info:
        provider.callback("code", state=attempt.state, consume=lambda: attempt)
    assert "secret" not in str(info.value)


@pytest.mark.parametrize(
    "raw", [b'{"username":" "}', b'{"username":"one","username":"two"}', b'{"email":"alex"}']
)
def test_profile_requires_one_exact_username(raw):
    def mock(request):
        if request.url.path == "/oauth/token":
            return httpx.Response(200, json={"access_token": "token"})
        return httpx.Response(200, content=raw)

    provider = web(mock)
    attempt = provider.start()
    with pytest.raises(InvalidResponse):
        provider.callback("code", state=attempt.state, consume=lambda: attempt)


@pytest.mark.parametrize(
    "options",
    [
        {"backchannel": "http://internal.test"},
        {"backchannel": "https://user@sso.test"},
        {"backchannel": "https://sso.test/private"},
        {"redirect_uri": "https://app.test:444/callback"},
        {"redirect_uri": "https://app.test/callback?state=oops"},
        {"redirect_uri": "https://app.test/callback#fragment"},
    ],
)
def test_pinned_backchannel_and_registered_https_callbacks(options):
    with pytest.raises(ValueError):
        web(None, **options)
