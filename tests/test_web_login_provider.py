"""Exercise the actual provider-neutral web application using a synthetic issuer."""

import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest

from leap_oauth_sdk import AppRuntime, CookieCipher, PublicConfig
from leap_oauth_sdk import runtime as runtime_module
from leap_oauth_sdk.runtime import for_app

from .conftest import ISSUER, JWKS_URL, LOGOUT_URL, SESSION_URL, TOKEN_URL

ORIGIN = "https://app.example.com"
TENANT = "tenant-test"
MANIFEST = "/.well-known/sakamoto-client.json"
CALLBACK = "/auth/callback"
SESSION = "__Host-web-session"
FLOW = "__Host-login-flow"
CLIENT = ORIGIN + MANIFEST
ACCOUNT = "feishu:user_id:UserOne"
SECRET = "synthetic-cookie-key-for-tests-only"


@pytest.fixture
def web_env(monkeypatch):
    for name, value in {
        "APP_ORIGIN": ORIGIN,
        "APP_NAME": "Example Reports",
        "APP_CONTACT": "owner@example.com",
        "AUTH_ISSUER": ISSUER,
        "FEISHU_TENANT": TENANT,
        "COOKIE_SECRET": SECRET,
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("LEAP_AUTH_PUBLIC_KEY", "LEAP_AUTH_MANIFEST", "LEAP_AUTH_PROVIDERS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setitem(runtime_module._apps, "reports", AppRuntime("reports"))


@pytest.fixture
def open_example(web_env):
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from examples.web_login import create_app

    def open_client():
        return TestClient(create_app(), base_url=ORIGIN, follow_redirects=False)

    return open_client


def _begin(client, *, issuer=ISSUER):
    response = client.get("/login")
    assert response.status_code == 303
    assert response.headers["cache-control"] == "no-store"
    flow_cookie = response.headers["set-cookie"]
    assert flow_cookie.startswith(FLOW + "=")
    assert all(
        part in flow_cookie for part in ("HttpOnly", "Secure", "SameSite=Lax", "Max-Age=300")
    )
    target = urlsplit(response.headers["location"])
    assert target._replace(query="").geturl() == issuer + "/api/oauth/authorize"
    query = parse_qs(target.query)
    assert query["client_id"] == query["resource"] == [CLIENT]
    assert query["redirect_uri"] == [ORIGIN + CALLBACK]
    assert query["code_challenge_method"] == ["S256"]
    assert query["allow_login"] == ["1"]
    return query["state"][0], query["code_challenge"][0]


def _manifest(client):
    response = client.get(MANIFEST)
    assert response.status_code == 200
    assert response.json() == {
        "client_id": CLIENT,
        "client_name": "Example Reports",
        "contacts": ["owner@example.com"],
        "redirect_uris": [ORIGIN + CALLBACK],
        "resources": [],
    }
    head = client.head(MANIFEST)
    assert head.status_code == 200 and head.content == b""
    assert head.headers["content-length"] == response.headers["content-length"]


def _legacy_cookie(access_token, expires_at, *, deadline=None):
    """The default 0.6.3 CookieSessionManager envelope."""
    return CookieCipher(SECRET).encrypt(
        {
            "v": 1,
            "sub": ACCOUNT,
            "at": access_token,
            "rt": "legacy-refresh",
            "exp": expires_at,
            "aexp": deadline if deadline is not None else int(time.time()) + 3600,
            "x": {},
        }
    )


def test_web_example_login_online_session_and_logout(
    open_example, browser_key, token_response, respx_mock
):
    body = token_response(aud=CLIENT, client_id=CLIENT)
    token = body["access_token"]
    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    exchange = respx_mock.post(TOKEN_URL).respond(json=body)
    session = respx_mock.post(SESSION_URL, headers={"Authorization": "Bearer " + token})
    session.respond(json={"active": True, "subject_id": ACCOUNT, "audience": CLIENT})
    logout = respx_mock.post(
        LOGOUT_URL, headers={"Authorization": "Bearer " + token}, json={"scope": "current"}
    ).respond(status_code=204)

    with open_example() as client:
        _manifest(client)
        missing = client.get("/me")
        assert missing.status_code == 401 and missing.headers["cache-control"] == "no-store"
        assert client.head("/login").status_code == 405
        state, challenge = _begin(client)
        saved_flow = client.cookies[FLOW]
        finished = client.get(CALLBACK, params={"code": "code-from-issuer", "state": state})
        assert finished.status_code == 303 and finished.headers["location"] == "/me"
        assert len(finished.headers.get_list("set-cookie")) == 2
        assert FLOW not in client.cookies
        assert exchange.call_count == 1
        form = parse_qs(exchange.calls.last.request.content.decode("ascii"))
        verifier = form.pop("code_verifier")[0].encode("ascii")
        checksum = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=")
        assert challenge == checksum.decode("ascii")
        assert form == {
            "grant_type": ["authorization_code"],
            "code": ["code-from-issuer"],
            "client_id": [CLIENT],
            "redirect_uri": [ORIGIN + CALLBACK],
            "resource": [CLIENT],
        }
        assert finished.headers["referrer-policy"] == "no-referrer"
        old_cookie = client.cookies[SESSION]
        assert CookieCipher(SECRET).decrypt(old_cookie)["at"] == token

        ok = client.get("/me")
        assert ok.json() == {
            "account": ACCOUNT,
            "name": "User One",
            "email": "user@example.com",
        }
        assert ok.headers["cache-control"] == "no-store"
        assert session.call_count == 1
        session.respond(status_code=503)
        failed = client.get("/me")
        assert failed.status_code == 503 and failed.headers["retry-after"] == "1"
        assert "set-cookie" not in failed.headers and client.cookies[SESSION] == old_cookie
        session.respond(json={"active": True, "subject_id": ACCOUNT, "audience": CLIENT})
        assert client.get("/me").status_code == 200 and session.call_count == 3

        replay = client.get(
            CALLBACK,
            params={"code": "replay", "state": state},
            headers={"Cookie": f"{FLOW}={saved_flow}"},
        )
        assert replay.status_code == 400 and exchange.call_count == 1
        assert (
            client.post("/logout", headers={"Origin": "https://other.example.com"}).status_code
            == 403
        )
        assert client.post("/logout").status_code == 403
        assert logout.call_count == 0
        assert client.post("/logout", headers={"Origin": ORIGIN}).status_code == 204
        assert logout.call_count == 1 and SESSION not in client.cookies
        assert client.get("/me").status_code == 401
        session.respond(json={"active": False})
        rejected = client.get("/me", headers={"Cookie": f"{SESSION}={old_cookie}"})
        assert rejected.status_code == 401 and session.call_count == 4


@pytest.mark.parametrize(
    ("callback_kind", "status"),
    [("wrong-state", 401), ("no-state", 401), ("cancelled", 400), ("duplicate", 400)],
)
def test_pending_flow_is_spent_even_when_incorrect(open_example, respx_mock, callback_kind, status):
    exchange = respx_mock.post(TOKEN_URL).respond(status_code=500)
    with open_example() as client:
        state, _ = _begin(client)
        params = {
            "wrong-state": [("code", "code"), ("state", "wrong")],
            "no-state": [("code", "code")],
            "cancelled": [("error", "access_denied"), ("state", state)],
            "duplicate": [("code", "first"), ("code", "second"), ("state", state)],
        }[callback_kind]
        assert client.get(CALLBACK, params=params).status_code == status
        assert client.get(CALLBACK, params={"code": "right", "state": state}).status_code == 400
    assert not exchange.called


def test_legacy_cookie_refreshes_without_relogin(
    open_example, token_response, browser_key, browser_claims, respx_mock
):
    now = int(time.time())
    expired = browser_key.sign(
        browser_claims(
            aud=CLIENT,
            client_id=CLIENT,
            browser_sid="bsid-1",
            exp=now - 30,
            iat=now - 300,
            nbf=now - 300,
        )
    )
    refreshed = token_response("rotated-refresh", aud=CLIENT, client_id=CLIENT)
    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    exchange = respx_mock.post(TOKEN_URL).respond(status_code=503)
    online = respx_mock.post(SESSION_URL).respond(
        json={"active": True, "subject_id": ACCOUNT, "audience": CLIENT}
    )

    with open_example() as client:
        old = _legacy_cookie(expired, now - 30)
        client.cookies.set(SESSION, old, domain="app.example.com", path="/")
        unavailable = client.get("/me")
        assert unavailable.status_code == 503 and "set-cookie" not in unavailable.headers
        assert client.cookies[SESSION] == old
        exchange.respond(json=refreshed)
        assert client.get("/me").json() == {
            "account": ACCOUNT,
            "name": "User One",
            "email": "user@example.com",
        }
        form = parse_qs(exchange.calls.last.request.content.decode("ascii"))
        assert form == {
            "grant_type": ["refresh_token"],
            "client_id": [CLIENT],
            "resource": [CLIENT],
            "refresh_token": ["legacy-refresh"],
        }
        assert exchange.call_count == 2
        assert client.cookies[SESSION] != old
        assert CookieCipher(SECRET).decrypt(client.cookies[SESSION])["rt"] == "rotated-refresh"
        assert client.get("/me").status_code == 200
        assert online.call_count == 2 and exchange.call_count == 2


def test_running_application_rejects_old_flow_and_outbound_cookie_after_switch(
    open_example, monkeypatch, key, tmp_path, browser_key, browser_claims, respx_mock
):
    now = int(time.time())
    path = tmp_path / "provider.jws"
    runtime = for_app("reports")
    config = PublicConfig(str(path), key.private_key.public_key().public_bytes_raw(), tmp_path, 0)

    def select(revision):
        document = {
            "revision": revision,
            "apps": ["reports"],
            "provider": "sakamoto",
            "minimum_sdk_version": "0.6.0",
            "effective_at": now - 1,
            "expires_at": now + 300,
        }
        path.write_text(
            jwt.encode(
                document, key.private_key, algorithm="EdDSA", headers={"typ": "leap-provider-v1"}
            ),
            encoding="ascii",
        )
        runtime.refresh()
        assert runtime.snapshot().revision == revision

    runtime.configure(config)
    select(1)
    new_issuer = "https://next-auth.example.com"
    token = browser_key.sign(browser_claims(aud=CLIENT, client_id=CLIENT, exp=now + 30))
    with open_example() as client:
        stale, _ = _begin(client)
        client.cookies.set(SESSION, _legacy_cookie(token, now + 30))
        monkeypatch.setenv("AUTH_ISSUER", new_issuer)
        select(2)
        assert runtime.snapshot().revision == 2
        assert client.get(CALLBACK, params={"code": "old-code", "state": stale}).status_code == 400
        assert client.get("/me").status_code == 401
        assert client.post("/logout", headers={"Origin": ORIGIN}).status_code == 204
        assert not respx_mock.calls
        state, _ = _begin(client, issuer=new_issuer)
        assert state != stale


def test_without_tenant_only_manifest_remains(open_example, monkeypatch):
    for required_by_login in ("FEISHU_TENANT", "AUTH_ISSUER", "COOKIE_SECRET"):
        monkeypatch.delenv(required_by_login)
    with open_example() as client:
        _manifest(client)
        assert client.get("/login").status_code == 404
        assert client.get(CALLBACK).status_code == 404
        assert client.post("/logout").status_code == 404
        assert client.get("/me").status_code == 404
