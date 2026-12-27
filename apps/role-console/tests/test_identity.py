"""Exercise the console routes against a signed, synthetic OAuth and directory upstream."""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path

import httpx
import pytest
from conftest import (
    ACCOUNT,
    AUDIENCE,
    CLIENT_ID,
    ISSUER,
    ORIGIN,
    PENDING,
    SESSION,
    TENANT,
    login,
    start,
)
from fastapi import FastAPI, Request
from leap_oauth_sdk import (
    ConfigurationError,
    ReauthRequired,
)

from role_console.identity import Identity


@pytest.fixture
async def console(upstream_identity):
    issuer, identity = upstream_identity
    app = FastAPI()
    identity.install(app)

    @app.get("/who")
    async def who(request: Request):
        actor = await identity.current(request)
        issuer.proof = actor
        actor.require_current()
        assert (await identity.current(request)).user == actor.user
        return {"account": actor.user.account, "owner": actor.platform_owner}

    @app.get("/people")
    async def people(request: Request):
        await identity.current(request)
        return [asdict(row) for row in await identity.search(request, "Same Name")]

    @app.post("/selection")
    async def selection(request: Request, body: dict[str, str]):
        person = await identity.resolve(request, body["account"], body["fingerprint"])
        (await identity.current(request)).require_current()
        return asdict(person)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=ORIGIN) as client:
        yield issuer, client, app


async def test_browser_login_checks_session_owner_and_logout_origin(console):
    issuer, client, _ = console
    assert (await client.get("/who")).status_code == 401
    assert (await client.get("/people")).status_code == 401
    assert not issuer.calls
    response = await login(client, issuer)
    assert response.status_code == 303 and response.headers["location"] == "/"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert SESSION in client.cookies and PENDING not in client.cookies
    session_cookie = next(
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith(SESSION + "=")
    )
    assert all(attr in session_cookie for attr in ("HttpOnly", "Secure", "Path=/", "SameSite=lax"))
    assert all(token not in session_cookie for token in issuer.tokens | issuer.refresh_tokens)
    assert issuer.calls == ["exchange", "session"]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(console[2]), base_url=ORIGIN
    ) as other:
        token = next(iter(issuer.tokens))
        result = await other.get("/who", headers={"Authorization": f"Bearer {token}"})
        assert result.status_code == 401
    assert (await client.get("/who")).json() == {"account": ACCOUNT, "owner": True}
    assert issuer.calls.count("session") == 2
    assert issuer.proof is not None and not issuer.proof.platform_owner
    with pytest.raises(ReauthRequired, match="missing or expired"):
        issuer.proof.require_current()

    cookie_before_logout = client.cookies[SESSION]
    assert (await client.get("/auth/logout")).status_code == 405
    assert (await client.post("/auth/logout")).status_code == 403
    denied = await client.post("/auth/logout", headers={"Origin": "https://other.example"})
    assert denied.status_code == 403 and issuer.calls.count("logout") == 0
    response = await client.post("/auth/logout", headers={"Origin": ORIGIN})
    assert response.status_code == 303 and SESSION not in client.cookies
    assert issuer.calls.count("logout") == 1
    client.cookies.set(SESSION, cookie_before_logout)
    assert (await client.get("/who")).status_code == 401


async def test_wrong_browser_state_duplicate_query_and_callback_replay_are_rejected(console):
    issuer, client, app = console
    params = await start(client, issuer)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=ORIGIN) as other:
        await start(other, issuer)
        response = await other.get("/auth/callback", params=params)
        assert response.status_code == 401 and SESSION not in other.cookies
    duplicate = [*params.items(), ("state", params["state"])]
    assert (await client.get("/auth/callback", params=duplicate)).status_code == 401
    assert not issuer.calls
    assert (await client.get("/auth/callback", params=params)).status_code == 303
    assert (await client.get("/auth/callback", params=params)).status_code == 401
    assert issuer.calls.count("exchange") == 1


@pytest.mark.parametrize(
    "failure", ["delegated", "wrong-client", "signature", "expired", "revoked"]
)
async def test_callback_cannot_issue_an_untrusted_or_dead_session(console, failure):
    issuer, client, _ = console
    if failure == "delegated":
        issuer.claims["source"] = {"channel": "feishu_oauth", "exchange_channel": "obo"}
    elif failure == "wrong-client":
        issuer.claims["client_id"] = "different-client"
    elif failure == "signature":
        issuer.bad_signature = True
    elif failure == "expired":
        issuer.auth_deadline = int(time.time()) - 1
    else:
        issuer.revoked = True
    result = await login(client, issuer)
    assert result.status_code in (401, 403) and SESSION not in client.cookies
    assert PENDING not in client.cookies and issuer.calls.count("exchange") == 1


async def test_refresh_rotates_cookie_rechecks_owner_and_retains_session_during_outage(console):
    issuer, client, _ = console
    issuer.initial_ttl = 45
    issuer.owner_after_refresh = False
    assert (await login(client, issuer)).status_code == 303
    original = client.cookies[SESSION]
    issuer.offline = True
    retry = await client.get("/who")
    assert retry.status_code == 503 and client.cookies[SESSION] == original
    assert issuer.calls.count("refresh") == 1 and SESSION + "_recovery" in client.cookies
    issuer.offline = False
    refreshed = await client.get("/who")
    assert refreshed.json() == {"account": ACCOUNT, "owner": False}
    assert issuer.calls.count("refresh") == 1 and client.cookies[SESSION] != original
    assert SESSION + "_recovery" not in client.cookies


async def test_first_refresh_cannot_replace_the_browser_sign_in(console):
    issuer, client, _ = console
    issuer.initial_ttl = 45
    issuer.refresh_sid = "unrelated-browser"
    assert (await login(client, issuer)).status_code == 303
    cookie = client.cookies[SESSION]
    failure = await client.get("/who")
    assert failure.status_code == 401 and failure.json()["error"] == "browser_session_changed"
    assert client.cookies[SESSION] == cookie


async def test_exact_directory_resolution_cross_checks_same_name_and_current_binding(console):
    issuer, client, _ = console
    issuer.claims["sakamoto_platform_owner"] = "true"
    assert (await login(client, issuer)).status_code == 303
    assert (await client.get("/who")).json() == {"account": ACCOUNT, "owner": False}
    matches = (await client.get("/people")).json()
    first, second = matches
    assert first["user"]["display_name"] == second["user"]["display_name"] == "Same Name"
    assert first["user"]["account"] != second["user"]["account"]
    assert first["fingerprint"] != second["fingerprint"]
    assert first["departments"] == ["Engineering"]
    original = {"account": first["user"]["account"], "fingerprint": first["fingerprint"]}
    assert (await client.post("/selection", json=original)).json() == first
    assert issuer.lookup_account == original["account"]

    wrong = {**original, "account": second["user"]["account"]}
    denied = await client.post("/selection", json=wrong)
    assert denied.status_code == 403 and denied.json()["error"] == "directory_selection_changed"
    assert issuer.lookup_account == wrong["account"]
    issuer.people[original["account"]]["union_id"] = "new-binding"
    changed = await client.post("/selection", json=original)
    assert changed.status_code == 403 and changed.json()["error"] == "directory_selection_changed"
    issuer.people[original["account"]]["status"] = "inactive"
    inactive = await client.post("/selection", json=original)
    assert inactive.status_code == 403 and inactive.json()["error"] == "directory_employee_inactive"
    issuer.directory_status = 503
    outage = await client.post("/selection", json=original)
    assert outage.status_code == 503 and SESSION in client.cookies


def test_from_env_requires_file_backed_credentials(monkeypatch, tmp_path: Path):
    settings = {
        "AUTH_ISSUER": ISSUER,
        "AUTH_AUDIENCE": AUDIENCE,
        "AUTH_CLIENT_ID": CLIENT_ID,
        "AUTH_TENANT": TENANT,
        "AUTH_RESOURCE": ORIGIN + "/",
        "COOKIE_SECRET": "synthetic-env-secret-" * 3,
        "DIRECTORY_TOKEN": "synthetic-env-token",
    }
    for key, value in settings.items():
        monkeypatch.setenv("ROLE_CONSOLE_" + key, value)
    monkeypatch.delenv("ROLE_CONSOLE_AUTH_API_BASE_URL", raising=False)
    monkeypatch.delenv("ROLE_CONSOLE_AUTH_JWKS_URL", raising=False)
    monkeypatch.delenv("ROLE_CONSOLE_SINGLE_TENANT_STORED_SITE", raising=False)
    cookie = tmp_path / "cookie-secret"
    token = tmp_path / "reader-token"
    cookie.write_text("synthetic-file-secret-" * 3 + "\n", encoding="utf-8")
    token.write_text("synthetic-file-token\n", encoding="utf-8")
    monkeypatch.setenv("ROLE_CONSOLE_COOKIE_SECRET_FILE", str(cookie))
    monkeypatch.delenv("ROLE_CONSOLE_DIRECTORY_TOKEN_FILE", raising=False)
    with pytest.raises(ConfigurationError, match="DIRECTORY_TOKEN_FILE is required"):
        Identity.from_env(ORIGIN)
    monkeypatch.setenv("ROLE_CONSOLE_DIRECTORY_TOKEN_FILE", str(token))
    authority = f"{ISSUER}/feishu/{TENANT}"
    assert Identity.from_env(ORIGIN)._authority == authority
    with monkeypatch.context() as overrides:
        overrides.setenv("ROLE_CONSOLE_SINGLE_TENANT_STORED_SITE", authority + "-other")
        with pytest.raises(ConfigurationError, match="single-tenant authority"):
            Identity.from_env(ORIGIN)
        overrides.setenv("ROLE_CONSOLE_SINGLE_TENANT_STORED_SITE", authority)
        assert Identity.from_env(ORIGIN)._stored_site_issuer == ISSUER
    with pytest.raises(ConfigurationError, match="dedicated HTTPS origin"):
        Identity.from_env(ORIGIN + "/other")
    for endpoint in ("ROLE_CONSOLE_AUTH_API_BASE_URL", "ROLE_CONSOLE_AUTH_JWKS_URL"):
        with monkeypatch.context() as overrides:
            overrides.setenv(endpoint, "http://frontend.example")
            with pytest.raises(ConfigurationError, match="endpoints must use HTTPS"):
                Identity.from_env(ORIGIN)
    token.write_text("first\nsecond", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Invalid secret file"):
        Identity.from_env(ORIGIN)
