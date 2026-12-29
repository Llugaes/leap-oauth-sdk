"""Actual FastAPI and MCP example entrypoints, with a synthetic signing key."""

import pytest

from leap_oauth_sdk import Forbidden

from .conftest import ISSUER, JWKS_URL

ORIGIN = "https://app.example.com"
BOT = "example-bot"
ENTRY = "example-bot-entry"
ACCOUNT = "feishu:user_id:UserOne"


@pytest.fixture
def app_env(monkeypatch):
    for name, value in {
        "APP_ORIGIN": ORIGIN,
        "APP_NAME": "Example Reports",
        "APP_CONTACT": "owner@example.com",
        "APP_READERS": ACCOUNT,
        "AUTH_ISSUER": ISSUER,
        "FEISHU_TENANT": "tenant-test",
        "OBO_BOT_CLIENT_ID": BOT,
        "BOT_SOURCE_AUDIENCE": ENTRY,
    }.items():
        monkeypatch.setenv(name, value)


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_example_employee_route(app_env, browser_key, browser_claims, respx_mock, monkeypatch):
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from examples.resource_servers import create_api

    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    with TestClient(create_api(), base_url=ORIGIN) as client:
        anonymous = client.get("/api")
        assert anonymous.status_code == 401
        assert anonymous.headers["www-authenticate"] == (
            f'Bearer resource_metadata="{ORIGIN}/.well-known/oauth-protected-resource/api"'
        )
        for source_client in ("dyn_first", "dyn_second"):
            token = browser_key.sign(browser_claims(aud=ORIGIN + "/api", client_id=source_client))
            response = client.get("/api", headers=bearer(token))
            assert response.status_code == 200
            assert response.json() == {"status": "ready"}
        wrong_audience = browser_key.sign(browser_claims(aud=ORIGIN + "/something-else"))
        assert client.get("/api", headers=bearer(wrong_audience)).status_code == 401

    # Same signed identity with zero local grants.
    monkeypatch.delenv("APP_READERS")
    with TestClient(create_api(), base_url=ORIGIN) as client:
        assert client.get("/api", headers=bearer(token)).status_code == 403


def test_example_mcp_tool(app_env, browser_key, browser_claims, respx_mock):
    pytest.importorskip("fastapi")
    pytest.importorskip("mcp")
    from starlette.testclient import TestClient

    from examples.resource_servers import create_mcp

    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    signed = browser_key.sign(browser_claims(aud=ORIGIN + "/mcp", client_id="dyn_mcp"))
    other = browser_claims(aud=ORIGIN + "/mcp", sub="feishu:user_id:OtherReader")
    other["person"]["user_id"] = "OtherReader"
    ungranted = browser_key.sign(other)
    headers = {"Accept": "application/json, text/event-stream", **bearer(signed)}
    with TestClient(create_mcp(), base_url=ORIGIN) as client:
        metadata = client.get("/.well-known/oauth-protected-resource/mcp")
        assert metadata.json() == {"resource": ORIGIN + "/mcp", "authorization_servers": [ISSUER]}
        initialize = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 1,
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "sdk-test", "version": "1"},
            },
        }
        denied = client.post("/mcp", json=initialize)
        assert denied.status_code == 401
        assert (
            ORIGIN + "/.well-known/oauth-protected-resource/mcp"
            in (denied.headers["www-authenticate"])
        )
        assert client.post("/mcp", json=initialize, headers=bearer(ungranted)).status_code == 403
        started = client.post("/mcp", json=initialize, headers=headers)
        assert started.status_code == 200
        assert started.json()["result"]["serverInfo"]["name"] == "Example Reports"
        headers["MCP-Protocol-Version"] = started.json()["result"]["protocolVersion"]
        tools = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
            },
        )
        assert tools.json()["result"]["tools"][0]["name"] == "report_status"
        result = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "report_status", "arguments": {}},
            },
        )
        assert result.json()["result"]["content"] == [{"type": "text", "text": "ready"}]


def test_example_obo_target_and_caller(app_env, browser_key, browser_claims, respx_mock):
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from examples.obo_call import call
    from examples.resource_servers import create_obo

    target = ORIGIN + "/obo"
    upstream = {"type": "trusted_entry", "sub": BOT, "auth": "issue_token"}
    source_claims = browser_claims(
        aud=ENTRY,
        source={"channel": "feishu_bot"},
        client_id=BOT,
        act=upstream,
    )
    source = browser_key.sign(source_claims)
    act = {
        "type": "obo",
        "sub": BOT,
        "parent_aud": ENTRY,
        "parent_jti": source_claims["jti"],
        "act": upstream,
    }
    obo_claims = browser_claims(
        aud=target,
        client_id=BOT,
        source={"channel": "obo"},
        act=act,
        exp=source_claims["exp"],
    )
    delegated = browser_key.sign(obo_claims)
    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    exchange = respx_mock.post(
        ISSUER + "/api/v2/feishu/token/exchange",
        headers=bearer("synthetic-issue"),
        json={"subject_token": source, "audience": target, "purpose": "access"},
    ).respond(json={"access_token": {"token": delegated}})
    call_target = respx_mock.get(target, headers=bearer(delegated)).respond(
        json={"status": "ready"}
    )
    options = {
        "subject_token": source,
        "issue_token": "synthetic-issue",
        "issuer": ISSUER,
        "tenant": "tenant-test",
        "bot": BOT,
        "source_audience": ENTRY,
        "target": target,
    }
    assert call(**options) == {"status": "ready"}
    assert exchange.call_count == call_target.call_count == 1
    with pytest.raises(Forbidden, match="Invalid source Bot"):
        call(**{**options, "bot": "wrong-bot"})
    assert exchange.call_count == call_target.call_count == 1

    with TestClient(create_obo(), base_url=ORIGIN) as client:
        assert client.get("/obo").status_code == 401
        direct = browser_key.sign(browser_claims(aud=target))
        assert client.get("/obo", headers=bearer(direct)).status_code == 401
        assert client.get("/obo", headers=bearer(source)).status_code == 401
        denied = browser_key.sign({**obo_claims, "act": {**act, "parent_aud": "wrong-parent"}})
        assert client.get("/obo", headers=bearer(denied)).status_code == 403
        other_bot = {**upstream, "sub": "another-bot"}
        other_act = {**act, "sub": "another-bot", "act": other_bot}
        wrong_bot = browser_key.sign({**obo_claims, "client_id": "another-bot", "act": other_act})
        assert client.get("/obo", headers=bearer(wrong_bot)).status_code == 403
        missing_parent = browser_key.sign(
            {
                **obo_claims,
                "act": {key: value for key, value in act.items() if key != "act"},
            }
        )
        assert client.get("/obo", headers=bearer(missing_parent)).status_code == 403
        response = client.get("/obo", headers=bearer(delegated))
        assert response.status_code == 200
        assert response.json() == {"status": "ready"}

    invalid = browser_key.sign({**obo_claims, "act": {**act, "parent_jti": "wrong-id"}})
    exchange.respond(json={"access_token": {"token": invalid}})
    with pytest.raises(Forbidden, match="lineage"):
        call(**options)
    assert exchange.call_count == 2 and call_target.call_count == 1
