"""Common web entry and same-request confirmation in the office HTTP mode."""

import asyncio
import json
import os
import re
import secrets
import subprocess
import sys
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import AppAccess, ConfigurationError, Forbidden, RelayLogin
from leap_oauth_sdk.relay_actions import APPROVAL
from leap_oauth_sdk.relay_box import digest, seal
from leap_oauth_sdk.web_http import WebReply

SITE = "http://app.example.com"
ISSUER = "https://auth.example.com"


@pytest.fixture
def office(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    public = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(key.public_key()))
    public.update(kid="issuer", alg="EdDSA")
    for name, value in {
        "AUTH_ISSUER": ISSUER,
        "FEISHU_TENANT": "sandbox",
        "APP_DEVELOPER": "reports.dev",
        "COOKIE_SECRET": secrets.token_urlsafe(40),
        "LEAP_RELAY_JWKS": json.dumps({"keys": [public]}),
        "LEAP_RELAY_STORE": str(tmp_path / "office.db"),
        "LEAP_WEB_MODE": "relay",
        "LEAP_RELAY_ALLOW_HTTP": "1",
    }.items():
        monkeypatch.setenv(name, value)
    return key


def fingerprint(*args):
    return subprocess.run(
        [sys.executable, "-m", "leap_oauth_sdk.fingerprint", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=12,
    )


def test_release_console_matches_runtime_without_store(office, monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ORIGIN", SITE)
    expected = RelayLogin.from_env(origin=SITE).activation_code
    unused = tmp_path / "must-not-be-created.db"
    monkeypatch.setenv("LEAP_RELAY_STORE", str(unused))
    result = fingerprint()
    assert result.returncode == 0 and result.stderr == ""
    assert result.stdout == expected + "\n"
    assert re.fullmatch("[0-9a-f]{16}", expected)
    assert not unused.exists()
    monkeypatch.delenv("APP_ORIGIN")
    monkeypatch.delenv("LEAP_RELAY_STORE")
    monkeypatch.delenv("LEAP_RELAY_JWKS")
    assert fingerprint("--origin", SITE).stdout == expected + "\n"
    assert fingerprint("--origin", "http://other.example.com").stdout != result.stdout


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("APP_ORIGIN", "https://app.example.com"),
        ("APP_ORIGIN", SITE + "/extra"),
        ("APP_ORIGIN", ""),
        ("LEAP_WEB_MODE", "direct"),
        ("LEAP_RELAY_ALLOW_HTTP", "0"),
        ("COOKIE_SECRET", "bad-secret"),
    ],
)
def test_fingerprint_requires_exact_office_config(office, monkeypatch, key, value):
    monkeypatch.setenv("APP_ORIGIN", SITE)
    monkeypatch.setenv(key, value)
    result = fingerprint()
    assert result.returncode == 2 and not result.stdout
    assert result.stderr and "Traceback" not in result.stderr
    assert os.environ["COOKIE_SECRET"] not in result.stderr


def test_fingerprint_rejects_ambiguous_origin(office, monkeypatch):
    monkeypatch.setenv("APP_ORIGIN", SITE)
    assert fingerprint("--origin", SITE + ".other").returncode == 2


def test_office_requires_explicit_relay_even_with_allow_flag(office, monkeypatch):
    with pytest.raises(ConfigurationError):
        AppAccess.api("office-api", resource=SITE + "/api")
    with pytest.raises(ConfigurationError):
        AppAccess.web("office-host", origin=SITE + "/extra")
    with pytest.raises(ConfigurationError):
        _ = AppAccess.web("office-https", origin=SITE.replace("http:", "https:")).actions
    with pytest.raises(ConfigurationError):
        RelayLogin.from_env(origin=ISSUER.replace("https:", "http:"))
    monkeypatch.setenv("LEAP_RELAY_ALLOW_HTTP", "0")
    with pytest.raises(ConfigurationError):
        AppAccess.web("office-disabled", origin=SITE)
    monkeypatch.setenv("LEAP_WEB_MODE", "direct")
    monkeypatch.setenv("LEAP_RELAY_ALLOW_HTTP", "1")
    with pytest.raises(ConfigurationError):
        AppAccess.web("office-direct", origin=SITE)


@pytest.mark.parametrize("scoped", [False, True])
async def test_office_login_and_approval_share_the_live_provider(office, monkeypatch, scoped):
    evidence = {}
    if scoped:
        monkeypatch.setenv(
            "LEAP_EMPLOYEE_TRUST",
            json.dumps(
                {
                    "scope": "example",
                    "authorities": [ISSUER + "/feishu/sandbox"],
                    "location": "relay",
                }
            ),
        )
        evidence = {"employment": {"scope": "example", "generation": 0, "revision": 2}}

    async def unused(scope, receive, send):
        await WebReply(401).send(send)

    app = AppAccess.web("office-check", origin=SITE)
    other = AppAccess.web("office-replica", origin=SITE)
    assert app.actions.activation_code == other.actions.activation_code
    async with httpx.AsyncClient(
        base_url=SITE, transport=httpx.ASGITransport(app=app.middleware(unused))
    ) as http:
        response = await http.get("/login")
        assert response.status_code == 200
        assert "disabled" in response.text
        assert "使用公司账号登录" in response.text and "auth.example.com" in response.text
        nonce = re.search(r'<style nonce="([^"]+)">', response.text)[1]
        policy = response.headers["content-security-policy"]
        assert f"style-src 'nonce-{nonce}'" in policy and "unsafe-inline" not in policy
        assert f"script-src 'self' 'nonce-{nonce}'" in policy
        assert (
            "frame-ancestors 'none'" in policy and "no-store" in response.headers["cache-control"]
        )
        assert 'role="status"' in response.text and 'lang="zh-CN"' in response.text
        assert app.actions.activation_code not in response.text
        script = await http.get("/auth/relay.js")
        assert script.status_code == 200
        assert "window.LeapRelay" in script.text
        route = re.search(r'name="request" value="([^"]+)"', response.text)[1]
        flow = jwt.decode(route, options={"verify_signature": False})
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": flow["iss"],
            "iat": now,
            "exp": now + 30,
            "session_exp": now + 120,
            "tenant": "sandbox",
            "sub": "feishu:user_id:u1",
            **evidence,
            "nonce": flow["nonce"],
            "jti": "one",
            "username": "alice",
            "central_owner": True,
            "redirect_uri": SITE + "/auth/callback",
        }
        signed = jwt.encode(
            claims,
            office,
            algorithm="EdDSA",
            headers={"kid": "issuer", "typ": "leap-office-login+jwt"},
        )
        for corrupt in (signed, "AA"):
            assert (
                await http.post(
                    "/auth/callback", data={"assertion": corrupt}, headers={"Origin": SITE}
                )
            ).status_code == 403
        result = await http.post(
            "/auth/callback",
            data={"assertion": seal(signed, flow["box"], SITE)},
            headers={"Origin": SITE},
        )
        assert result.status_code == 303
        headers = http.build_request("POST", "/").headers
        assert "leap-office-" in headers["cookie"]
        req = SimpleNamespace(
            scope={"headers": [(b"origin", SITE.encode()), (b"cookie", headers["cookie"].encode())]}
        )
        args = dict(operation="更新配置", context={"项目": "预算"}, payload={"review": True})
        action = await app.actions.begin_action(req, **args)
        fields = jwt.decode(action["intent"], options={"verify_signature": False})
        tx = fields.pop("tx")
        for name in ("iat", "exp", "aud", "iss"):
            fields.pop(name)

        def approve(**update):
            data = dict(
                iss=ISSUER,
                aud=flow["iss"],
                iat=now,
                exp=now + 60,
                tx=tx,
                username="alice",
                central_owner=True,
                mode="confirm",
                digest=digest(fields),
                **evidence,
            )
            token = jwt.encode(
                {**data, **update},
                office,
                algorithm="EdDSA",
                headers={"kid": "issuer", "typ": APPROVAL},
            )
            return seal(token, flow["box"], SITE)

        for grant in (approve(exp=now), approve(aud="wrong"), approve(mode="deliver"), "AA"):
            with pytest.raises(Forbidden):
                await other.actions.confirm_action(req, grant=grant, **args)
        with pytest.raises(Forbidden):
            await other.actions.confirm_action(req, grant=approve(), **{**args, "payload": {}})
        results = await asyncio.gather(
            *(entry.actions.confirm_action(req, grant=approve(), **args) for entry in (app, other)),
            return_exceptions=True,
        )
        assert sum(isinstance(x, Forbidden) for x in results) == 1
        (decision,) = (x for x in results if not isinstance(x, BaseException))
        assert decision.username == "alice" and decision.central_owner
        if scoped:
            # Updates for unrelated employees must not sign the user out.
            newer = {"scope": "example", "generation": 0, "revision": 3}
            with pytest.raises(Forbidden):
                await other.actions.confirm_action(req, grant=approve(employment=newer), **args)
            assert (await app.require_user(req)).username == "alice"
            with pytest.raises(Forbidden):
                await other.actions.confirm_action(
                    req, grant=approve(employment={**newer, "generation": 1, "revision": 4}), **args
                )
            with pytest.raises(Forbidden):
                await app.require_user(req)
        with pytest.raises(ValueError):
            decision.deliver_secret("unexpected")
