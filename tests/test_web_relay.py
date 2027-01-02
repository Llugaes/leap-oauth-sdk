"""Exercise the isolated browser flow over real HTTP messages, signatures and cookies."""

import asyncio
import json
import re
import secrets
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import ConfigurationError, RelayLogin, employee_account
from leap_oauth_sdk.web_http import WebReply

ORIGIN = "https://app.example.com"
ISSUER = "https://auth.example.com"
CALLBACK = "/auth/callback"
SESSION = "__Host-leap-relay-session"
NAVIGATE = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}


@pytest.fixture
def settings(tmp_path):
    key = Ed25519PrivateKey.generate()
    public = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(key.public_key()))
    public.update(kid="a", alg="EdDSA")
    options = dict(
        issuer=ISSUER,
        origin=ORIGIN,
        tenant="company",
        developer="alice.dev",
        secret=secrets.token_urlsafe(48),
        store=str(tmp_path / "web.db"),
        jwks=json.dumps({"keys": [public]}),
    )
    return key, options


def site(options):
    login = RelayLogin(**options)

    async def application(scope, receive, send):
        proof = await login.verified_employee(SimpleNamespace(scope=scope))
        if proof is None:
            await WebReply(401).send(send)
            return
        await WebReply.json(
            200,
            {
                "key": employee_account(proof.user),
                "binding": proof.binding,
                "owner": proof.owner_check(),
                "expiry": proof.expires_at,
            },
        ).send(send)

    return httpx.AsyncClient(
        base_url=ORIGIN, transport=httpx.ASGITransport(app=login.middleware(application))
    )


async def test_browser_callback_failure_offers_a_fresh_login_and_preserves_api_errors(settings):
    async with site(settings[1]) as app:
        page = await app.get("/login")
        assert "正在前往公司登录" in page.text
        assert "document.forms[0].submit()" in page.text
        assert "使用公司账号登录" not in page.text
        assert "style-src 'nonce-" in page.headers["content-security-policy"]
        posted = {"assertion": "sensitive-input"}
        error = await app.post(CALLBACK, data=posted, headers={"Accept": "text/html"})
        assert error.status_code == 403 and 'href="/login"' in error.text
        assert "sensitive-input" not in error.text and "relay_login_invalid" in error.text
        assert "no-store" in error.headers["cache-control"]
        api = await app.post(CALLBACK, data=posted)
        assert api.status_code == 403 and api.json() == {"error": "relay_login_invalid"}


async def begin(app):
    page = await app.get("/login")
    assert "no-store" in page.headers["cache-control"]
    encoded = re.search(r'name="request" value="([^"]+)"', page.text)[1]
    flow = jwt.decode(encoded, options={"verify_signature": False})
    now = int(time.time())
    return dict(
        iss=ISSUER,
        aud=flow["iss"],
        iat=now,
        exp=now + 45,
        session_exp=now + 300,
        sub="feishu:user_id:one",
        tenant="company",
        redirect_uri=ORIGIN + CALLBACK,
        nonce=flow["nonce"],
        jti="single-use",
        username="alice.dev",
        central_owner=True,
        binding="union-one",
    )


def submit(client, key, claims, *, origin=ISSUER, typ="leap-web-login+jwt"):
    token = jwt.encode(claims, key, algorithm="EdDSA", headers={"kid": "a", "typ": typ})
    return client.post(CALLBACK, data={"assertion": token}, headers={"Origin": origin})


async def test_only_one_worker_accepts_a_login_even_with_two_signed_responses(settings):
    key, options = settings
    async with site(options) as a, site(options) as b:
        claims = await begin(a)
        b.cookies.update(a.cookies)
        results = await asyncio.gather(
            submit(a, key, claims), submit(b, key, {**claims, "jti": "second"})
        )
        assert sorted(r.status_code for r in results) == [303, 403]
        winner, other = (a, b) if results[0].status_code == 303 else (b, a)
        other.cookies.update(winner.cookies)
        assert (await other.get("/me")).json() == dict(
            key="alice.dev", binding="union-one", owner=True, expiry=claims["session_exp"]
        )
        assert (await winner.post("/logout", headers={"Origin": ISSUER})).status_code == 403
        assert (await winner.post("/logout", headers={"Origin": ORIGIN})).status_code == 204
        assert (await other.get("/me")).status_code == 401
        assert (await winner.get("/me", headers=NAVIGATE)).status_code == 401


async def test_relay_allows_small_issuer_clock_drift_but_not_expired_or_early_proof(settings):
    key, options = settings
    async with site(options) as client:
        claims = await begin(client)
        now = int(time.time())
        for invalid in (
            {"iat": now + 60, "exp": now + 90},
            {"iat": now - 30, "exp": now - 1, "session_exp": now + 60},
            {"nbf": now + 3},
        ):
            assert (await submit(client, key, {**claims, **invalid})).status_code == 403

        claims.update(iat=now + 3, exp=now + 48, session_exp=now + 303)
        assert (await submit(client, key, claims)).status_code == 303
        assert (await client.get("/me")).json()["expiry"] <= int(time.time()) + 300


async def test_expiry_and_owner_changes_require_fresh_proof(settings, monkeypatch):
    key, options = settings
    async with site(options) as client:
        claims = await begin(client)
        assert (await submit(client, key, claims)).status_code == 303
        with monkeypatch.context() as clock:
            clock.setattr(time, "time", lambda: claims["session_exp"] + 1)
            assert (await client.get("/me")).status_code == 401
        if SESSION in client.cookies:
            client.cookies.delete(SESSION)
        assert (await client.post("/me", headers=NAVIGATE)).status_code == 401
        assert (await client.get("/me")).status_code == 401
        assert (await client.get("/me", headers=NAVIGATE)).headers["location"] == "/login"
        new = await begin(client)
        new.update(central_owner=False, binding=None)
        assert (await submit(client, key, new)).status_code == 303
        assert (await client.get("/me")).json()["owner"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"iss": ORIGIN},
        {"aud": "other"},
        {"aud": ["other"]},
        {"exp": 0},
        {"exp": 4102444800},
        {"session_exp": 4102444800},
        {"tenant": "elsewhere"},
        {"nonce": "other"},
        {"redirect_uri": ORIGIN + "/elsewhere"},
        {"central_owner": "true"},
        {"binding": " "},
        {"username": "Admin"},
        {"sub": "feishu:user_id:"},
        {"sub": "service"},
    ],
)
async def test_invalid_claim_does_not_consume_valid_request(settings, change):
    key, options = settings
    async with site(options) as client:
        claims = await begin(client)
        assert (await submit(client, key, {**claims, **change})).status_code == 403
        assert (await submit(client, key, claims)).status_code == 303


async def test_purpose_source_and_key_must_all_match(settings):
    key, options = settings
    async with site(options) as client:
        claims = await begin(client)
        assert (await submit(client, key, claims, typ="at+jwt")).status_code == 403
        assert (await submit(client, key, claims, origin="null")).status_code == 403
        assert (await submit(client, Ed25519PrivateKey.generate(), claims)).status_code == 403
        assert (await client.get(CALLBACK)).status_code == 405
        assert (await client.get("/me")).status_code == 401


def test_issuer_trust_and_storage_are_explicit(settings):
    key, options = settings
    private = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(key))
    private.update(kid="a")
    for override in [
        {"success_path": "//other"},
        {"store": "local.db"},
        {"jwks": '{"keys":[]}'},
        {"jwks": json.dumps({"keys": [private]})},
    ]:
        with pytest.raises(ConfigurationError):
            RelayLogin(**{**options, **override})


async def test_relay_receives_one_employee_proof_without_backchannel(settings, monkeypatch):
    from leap_oauth_sdk import CompanyAccount, Forbidden, company_account

    key, options = settings
    monkeypatch.setenv(
        "LEAP_EMPLOYEE_TRUST",
        json.dumps(
            {
                "scope": "example",
                "authorities": [ISSUER + "/feishu/company"],
                "location": "relay",
            }
        ),
    )
    old = {"scope": "example", "revision": 5, "generation": 0}
    new = {"scope": "example", "revision": 7, "generation": 1}
    async with site(options) as a, site(options) as b:
        first = await begin(a)
        assert (await submit(a, key, first)).status_code == 403
        assert (await submit(a, key, dict(first, employment=old))).status_code == 303
        assert (await a.get("/me")).json()["owner"]
        second = await begin(b)
        assert (
            await submit(b, key, dict(second, employment=new, central_owner=False))
        ).status_code == 303
        assert not (await b.get("/me")).json()["owner"]
        with pytest.raises(Forbidden, match="newer"):
            await a.get("/me")
        login = RelayLogin(**options)
        raw = b.build_request("GET", "/me").headers["cookie"]
        request = SimpleNamespace(scope={"headers": [(b"cookie", raw.encode())]})
        proof = await login.verified_employee(request)
        assert company_account(proof.user) == CompanyAccount("example", "alice.dev", 1)
        assert (await a.post("/logout", headers={"Origin": ORIGIN})).status_code == 204
        replay = await begin(a)
        assert (await submit(a, key, dict(replay, employment=old))).status_code == 403
        assert not (await b.get("/me")).json()["owner"]


async def test_rehired_relay_requires_employment_proof_even_with_a_fresh_login(settings):
    from leap_oauth_sdk.testing import employee_trust

    key, options = settings
    with employee_trust("group", [ISSUER + "/feishu/company"], generations={"alice.dev": 1}):
        async with site(options) as client:
            claims = await begin(client)
            assert (await submit(client, key, claims)).status_code == 403
            assert (await client.get("/me")).status_code == 401
            employment = {"scope": "group", "generation": 1, "revision": 1}
            assert (
                await submit(client, key, dict(claims, employment=employment))
            ).status_code == 303
            assert (await client.get("/me")).json()["owner"] is False
