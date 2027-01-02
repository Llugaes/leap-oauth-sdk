"""One legacy relay handler, two signed issuers and a single permission store."""

import json
import re
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import Forbidden, Provider, RelayLogin, company_account
from leap_oauth_sdk.relay_actions import APPROVAL
from leap_oauth_sdk.relay_box import digest, seal
from leap_oauth_sdk.testing import employee_trust
from leap_oauth_sdk.web_http import WebReply

from .test_app_access import selection as selection_fixture
from .test_web_relay import ISSUER
from .test_web_relay import settings as relay_settings

selection = selection_fixture
settings = relay_settings


@pytest.mark.parametrize("http", [False, True])
async def test_raw_subject_never_crosses_the_relay_switch(http, selection, settings, monkeypatch):
    runtime, public, select = selection
    first, opts = settings
    origin = ("http" if http else "https") + "://app.example.com"
    secondary = "https://other.example.com"
    authority = secondary + "/workforce"
    other = Ed25519PrivateKey.generate()
    jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(other.public_key()))
    jwk.update(kid="b", alg="EdDSA")
    for key, value in {
        "AUTH_ISSUER": ISSUER,
        "FEISHU_TENANT": opts["tenant"],
        "APP_DEVELOPER": opts["developer"],
        "COOKIE_SECRET": opts["secret"],
        "LEAP_RELAY_JWKS": opts["jwks"],
        "LEAP_RELAY_STORE": opts["store"],
        "LEAP_RELAY_ALLOW_HTTP": "1" if http else "0",
    }.items():
        monkeypatch.setenv(key, value)

    def adapter(*, origin, success_path, store):
        return RelayLogin(
            origin=origin,
            success_path=success_path,
            store=store or opts["store"],
            issuer=secondary,
            developer=opts["developer"],
            secret=opts["secret"],
            jwks=json.dumps({"keys": [jwk]}),
            tenant="staff",
            allow_http=http,
            username_authority=authority,
        )

    runtime.configure(public, providers=(Provider("other", {"web.relay": adapter}),))
    select(1, "sakamoto")
    site = RelayLogin.for_app(runtime.app, origin=origin)
    grants = {"alice.dev"}
    log = []

    async def read(scope, receive, send):
        proof = await site.verified_employee(SimpleNamespace(scope=scope))
        if not proof:
            await WebReply(401).send(send)
            return
        person = company_account(proof.user)
        log.append((proof.user.authority, proof.user.account, person.username))
        await WebReply(200 if person.access_key in grants else 403).send(send)

    async def login(client, *, alternate, **extra):
        flow = (await client.get("/login")).text
        request = re.search(r'name="request" value="([^"]+)"', flow)[1]
        config = jwt.decode(request, options={"verify_signature": False})
        now = int(time.time())
        issuer = secondary if alternate else ISSUER
        claims = dict(
            iss=issuer,
            aud=config["iss"],
            tenant="staff" if alternate else "company",
            iat=now,
            exp=now + 30,
            session_exp=now + 120,
            nonce=config["nonce"],
            username="alice.dev",
            sub="alice.dev" if alternate else "feishu:user_id:one",
            central_owner=False,
            jti="unit",
            redirect_uri=origin + "/auth/callback",
        )
        typ = "leap-office-login+jwt" if http else "leap-web-login+jwt"
        raw = jwt.encode(
            {**claims, **extra},
            other if alternate else first,
            algorithm="EdDSA",
            headers={"kid": "b" if alternate else "a", "typ": typ},
        )
        return await client.post(
            "/auth/callback",
            data={"assertion": seal(raw, config["box"], origin) if http else raw},
            headers={"Origin": origin if http else issuer},
        )

    with employee_trust("group", [ISSUER + "/feishu/company", authority]):
        async with httpx.AsyncClient(
            base_url=origin, transport=httpx.ASGITransport(app=site.middleware(read))
        ) as client:
            assert (await login(client, alternate=False)).status_code == 303
            assert (await client.get("/me")).status_code == 200
            select(2, "other")
            assert (await client.get("/me")).status_code == 401
            assert (
                await login(client, alternate=True, sub="feishu:user_id:one")
            ).status_code == 403
            assert (await login(client, alternate=True, central_owner=True)).status_code == 403
            assert (await login(client, alternate=True)).status_code == 303
            assert (await client.get("/me")).status_code == 200
            if http:
                await check_confirmation(site, client, other, origin)
            grants.clear()
            assert (await client.get("/me")).status_code == 403
            select(3, "sakamoto")
            assert (await client.get("/me")).status_code == 403
            grants.add("alice.dev")
            assert (await client.get("/me")).status_code == 200
            assert log[0] == log[-1] and log[0][1] == "feishu:user_id:one"
            assert log[1] == (authority, "alice.dev", "alice.dev")


async def check_confirmation(site, client, key, origin):
    headers = client.build_request("GET", "/me").headers
    request = SimpleNamespace(
        scope={"headers": [(b"origin", origin.encode()), (b"cookie", headers["cookie"].encode())]}
    )
    args = dict(operation="Update", context={"Project": "Reports"}, payload={"access": "write"})
    intent = await site.begin_action(request, **args)
    body = jwt.decode(intent["intent"], options={"verify_signature": False})
    now = int(time.time())
    claims = dict(
        iss=body.pop("aud"),
        aud=body.pop("iss"),
        tx=body.pop("tx"),
        username="alice.dev",
        central_owner=False,
        iat=now,
        exp=now + 60,
        mode="confirm",
    )
    body.pop("iat")
    body.pop("exp")

    def approval(**changes):
        raw = jwt.encode(
            {**claims, "digest": digest(body), **changes},
            key,
            algorithm="EdDSA",
            headers={"kid": "b", "typ": APPROVAL},
        )
        return seal(raw, body["box"], origin)

    for invalid in (approval(central_owner=True), approval(username="different")):
        with pytest.raises(Forbidden):
            await site.confirm_action(request, grant=invalid, **args)
    grant = approval()
    result = await site.confirm_action(request, grant=grant, **args)
    assert result.username == "alice.dev" and not result.central_owner
    with pytest.raises(Forbidden, match="already"):
        await site.confirm_action(request, grant=grant, **args)
