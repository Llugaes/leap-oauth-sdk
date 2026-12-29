"""Switch signed selections on a running application without replacing HTTP handlers."""

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import jwt
import pytest

from leap_oauth_sdk import (
    AppAccess,
    ConfigurationError,
    DelegatedActor,
    Forbidden,
    OAuthSDKError,
    Provider,
    PublicConfig,
    ReauthRequired,
    Resource,
    ResourceEndpoint,
    User,
    VerifiedEmployee,
    delegated_token,
    for_app,
    role_key,
)
from leap_oauth_sdk.resource import VerifiedResource

from .conftest import ISSUER, JWKS_URL

ORIGIN = "https://app.example.com"
OTHER = "https://other.example.com"
MANIFEST = "/.well-known/sakamoto-client.json"
META = "/.well-known/oauth-protected-resource"


@pytest.fixture
def selection(tmp_path, key, monkeypatch):
    for name in ("LEAP_AUTH_MANIFEST", "LEAP_AUTH_PUBLIC_KEY", "LEAP_AUTH_PROVIDERS"):
        monkeypatch.delenv(name, raising=False)
    runtime = for_app("switch-" + uuid4().hex)
    path = tmp_path / "source.jws"
    public = PublicConfig(str(path), key.private_key.public_key().public_bytes_raw(), tmp_path, 0)

    def select(revision, name):
        now = int(time.time())
        contents = dict(
            revision=revision,
            apps=[runtime.app],
            provider=name,
            minimum_sdk_version="0.6.3",
            effective_at=now - 1,
            expires_at=now + 300,
        )
        path.write_text(
            jwt.encode(
                contents, key.private_key, algorithm="EdDSA", headers={"typ": "leap-provider-v1"}
            ),
            encoding="ascii",
        )
        runtime.refresh()

    yield runtime, public, select
    runtime.configure(None)


class Opaque:
    authority = OTHER
    credential_headers = (b"authorization",)

    def __init__(self, audience):
        self.audience = audience

    def verify(self, token, *, allow_probe=False):
        user = User(OTHER, "Employee")
        if token == "reader":
            return VerifiedResource(VerifiedEmployee(user), client_id="local")
        if token == "delegate":
            actor = DelegatedActor(
                user, "client", "delegation", self.audience, int(time.time()) + 60, {}
            )
            return VerifiedResource(actor)
        raise ReauthRequired("bad_credential", "Wrong credential")

    async def authenticate(self, request):
        pytest.fail("Expected resource verification")


def endpoint(*, resource):
    return ResourceEndpoint(resource=resource, issuer=OTHER, auth=Resource(Opaque(resource)))


def test_late_exchange_requirement_preserves_same_revision_login(selection):
    runtime, public, select = selection
    provider = Provider(
        "other", {"app.web": lambda **kw: object(), "app.exchange": lambda **kw: "new"}
    )
    runtime.configure(public, providers=(provider,))
    select(1, "other")
    login = runtime.bind("app.web", object)
    pending = login.current()
    assert delegated_token(runtime.app, subject_token="old", target=ORIGIN + "/api") == "new"
    # Registering another supported operation must not discard stateful clients.
    assert login.current() is pending
    runtime.require("app.mcp")
    with pytest.raises(ConfigurationError, match="app.mcp"):
        runtime.snapshot()


async def test_signed_switch_pins_verifier_discovery_and_exchange(
    selection, monkeypatch, respx_mock, browser_key, browser_claims
):
    runtime, public, select = selection
    for k, v in {
        "AUTH_ISSUER": ISSUER,
        "FEISHU_TENANT": "tenant-test",
        "APP_CONTACT": "admin@example.com",
        "APP_NAME": "Reports",
    }.items():
        monkeypatch.setenv(k, v)
    handlers = {"app.api": endpoint, "app.exchange": lambda **kw: "opaque-result"}
    runtime.configure(
        public, providers=(Provider("other", handlers), Provider("partial", {"app.api": endpoint}))
    )
    access = AppAccess.api(runtime.app, resource=ORIGIN + "/api")
    runtime.require("app.exchange")
    select(1, "sakamoto")
    arrived, resume = asyncio.Event(), asyncio.Event()
    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    native = browser_key.sign(browser_claims(aud=ORIGIN + "/api"))

    async def view(scope, receive, send):
        if scope["path"] == MANIFEST:
            return await respond(send, 404)
        if scope["query_string"] == b"wait":
            arrived.set()
            await resume.wait()
        try:
            user = await access.require_user(SimpleNamespace(scope=scope))
        except OAuthSDKError as exc:
            return await respond(send, exc.status)
        await respond(send, 200, user.account)

    transport = httpx.ASGITransport(app=access.middleware(view))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
        assert (await client.get(MANIFEST)).status_code == 200
        assert (await client.get(META + "/api")).json()["authorization_servers"] == [ISSUER]
        before = {"Authorization": "Bearer " + native}
        inflight = asyncio.create_task(client.get("/api?wait", headers=before))
        try:
            await asyncio.wait_for(arrived.wait(), 3)
            select(2, "other")
            assert (await client.get(MANIFEST)).status_code == 404
            assert (await client.get(META + "/api")).json()["authorization_servers"] == [OTHER]
            assert (await client.get("/api", headers=before)).status_code == 401
            reader = {"Authorization": "Bearer reader"}
            assert (await client.get("/api", headers=reader)).text == "Employee"
            assert (
                await client.get("/api", headers={"Authorization": "Bearer delegate"})
            ).status_code == 403
            select(3, "partial")
            assert runtime.snapshot().name == "other"
            assert runtime.snapshot().revision == 2
            assert (
                delegated_token(runtime.app, subject_token="person", target=ORIGIN + "/api")
                == "opaque-result"
            )
        finally:
            resume.set()
        assert (await inflight).text == "feishu:user_id:UserOne"
        select(4, "sakamoto")
        assert (await client.get(MANIFEST)).status_code == 200
        assert (await client.get("/api", headers=reader)).status_code == 401
        assert (await client.get("/api", headers=before)).status_code == 200


async def respond(send, status, text=""):
    await send({"type": "http.response.start", "status": status, "headers": []})
    await send({"type": "http.response.body", "body": text.encode()})


@pytest.mark.parametrize(
    "case", ["no_policy", "wrong_target", "wrong_actor_target", "rejected", "boolean", "ok"]
)
async def test_delegation_requires_target_and_provider_policy(selection, case):
    runtime, public, select = selection
    target = ORIGIN + "/obo"
    foreign = ORIGIN + "/other"

    async def check(actor):
        if case == "boolean":
            return False
        if case == "rejected":
            raise Forbidden("denied", "Delegation denied")

    def build(*, resource):
        return ResourceEndpoint(
            resource=foreign if case == "wrong_target" else resource,
            auth=Resource(Opaque(foreign if case == "wrong_actor_target" else resource)),
            issuer=OTHER,
            check_delegation=None if case == "no_policy" else check,
        )

    runtime.configure(public, providers=(Provider("other", {"app.obo": build}),))
    access = AppAccess.obo(runtime.app, resource=target)
    select(1, "other")

    async def view(scope, receive, send):
        request = SimpleNamespace(scope=scope)
        with pytest.raises(Forbidden):
            await access.require_user(request)
        try:
            actor = await access.require_delegated(request)
        except OAuthSDKError as exc:
            return await respond(send, exc.status)
        await respond(send, 200, actor.user.account)

    transport = httpx.ASGITransport(app=access.middleware(view))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
        response = await client.get("/obo", headers={"Authorization": "Bearer delegate"})
        assert (
            response.status_code
            == {
                "no_policy": 503,
                "wrong_target": 503,
                "wrong_actor_target": 403,
                "rejected": 403,
                "boolean": 403,
                "ok": 200,
            }[case]
        )
        if case == "ok":
            assert response.text == "Employee"
            direct = await client.get("/obo", headers={"Authorization": "Bearer reader"})
            assert direct.status_code == 403


def test_same_account_from_another_source_does_not_inherit_legacy_grant(selection):
    runtime, public, select = selection
    runtime.configure(public, providers=(Provider("other", {"app.api": endpoint}),))
    access = AppAccess.api(runtime.app, resource=ORIGIN + "/api")
    origin = User(ISSUER, "alice")
    changed = User(OTHER, "alice")
    select(1, "sakamoto")
    assert access.account_in(origin, {"alice"})
    select(2, "other")
    assert not access.account_in(changed, {"alice", role_key(origin)})
    assert access.account_in(changed, {role_key(changed)})
    assert not access.account_in(User(OTHER, "Alice"), {role_key(changed)})
    with pytest.raises(ConfigurationError):
        access.account_in(changed, "Alice,Bob")


def test_business_examples_do_not_select_or_parse_identity_providers():
    examples = Path(__file__).resolve().parents[1] / "examples"
    for path in examples.glob("*.py"):
        source = path.read_text("utf8").lower()
        for legacy in (
            "sakamoto",
            "keystone",
            "feishu",
            "nativeaccesstokenverifier",
            "resourceDeclaration",
            "auth_issuer",
            "bot_issue_token",
            "parent_aud",
            "raw_claims",
            "jwt.decode",
        ):
            assert legacy.lower() not in source, (path, legacy)


async def test_invalid_web_provider_fails_before_serving_application(selection):
    runtime, public, select = selection
    runtime.configure(public, providers=(Provider("other", {"app.web": lambda **kw: None}),))
    login = AppAccess.web(runtime.app, origin=ORIGIN)
    select(1, "other")

    async def view(*args):
        pytest.fail("Misconfigured web provider must not reach the application")

    transport = httpx.ASGITransport(app=login.middleware(view))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
        assert (await client.get("/login")).status_code == 503


def test_mcp_requires_verified_client_and_completed_local_guard(selection):
    pytest.importorskip("mcp")
    from mcp.server.fastmcp import FastMCP
    from starlette.testclient import TestClient

    class MissingClient(Opaque):
        def verify(self, token, *, allow_probe=False):
            return VerifiedResource(VerifiedEmployee(User(OTHER, "Employee")))

    runtime, public, select = selection

    def missing(*, resource):
        return ResourceEndpoint(
            resource=resource, issuer=OTHER, auth=Resource(MissingClient(resource))
        )

    runtime.configure(
        public,
        providers=(
            Provider("missing", {"app.mcp": missing}),
            Provider("other", {"app.mcp": endpoint}),
        ),
    )
    access = AppAccess.mcp(runtime.app, resource=ORIGIN + "/mcp")
    server = FastMCP("Test", stateless_http=True)
    checked = []

    async def incorrect_policy(user):
        checked.append(user.account)
        return False

    select(1, "missing")
    app = access.mcp_app(server, authorize=incorrect_policy)
    with TestClient(app, base_url=ORIGIN) as client:
        headers = {"Authorization": "Bearer reader"}
        assert client.post("/mcp", headers=headers).status_code == 401
        assert checked == []
        select(2, "other")
        assert client.post("/mcp", headers=headers).status_code == 403
        assert checked == ["Employee"]
        assert client.post("/different", headers=headers).status_code == 404
