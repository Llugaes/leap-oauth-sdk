"""Exercise the console routes against a signed, synthetic OAuth and directory upstream."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import (
    BrowserClientConfig,
    BrowserSSO,
    LeapAuthConfig,
)
from leap_oauth_sdk.native import DirectoryClient

from role_console.identity import CurrentEmployee, Identity

ISSUER = "https://issuer.example"
ORIGIN = "https://console.example"
AUDIENCE = "role-console-example"
CLIENT_ID = ORIGIN + "/auth/callback"
TENANT = "tenant-example"
AUTHORITY = f"{ISSUER}/feishu/{TENANT}"
ACCOUNT = "feishu:user_id:AliceOne"
SESSION = "__Host-role_console_session"
PENDING = "__Host-role_console_pending"


def owner_rules(owners):
    return {"owners": owners, "developers": [], "apps": {}}


def historical_document(roster, rules, revision, now, *, legacy):
    """Create fixtures using the signing contract before the role retirement."""
    claims = dict(rules, revision=revision, provider="sakamoto", effective_at=now)
    if legacy:
        claims["expires_at"] = now + 7 * 86400
    typ = "leap-roles-v1" if legacy else "leap-roles-v2"
    return jwt.encode(claims, roster.key, algorithm="EdDSA", headers={"typ": typ}).encode()


def profile(user_id: str, *, status: str = "active") -> dict[str, Any]:
    return {
        "person_key": f"feishu:user_id:{user_id}",
        "user_id": user_id,
        "union_id": f"union-{user_id}",
        "name": "Same Name",
        "email": f"{user_id}@example.test",
        "avatar_url": None,
        "department_path": [{"id": "team-id", "name": "Engineering"}],
        "status": status,
    }


class Issuer:
    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(self.key.public_key()))
        self.jwk.update(kid="test-key", alg="EdDSA", use="sig")
        self.calls: list[str] = []
        self.tokens: set[str] = set()
        self.codes: dict[str, str] = {}
        self.refresh_tokens: set[str] = set()
        self.people = {
            row["person_key"]: row
            for row in (
                profile("AliceOne"),
                profile("AliceTwo"),
                profile("Other", status="unknown"),
            )
        }
        self.lookup_account: str | None = None
        self.claims: dict[str, Any] = {}
        self.owner_after_refresh = True
        self.initial_ttl = 300
        self.auth_deadline = int(time.time()) + 3600
        self.refresh_sid = "synthetic-browser"
        self.revoked = False
        self.bad_signature = False
        self.offline = False
        self.directory_status = 200
        self.proof: CurrentEmployee | None = None

    def add_code(self, state: str, challenge: str) -> str:
        code = "code-" + state
        self.codes[code] = challenge
        return code

    def _issue(self, refreshing: bool) -> httpx.Response:
        now = int(time.time())
        sequence = len(self.tokens) + 1
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": ACCOUNT,
            "jti": f"test-{sequence}",
            "ver": "sakamoto_feishu_access_token.v2",
            "purpose": "access",
            "iat": now,
            "nbf": now,
            "exp": now + (300 if refreshing else self.initial_ttl),
            "client_id": CLIENT_ID,
            "feishu_tenant": TENANT,
            "source": {"channel": "feishu_oauth"},
            "person": {
                "user_id": "AliceOne",
                "union_id": "union-AliceOne",
                "status": "active",
                "name": "Same Name",
                "email": "alice@example.test",
            },
            "browser_sid": self.refresh_sid if refreshing else "synthetic-browser",
            "sakamoto_platform_owner": self.owner_after_refresh if refreshing else True,
            **self.claims,
        }
        key = Ed25519PrivateKey.generate() if self.bad_signature else self.key
        access = jwt.encode(
            claims, key, algorithm="EdDSA", headers={"kid": "test-key", "typ": "at+jwt"}
        )
        refresh = f"brt1.synthetic-{sequence}"
        self.tokens.add(access)
        self.refresh_tokens.add(refresh)
        return httpx.Response(
            200,
            json={
                "access_token": access,
                "refresh_token": refresh,
                "token_type": "Bearer",
                "auth_expires_at": self.auth_deadline,
            },
        )

    def _exchange(self, request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        form = {key: value[0] for key, value in parse_qs(request.content.decode()).items()}
        assert form["client_id"] == CLIENT_ID and form["resource"] == ORIGIN + "/"
        refreshing = form["grant_type"] == "refresh_token"
        if refreshing:
            self.calls.append("refresh")
            token = form["refresh_token"]
            if token not in self.refresh_tokens or self.revoked:
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.refresh_tokens.remove(token)
        else:
            self.calls.append("exchange")
            assert form["grant_type"] == "authorization_code"
            assert form["redirect_uri"] == ORIGIN + "/auth/callback"
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            if self.codes.pop(form["code"], None) != challenge:
                return httpx.Response(400, json={"error": "invalid_grant"})
        return self._issue(refreshing)

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert str(request.url).startswith(ISSUER + "/")
        path = request.url.path
        if path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [self.jwk]})
        if path == "/api/oauth/token":
            return self._exchange(request)
        if path.startswith("/api/identity/browser/"):
            assert request.method == "POST"
            assert request.headers["Authorization"].removeprefix("Bearer ") in self.tokens
            if path.endswith("/session"):
                self.calls.append("session")
                if self.offline:
                    return httpx.Response(503)
                return httpx.Response(
                    200,
                    json={
                        "active": not self.revoked,
                        "subject_id": ACCOUNT,
                        "audience": AUDIENCE,
                    },
                )
            assert path.endswith("/logout") and json.loads(request.content) == {"scope": "browser"}
            self.calls.append("logout")
            self.revoked = True
            return httpx.Response(204)
        assert path.startswith("/api/v2/feishu/users/")
        assert request.headers["Authorization"] == "Bearer synthetic-directory-reader"
        if path.endswith("/search"):
            self.calls.append("search")
            assert request.method == "GET" and request.url.params["q"] == "Same Name"
            data = {"items": list(self.people.values()), "has_more": False}
        else:
            assert path.endswith("/resolve") and request.method == "POST"
            self.calls.append("resolve")
            locator = json.loads(request.content)
            assert set(locator) == {"person_key"}
            self.lookup_account = locator["person_key"]
            data = {"person": self.people.get(self.lookup_account)}
        return httpx.Response(self.directory_status, json=data)


@pytest.fixture
def paired():
    return False


@pytest.fixture
async def upstream_identity(paired):
    issuer = Issuer()
    async with httpx.AsyncClient(transport=httpx.MockTransport(issuer.handle)) as upstream:
        config = LeapAuthConfig(ISSUER, AUDIENCE)
        browser = BrowserClientConfig(CLIENT_ID, ORIGIN + "/auth/callback", ORIGIN + "/")
        sso = BrowserSSO(config, browser, expected_feishu_tenant=TENANT, async_http_client=upstream)
        directory = DirectoryClient(
            config, lookup_token="synthetic-directory-reader", async_http_client=upstream
        )
        identity = Identity(
            sso,
            directory,
            authority=AUTHORITY,
            cookie_secret="synthetic-secret-" * 3,
            single_tenant_stored_site=paired,
        )
        yield issuer, identity


async def start(client: httpx.AsyncClient, issuer: Issuer) -> dict[str, str]:
    response = await client.get("/auth/login")
    assert response.status_code == 303
    assert response.headers["cache-control"] == "no-store"
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(PENDING + "=") and "Max-Age=300" in cookie
    assert all(attr in cookie for attr in ("HttpOnly", "Secure", "Path=/", "SameSite=lax"))
    redirect = urlsplit(response.headers["location"])
    assert f"{redirect.scheme}://{redirect.netloc}" == ISSUER
    query = parse_qs(redirect.query)
    assert query["client_id"] == [CLIENT_ID] and query["allow_login"] == ["1"]
    assert query["code_challenge_method"] == ["S256"] and "code_verifier" not in query
    state = query["state"][0]
    return {"state": state, "code": issuer.add_code(state, query["code_challenge"][0])}


async def login(client: httpx.AsyncClient, issuer: Issuer) -> httpx.Response:
    return await client.get("/auth/callback", params=await start(client, issuer))
