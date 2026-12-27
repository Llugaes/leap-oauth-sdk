"""Through the same browser API used by the page, with a signed test IdP."""

import asyncio
import time
from contextlib import asynccontextmanager

import httpx
import pytest
from conftest import ACCOUNT, AUTHORITY, ISSUER, ORIGIN, login
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import AppRuntime, SharedTrust, User, role_key

from role_console.app import Access, create_app
from role_console.publisher import Publisher
from role_console.roster import Roster

APPS = {"alpha": "Alpha", "beta": "Beta"}
HEADERS = {"Origin": ORIGIN, "X-Role-Console": "1"}


@asynccontextmanager
async def running(identity, publisher, access):
    app = create_app(identity, access, publisher, interval=0.25)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=ORIGIN, headers=HEADERS
        ) as client:
            yield client


@pytest.fixture
def publisher(tmp_path):
    store = Roster(tmp_path / "roster.db", Ed25519PrivateKey.generate())
    store.initialize()
    return Publisher(store, tmp_path / "export")


async def until_published(client, revision):
    async with asyncio.timeout(5):
        while True:
            response = await client.get("/api/roster")
            assert response.status_code == 200
            data = response.json()
            if data["publication"] == "published" and data["revision"] == revision:
                return data
            await asyncio.sleep(0.03)


async def find(client):
    response = await client.post("/api/people", json={"query": "Same Name"})
    assert response.status_code == 200, response.text
    first, second = response.json()
    assert first["name"] == second["name"] and first["email"] != second["email"]
    assert first["key"] != second["key"]
    return second


def change(person, revision, action="add-dev", scope="central"):
    body = dict(
        scope=scope,
        revision=revision,
        action=action,
        key=person["key"],
        operator=role_key(User(AUTHORITY, ACCOUNT)),
    )
    if action.startswith("add-"):
        body.update(account=person["account"], fingerprint=person["fingerprint"])
    return body


def runtime(publisher, folder, app, version):
    runtime = AppRuntime(app)
    trust = SharedTrust(
        str(publisher.directory),
        b"x" * 32,
        publisher.roster.public_key,
        cache_dir=folder,
        poll_seconds=1,
        roles_version=version,
    )
    runtime.use_shared(trust, short_lived=True)
    return runtime


@pytest.mark.parametrize("paired", [False, True])
async def test_signed_login_edit_search_publish_and_revoke(
    upstream_identity, publisher, tmp_path, paired
):
    issuer, identity = upstream_identity
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        assert (await client.get("/api/roster")).status_code == 401
        assert (await client.get("/")).status_code == 200
        assert (await login(client, issuer)).status_code == 303
        data = await until_published(client, 1)
        assert data["platform_owner"] and data["me"]["account"] == ACCOUNT
        person = await find(client)
        user = User(AUTHORITY, person["account"])
        stored = User(ISSUER, person["account"])
        assert person["key"] == role_key(user)
        for seq, (scope, action, expected) in enumerate(
            [
                ("central", "add-dev", (True, True, False, False)),
                ("alpha", "exclude-dev", (False, True, False, False)),
                ("central", "add-owner", (False, True, True, True)),
                ("alpha", "inherit-dev", (True, True, True, True)),
                ("central", "remove-owner", (True, True, False, False)),
                ("beta", "add-dev", (True, True, False, False)),
                ("central", "remove-dev", (False, True, False, False)),
                ("alpha", "add-owner", (False, True, True, False)),
                ("alpha", "remove-owner", (False, True, False, False)),
                ("beta", "inherit-dev", (False, False, False, False)),
            ],
            start=1,
        ):
            body = change(person, seq, action, scope)
            response = await client.post("/api/changes", json=body)
            assert response.status_code == 200, response.text
            data = await until_published(client, seq + 1)
            assert len(data["events"]) == seq
            assert data["events"][0]["action"] == action
            assert set(data["people"]) <= {person["key"]}
            assert role_key(stored) not in str(data["rules"])
            for v in (1, 2):
                a, b = [runtime(publisher, tmp_path / f"read{seq}", app, v) for app in APPS]
                assert (
                    a.roles(user).developer,
                    b.roles(user).developer,
                    a.roles(user).owner,
                    b.roles(user).owner,
                ) == expected
                assert a.roles(user, local_owner=True).owner
                assert b.roles(user, platform_owner=True).owner
                assert a.roles(User(AUTHORITY + "/other", user.account)).owner is False
                if paired:
                    assert a.roles(stored) == a.roles(user)
                    assert b.roles(stored) == b.roles(user)
                    assert a.is_central_owner_key(role_key(stored)) == a.roles(user).central_owner
                else:
                    assert not a.roles(stored).owner and not b.roles(stored).developer
            for name in ("roles.jws", "roles-v2.jws"):
                assert b"Same Name" not in (publisher.directory / name).read_bytes()
        assert data["rules"] == {"owners": [], "developers": [], "apps": {}}
        assert data["people"] == {}
        assert (await client.post("/auth/logout")).status_code == 303
        assert (await client.get("/api/roster")).status_code == 401


async def test_conflicts_revoked_directory_and_browser_protection(upstream_identity, publisher):
    issuer, identity = upstream_identity
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        person = await find(client)
        body = change(person, 1)
        for headers in ({"Origin": "https://other.example"}, {"X-Role-Console": "0"}):
            result = await client.post("/api/changes", json=body, headers=headers)
            assert result.status_code == 403
        for replacement, status in [
            (dict(scope="bogus"), 403),
            (dict(operator="c" * 64), 409),
            (dict(key="a" * 64), 409),
            (dict(fingerprint="b" * 64), 403),
            (dict(account=ACCOUNT), 403),
            (dict(owners=[]), 422),
            (dict(action="exclude-dev", scope="alpha"), 409),
        ]:
            result = await client.post("/api/changes", json={**body, **replacement})
            assert result.status_code == status
        issuer.people[person["account"]]["status"] = "inactive"
        denied = await client.post("/api/changes", json=body)
        assert denied.status_code == 403
        issuer.people[person["account"]]["status"] = "active"
        results = await asyncio.gather(*[client.post("/api/changes", json=body) for _ in range(2)])
        assert sorted(result.status_code for result in results) == [200, 409]
        issuer.directory_status = 503
        response = await client.post("/api/changes", json=change(person, 2, "remove-dev"))
        assert response.status_code == 200
        assert len((await until_published(client, 3))["events"]) == 2
        issuer.revoked = True
        assert (await client.post("/api/changes", json=body)).status_code == 401


async def test_no_role_escalation_and_independent_operator(upstream_identity, publisher):
    issuer, identity = upstream_identity
    issuer.claims["sakamoto_platform_owner"] = False
    key = role_key(User(AUTHORITY, ACCOUNT))
    async with running(identity, publisher, Access(ORIGIN, APPS, frozenset([key]))) as client:
        await login(client, issuer)
        people = (await client.post("/api/people", json={"query": "Same Name"})).json()
        own = people[0]
        assert own["key"] == key
        assert (
            await client.post("/api/changes", json=change(own, 1, "add-owner"))
        ).status_code == 200
        await until_published(client, 2)
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        assert (await client.get("/api/roster")).status_code == 403
        assert (await client.post("/api/people", json={"query": "Same Name"})).status_code == 403
        assert (await client.post("/api/changes", json=change(own, 2))).status_code == 403
    access = Access(ORIGIN, APPS, managers={"alpha": frozenset([key])})
    async with running(identity, publisher, access) as client:
        await login(client, issuer)
        data = (await client.get("/api/roster")).json()
        assert not data["central"] and data["applications"] == {"alpha": "Alpha"}
        assert data["events"] == []
        person = await find(client)
        for scope in ("central", "beta"):
            response = await client.post("/api/changes", json=change(person, 2, scope=scope))
            assert response.status_code == 403
        response = await client.post("/api/changes", json=change(own, 2, "remove-owner", "alpha"))
        assert response.status_code == 409
        response = await client.post("/api/changes", json=change(person, 2, scope="alpha"))
        assert response.status_code == 200
        data = await until_published(client, 3)
        assert data["rules"]["owners"] == [key]
        assert [e["scope"] for e in data["events"]] == ["alpha"]


async def test_worker_auto_renewal_only_changes_legacy(upstream_identity, publisher, monkeypatch):
    issuer, identity = upstream_identity
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        person = await find(client)
        response = await client.post("/api/changes", json=change(person, 1))
        assert response.status_code == 200
        await until_published(client, 2)
        legacy = publisher.directory / "roles.jws"
        durable = publisher.directory / "roles-v2.jws"
        initial = legacy.read_bytes()
        original = durable.read_bytes()
        later = int(time.time()) + 6 * 86400
        with monkeypatch.context() as patch:
            patch.setattr(time, "time", lambda: later)
            async with asyncio.timeout(5):
                while legacy.read_bytes() == initial:
                    await asyncio.sleep(0.03)
            assert durable.read_bytes() == original
            assert publisher.roster.snapshot()["revision"] == 2
            assert len(publisher.roster.snapshot()["events"]) == 1
