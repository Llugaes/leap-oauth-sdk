"""Through the same browser API used by the page, with a signed test IdP."""

import asyncio
import time
from contextlib import asynccontextmanager

import httpx
import pytest
from conftest import ACCOUNT, AUTHORITY, ISSUER, ORIGIN, historical_document, login, owner_rules
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import AppRuntime, SharedTrust, User, role_key

from role_console.app import Access, create_app
from role_console.mirror import Mirror
from role_console.publisher import Publisher
from role_console.roster import Roster, rules_from_verified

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


def change(person, revision, action="add-owner", scope="central"):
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
        first = (await client.post("/api/people", json={"query": "Same Name"})).json()[0]
        assert (
            await client.post("/api/changes", json=change(person, 1, scope="alpha"))
        ).status_code == 403
        user = User(AUTHORITY, person["account"])
        stored = User(ISSUER, person["account"])
        assert person["key"] == role_key(user)
        for seq, (target, action) in enumerate(
            [(person, "add-owner"), (first, "add-owner"), (first, "remove-owner")], start=1
        ):
            response = await client.post("/api/changes", json=change(target, seq, action))
            assert response.status_code == 200, response.text
            data = await until_published(client, seq + 1)
            assert len(data["events"]) == seq
            assert role_key(stored) not in str(data["rules"])
            for version in (1, 2):
                a, b = [runtime(publisher, tmp_path / f"read{seq}", app, version) for app in APPS]
                assert (
                    a.roles(user).developer,
                    b.roles(user).developer,
                    a.roles(user).owner,
                    b.roles(user).owner,
                ) == (False, False, True, True)
                assert a.roles(user, local_developer=True).developer
                assert a.roles(User(AUTHORITY, first["account"])).owner == (seq == 2)
                if paired:
                    assert a.roles(stored) == a.roles(user)
                else:
                    assert not a.roles(stored).owner
        denied = await client.post("/api/changes", json=change(person, 4, "remove-owner"))
        assert denied.status_code == 409
        assert (await client.get("/api/roster")).json()["revision"] == 4
        assert data["rules"]["owners"] == [person["key"]]
        assert (await client.post("/auth/logout")).status_code == 303
        assert (await client.get("/api/roster")).status_code == 401


async def test_startup_migrates_old_central_devs_and_overlays(upstream_identity, publisher):
    issuer, identity = upstream_identity
    rules = {
        "owners": ["a" * 64],
        "developers": ["b" * 64],
        "apps": {"alpha": {"owners": [], "developers": [], "exclude_developers": []}},
    }
    old = historical_document(publisher.roster, rules, 1, int(time.time()), legacy=False)
    with publisher.roster.transaction(write=True) as db:
        db.execute("UPDATE policies SET document=? WHERE revision=1", (old,))
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        data = await until_published(client, 2)
        assert data["rules"] == owner_rules(["a" * 64])
        assert set(data["people"]) == {"a" * 64}
        for filename in ("roles.jws", "roles-v2.jws"):
            assert rules_from_verified(
                (publisher.directory / filename).read_bytes()
            ) == owner_rules(["a" * 64])


async def test_startup_retries_old_mirror_after_outage(upstream_identity, publisher):
    issuer, identity = upstream_identity
    store = publisher.roster
    old = historical_document(
        store,
        owner_rules(["a" * 64]) | {"developers": ["b" * 64]},
        2,
        int(time.time()),
        legacy=True,
    )
    with store.transaction(write=True) as db:
        db.execute("UPDATE delivery SET active=?, included=1", (old,))
    installed = old
    unavailable = True
    published = []

    def transport(request):
        nonlocal installed
        if unavailable:
            assert request.method == "GET"
            return httpx.Response(503)
        if request.method == "GET":
            return httpx.Response(
                200,
                content=installed,
                headers={"Content-Type": "application/jose", "Cache-Control": "no-store"},
            )
        assert request.method == "PUT"
        published.append(request.content)
        installed = request.content
        return httpx.Response(204)

    publisher.mirror = Mirror(
        "https://mirror.example/roles.jws", store.key, transport=httpx.MockTransport(transport)
    )
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        assert (await client.get("/health")).status_code == 503
        assert installed == old and not published
        unavailable = False
        await until_published(client, 2)
        assert (await client.get("/health")).status_code == 204
        assert published == [installed]
        assert rules_from_verified(installed) == owner_rules([])


@pytest.mark.parametrize("paired", [True])
async def test_imported_owner_is_linked_only_after_fresh_directory_selection(
    upstream_identity, publisher
):
    issuer, identity = upstream_identity
    legacy = role_key(User(ISSUER, "feishu:user_id:AliceTwo"))
    unknown = "f" * 64
    rules = {"owners": [legacy, unknown], "developers": [], "apps": {}}
    signed = publisher.roster.sign(rules, 1, int(time.time()), legacy=False)
    with publisher.roster.transaction(write=True) as db:
        db.execute("UPDATE policies SET document=? WHERE revision=1", (signed,))
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        person = await find(client)
        body = change(person, 1, "add-owner")
        assert (
            await client.post("/api/changes", json={**body, "fingerprint": "0" * 64})
        ).status_code == 403
        assert (await client.post("/api/changes", json=body)).status_code == 200
        data = await until_published(client, 2)
        assert person["key"] in data["rules"]["owners"] and legacy not in data["rules"]["owners"]
        assert (
            await client.post("/api/changes", json=change(person, 2, "remove-owner"))
        ).status_code == 409
        people = (await client.post("/api/people", json={"query": "Same Name"})).json()
        assert (
            await client.post("/api/changes", json=change(people[0], 2, "add-owner"))
        ).status_code == 200
        assert (
            await client.post("/api/changes", json=change(person, 3, "remove-owner"))
        ).status_code == 200
        with publisher.roster.transaction() as db:
            owners = rules_from_verified(publisher.roster.latest(db)["document"])["owners"]
            assert person["key"] not in owners and legacy not in owners
            assert unknown in owners and people[0]["key"] in owners


async def test_conflicts_revoked_directory_and_browser_protection(upstream_identity, publisher):
    issuer, identity = upstream_identity
    async with running(identity, publisher, Access(ORIGIN, APPS)) as client:
        await login(client, issuer)
        person = await find(client)
        body = change(person, 1)
        before = await until_published(client, 1)
        issuer.calls.clear()
        for action in ("add-dev", "remove-dev", "exclude-dev", "inherit-dev"):
            denied = await client.post("/api/changes", json=change(person, 1, action))
            assert denied.status_code == 422
        assert not issuer.calls
        assert (await client.get("/api/roster")).json() == before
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
            (dict(action="exclude-dev", scope="alpha"), 422),
        ]:
            result = await client.post("/api/changes", json={**body, **replacement})
            assert result.status_code == status
        issuer.people[person["account"]]["status"] = "inactive"
        denied = await client.post("/api/changes", json=body)
        assert denied.status_code == 403
        issuer.people[person["account"]]["status"] = "active"
        results = await asyncio.gather(*[client.post("/api/changes", json=body) for _ in range(2)])
        assert sorted(result.status_code for result in results) == [200, 409]
        second = (await client.post("/api/people", json={"query": "Same Name"})).json()[0]
        assert (await client.post("/api/changes", json=change(second, 2))).status_code == 200
        issuer.directory_status = 503
        response = await client.post("/api/changes", json=change(person, 3, "remove-owner"))
        assert response.status_code == 200
        assert len((await until_published(client, 4))["events"]) == 3
        issuer.revoked = True
        assert (await client.post("/api/changes", json=body)).status_code == 401


async def test_no_role_escalation_and_independent_operator(upstream_identity, publisher):
    issuer, identity = upstream_identity
    issuer.claims["sakamoto_platform_owner"] = False
    key = role_key(User(AUTHORITY, ACCOUNT))
    async with running(identity, publisher, Access(ORIGIN, operators=frozenset([key]))) as client:
        await login(client, issuer)
        assert (await client.get("/api/roster")).json()["applications"] == {}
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
        assert (await client.get("/api/roster")).status_code == 403
        assert (await client.post("/api/people", json={"query": "Same Name"})).status_code == 403
        for scope in ("central", "alpha", "beta"):
            assert (
                await client.post("/api/changes", json=change(own, 2, scope=scope))
            ).status_code == 403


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
