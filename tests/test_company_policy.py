"""A signed source switch never writes a grant or transfers a device session."""

import json
import time
from dataclasses import replace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import (
    AppRuntime,
    CompanyAccount,
    ConfigurationError,
    Forbidden,
    Provider,
    PublicConfig,
    Retryable,
    SharedTrust,
    User,
    company_account,
    company_role_key,
    role_key,
)
from leap_oauth_sdk.employment import (
    employee_digest,
    employment_policy,
    subject_digest,
    verify_employment,
)
from leap_oauth_sdk.resource_auth import ResourceCredential

NATIVE = "https://issuer.example/feishu/tenant"
FOREIGN = "https://directory.example"
SCOPE = "example"
NAME = "same.name"
KEY = employee_digest(SCOPE, NAME)
LEGACY = User(NATIVE, "feishu:user_id:101", username=NAME)
MEMBER = User(FOREIGN, NAME, username=NAME)
BEFORE = role_key(LEGACY)
OWNER = company_role_key(CompanyAccount(SCOPE, NAME))
SUBJECT = subject_digest(NATIVE, LEGACY.account)


def signed(key, typ, payload):
    return jwt.encode(payload, key, algorithm="EdDSA", headers={"typ": typ}).encode()


@pytest.fixture
def feed(tmp_path, monkeypatch):
    clock = [int(time.time())]
    now = clock[0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    signer = Ed25519PrivateKey.generate()
    config_key = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes_raw()
    cache = tmp_path / "cache"
    path = tmp_path / "employment.jws"
    config = dict(
        scope=SCOPE, authorities=[NATIVE, FOREIGN], location=str(path), public_key=public.hex()
    )
    monkeypatch.setenv("LEAP_EMPLOYEE_TRUST", json.dumps(config))
    monkeypatch.setenv("LEAP_AUTH_CACHE_DIR", str(cache))
    trust = SharedTrust(
        str(tmp_path),
        config_key.public_key().public_bytes_raw(),
        public,
        cache_dir=cache,
        central_owners=True,
        poll_seconds=15,
    )
    runtime = AppRuntime("reports")
    runtime.use_shared(trust, short_lived=True)
    source = tmp_path / "app.jws"
    registered = Provider("username", {"directory.authority": lambda: FOREIGN})
    runtime.configure(
        PublicConfig(str(source), trust.public_key, cache, 0), providers=(registered,)
    )

    def select(revision, name):
        doc = dict(
            apps=["reports"],
            provider=name,
            revision=revision,
            minimum_sdk_version="0.7.1",
            effective_at=now - 1,
            expires_at=now + 600,
        )
        source.write_bytes(signed(config_key, "leap-provider-v1", doc))
        runtime.refresh()
        assert runtime.snapshot().name == name

    def roles(revision, *, present=True):
        doc = dict(
            revision=revision,
            provider="sakamoto",
            effective_at=clock[0],
            owners=[BEFORE, role_key(User("https://issuer.example", LEGACY.account))]
            if present
            else [],
            developers=[],
            apps={},
        )
        (tmp_path / "roles-v2.jws").write_bytes(signed(signer, "leap-roles-v2", doc))

    def publish(revision, *, status=None, generation=0, owners=None, **overrides):
        employees = {}
        if status:
            employees[KEY] = dict(generation=generation, status=status, since=clock[0])
        doc = dict(
            scope=SCOPE,
            revision=revision,
            effective_at=clock[0],
            roles_revision=revision,
            employees=employees,
            subjects={SUBJECT: KEY} if status else {},
            owners=owners if owners is not None else {OWNER: BEFORE},
        )
        doc.update(overrides)
        raw = signed(signer, "leap-employment-v1", doc)
        path.write_bytes(raw)
        return raw

    roles(1)
    publish(1)
    select(1, "sakamoto")
    yield runtime, select, roles, publish, clock, public
    runtime.configure(None)


def test_switch_revoke_rehire_and_explicit_regrant(feed):
    rt, select, roles, publish, clock, _ = feed
    assert rt.is_central_owner(LEGACY)
    assert rt.is_central_owner(replace(LEGACY, username=None))
    assert not rt.is_central_owner(replace(LEGACY, account="feishu:user_id:other"))
    select(2, "username")
    assert rt.is_central_owner(MEMBER)
    assert rt.roles(MEMBER).owner
    assert not rt.is_central_owner(replace(MEMBER, username="other"))
    original = ResourceCredential(MEMBER, "api", "employee", clock[0] + 300, issued_at=clock[0])
    original.require_current(audience="api", allow_probe=False)
    clock[0] += 1
    # Either publication order must fail closed on privilege changes.
    publish(2, owners={})
    assert not rt.is_central_owner(MEMBER)
    with pytest.raises(Retryable):
        rt.refresh_roles_for_write()
    roles(2, present=False)
    rt.refresh_roles_for_write()
    assert not rt.is_central_owner(LEGACY, platform_owner=True)
    assert rt.roles(LEGACY, local_owner=True).owner
    assert not rt.roles(LEGACY, local_owner=True).central_owner
    clock[0] += 1
    publish(3, generation=1, status="disabled", owners={}, roles_revision=2)
    for person in (LEGACY, MEMBER, replace(LEGACY, username=None)):
        with pytest.raises(Forbidden):
            company_account(person)
    with pytest.raises(Forbidden):
        original.require_current(audience="api", allow_probe=False)
    clock[0] += 1
    publish(4, generation=1, status="active", owners={}, roles_revision=2)
    with pytest.raises(Forbidden, match="predates"):
        original.require_current(audience="api", allow_probe=False)
    with pytest.raises(Forbidden):
        replace(original, issued_at=clock[0]).require_current(audience="api", allow_probe=False)
    clock[0] += 1
    fresh = replace(original, issued_at=clock[0])
    fresh.require_current(audience="api", allow_probe=False)
    assert company_account(MEMBER).generation == 1
    assert not rt.is_central_owner(MEMBER)
    roles(3)
    rt.refresh()
    assert not rt.is_central_owner(MEMBER)
    assert not rt.is_central_owner(LEGACY)
    active = company_role_key(company_account(MEMBER))
    publish(5, generation=1, status="active", owners={active: BEFORE}, roles_revision=3)
    rt.refresh_roles_for_write()
    assert rt.is_central_owner(MEMBER)
    select(3, "sakamoto")
    assert rt.is_central_owner(LEGACY)
    with pytest.raises(Forbidden):
        company_account(replace(LEGACY, username=None))
    assert company_account(LEGACY) == company_account(MEMBER)
    roles(4, present=False)
    rt.refresh()
    assert not rt.is_central_owner(LEGACY)
    publish(6, generation=1, status="active", owners={}, roles_revision=4)
    rt.refresh_roles_for_write()
    assert not rt.is_central_owner(MEMBER)


def test_conflict_is_durable_even_for_empty_old_tokens(feed):
    _, _, _, publish, clock, _ = feed
    publish(2, status="conflict", generation=1)
    for user in (LEGACY, replace(LEGACY, username=None), replace(LEGACY, username="other"), MEMBER):
        with pytest.raises(Forbidden):
            company_account(user)
    for revision in [1, 2, 3]:
        publish(revision)
        with pytest.raises(Forbidden):
            company_account(MEMBER)
        with pytest.raises(Retryable):
            employment_policy(force=True)
    clock[0] += 61
    with pytest.raises(Retryable):
        company_account(MEMBER)


@pytest.mark.parametrize(
    "invalid",
    [
        {"scope": "wrong"},
        {"roles_revision": 0},
        {"subjects": {SUBJECT: KEY}},
        {"owners": {OWNER: BEFORE, SUBJECT: BEFORE}},
        {"effective_at": False},
        {"employees": {KEY: {"generation": 0, "since": 1, "status": "active"}}},
        {"employees": {KEY: {"generation": -1, "since": 1, "status": "active"}}},
        {"employees": {KEY: {"generation": True, "since": 1, "status": "active"}}},
        {"employees": {KEY: {"generation": 1, "since": 1, "status": "unknown"}}},
        {"employees": {KEY: {"generation": 1, "since": 1, "status": "active", "other": 2}}},
        {"owners": {"unhashed": BEFORE}},
        {"other": 1},
    ],
)
def test_signed_input_checks(feed, invalid):
    _, _, _, publish, clock, public = feed
    raw = publish(1, **invalid)
    with pytest.raises(ConfigurationError):
        verify_employment(raw, public, scope=SCOPE, now=clock[0])


def test_unrelated_machine_stays_available_and_delegation_stops(feed):
    _, _, _, publish, clock, _ = feed
    publish(2, status="disabled", generation=1, owners={})
    machine = ResourceCredential(User("service", "worker"), "api", "service", clock[0] + 30)
    machine.require_current(audience="api", allow_probe=False)
    delegated = ResourceCredential(
        MEMBER, "api", "delegated", clock[0] + 30, client_id="worker", delegated_by="worker"
    )
    with pytest.raises(Forbidden):
        delegated.require_current(audience="api", allow_probe=False)
    assert not delegated.has_owner()


def test_revocation_rechecks_inflight_owner_and_legacy_access(feed):
    runtime, _, _, publish, _, _ = feed
    legacy = AppRuntime("legacy")
    resource = ResourceCredential(
        MEMBER, "api", "employee", int(time.time()) + 90, owner_check=lambda: True
    )
    assert resource.has_owner()
    publish(2, status="disabled", generation=1, owners={})
    assert not resource.has_owner()
    for operation in [
        lambda: legacy.roles(LEGACY, platform_owner=True),
        lambda: legacy.is_central_owner(LEGACY, platform_owner=True),
        lambda: runtime.is_central_owner(MEMBER),
    ]:
        with pytest.raises(Forbidden):
            operation()


def test_unindexed_owner_only_matches_original_binding(feed):
    runtime, _, _, publish, _, _ = feed
    publish(2, owners={}, roles_revision=1)
    assert runtime.is_central_owner(LEGACY)
    assert not runtime.is_central_owner(MEMBER)
    assert not runtime.is_central_owner(replace(LEGACY, account="feishu:user_id:other"))


def test_employment_history_can_exceed_the_provider_selection_limit(feed):
    _, _, _, publish, clock, key = feed
    decisions = {
        employee_digest(SCOPE, f"worker-{i}"): dict(status="disabled", generation=1, since=clock[0])
        for i in range(600)
    }
    raw = publish(2, employees=decisions)
    assert len(raw) > 65536
    assert len(employment_policy(force=True).employees) == 600
    with pytest.raises(ConfigurationError, match="size"):
        verify_employment(b"x" * (2 * 1024 * 1024 + 1), key, scope=SCOPE, now=clock[0])


def test_owner_revoked_then_added_does_not_reopen_older_session(tmp_path):
    from leap_oauth_sdk.relay_store import RelayStore

    store = RelayStore(str(tmp_path / "relay.db"))
    assert store.observe_employee(KEY, 1, 0, owner=True)
    assert store.observe_employee(KEY, 2, 0, owner=False)
    assert store.observe_employee(KEY, 3, 0, owner=True)
    assert not store.observe_employee(KEY, 1, 0, owner=True)
    assert store.observe_employee(KEY, 4, 0, owner=True)
    assert store.observe_employee(KEY, 3, 0, owner=True)


def test_signed_business_fixture_tracks_the_compatible_roles_revision():
    from leap_oauth_sdk.testing import employee_trust

    with employee_trust(SCOPE, [NATIVE], roles_revision=4):
        assert employment_policy(force=True).roles_revision == 4
