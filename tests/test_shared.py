"""End-to-end signed updates, continuity, privilege expiry and local overrides."""

import time
from dataclasses import replace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import (
    AppRuntime,
    ConfigurationError,
    PublicConfig,
    Retryable,
    Roles,
    SharedTrust,
    User,
    __version__,
    role_key,
)
from leap_oauth_sdk.shared import verify_roles


@pytest.fixture
def site(tmp_path):
    provider, roles = (Ed25519PrivateKey.generate() for _ in range(2))
    trust = SharedTrust(
        str(tmp_path),
        provider.public_key().public_bytes_raw(),
        roles.public_key().public_bytes_raw(),
        cache_dir=tmp_path / "cache",
        roles_version=1,
    )
    now = int(time.time())

    def write(kind, revision, *, signer=None, typ=None, **values):
        if kind == "provider":
            key = provider
            fields = {"apps": ["shared"], "minimum_sdk_version": __version__}
        else:
            key = roles
            fields = {"owners": [], "developers": [], "apps": {}}
        payload = dict(
            revision=revision,
            effective_at=now - 1,
            expires_at=now + 120,
            provider="sakamoto",
            **fields,
        )
        payload.update(values)
        signed = jwt.encode(
            payload, signer or key, algorithm="EdDSA", headers={"typ": typ or f"leap-{kind}-v1"}
        ).encode()
        (tmp_path / f"{kind}.jws").write_bytes(signed)
        return signed

    write("provider", 2)
    write("roles", 2)
    return trust, write, now, provider


def client(trust, app="alpha"):
    runtime = AppRuntime(app)
    runtime.use_shared(trust, short_lived=True)
    return runtime


def test_precedence_offline_cache_storage_and_no_implicit_download(site, tmp_path):
    trust, write, _, _ = site
    rt = AppRuntime("alpha")
    assert rt.configuration_status()["revision"] == 0
    rt.use_shared(trust)
    rt.use_shared(trust, short_lived=True)
    with pytest.raises(ConfigurationError):
        rt.use_shared(replace(trust, poll_seconds=1))
    assert rt.configuration_headers() == {
        "X-Leap-Auth-Revision": "2",
        "X-Leap-Auth-Provider": "sakamoto",
        "X-Leap-Auth-Source": "remote",
        "X-Leap-Auth-SDK": __version__,
        "X-Leap-Auth-Roles": "2",
    }
    assert client(trust).configuration_status()["source"] == "cache"
    (tmp_path / "provider.jws").rename(tmp_path / "offline")
    rt.refresh()
    assert rt.configuration_status()["source"] == "cache"
    assert client(trust, "beta").configuration_status()["source"] == "seed"
    assert client(replace(trust, cache_dir=tmp_path / "offline")).snapshot().revision == 1
    write("provider", 3)
    rt.refresh()
    assert rt.snapshot().revision == 3
    rt.configure(PublicConfig(str(tmp_path / "offline"), trust.public_key, tmp_path, 0))
    rt.use_shared(trust)
    with pytest.raises(ConfigurationError):
        rt.snapshot()
    assert rt.configuration_status()["source"] == "unavailable"
    rt.configure(None)
    assert rt.configuration_status()["source"] == "local"


def test_rollbacks_wrong_key_future_revision_and_expiration(site, monkeypatch):
    trust, write, now, provider = site
    rt = client(trust)
    assert rt.snapshot().revision == 2
    user = User("issuer", "employee")
    key = role_key(user)
    write("provider", 3)
    write("roles", 3, owners=[key])
    rt.refresh()
    assert rt.is_central_owner_key(key)
    assert rt.roles(user).central_owner
    for bad in (
        {"provider": "uninstalled"},
        {"revision": 2},
        {"revision": 3, "expires_at": now + 60},
        {"minimum_sdk_version": "888.1.2"},
        {"apps": ["alpha"]},
        {"revision": 1},
    ):
        write("provider", bad.pop("revision", 4), **bad)
        write("roles", 4, owners=[key], signer=provider)
        rt.refresh()
        assert rt.snapshot().revision == 3
        assert rt.configuration_status()["roles_revision"] == 3
    with rt.pin():
        write("provider", 4)
        write("roles", 4)
        rt.refresh()
        assert rt.snapshot().revision == 3
        assert not rt.roles(user).owner
    assert rt.snapshot().revision == 4
    write("roles", 3, owners=[key])
    write("provider", 5, effective_at=now + 50)
    rt.refresh()
    assert not rt.roles(user).owner
    assert rt.snapshot().revision == 4
    monkeypatch.setattr(time, "time", lambda: now + 51)
    assert rt.snapshot().revision == 5
    monkeypatch.setattr(time, "time", lambda: now + 130)
    assert rt.snapshot().revision == 1
    assert rt.configuration_status()["roles_revision"] == 0
    assert rt.roles(user, platform_owner=True).owner
    assert rt.roles(user, local_owner=True).owner


def test_legacy_app_entries_cannot_grant_or_exclude_central_or_local_roles(site, monkeypatch):
    trust, write, now, _ = site
    person = User("tenant/one", "E1")
    key = role_key(person)
    scoped = User("tenant/one", "E2")
    assert role_key(replace(person, email="other@example.com")) == key
    write(
        "roles",
        3,
        owners=[key],
        developers=[key],
        apps={
            "alpha": {
                "owners": [role_key(scoped)],
                "developers": [role_key(scoped)],
                "exclude_developers": [key],
            }
        },
    )
    a, b = client(trust), client(trust, "beta")
    assert a.roles(person) == Roles(True, False, True, False)
    assert b.roles(person) == Roles(True, False, True, False)
    assert a.roles(scoped) == Roles(False, False, False, False)
    local = a.roles(scoped, local_owner=True, local_developer=True)
    assert local == Roles(False, False, True, True)
    assert a.is_central_owner(person) and not a.is_central_developer(person)
    assert not a.is_central_owner(scoped) and not a.is_central_developer(scoped)
    assert b.roles(scoped) == Roles(False, False, False, False)
    assert b.roles(person, exclude_developer=True) == Roles(True, False, True, False)
    assert a.roles(person, local_developer=True).developer
    assert a.roles(person, local_owner=False, exclude_developer=True).owner
    assert not a.roles(User("tenant/one", "e1")).owner
    assert not a.roles(User("tenant/two", "E1")).developer
    assert not a.roles(scoped, platform_owner="false").central_owner
    write("provider", 3)
    a.refresh()
    assert client(trust).roles(person) == Roles(True, False, True, False)
    assert a.roles(scoped, platform_owner=True, exclude_developer=True).central_owner
    # A legacy writer can still send Dev entries after the first successful load.
    with b.pin():
        write("roles", 4, developers=[key, role_key(scoped)])
        b.refresh()
        assert b.roles(person, exclude_developer=True) == Roles(False, False, False, False)
        assert not b.roles(scoped).developer
        assert not b.is_central_developer(scoped)
        assert b.roles(scoped, local_developer=True, exclude_developer=True).developer
        assert not b.roles(person).owner
    assert not client(trust, "beta").roles(person).developer
    # Existing business membership stays effective when the signed additions expire.
    monkeypatch.setattr(time, "time", lambda: now + 121)
    assert a.roles(person, local_developer=True) == Roles(False, False, False, True)
    assert not a.is_central_owner_key(key)
    assert a.roles(person, platform_owner=True) == Roles(True, False, True, False)


@pytest.mark.parametrize(
    "invalid",
    [
        {"owners": ["bad"]},
        {"developers": "bad"},
        {"apps": []},
        {"apps": {"x": {"owners": []}}},
        {"apps": {"INVALID": {}}},
        {"owners": ["0" * 64, "0" * 64]},
        {"provider": "different"},
        {"revision": True},
        {"owner": True},
        {"effective_at": -1},
        {"expires_at": 0},
        {"owners": ["0" * 64], "expires_at": 2**34},
        {"typ": "leap-provider-v1"},
    ],
)
def test_roles_fail_closed(site, invalid):
    trust, write, now, _ = site
    data = write(
        "roles", invalid.get("revision", 3), **{k: v for k, v in invalid.items() if k != "revision"}
    )
    with pytest.raises(ConfigurationError):
        verify_roles(data, trust.roles_key, app="alpha", now=now)
    assert client(trust).configuration_status()["roles_revision"] == 0


def test_invalid_shared_trust(site):
    trust, _, _, _ = site
    for values in (
        {"roles_key": trust.public_key},
        {"poll_seconds": 0},
        {"location": "http://example.com"},
        {"location": "https://example.com/?q=1"},
    ):
        with pytest.raises(ConfigurationError):
            replace(trust, **values)


def test_scheduled_update_rechecks_roles_with_no_manual_refresh(site):
    trust, write, _, _ = site
    rt = AppRuntime("alpha")
    rt.use_shared(replace(trust, poll_seconds=1))
    user = User("issuer", "1")

    def wait_for_revision(revision):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            status = rt.configuration_status()
            if status["revision"] == status["roles_revision"] == revision:
                return
            time.sleep(0.03)
        pytest.fail("Periodic update did not converge")

    try:
        wait_for_revision(2)
        write("provider", 3)
        write("roles", 3, owners=[role_key(user)], developers=[role_key(user)])
        wait_for_revision(3)
        assert rt.is_central_owner(user)
        assert not rt.is_central_developer(user)
        assert not rt.roles(user).developer
        assert rt.roles(user, local_developer=True).developer
    finally:
        rt.configure(None)


def test_no_unverified_roles_on_first_start_or_future_only(site, tmp_path):
    trust, write, now, _ = site
    write("provider", 2, effective_at=now + 30)
    (tmp_path / "roles.jws").write_bytes(b"broken")
    rt = client(trust)
    assert rt.snapshot().revision == 1
    assert rt.roles(User("a", "1")) == Roles(False, False, False, False)
    with pytest.raises(Retryable):
        trust.sources()[0].read_cached("missing")
