"""Exercise v2 signed roles through the actual runtime and durable cache."""

import time
from contextlib import contextmanager
from dataclasses import replace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import AppRuntime, ConfigurationError, Roles, SharedTrust, User, role_key
from leap_oauth_sdk.shared import verify_roles, verify_roles_v2


@pytest.fixture
def setup(tmp_path, monkeypatch):
    clock = [1_800_000_000]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    provider, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    trust = SharedTrust(
        str(tmp_path),
        provider.public_key().public_bytes_raw(),
        signer.public_key().public_bytes_raw(),
        cache_dir=tmp_path / "cache",
    )
    assert trust.roles_version == 2
    user = User("issuer", "employee")
    key = role_key(user)

    def write(revision, *, key_for_signing=None, typ="leap-roles-v2", **changes):
        payload = {
            "revision": revision,
            "provider": "sakamoto",
            "effective_at": clock[0] - 1,
            "owners": [key],
            "developers": [key],
            "apps": {},
        }
        payload.update(changes)
        data = jwt.encode(
            payload, key_for_signing or signer, algorithm="EdDSA", headers={"typ": typ}
        ).encode()
        (tmp_path / "roles-v2.jws").write_bytes(data)
        return data

    write(2)
    return trust, user, key, write, clock, provider


def runtime(trust):
    value = AppRuntime("alpha")
    value.use_shared(trust, short_lived=True)
    return value


def test_membership_is_current_and_business_grants_stay_local(setup):
    trust, user, key, write, _, _ = setup
    adopting = runtime(replace(trust, central_owners=True))
    login_only = AppRuntime("beta")
    login_only.use_shared(trust, short_lived=True)
    other = User(user.authority, "other")
    apps = {
        name: {
            "owners": [role_key(other)],
            "developers": [role_key(other)],
            "exclude_developers": [key],
        }
        for name in ("alpha", "beta")
    }
    write(3, apps=apps)
    for rt in (adopting, login_only):
        assert rt.is_central_owner(user) and not rt.is_central_developer(user)
        assert not rt.is_central_owner(other) and not rt.is_central_developer(other)
        assert rt.roles(other) == Roles(False, False, False, False)
        assert rt.roles(user, exclude_developer=True) == Roles(True, False, True, False)
        assert rt.roles(user, local_developer=True, exclude_developer=True).developer
    assert login_only.roles(other, local_owner=True).owner
    assert not login_only.is_central_owner(other)

    with adopting.pin():
        write(4, owners=[], developers=[], apps=apps)
        adopting.refresh()
        assert not adopting.is_central_owner(user, platform_owner=True)
        assert not adopting.is_central_developer(user)
        assert adopting.roles(user, local_owner=True) == Roles(False, False, True, False)
        assert not adopting.roles(other).owner


def test_long_lived_restart_rollbacks_and_scheduled_activation(setup, tmp_path):
    trust, user, key, write, clock, _ = setup
    rt = runtime(trust)
    assert rt.roles(user) == Roles(True, False, True, False)
    initial = (tmp_path / "roles-v2.jws").read_bytes()
    clock[0] += 15 * 365 * 86400
    rt.refresh()
    assert rt.roles(user).owner and runtime(trust).roles(user).owner
    write(3, owners=[], developers=[], effective_at=clock[0] + 30)
    rt.refresh()
    assert rt.roles(user).owner
    clock[0] += 31
    assert not rt.roles(user).owner
    (tmp_path / "roles-v2.jws").write_bytes(initial)
    rt.refresh()
    assert not rt.roles(user).owner and not runtime(trust).roles(user).owner
    assert not rt.roles(user, local_owner=True).central_owner
    assert rt.roles(user, local_owner=True).owner
    assert rt.roles(user, platform_owner=True).central_owner
    assert not rt.is_central_owner_key(key)


def test_restart_after_clock_rollback_cannot_reinstate_owner(setup):
    trust, user, _, write, clock, _ = setup
    rt = runtime(trust)
    assert rt.roles(user).owner
    clock[0] += 60
    write(3, owners=[], developers=[])
    rt.refresh()
    assert not rt.roles(user).owner
    clock[0] -= 10
    rt.refresh()
    assert not rt.roles(user).owner
    assert not runtime(trust).roles(user).owner


def test_stale_restarts_and_rejected_responses_do_not_refresh(setup, tmp_path):
    trust, user, _, write, clock, other = setup
    trust = replace(trust, roles_max_stale_seconds=100)
    rt = runtime(trust)
    assert rt.roles(user).owner
    clock[0] += 80
    write(3, key_for_signing=other)
    rt.refresh()
    write(2, owners=[])
    rt.refresh()
    clock[0] += 21
    assert not rt.roles(user).owner
    assert not runtime(trust).roles(user).owner
    write(1)
    rt.refresh()
    assert not rt.roles(user).owner
    write(3)
    rt.refresh()
    assert rt.roles(user).owner
    (tmp_path / "roles-v2.jws").unlink()
    clock[0] += 100
    assert runtime(trust).roles(user).owner
    clock[0] += 1
    assert not runtime(trust).roles(user).owner
    assert rt.roles(user, local_developer=True).developer


def test_v1_v2_are_separate_and_v1_expiry_preserved(setup, tmp_path):
    trust, user, _, write, clock, _ = setup
    rt = runtime(trust)
    assert rt.roles(user).owner
    data = write(4)
    with pytest.raises(ConfigurationError):
        verify_roles(data, trust.roles_key, app="alpha", now=clock[0])
    old = replace(trust, roles_version=1)
    assert not runtime(old).roles(user).owner
    assert len(list((tmp_path / "cache").glob("*.sqlite3"))) >= 2
    with pytest.raises(ConfigurationError):
        replace(old, roles_max_stale_seconds=10)


def test_v1_valid_then_expires_even_with_v2_cache(setup, tmp_path):
    trust, user, key, _, clock, _ = setup
    signer = Ed25519PrivateKey.generate()
    trust = replace(trust, roles_key=signer.public_key().public_bytes_raw(), roles_version=1)
    payload = {
        "revision": 2,
        "provider": "sakamoto",
        "effective_at": clock[0] - 1,
        "expires_at": clock[0] + 10,
        "owners": [key],
        "developers": [],
        "apps": {},
    }
    signed = jwt.encode(payload, signer, algorithm="EdDSA", headers={"typ": "leap-roles-v1"})
    (tmp_path / "roles.jws").write_text(signed, encoding="ascii")
    rt = runtime(trust)
    assert rt.roles(user).owner
    clock[0] += 11
    assert not rt.roles(user).owner
    assert not runtime(trust).roles(user).owner


def test_legacy_dev_only_in_remote_and_offline_cache_never_grants_access(setup, tmp_path):
    trust, user, key, write, _, _ = setup
    write(
        3, owners=[], apps={"alpha": {"owners": [], "developers": [], "exclude_developers": [key]}}
    )
    rt = runtime(trust)
    assert rt.configuration_status()["roles_revision"] == 3
    (tmp_path / "roles-v2.jws").unlink()
    for client in (rt, runtime(trust)):
        assert client.configuration_status()["roles_revision"] == 3
        assert not client.is_central_developer(user)
        assert client.roles(user) == Roles(False, False, False, False)
        assert client.roles(user, local_developer=True, exclude_developer=True) == Roles(
            False, False, False, True
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"revision": True},
        {"revision": 0},
        {"effective_at": -1},
        {"effective_at": True},
        {"provider": "elsewhere"},
        {"expires_at": 1},
        {"extra": "x"},
        {"owners": ["bad"]},
        {"apps": {"alpha": {"owners": []}}},
    ],
)
def test_invalid_payload_fails_closed(setup, changes):
    trust, _, _, write, clock, _ = setup
    revision = changes.pop("revision", 3)
    data = write(revision, **changes)
    with pytest.raises(ConfigurationError):
        verify_roles_v2(data, trust.roles_key, app="alpha", now=clock[0])
    assert not runtime(trust).roles(User("issuer", "employee")).owner


def test_signature_domain_and_inputs(setup):
    trust, _, _, write, clock, other = setup
    for data in (write(3, key_for_signing=other), write(3, typ="leap-roles-v1")):
        with pytest.raises(ConfigurationError):
            verify_roles_v2(data, trust.roles_key, app="alpha", now=clock[0])
    with pytest.raises(ConfigurationError):
        replace(trust, roles_version=True)
    with pytest.raises(ConfigurationError):
        replace(trust, roles_max_stale_seconds=-1)


def test_http_success_with_bad_signature_or_rollback_cannot_extend_cache(setup, monkeypatch):
    trust, user, _, write, clock, other = setup
    good = write(2)
    bad = write(3, key_for_signing=other)
    rollback = write(1)
    reply = [good]

    def handler(request):
        if request.url.path == "/roles-v2.jws":
            return httpx.Response(200, stream=httpx.ByteStream(reply[0]))
        return httpx.Response(404)

    @contextmanager
    def stream(method, url, **kwargs):
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            with client.stream(method, url, headers=kwargs.get("headers")) as response:
                yield response

    monkeypatch.setattr(httpx, "stream", stream)
    trust = replace(trust, location="https://identity.example.test", roles_max_stale_seconds=10)
    rt = runtime(trust)
    assert rt.roles(user).owner
    clock[0] += 8
    reply[0] = bad
    rt.refresh()
    reply[0] = rollback
    rt.refresh()
    clock[0] += 3
    assert not rt.roles(user).owner
    assert not runtime(trust).roles(user).owner


def test_periodic_v2_update_uses_runtime_poller(setup):
    trust, user, _, write, _, _ = setup
    rt = AppRuntime("alpha")
    rt.use_shared(replace(trust, poll_seconds=1))
    try:
        deadline = time.monotonic() + 5
        while not rt.roles(user).owner and time.monotonic() < deadline:
            time.sleep(0.02)
        assert rt.roles(user).owner
        write(3, owners=[], developers=[])
        while rt.roles(user).owner and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not rt.roles(user).owner
        assert rt.configuration_status()["roles_revision"] == 3
    finally:
        rt.configure(None)
