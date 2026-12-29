"""Independently signed selection and roster through established business entry points."""

import sqlite3
import time
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import jwt
import pytest

from leap_oauth_sdk import (
    AppAccess,
    AppRuntime,
    ConfigurationError,
    Forbidden,
    Provider,
    PublicConfig,
    Retryable,
    User,
    role_key,
)
from leap_oauth_sdk import runtime as runtime_module
from leap_oauth_sdk.resource_auth import ResourceCredential
from leap_oauth_sdk.runtime import Dispatch

pytest_plugins = ("tests.test_roles_v2",)


def manifest(path, signer, now, revision, name, apps=None):
    body = dict(
        revision=revision,
        apps=apps or ["alpha"],
        provider=name,
        minimum_sdk_version="0.6.1",
        effective_at=now - 1,
        expires_at=now + 120,
    )
    path.write_text(
        jwt.encode(body, signer, algorithm="EdDSA", headers={"typ": "leap-provider-v1"})
    )


@pytest.mark.parametrize("shared_first", [True, False])
async def test_replace_provider_preserves_roster_and_uses_current_directory(
    setup, tmp_path, shared_first
):
    trust, before, _, write, clock, key = setup
    trust = replace(trust, central_owners=True)
    selected = tmp_path / "manifest"
    manifest(selected, key, clock[0], 10, "sakamoto")
    rt = AppRuntime("alpha")
    after = User("new-directory", "employee")
    body = {"authority": after.authority, "revision": 3, "accounts": [after.account]}

    def owners(*, authority):
        assert authority == after.authority
        return body

    provider = Provider("next", {"directory.owners": owners})
    if shared_first:
        rt.use_shared(trust, short_lived=True)
        assert rt.is_central_owner(before)
    rt.configure(PublicConfig(str(selected), trust.public_key, tmp_path, 0), providers=(provider,))
    rt.use_shared(trust, short_lived=True)
    assert rt.is_central_owner(before)
    assert not rt.is_central_owner(after, platform_owner=True)
    with rt.pin() as previous:
        manifest(selected, key, clock[0], 11, "next")
        rt.refresh()
        assert rt.snapshot() is previous and previous.name == "sakamoto"
    assert rt.snapshot().name == "next"
    assert rt.configuration_status()["roles_revision"] == 2
    assert not rt.is_central_owner(after)
    write(3, owners=[role_key(after)])
    rt.refresh()
    assert rt.is_central_owner(after)
    assert not rt.is_central_owner(before)
    assert rt.central_owner_accounts(None, authority=after.authority) == {after.account}
    assert await rt.central_owner_accounts_async(None, authority=after.authority) == {after.account}
    body["accounts"] = ["someone-else"]
    with pytest.raises(Retryable):
        rt.central_owner_accounts(None, authority=after.authority)
    write(4, key_for_signing=key, owners=[])
    rt.refresh()
    assert rt.is_central_owner(after)
    selected.write_text("bad")
    write(5, owners=[])
    rt.refresh()
    assert rt.snapshot().name == "next"
    assert not rt.is_central_owner(after)
    assert rt.configuration_status()["roles_revision"] == 5
    assert rt.roles(after, local_owner=True).owner
    clock[0] += 121
    with pytest.raises(Retryable):
        rt.snapshot()


def test_local_plugin_selects_shared_strictly_and_roster_moves_independently(
    setup, tmp_path, monkeypatch
):
    trust, user, _, write, clock, key = setup
    directory = tmp_path / "elsewhere"
    directory.mkdir()
    monkeypatch.setenv("LEAP_AUTH_SHARED_LOCATION", str(directory))
    monkeypatch.setenv("LEAP_AUTH_ROLES_LOCATION", str(tmp_path))
    monkeypatch.setenv("LEAP_AUTH_PROVIDERS", "lab")
    for name in ("LEAP_AUTH_MANIFEST", "LEAP_AUTH_PUBLIC_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(runtime_module, "_apps", {})
    operations = {"web.bearer": lambda _: 42, "web.owner": lambda: False}
    entry = SimpleNamespace(load=lambda: lambda app: Provider("lab", operations))
    monkeypatch.setattr(runtime_module, "entry_points", lambda **kw: [entry])
    auth = AppAccess.existing("alpha", features=("bearer",), trust=trust, short_lived=True)
    rt = auth.runtime
    with pytest.raises(Retryable):
        rt.snapshot()
    selected = directory / "provider.jws"
    manifest(selected, key, clock[0], 4, "sakamoto", ["shared"])
    assert rt.snapshot().name == "sakamoto"
    assert rt.configuration_status()["roles_revision"] == 2
    manifest(selected, key, clock[0], 5, "lab", ["shared"])
    rt.refresh()
    assert rt.snapshot().name == "lab"
    assert auth.bearer_site(None).current() == 42
    manifest(selected, key, clock[0], 4, "sakamoto", ["shared"])
    write(3, owners=[])
    rt.refresh()
    assert rt.snapshot().name == "lab"
    assert not rt.is_central_owner(user)
    rt.require("not.provided")
    with pytest.raises(ConfigurationError):
        rt.snapshot()
    rt.configure(None)
    assert rt.snapshot().revision == 0


def test_live_roster_and_provider_poll_independently(setup, tmp_path):
    trust, original, _, write, clock, key = setup
    trust = replace(trust, poll_seconds=1, central_owners=True)
    selected = tmp_path / "selected"
    manifest(selected, key, clock[0], 9, "sakamoto")
    rt = AppRuntime("alpha")
    plugin = Provider("lab", {"identity.key": str})
    rt.configure(PublicConfig(str(selected), trust.public_key, tmp_path, 1), providers=(plugin,))
    rt.use_shared(trust)

    def observe(provider, roles):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            status = rt.configuration_status()
            if (status["provider"], status["roles_revision"]) == (provider, roles):
                return
            time.sleep(0.04)
        pytest.fail(f"Timed out waiting for independent updates: {status}")

    try:
        observe("sakamoto", 2)
        assert rt.is_central_owner(original)
        new = User("lab", original.account)
        write(3, owners=[role_key(new)])
        observe("sakamoto", 3)
        assert not rt.is_central_owner(original)
        manifest(selected, key, clock[0], 10, "lab")
        observe("lab", 3)
        assert rt.is_central_owner(new)
        selected.write_bytes(b"invalid")
        write(4, owners=[])
        observe("lab", 4)
        assert not rt.is_central_owner(new)
        assert rt.roles(new, local_owner=True).owner
    finally:
        rt.configure(None)


@pytest.mark.parametrize("shared_first", [True, False])
def test_legacy_and_application_selection_cache_independently(setup, tmp_path, shared_first):
    trust, _, _, _, clock, key = setup
    common = tmp_path / "provider.jws"
    selected = tmp_path / "selected"
    manifest(common, key, clock[0], 8, "sakamoto", ["shared"])
    manifest(selected, key, clock[0], 3, "lab")
    scoped = PublicConfig(str(selected), trust.public_key, trust.cache_dir, 0)

    def check_shared():
        rt = AppRuntime("alpha")
        rt.use_shared(trust, short_lived=True)
        assert rt.snapshot().revision == 8

    def check_application():
        rt = AppRuntime("alpha")
        rt.configure(scoped, providers=(Provider("lab", {"identity.key": str}),))
        rt.use_shared(trust, short_lived=True)
        assert rt.snapshot().name == "lab" and rt.snapshot().revision == 3

    first, second = (
        (check_shared, check_application) if shared_first else (check_application, check_shared)
    )
    first()
    # Simulate the pre-upgrade on-disk shape, including its independent revision floor.
    for path in trust.cache_dir.glob("*.sqlite3"):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE schedule SET id=1 WHERE id IN (2, 3)")
    second()
    manifest(common, key, clock[0], 7, "sakamoto", ["shared"])
    manifest(selected, key, clock[0], 2, "sakamoto")
    first()
    second()


async def test_flat_grants_reject_native_collision_but_scoped_roles_can_disambiguate(monkeypatch):
    monkeypatch.setattr(runtime_module, "_apps", {})
    for name in ("LEAP_AUTH_MANIFEST", "LEAP_AUTH_PUBLIC_KEY"):
        monkeypatch.delenv(name, raising=False)
    legacy = "feishu:user_id:42"
    portal = AppAccess.existing("portal", features=("portal",))
    scoped = AppAccess.existing("cookie", features=("cookie",))
    assert portal.runtime.require_unscoped_account(legacy) == legacy

    async def verify(token, *, audience, allow_probe):
        return ResourceCredential(User("lab", token), audience, "employee", int(time.time()) + 10)

    selected = Dispatch(4, Provider("lab", {"resource.verify": verify}))
    with portal.pin():
        assert portal.account_key(legacy) == legacy
    with portal.runtime._pin(selected):
        for key in (legacy, legacy.upper()):
            with pytest.raises(Forbidden, match="native directory"):
                await portal.portal.verify(key, audience="portal", verifier=None, browser=None)
            with pytest.raises(Forbidden, match="native directory"):
                await portal.directory(authority="lab").grant(None, account=key)
        user = await portal.portal.verify(
            "Exact.User2", audience="portal", verifier=None, browser=None
        )
        assert user.user == User("lab", "Exact.User2")
    with scoped.runtime._pin(selected):
        assert scoped.runtime.require_unscoped_account(legacy) == legacy


def test_no_key_reuse_and_unknown_features(setup, tmp_path):
    trust, *_ = setup
    strict = PublicConfig(str(tmp_path / "config"), trust.roles_key, tmp_path, 0)
    rt = AppRuntime("alpha")
    rt.configure(strict)
    with pytest.raises(ConfigurationError):
        rt.use_shared(trust)
    rt.configure(None)
    rt.use_shared(trust, short_lived=True)
    with pytest.raises(ConfigurationError):
        rt.configure(strict)
    with pytest.raises(ConfigurationError):
        AppAccess.existing("alpha", features=("unknown",))
