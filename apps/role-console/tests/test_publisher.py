"""Crash recovery, publication boundaries and the legacy lifetime contract."""

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import ConfigurationError
from leap_oauth_sdk.shared import verify_roles, verify_roles_v2

from role_console import publisher as publication
from role_console.mirror import MirrorError
from role_console.publisher import Publisher
from role_console.roster import Change, Conflict, Roster, rules_from_verified

ALICE = "a" * 64
BOB = "b" * 64
RULES = {
    "owners": [ALICE],
    "developers": [BOB],
    "apps": {"alpha": {"owners": [], "developers": [], "exclude_developers": [BOB]}},
}
DAY = 86400


class Replica:
    def __init__(self, installed=None):
        self.installed = installed
        self.offline = False
        self.lost_ack = False
        self.attempts = []

    def read(self):
        if self.offline:
            raise MirrorError("unreachable")
        return self.installed

    def publish(self, previous, data):
        self.attempts.append(data)
        if self.read() == data:
            return
        assert self.read() == previous
        self.installed = data
        if self.lost_ack:
            raise MirrorError("lost response")


@pytest.fixture
def store(tmp_path):
    return Roster(tmp_path / "private/roster.db", Ed25519PrivateKey.generate())


def update(store, action="add-owner", *, guard=lambda: None, key=ALICE, paired=None):
    change = Change(
        revision=store.snapshot()["revision"],
        scope="central",
        action=action,
        key=key,
        operator="d" * 64,
    )
    person = {"name": "Alice", "key": key} if change.grant else None
    return store.apply(change, {"name": "Operator"}, person, guard, stored_key=paired)


def check(store, raw, legacy=True):
    verify = verify_roles if legacy else verify_roles_v2
    return verify(raw, store.public_key, app="alpha", now=int(time.time()))


def test_bootstrap_existing_revision_preserves_signed_bytes_and_overlays(store, tmp_path):
    seed = store.sign(RULES, 41, int(time.time()) - 10, legacy=True)
    store.initialize(seed)
    with pytest.raises(FileExistsError):
        store.initialize()
    data = store.snapshot()
    assert data["revision"] == 41 and data["rules"] == RULES and not data["events"]
    replica = Replica(seed)
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync() and pub.exported == 41 and not replica.attempts
    assert (pub.directory / "roles.jws").read_bytes() == seed
    canonical = (pub.directory / "roles-v2.jws").read_bytes()
    assert check(store, canonical, False).revision == 41
    assert rules_from_verified(canonical) == RULES
    assert update(store, "remove-owner") == 42
    assert pub.sync() and replica.installed == (pub.directory / "roles.jws").read_bytes()
    assert check(store, replica.installed).revision == 42
    assert rules_from_verified(replica.installed) == RULES | {"owners": []}


@pytest.mark.parametrize("offset", [-8 * DAY, 300, 0])
def test_invalid_bootstrap_never_creates_a_volume(store, tmp_path, offset):
    signer = store if offset else Roster(tmp_path / "other", Ed25519PrivateKey.generate())
    seed = signer.sign(RULES, 3, int(time.time()) + offset, legacy=True)
    with pytest.raises(ConfigurationError):
        store.initialize(seed)
    assert not store.path.exists()


def test_revoked_actor_rolls_back_role_profile_and_audit(store):
    store.initialize()
    before = store.snapshot()

    def revoked():
        raise PermissionError("operator expired")

    with pytest.raises(PermissionError):
        update(store, guard=revoked, paired=BOB)
    assert store.snapshot() == before
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM people").fetchone()[0] == 0


def test_retries_exact_bytes_and_detects_replica_divergence_on_restart(store, tmp_path):
    store.initialize()
    replica = Replica()
    path = tmp_path / "feed"
    pub = Publisher(store, path, replica)
    replica.lost_ack = True
    assert not pub.sync() and pub.error and not (path / "roles.jws").exists()
    restart = Publisher(store, path, replica)
    assert restart.sync()
    assert replica.attempts == [replica.installed, replica.installed]
    assert (path / "roles.jws").read_bytes() == replica.installed
    replica.installed = None
    restart = Publisher(store, path, replica)
    assert not restart.sync() and restart.error and restart.exported == 0
    assert len(replica.attempts) == 2
    replica.installed = replica.attempts[0]
    assert restart.sync() and not restart.error


@pytest.mark.parametrize("reached_mirror", [False, True])
@pytest.mark.parametrize("expire", [False, True])
def test_recovery_never_exports_superseded_grant(
    store, tmp_path, monkeypatch, reached_mirror, expire
):
    store.initialize()
    replica = Replica()
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync()
    previous = replica.installed
    update(store)
    replica.offline = not reached_mirror
    replica.lost_ack = reached_mirror
    assert not pub.sync()
    staged = replica.attempts[-1]
    assert check(store, staged).owners == {ALICE}
    assert (pub.directory / "roles.jws").read_bytes() == previous
    update(store, "remove-owner")
    if expire:
        now = int(time.time()) + 9 * DAY
        monkeypatch.setattr(time, "time", lambda: now)
    exports = []
    replace = publication.replace_file

    def record(path, raw):
        exports.append(raw)
        replace(path, raw)

    monkeypatch.setattr(publication, "replace_file", record)
    replica.lost_ack = replica.offline = False
    restart = Publisher(store, pub.directory, replica)
    assert restart.sync() and restart.exported == 3
    assert staged not in exports
    assert len(exports) == 2
    assert all(not rules_from_verified(raw)["owners"] for raw in exports)
    assert replica.installed == (pub.directory / "roles.jws").read_bytes()
    assert check(store, replica.installed).revision == (4 if reached_mirror else 3)
    assert replica.attempts.count(staged) == 1


def test_legacy_auto_renewal_across_outage_and_retirement(store, tmp_path, monkeypatch):
    store.initialize()
    update(store)
    replica = Replica()
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync()
    durable = pub.directory / "roles-v2.jws"
    canonical = durable.read_bytes()
    original = replica.installed
    start = int(time.time())
    monkeypatch.setattr(time, "time", lambda: start + 5 * DAY)
    replica.offline = True
    assert not pub.sync()
    with pytest.raises(ConfigurationError):
        Publisher(store, pub.directory, replica, legacy=False)
    assert not Publisher(store, pub.directory, legacy=False).sync()
    replica.offline = False
    later = start + 15 * DAY
    monkeypatch.setattr(time, "time", lambda: later)
    assert pub.sync()
    with pytest.raises(ConfigurationError):
        check(store, original)
    assert check(store, replica.installed).owners == {ALICE}
    assert check(store, replica.installed).revision == 3
    assert check(store, canonical, False).revision == 2
    assert durable.read_bytes() == canonical
    final = Publisher(store, tmp_path / "v2-only", legacy=False)
    later += 12 * 365 * DAY
    assert final.sync()
    assert (final.directory / "roles-v2.jws").read_bytes() == canonical
    assert not (final.directory / "roles.jws").exists()
    assert update(store, "remove-owner") == 3
    assert final.sync() and final.exported == 3
    assert not check(store, (final.directory / "roles-v2.jws").read_bytes(), False).owners


def test_recover_failed_local_replace_without_new_signature(store, tmp_path, monkeypatch):
    store.initialize()
    path = tmp_path / "feed"
    replica = Replica()
    pub = Publisher(store, path, replica)
    replace = publication.replace_file

    def fail(path, data):
        if path.name == "roles.jws":
            raise OSError("volume unavailable")
        replace(path, data)

    with monkeypatch.context() as overrides:
        overrides.setattr(publication, "replace_file", fail)
        assert not pub.sync() and pub.error
    active = replica.installed
    assert Publisher(store, path, replica).sync()
    assert replica.attempts == [active]
    assert (path / "roles.jws").read_bytes() == active
    (path / "roles.jws").write_bytes(store.sign(RULES, 7, int(time.time()), legacy=True))
    assert not pub.sync()
    assert check(store, (path / "roles.jws").read_bytes()).revision == 7


def test_stored_site_keys_cannot_be_edited_or_rebound_independently(store):
    store.initialize()
    update(store, paired=BOB)
    assert store.snapshot()["rules"]["owners"] == [ALICE]
    with pytest.raises(Conflict):
        update(store, "remove-owner", key=BOB)
    with pytest.raises(Conflict):
        update(store, "add-dev", paired="c" * 64)
    update(store, "remove-owner")
    with store.transaction() as db:
        assert not rules_from_verified(store.latest(db)["document"])["owners"]


def test_imported_key_cannot_be_silently_paired(store):
    store.initialize(store.sign(RULES, 3, int(time.time()), legacy=True))
    with pytest.raises(Conflict):
        update(store, "add-owner", key="c" * 64, paired=BOB)
    assert store.snapshot()["rules"] == RULES
