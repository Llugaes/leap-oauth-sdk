"""Crash recovery, publication boundaries and the legacy lifetime contract."""

import time

import pytest
from conftest import historical_document, owner_rules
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
    "owners": [ALICE, "c" * 64],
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


def test_bootstrap_preserves_owner_keys_and_existing_signed_predecessor(store, tmp_path):
    seed = historical_document(store, RULES, 41, int(time.time()) - 10, legacy=True)
    store.initialize(seed)
    with store.transaction() as db:
        assert db.execute("SELECT active FROM delivery").fetchone()[0] == seed
    with pytest.raises(FileExistsError):
        store.initialize()
    replica = Replica(seed)
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync() and pub.exported == 42
    assert replica.attempts and replica.installed == (pub.directory / "roles.jws").read_bytes()
    assert check(store, replica.installed).revision == 42
    assert rules_from_verified(replica.installed) == owner_rules(RULES["owners"])
    canonical = (pub.directory / "roles-v2.jws").read_bytes()
    assert check(store, canonical, False).revision == 42
    assert rules_from_verified(canonical) == owner_rules(RULES["owners"])
    with store.transaction() as db:
        assert rules_from_verified(
            db.execute("SELECT document FROM policies WHERE revision=41").fetchone()[0]
        ) == owner_rules(RULES["owners"])
    assert pub.sync() and pub.exported == 42


@pytest.mark.parametrize("offset", [-8 * DAY, 300, 0])
def test_invalid_bootstrap_never_creates_a_volume(store, tmp_path, offset):
    signer = store if offset else Roster(tmp_path / "other", Ed25519PrivateKey.generate())
    seed = signer.sign(RULES, 3, int(time.time()) + offset, legacy=True)
    with pytest.raises(ConfigurationError):
        store.initialize(seed)
    assert not store.path.exists()


def test_existing_overlays_and_audit_remain_historical_after_central_update(store):
    store.initialize()
    old = historical_document(store, RULES, 1, int(time.time()), legacy=False)
    event = '{"action":"exclude-dev","scope":"alpha"}'
    with store.transaction(write=True) as db:
        db.execute("UPDATE policies SET document=?, event=? WHERE revision=1", (old, event))
    assert update(store, "add-owner", key="e" * 64) == 2
    with store.transaction() as db:
        original = db.execute("SELECT document, event FROM policies WHERE revision=1").fetchone()
        assert original["document"] == old and original["event"] == event
        assert rules_from_verified(store.latest(db)["document"]) == owner_rules(
            [*RULES["owners"], "e" * 64]
        )
    assert store.snapshot()["events"][-1] == {"action": "exclude-dev", "scope": "alpha"}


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
    update(store, key=BOB)
    replica = Replica()
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync()
    previous = replica.installed
    update(store, "add-owner")
    replica.offline = not reached_mirror
    replica.lost_ack = reached_mirror
    assert not pub.sync()
    staged = replica.attempts[-1]
    assert check(store, staged).owners == {ALICE, BOB}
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
    assert restart.sync() and restart.exported == 4
    assert staged not in exports
    assert len(exports) == 2
    assert all(not rules_from_verified(raw)["developers"] for raw in exports)
    assert all(rules_from_verified(raw)["owners"] == [BOB] for raw in exports)
    assert replica.installed == (pub.directory / "roles.jws").read_bytes()
    assert check(store, replica.installed).revision == (4 if reached_mirror else 3)
    assert replica.attempts.count(staged) == 1


def test_legacy_auto_renewal_across_outage_and_retirement(store, tmp_path, monkeypatch):
    store.initialize()
    update(store, "add-owner")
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
    assert rules_from_verified(replica.installed) == owner_rules([ALICE])
    assert check(store, replica.installed).revision == 3
    assert check(store, canonical, False).revision == 2
    assert durable.read_bytes() == canonical
    final = Publisher(store, tmp_path / "v2-only", legacy=False)
    later += 12 * 365 * DAY
    assert final.sync()
    assert (final.directory / "roles-v2.jws").read_bytes() == canonical
    assert not (final.directory / "roles.jws").exists()
    assert update(store, "add-owner", key=BOB) == 3
    assert final.sync() and final.exported == 3
    assert rules_from_verified((final.directory / "roles-v2.jws").read_bytes()) == owner_rules(
        [ALICE, BOB]
    )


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
        update(store, "add-owner", paired="c" * 64)
    with pytest.raises(Conflict):
        update(store, "remove-owner")
    with store.transaction() as db:
        assert set(rules_from_verified(store.latest(db)["document"])["owners"]) == {ALICE, BOB}
    update(store, "add-owner", key="e" * 64)
    update(store, "remove-owner")
    with store.transaction() as db:
        assert rules_from_verified(store.latest(db)["document"])["owners"] == ["e" * 64]


def test_imported_keys_require_verified_distinct_remaining_owner(store):
    store.initialize(store.sign(RULES, 3, int(time.time()), legacy=True))
    with pytest.raises(Conflict):
        update(store, "remove-owner", key=ALICE)
    update(store, "add-owner", key=ALICE, paired=BOB)
    with pytest.raises(Conflict):
        update(store, "remove-owner", key=ALICE)
    update(store, "add-owner", key="c" * 64)
    update(store, "remove-owner", key=ALICE)
    with store.transaction() as db:
        assert rules_from_verified(store.latest(db)["document"])["owners"] == ["c" * 64]
    with pytest.raises(Conflict):
        update(store, "remove-owner", key="c" * 64)


@pytest.mark.parametrize(
    "mirror_state", ["pending", "previous", "stale-local", "unknown", "none", "local-pending"]
)
@pytest.mark.parametrize("overlays", [False, True])
def test_migration_never_replays_retired_role_pending(
    store, tmp_path, mirror_state, overlays, monkeypatch
):
    store.initialize()
    now = int(time.time())
    rules = RULES if overlays else RULES | {"apps": {}}
    current = historical_document(store, rules, 7, now, legacy=False)
    active = historical_document(store, rules, 8, now, legacy=True)
    pending = historical_document(store, rules, 9, now, legacy=True)
    with store.transaction(write=True) as db:
        db.execute(
            "UPDATE policies SET revision=7, document=?, event=? WHERE revision=1",
            (current, '{"action":"old"}'),
        )
        db.execute(
            "UPDATE delivery SET active=?, included=7, pending=?, target=7", (active, pending)
        )
    replica = (
        None
        if mirror_state in {"none", "local-pending"}
        else Replica(
            {
                "pending": pending,
                "previous": active,
                "stale-local": active,
                "unknown": store.sign(RULES, 10, now, legacy=True),
            }[mirror_state]
        )
    )
    pub = Publisher(store, tmp_path / "feed", replica)
    pub.directory.mkdir()
    (pub.directory / "roles-v2.jws").write_bytes(current)
    local = {
        "stale-local": historical_document(store, rules, 7, now, legacy=True),
        "local-pending": pending,
    }.get(mirror_state, active)
    (pub.directory / "roles.jws").write_bytes(local)
    exports = []
    replace = publication.replace_file

    def record(path, raw):
        assert rules_from_verified(raw) == owner_rules(RULES["owners"])
        exports.append(path.name)
        replace(path, raw)

    monkeypatch.setattr(publication, "replace_file", record)
    result = pub.sync()
    if mirror_state == "unknown":
        assert not result
        with store.transaction() as db:
            assert store.latest(db)["revision"] == 7
            assert db.execute("SELECT pending FROM delivery").fetchone()[0] == pending
        assert not replica.attempts
        assert not exports
        return
    assert result and pub.exported == 8
    assert exports == ["roles-v2.jws", "roles.jws"]
    legacy = (pub.directory / "roles.jws").read_bytes()
    assert check(store, legacy).revision == (
        10 if mirror_state in {"pending", "local-pending"} else 9
    )
    assert rules_from_verified(legacy) == owner_rules(RULES["owners"])
    if replica:
        assert replica.attempts == [legacy] and replica.installed == legacy
    with store.transaction() as db:
        original = db.execute("SELECT document, event FROM policies WHERE revision=7").fetchone()
        assert original["document"] == current and original["event"] == '{"action":"old"}'
    assert pub.sync() and pub.exported == 8
    assert exports == ["roles-v2.jws", "roles.jws"]


def test_migration_keeps_independent_feed_counters_after_lost_ack(store, tmp_path):
    store.initialize()
    now = int(time.time())
    current = historical_document(store, RULES, 21, now, legacy=False)
    active = historical_document(store, RULES, 8, now, legacy=True)
    with store.transaction(write=True) as db:
        db.execute("UPDATE policies SET revision=21, document=?", (current,))
        db.execute("UPDATE delivery SET active=?, included=17", (active,))
    replica = Replica(active)
    replica.lost_ack = True
    pub = Publisher(store, tmp_path / "feed", replica)
    assert not pub.sync()
    issued = replica.installed
    assert check(store, issued).revision == 9
    assert rules_from_verified(issued) == owner_rules(RULES["owners"])
    replica.lost_ack = False
    assert pub.sync() and pub.exported == 22
    assert replica.attempts == [issued, issued]
    assert store.snapshot()["legacy_revision"] == 22
    assert check(store, (pub.directory / "roles-v2.jws").read_bytes(), False).revision == 22


def test_migration_rejects_unknown_local_file_and_invalid_active(store, tmp_path):
    store.initialize()
    now = int(time.time())
    old = historical_document(store, RULES, 2, now, legacy=False)
    with store.transaction(write=True) as db:
        db.execute("UPDATE policies SET revision=2, document=? WHERE revision=1", (old,))
    feed = tmp_path / "feed"
    feed.mkdir()
    (feed / "roles-v2.jws").write_bytes(store.sign(RULES, 8, now, legacy=False))
    assert not Publisher(store, feed).sync()
    with store.transaction() as db:
        assert store.latest(db)["revision"] == 2
    (feed / "roles-v2.jws").unlink()
    with store.transaction(write=True) as db:
        db.execute("UPDATE delivery SET active=?", (b"invalid",))
    assert not Publisher(store, feed).sync()


def test_migration_lost_ack_retries_clean_bytes_without_version_churn(store, tmp_path):
    seed = historical_document(store, RULES, 4, int(time.time()), legacy=True)
    store.initialize(seed)
    replica = Replica(seed)
    replica.lost_ack = True
    pub = Publisher(store, tmp_path / "feed", replica)
    assert not pub.sync()
    pending = replica.installed
    assert check(store, pending).revision == 5
    assert rules_from_verified(pending) == owner_rules(RULES["owners"])
    assert store.snapshot()["revision"] == 5
    replica.lost_ack = False
    assert Publisher(store, pub.directory, replica).sync()
    assert replica.installed == pending
    assert store.snapshot()["revision"] == 5
    assert replica.attempts == [pending, pending]


def test_migration_rejects_missing_replica_when_active_exists(store, tmp_path):
    seed = historical_document(store, RULES, 4, int(time.time()), legacy=True)
    store.initialize(seed)
    replica = Replica()
    pub = Publisher(store, tmp_path / "feed", replica)
    assert not pub.sync()
    assert not replica.attempts
    assert store.snapshot()["revision"] == 4


def test_clean_restart_preserves_both_signed_versions(store, tmp_path):
    store.initialize()
    pub = Publisher(store, tmp_path / "feed")
    assert pub.sync()
    old_v1 = (pub.directory / "roles.jws").read_bytes()
    old_v2 = (pub.directory / "roles-v2.jws").read_bytes()
    assert Publisher(store, pub.directory).sync()
    assert (pub.directory / "roles.jws").read_bytes() == old_v1
    assert (pub.directory / "roles-v2.jws").read_bytes() == old_v2
    assert store.snapshot()["revision"] == 1


def test_retired_legacy_active_does_not_repeatedly_bump_clean_v2(store, tmp_path):
    seed = historical_document(store, RULES, 9, int(time.time()), legacy=True)
    store.initialize(seed)
    pub = Publisher(store, tmp_path / "v2-only", legacy=False)
    assert pub.sync() and pub.exported == 9
    assert pub.sync() and pub.exported == 9
    assert not (pub.directory / "roles.jws").exists()


def test_clean_pending_never_reexports_dirty_active(store, tmp_path, monkeypatch):
    now = int(time.time())
    seed = historical_document(store, RULES, 4, now, legacy=True)
    store.initialize(seed)
    clean = store.sign(RULES | {"apps": {}}, 5, now, legacy=True)
    with store.transaction(write=True) as db:
        db.execute("UPDATE delivery SET pending=?, target=4", (clean,))
    seen = []
    replace = publication.replace_file

    def record(path, data):
        seen.append(data)
        replace(path, data)

    monkeypatch.setattr(publication, "replace_file", record)
    replica = Replica(seed)
    pub = Publisher(store, tmp_path / "feed", replica)
    assert pub.sync() and seed not in seen
    assert (pub.directory / "roles.jws").read_bytes() == clean
    assert replica.installed == clean
