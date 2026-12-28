"""Project a durable policy to static SDK feeds and an optional legacy replica."""

import logging
import os
import tempfile
import threading
import time
from pathlib import Path

from leap_oauth_sdk import ConfigurationError
from leap_oauth_sdk.shared import verify_roles, verify_roles_v2

from .mirror import Mirror, MirrorError
from .roster import Roster, has_retired_roles, owner_rules, rules_from_verified

log = logging.getLogger(__name__)


def replace_file(path: Path, content: bytes) -> None:
    """Publish complete files only, even when nginx reads during a change."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        except OSError:
            handle.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.chmod(0o644)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class Publisher:
    def __init__(
        self, roster: Roster, directory: Path, mirror: Mirror | None = None, *, legacy: bool = True
    ):
        if not legacy and mirror is not None:
            raise ConfigurationError("Disable the v1 mirror before retiring the legacy feed")
        self.roster = roster
        self.directory = directory
        self.mirror = mirror
        self.legacy = legacy
        self._lock = threading.Lock()
        self.error = False
        self.exported = 0

    def _retire_old_roles(self) -> None:
        """Reconcile already delivered bytes before staging an Owner-only replacement."""
        now = int(time.time())
        with self.roster.transaction() as db:
            row = self.roster.latest(db)
            state = db.execute("SELECT * FROM delivery").fetchone()
            current, active, pending = row["document"], state["active"], state["pending"]
            # Roster.latest already verified the current v2 document.
            current_rules = rules_from_verified(current)
            rules = owner_rules(current_rules["owners"])
            legacy_files = {
                raw: verify_roles(raw, self.roster.public_key, app="console", now=0)
                for raw in (active, pending)
                if raw
            }
            if any(doc.effective_at > now for doc in legacy_files.values()):
                raise ConfigurationError("Publication clock moved backwards")
            if not has_retired_roles(current_rules):
                if not self.legacy and not pending:
                    return
                if not any(has_retired_roles(rules_from_verified(raw)) for raw in legacy_files):
                    return
                previous_revision = legacy_files[active].revision if active else 1
                if (
                    pending
                    and state["target"] == row["revision"]
                    and rules_from_verified(pending) == rules
                    and legacy_files[pending].revision == previous_revision + 1
                ):
                    # A clean replacement is already staged. Retry the exact bytes.
                    return
            local_legacy = None
            local_revision = 0
            canonical_path = self.directory / "roles-v2.jws"
            if canonical_path.exists():
                raw = canonical_path.read_bytes()
                verify_roles_v2(raw, self.roster.public_key, app="console", now=0)
                if not db.execute("SELECT 1 FROM policies WHERE document=?", (raw,)).fetchone():
                    raise ConfigurationError("Unknown publication requires reconciliation")
            legacy_path = self.directory / "roles.jws"
            if legacy_path.exists():
                local_legacy = legacy_path.read_bytes()
                local_policy = verify_roles(
                    local_legacy, self.roster.public_key, app="console", now=0
                )
                local_revision = local_policy.revision
                # A successful delivery can leave an older local file if replacement failed.
                if local_legacy not in legacy_files and (
                    not active or local_revision >= legacy_files[active].revision
                ):
                    raise ConfigurationError("Unknown publication requires reconciliation")
                if local_policy.effective_at > now:
                    raise ConfigurationError("Publication clock moved backwards")
            revision = row["revision"] + 1

        seen = active
        if self.mirror:
            seen = self.mirror.read()
        elif local_legacy and local_legacy == pending:
            seen = pending
        if seen != active and (pending is None or seen != pending):
            raise MirrorError("mirror_revision_conflict")
        legacy_revision = (legacy_files[seen].revision if seen else 1) + 1
        if self.legacy and local_revision >= legacy_revision:
            raise MirrorError("mirror_revision_gap")
        canonical = self.roster.sign(rules, revision, now, legacy=False)
        replacement = (
            self.roster.sign(rules, legacy_revision, now, legacy=True) if self.legacy else None
        )
        with self.roster.transaction(write=True) as db:
            latest = self.roster.latest(db)
            state = db.execute("SELECT * FROM delivery").fetchone()
            if (latest["document"], state["active"], state["pending"]) != (
                current,
                active,
                pending,
            ):
                raise ConfigurationError("Roster changed during migration")
            if pending and not self.legacy:
                raise ConfigurationError("Resolve the outstanding v1 publication first")
            db.execute("INSERT INTO policies VALUES(?, ?, NULL)", (revision, canonical))
            db.execute(
                "UPDATE delivery SET active=?, pending=?, target=?",
                (seen, replacement, revision if replacement else None),
            )

    def _export(self, raw: bytes, *, legacy: bool) -> None:
        path = self.directory / ("roles.jws" if legacy else "roles-v2.jws")
        check = verify_roles if legacy else verify_roles_v2

        def revision(data: bytes) -> int:
            return check(data, self.roster.public_key, app="console", now=0).revision

        incoming = revision(raw)
        if has_retired_roles(rules_from_verified(raw)):
            raise ConfigurationError("Publication contains retired roles")
        if path.exists():
            existing = path.read_bytes()
            if existing == raw:
                return
            if revision(existing) >= incoming:
                raise ConfigurationError("Existing publication is newer or conflicts with this one")
        replace_file(path, raw)

    def _prepare(self) -> tuple[int, bytes | None, bytes | None]:
        now = int(time.time())
        with self.roster.transaction(write=True) as db:
            row = self.roster.latest(db)
            state = db.execute("SELECT * FROM delivery").fetchone()
            previous, pending = state["active"], state["pending"]
            if not self.legacy and pending:
                raise ConfigurationError("Resolve the outstanding v1 publication first")
            self._export(row["document"], legacy=False)
            if not self.legacy:
                return row["revision"], None, None
            old_revision = 1
            if previous:
                old = verify_roles(previous, self.roster.public_key, app="console", now=0)
                if old.effective_at > now:
                    raise ConfigurationError("Publication clock moved backwards")
                old_revision = old.revision
                if (
                    state["included"] == row["revision"]
                    and old.expires_at > now
                    and not has_retired_roles(rules_from_verified(previous))
                ):
                    self._export(previous, legacy=True)
                    if not pending and old.expires_at > now + 2 * 86400:
                        return row["revision"], previous, None
            if not pending:
                rules = rules_from_verified(row["document"])
                pending = self.roster.sign(rules, old_revision + 1, now, legacy=True)
                db.execute("UPDATE delivery SET pending=?, target=?", (pending, row["revision"]))
            return row["revision"], previous, pending

    def _deliver(self, previous: bytes | None, pending: bytes) -> None:
        job = verify_roles(pending, self.roster.public_key, app="console", now=0)
        if has_retired_roles(rules_from_verified(pending)):
            raise ConfigurationError("Publication contains retired roles")
        with self.roster.transaction() as db:
            target = db.execute("SELECT target FROM delivery").fetchone()[0]
            superseded = target != self.roster.latest(db)["revision"]
        # The mirror is the only place a staged document could have escaped.
        # After an ambiguous PUT, reconcile the exact bytes before replacing a draft.
        if superseded or job.expires_at <= time.time():
            seen = self.mirror.read() if self.mirror else previous
            if seen == previous:
                with self.roster.transaction(write=True) as db:
                    db.execute(
                        "UPDATE delivery SET pending=NULL,target=NULL WHERE pending=?", (pending,)
                    )
                return
            if seen != pending:
                raise MirrorError("mirror_revision_conflict")
        elif self.mirror:
            self.mirror.publish(previous, pending)
        with self.roster.transaction(write=True) as db:
            db.execute(
                "UPDATE delivery SET active=pending, included=target, "
                "pending=NULL, target=NULL WHERE pending=?",
                (pending,),
            )

    def sync(self) -> bool:
        """Single publisher per state volume. The HTTP handler never waits for the mirror."""
        with self._lock:
            try:
                self.directory.mkdir(parents=True, exist_ok=True)
                self._retire_old_roles()
                # A recovered draft or a concurrent change may require a second publication.
                for _ in range(3):
                    revision, previous, pending = self._prepare()
                    if not pending:
                        # Check the actual replica on idle passes and after restarts.
                        # Never hold the SQLite writer lock during network operations.
                        if self.mirror and self.mirror.read() != previous:
                            raise MirrorError("mirror_revision_conflict")
                        self.exported = revision
                        self.error = False
                        return True
                    self._deliver(previous, pending)
            except (OSError, ConfigurationError, MirrorError) as exc:
                log.warning("Role publication deferred (%s)", type(exc).__name__)
            self.error = True
            return False
