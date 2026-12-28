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
from .roster import Roster, rules_from_verified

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

    def _retire_overlays(self) -> None:
        """Replace known legacy overlays without replaying a staged old document."""
        now = int(time.time())
        with self.roster.transaction() as db:
            row = self.roster.latest(db)
            state = db.execute("SELECT * FROM delivery").fetchone()
            current, active, pending = row["document"], state["active"], state["pending"]
            # Roster.latest already verified the current v2 document.
            rules = rules_from_verified(current)
            legacy_files = [raw for raw in (active, pending) if raw]
            versions = [
                verify_roles(raw, self.roster.public_key, app="console", now=0)
                for raw in legacy_files
            ]
            if any(doc.effective_at > now for doc in versions):
                raise ConfigurationError("Publication clock moved backwards")
            if not rules["apps"]:
                if not self.legacy and not pending:
                    return
                if not any(rules_from_verified(raw)["apps"] for raw in legacy_files):
                    return
                if (
                    pending
                    and state["target"] == row["revision"]
                    and rules_from_verified(pending) == rules
                    and (not active or versions[-1].revision > versions[0].revision)
                ):
                    # A clean replacement is already staged. Retry the exact bytes.
                    return
            for name, known in (("roles-v2.jws", None), ("roles.jws", (active, pending))):
                path = self.directory / name
                if path.exists():
                    raw = path.read_bytes()
                    if known is None:
                        verify_roles_v2(raw, self.roster.public_key, app="console", now=0)
                        found = db.execute(
                            "SELECT 1 FROM policies WHERE document=?", (raw,)
                        ).fetchone()
                    else:
                        found = raw in known
                    if not found:
                        raise ConfigurationError("Unknown publication requires reconciliation")
            # v1 can be ahead due to renewal, or behind after several rapid edits.
            revision = row["revision"] + 1
            legacy_revision = max((doc.revision for doc in versions), default=1) + 1

        seen = self.mirror.read() if self.mirror else active
        if self.mirror and seen != active and (pending is None or seen != pending):
            raise MirrorError("mirror_revision_conflict")
        if self.mirror:
            base = (
                verify_roles(seen, self.roster.public_key, app="console", now=0).revision
                if seen
                else 1
            )
            if legacy_revision != base + 1:
                raise MirrorError("mirror_revision_gap")

        rules["apps"] = {}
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
                    and not rules_from_verified(previous)["apps"]
                ):
                    self._export(previous, legacy=True)
                    if not pending and old.expires_at > now + 2 * 86400:
                        return row["revision"], previous, None
            if not pending:
                rules = rules_from_verified(row["document"])
                rules["apps"] = {}
                pending = self.roster.sign(rules, old_revision + 1, now, legacy=True)
                db.execute("UPDATE delivery SET pending=?, target=?", (pending, row["revision"]))
            return row["revision"], previous, pending

    def _deliver(self, previous: bytes | None, pending: bytes) -> None:
        job = verify_roles(pending, self.roster.public_key, app="console", now=0)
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
                self._retire_overlays()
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
