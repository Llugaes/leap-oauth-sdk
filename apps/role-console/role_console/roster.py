"""Persist the reviewed roster and its audit event in a single transaction."""

import json
import sqlite3
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from leap_oauth_sdk import ConfigurationError
from leap_oauth_sdk.shared import verify_roles, verify_roles_v2
from pydantic import BaseModel, ConfigDict, Field

type Action = Literal["add-owner", "remove-owner", "add-dev", "remove-dev"]


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    revision: int = Field(ge=1)
    scope: str = Field(pattern=r"^[a-z][a-z0-9._-]{0,79}$")
    action: Action
    key: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(pattern=r"^[0-9a-f]{64}$")
    account: str | None = Field(default=None, min_length=1, max_length=512)
    fingerprint: str | None = Field(default=None, max_length=1024)

    @property
    def grant(self) -> bool:
        return self.action in {"add-owner", "add-dev"}


class Conflict(Exception):
    """The displayed snapshot no longer permits this action."""


def edit(members: set[str], change: Change, stored_key: str | None) -> list[str]:
    keys = {change.key}
    if stored_key:
        keys.add(stored_key)
    if change.grant:
        members.update(keys)
    else:
        members.difference_update(keys)
    return sorted(members)


def rules_from_verified(raw: bytes) -> dict:
    payload = jwt.decode(raw, options={"verify_signature": False})
    return {name: payload[name] for name in ("owners", "developers", "apps")}


class Roster:
    def __init__(self, path: Path, key: Ed25519PrivateKey):
        self.path = path
        self.key = key
        self.public_key = key.public_key().public_bytes_raw()

    @contextmanager
    def transaction(self, *, write: bool = False):
        # Opening a missing volume as an empty new roster would silently lose grants.
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db
        finally:
            db.close()

    def sign(self, rules: dict, revision: int, now: int, *, legacy: bool) -> bytes:
        claims = dict(rules, revision=revision, provider="sakamoto", effective_at=now)
        if legacy:
            claims["expires_at"] = now + 7 * 86400
        typ = "leap-roles-v1" if legacy else "leap-roles-v2"
        raw = jwt.encode(claims, self.key, algorithm="EdDSA", headers={"typ": typ}).encode()
        check = verify_roles if legacy else verify_roles_v2
        check(raw, self.public_key, app="console", now=now)
        return raw

    def initialize(self, seed: bytes | None = None) -> None:
        now = int(time.time())
        if seed is not None:
            policy = verify_roles(seed, self.public_key, app="console", now=now)
            if policy.effective_at > now:
                raise ConfigurationError("Cannot activate a future role policy")
            rules = rules_from_verified(seed)
            rules["apps"] = {}
            revision = policy.revision
        else:
            revision = 1
            rules = {"owners": [], "developers": [], "apps": {}}
        canonical = self.sign(rules, revision, now, legacy=False)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.touch(mode=0o600, exist_ok=False)
        with self.transaction(write=True) as db:
            db.execute(
                "CREATE TABLE policies (revision INTEGER PRIMARY KEY, document BLOB NOT NULL,"
                " event TEXT)"
            )
            db.execute(
                "CREATE TABLE people (key TEXT PRIMARY KEY, profile TEXT NOT NULL, "
                "stored_key TEXT UNIQUE)"
            )
            db.execute(
                "CREATE TABLE delivery (id INTEGER PRIMARY KEY CHECK(id=1), "
                "active BLOB, included INTEGER, pending BLOB, target INTEGER)"
            )
            db.execute("INSERT INTO policies VALUES(?, ?, NULL)", (revision, canonical))
            db.execute(
                "INSERT INTO delivery VALUES(1, ?, ?, NULL, NULL)", (seed, revision if seed else 0)
            )

    def latest(self, db: sqlite3.Connection) -> sqlite3.Row:
        row = db.execute("SELECT * FROM policies ORDER BY revision DESC LIMIT 1").fetchone()
        policy = verify_roles_v2(row["document"], self.public_key, app="console", now=0)
        if row["revision"] != policy.revision:
            raise ConfigurationError("Unexpected roster revision")
        if policy.effective_at > time.time():
            raise ConfigurationError("Roster clock moved backwards")
        return row

    def apply(
        self,
        change: Change,
        actor: dict,
        person: dict | None,
        require_current: Callable[[], None],
        *,
        stored_key: str | None = None,
    ) -> int:
        if change.scope != "central":
            raise Conflict("只能修改中央名单。")
        with self.transaction(write=True) as db:
            row = self.latest(db)
            if row["revision"] != change.revision:
                raise Conflict("其他管理员已更新名单，请刷新后重试。")
            rules = rules_from_verified(row["document"])
            stored = db.execute(
                "SELECT * FROM people WHERE key=? OR stored_key=?", (change.key, change.key)
            ).fetchone()
            if stored:
                if stored["key"] != change.key:
                    raise Conflict("请通过主账号管理此成员。")
                if person and stored_key != stored["stored_key"]:
                    raise Conflict("成员的身份来源已变化，请先核对配置。")
                stored_key = stored["stored_key"]
            elif stored_key:
                if (
                    change.key == stored_key
                    or db.execute(
                        "SELECT 1 FROM people WHERE key=? OR stored_key=?", (stored_key, stored_key)
                    ).fetchone()
                ):
                    raise Conflict("历史身份记录有冲突，请先核对已有授权。")
            if change.action == "remove-owner":
                if not stored:
                    raise Conflict("请先通过目录核实此 Owner 的身份。")
                remaining = set(rules["owners"]) - {change.key, stored_key}
                verified_remaining = False
                for identity in db.execute("SELECT key, stored_key FROM people"):
                    if identity["key"] != change.key and remaining.intersection(identity):
                        verified_remaining = True
                        break
                if not verified_remaining:
                    raise Conflict("至少保留一位身份已核实的中央 Owner。")
            field = "owners" if change.action.endswith("owner") else "developers"
            attaching = change.grant and not stored and person is not None
            if (change.key in rules[field]) == change.grant and not attaching:
                raise Conflict("该成员已经处于此状态。")
            rules[field] = edit(set(rules[field]), change, stored_key)
            # Preserve previous signed documents and audit events, but stop issuing overlays.
            rules["apps"] = {}
            if person:
                db.execute(
                    "INSERT INTO people VALUES(?, ?, ?) ON CONFLICT(key) DO UPDATE "
                    "SET profile=excluded.profile",
                    (change.key, json.dumps(person, ensure_ascii=False), stored_key),
                )
            target = person or (json.loads(stored["profile"]) if stored else {"key": change.key})
            now = int(time.time())
            revision = row["revision"] + 1
            event = dict(
                revision=revision,
                at=now,
                actor=actor,
                person=target,
                scope=change.scope,
                action=change.action,
            )
            try:
                document = self.sign(rules, revision, now, legacy=False)
                # Leave room for the legacy expiration and its independent issue counter.
                if len(document) > 65_536 - 64:
                    raise ConfigurationError("Legacy roster would exceed its transport limit")
            except ConfigurationError as error:
                raise Conflict("签名名单超过容量或格式不合法。") from error
            require_current()
            db.execute(
                "INSERT INTO policies VALUES(?, ?, ?)",
                (revision, document, json.dumps(event, ensure_ascii=False)),
            )
            return revision

    def snapshot(self) -> dict:
        with self.transaction() as db:
            current = self.latest(db)
            delivery = db.execute("SELECT * FROM delivery").fetchone()
            rules = rules_from_verified(current["document"])
            paired = {
                row[0]
                for row in db.execute("SELECT stored_key FROM people WHERE stored_key IS NOT NULL")
            }
            keys = set()
            rules["apps"] = {}
            for field in ("owners", "developers"):
                rules[field] = [key for key in rules[field] if key not in paired]
                keys.update(rules[field])
            people = {key: {"key": key} for key in keys}
            for row in db.execute("SELECT key, profile FROM people"):
                if row["key"] in keys:
                    people[row["key"]] = json.loads(row["profile"])
            events = db.execute(
                "SELECT event FROM policies WHERE event IS NOT NULL "
                "ORDER BY revision DESC LIMIT 100"
            )
            return dict(
                revision=current["revision"],
                rules=rules,
                people=people,
                events=[json.loads(row[0]) for row in events],
                legacy_revision=delivery["included"],
            )
