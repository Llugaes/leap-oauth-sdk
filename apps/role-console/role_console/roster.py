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

type Action = Literal[
    "add-owner", "remove-owner", "add-dev", "remove-dev", "exclude-dev", "inherit-dev"
]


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


def edit(rules: dict, change: Change) -> None:
    """Edit only the requested source. An app can never override a global owner."""
    key, scope, action = change.key, change.scope, change.action
    central = scope == "central"
    if central and action in {"exclude-dev", "inherit-dev"}:
        raise Conflict("请先选择业务。")
    target = (
        rules
        if central
        else rules["apps"].setdefault(
            scope, {"owners": [], "developers": [], "exclude_developers": []}
        )
    )
    before = {field: set(values) for field, values in target.items() if field != "apps"}

    def set_member(field: str, enabled: bool) -> None:
        members = set(target[field])
        if enabled:
            members.add(key)
        else:
            members.discard(key)
        target[field] = sorted(members)

    if action.endswith("-owner"):
        set_member("owners", action == "add-owner")
    elif central:
        set_member("developers", action == "add-dev")
    else:
        if action == "remove-dev":
            raise Conflict("请选择排除或恢复继承。")
        if action == "exclude-dev" and key not in rules["developers"]:
            raise Conflict("只能排除当前继承的 Dev。")
        set_member("developers", action == "add-dev")
        set_member("exclude_developers", action == "exclude-dev")
    if all(members == set(target[field]) for field, members in before.items()):
        raise Conflict("该成员已经处于此状态。")
    if not central and not any(target.values()):
        del rules["apps"][scope]


def rules_from_verified(raw: bytes) -> dict:
    payload = jwt.decode(raw, options={"verify_signature": False})
    return {name: payload[name] for name in ("owners", "developers", "apps")}


def member_lists(rules: dict):
    yield rules["owners"]
    yield rules["developers"]
    for overlay in rules["apps"].values():
        yield from overlay.values()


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
                # An imported hash cannot be linked to a second identity by guessing.
                if (
                    change.key == stored_key
                    or db.execute(
                        "SELECT 1 FROM people WHERE key=? OR stored_key=?", (stored_key, stored_key)
                    ).fetchone()
                    or any(change.key in keys or stored_key in keys for keys in member_lists(rules))
                ):
                    raise Conflict("历史身份记录有冲突，请先核对已有授权。")
            edit(rules, change)
            if stored_key:
                edit(rules, change.model_copy(update={"key": stored_key}))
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
            for members in member_lists(rules):
                members[:] = [key for key in members if key not in paired]
                keys.update(members)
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
