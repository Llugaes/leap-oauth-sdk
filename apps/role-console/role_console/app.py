"""Administration is authorized independently of the roles being edited."""

import asyncio
import json
import logging
import os
import re
import sqlite3
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from leap_oauth_sdk import ConfigurationError, User, role_key
from pydantic import BaseModel, Field

from .identity import CurrentEmployee, Identity
from .mirror import Mirror
from .publisher import Publisher
from .roster import Change, Conflict, Roster, member_lists

STATIC = Path(__file__).with_name("static")
log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Access:
    origin: str
    applications: dict[str, str]
    operators: frozenset[str] = frozenset()
    managers: dict[str, frozenset[str]] = field(default_factory=dict)

    def __post_init__(self):
        url = urlsplit(self.origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or self.origin != "https://" + url.netloc
        ):
            raise ConfigurationError("Expected a fixed HTTPS origin without a path")
        if (
            not self.applications
            or "central" in self.applications
            or not self.managers.keys() <= self.applications.keys()
            or any(
                not re.fullmatch(r"[a-z][a-z0-9._-]{0,79}", app)
                or not isinstance(label, str)
                or not label.strip()
                for app, label in self.applications.items()
            )
        ):
            raise ConfigurationError("Expected registered application names and labels")
        for members in [self.operators, *self.managers.values()]:
            if any(not re.fullmatch(r"[0-9a-f]{64}", key) for key in members):
                raise ConfigurationError("Expected exact operator role keys")

    def scopes(self, actor: CurrentEmployee) -> list[str]:
        actor.require_current()
        key = role_key(actor.user)
        if actor.platform_owner or key in self.operators:
            return ["central", *self.applications]
        scopes = [app for app, managers in self.managers.items() if key in managers]
        if not scopes:
            raise HTTPException(403, "你的账号没有名单管理权限。")
        return scopes


def profile(user: User, departments: tuple[str, ...] = ()) -> dict:
    return dict(
        key=role_key(user),
        name=user.display_name,
        account=user.account,
        email=user.email,
        departments=departments,
    )


class Search(BaseModel):
    query: str = Field(min_length=1, max_length=64)


def create_app(
    identity: Identity, access: Access, publisher: Publisher, *, interval: float = 60
) -> FastAPI:
    store = publisher.roster
    wakeup = asyncio.Event()
    stopping = asyncio.Event()

    async def worker():
        while not stopping.is_set():
            wakeup.clear()
            try:
                await asyncio.to_thread(publisher.sync)
            except sqlite3.Error:
                publisher.error = True
                log.exception("Cannot read the roster volume")
            try:
                await asyncio.wait_for(wakeup.wait(), interval)
            except TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        snapshot = store.snapshot()
        if not snapshot["rules"]["apps"].keys() <= access.applications.keys():
            raise ConfigurationError("Missing application in operator configuration")
        task = asyncio.create_task(worker())
        try:
            yield
        finally:
            stopping.set()
            wakeup.set()
            await task
            if publisher.mirror:
                publisher.mirror.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    identity.install(app)

    @app.middleware("http")
    async def private_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # HTML form logout must retain its same-origin Origin header. Keep callback
        # query parameters private even on a same-origin redirect.
        response.headers["Referrer-Policy"] = (
            "same-origin" if request.url.path == "/" else "no-referrer"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'"
        )
        return response

    @app.get("/")
    async def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")

    @app.get("/health")
    def health():
        with store.transaction() as db:
            revision = store.latest(db)["revision"]
        if publisher.error or publisher.exported != revision:
            return Response(status_code=503)
        return Response(status_code=204)

    async def operator(request: Request):
        if request.method == "POST" and (
            request.headers.getlist("origin") != [access.origin]
            or request.headers.getlist("x-role-console") != ["1"]
            or request.headers.get("content-type", "").partition(";")[0] != "application/json"
        ):
            raise HTTPException(403, "请求来源无效。")
        actor = await identity.current(request)
        return actor, access.scopes(actor)

    @app.get("/api/roster")
    async def roster(request: Request):
        actor, scopes = await operator(request)
        data = await asyncio.to_thread(store.snapshot)
        if "central" not in scopes:
            rules = data["rules"]
            rules["apps"] = {k: v for k, v in rules["apps"].items() if k in scopes}
            keys = set().union(*member_lists(rules))
            data["people"] = {k: v for k, v in data["people"].items() if k in keys}
            data["events"] = [e for e in data["events"] if e["scope"] in scopes]
        actor.require_current()
        return dict(
            **data,
            me=profile(actor.user),
            platform_owner=actor.platform_owner,
            central="central" in scopes,
            applications={n: access.applications[n] for n in scopes if n != "central"},
            publication="retry"
            if publisher.error
            else ("published" if publisher.exported == data["revision"] else "pending"),
        )

    @app.post("/api/people")
    async def search(request: Request, body: Search):
        actor, _ = await operator(request)
        if len(body.query.strip()) < 2:
            raise HTTPException(422, "请至少输入两个字符。")
        people = await identity.search(request, body.query.strip())
        actor.require_current()
        return [
            dict(**profile(p.user, p.departments), fingerprint=p.fingerprint)
            for p in people
            if p.user.authority == actor.user.authority
        ]

    @app.post("/api/changes")
    async def update(request: Request, change: Change):
        actor, scopes = await operator(request)
        if change.scope not in scopes:
            raise HTTPException(403, "你没有此范围的管理权限。")
        if change.operator != role_key(actor.user):
            raise HTTPException(409, "当前登录账号已变化，请重新核对。")
        person = None
        stored_key = None
        if change.grant:
            if not change.account or not change.fingerprint:
                raise HTTPException(422, "请从目录中重新选择成员。")
            selected = await identity.resolve(request, change.account, change.fingerprint)
            if (
                actor.user.authority != selected.user.authority
                or selected.user.account != change.account
                or role_key(selected.user) != change.key
            ):
                raise HTTPException(409, "成员身份已变化，请重新搜索。")
            person = profile(selected.user, selected.departments)
            stored_key = selected.stored_site_key

        def recheck():
            if change.scope not in access.scopes(actor):
                raise HTTPException(403, "管理权限已变化。")

        try:
            revision = await asyncio.to_thread(
                store.apply, change, profile(actor.user), person, recheck, stored_key=stored_key
            )
        except Conflict as error:
            raise HTTPException(409, str(error)) from error
        wakeup.set()
        return {"revision": revision}

    return app


def load_roster() -> Roster:
    secret = Path(os.environ["ROLE_SIGNING_KEY_FILE"]).read_bytes()
    key = serialization.load_pem_private_key(secret, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigurationError("Expected an Ed25519 role key")
    if key.public_key().public_bytes_raw() != bytes.fromhex(os.environ["ROLE_PUBLIC_KEY"]):
        raise ConfigurationError("Mismatched role signing key")
    return Roster(Path(os.environ["ROLE_STATE_DIR"]) / "roster.db", key)


def production() -> FastAPI:
    roster = load_roster()
    settings = json.loads(Path(os.environ["ROLE_ACCESS_FILE"]).read_bytes())
    access = Access(
        os.environ["ROLE_ORIGIN"],
        settings["applications"],
        frozenset(settings.get("operators", [])),
        {k: frozenset(v) for k, v in settings.get("managers", {}).items()},
    )
    legacy = os.getenv("ROLE_LEGACY_ENABLED", "true").lower()
    if legacy not in ("true", "false"):
        raise ConfigurationError("Expected true or false for ROLE_LEGACY_ENABLED")
    mirror_url = os.getenv("ROLE_MIRROR_URL")
    mirror = Mirror(mirror_url, roster.key) if mirror_url else None
    publisher = Publisher(
        roster, Path(os.environ["ROLE_EXPORT_DIR"]), mirror, legacy=legacy == "true"
    )
    return create_app(Identity.from_env(access.origin), access, publisher)
