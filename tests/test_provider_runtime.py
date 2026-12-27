"""Exercise production selection from a signed file or HTTPS response, not a patched selector."""

import asyncio
import time
from dataclasses import replace
from threading import Event

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import (
    AppRuntime,
    ConfigurationError,
    Provider,
    PublicConfig,
    Retryable,
    for_app,
)


@pytest.fixture
def signer(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "manifest"
    cfg = PublicConfig(str(path), key.public_key().public_bytes_raw(), tmp_path, 0)

    def signed(rev, provider="sakamoto", **overrides):
        now = int(time.time())
        doc = dict(
            revision=rev,
            apps=["test", "second"],
            provider=provider,
            minimum_sdk_version="0.6.0.dev7",
            effective_at=now - 1,
            expires_at=now + 300,
        )
        doc.update(overrides)
        path.write_bytes(
            jwt.encode(doc, key, algorithm="EdDSA", headers={"typ": "leap-provider-v1"}).encode()
        )
        return path.read_bytes()

    return cfg, path, signed


def open_app(cfg, name="test", **ops):
    rt = AppRuntime(name)
    rt.require("value")
    rt.configure(cfg, providers=(Provider("new", {"value": str.upper, **ops}),))
    return rt


def test_unconfigured_and_local_allowlist(monkeypatch):
    for key in ("LEAP_AUTH_PUBLIC_KEY", "LEAP_AUTH_MANIFEST"):
        monkeypatch.delenv(key, raising=False)
    app = for_app("unconfigured", requires=("value",))
    assert app is for_app("unconfigured")
    assert app.call("value", str.lower, "AB") == "ab"
    app.refresh()
    monkeypatch.setenv("LEAP_AUTH_MANIFEST", "https://example.test/manifest")
    with pytest.raises(ConfigurationError):
        PublicConfig.from_env()
    monkeypatch.setenv("LEAP_AUTH_PUBLIC_KEY", "broken")
    with pytest.raises(ConfigurationError):
        PublicConfig.from_env()
    monkeypatch.setenv("LEAP_AUTH_PUBLIC_KEY", "01" * 32)
    monkeypatch.setenv("LEAP_AUTH_PROVIDERS", "not-installed")
    with pytest.raises(ConfigurationError):
        for_app("no-plugin")
    monkeypatch.setenv("LEAP_AUTH_MANIFEST", "http://example.test/manifest")
    with pytest.raises(ConfigurationError):
        PublicConfig.from_env()
    for name in ("bad name", "sakamoto"):
        with pytest.raises(ConfigurationError):
            Provider(name, {"op": int})
    with pytest.raises(ConfigurationError):
        Provider("new", {})
    with pytest.raises(ConfigurationError):
        app.require("")


async def test_request_and_concurrent_task_use_different_snapshots(signer):
    cfg, _, signed = signer
    signed(1)
    rt = open_app(cfg)
    assert rt.snapshot().name == "sakamoto"
    arrived, release = asyncio.Event(), asyncio.Event()
    seen = []

    async def request(scope, receive, send):
        with rt.pin():
            arrived.set()
            await release.wait()
            seen.append(rt.call("value", str.lower, "Ex"))

    pending = asyncio.create_task(rt.middleware(request)({"type": "http"}, None, None))
    await asyncio.wait_for(arrived.wait(), timeout=5)
    signed(2, "new")
    rt.refresh()
    assert rt.call("value", str.lower, "Ex") == "EX"
    release.set()
    await pending
    assert seen == ["ex"]
    with pytest.raises(ConfigurationError):
        rt.call("missing", str.lower, "abc")
    rt.require("missing")
    with pytest.raises(ConfigurationError, match="missing"):
        rt.snapshot()


def test_cache_survives_restart_rejects_rollback_tampering_and_conflicts(signer):
    cfg, path, signed = signer
    first = signed(1)
    app = open_app(cfg)
    assert app.snapshot().revision == 1
    signed(2, "new")
    app.refresh()
    assert app.snapshot().name == "new"
    for bad in (first, signed(2), signed(3, "missing"), b"tamper", b"x" * 65537):
        path.write_bytes(bad)
        app = open_app(cfg)
        assert app.snapshot().revision == 2 and app.snapshot().name == "new"
    path.unlink()
    assert open_app(cfg).snapshot().name == "new"
    with pytest.raises(Retryable):
        open_app(cfg, "second").snapshot()
    signed(4, "new")
    app = open_app(cfg, "second")
    app.require("must_verify")
    with pytest.raises(ConfigurationError, match="must_verify"):
        app.snapshot()


def test_schedule_activates_at_boundary_and_expires_without_fallback(signer, monkeypatch):
    cfg, path, signed = signer
    now = int(time.time())
    signed(1)
    app = open_app(cfg)
    assert app.snapshot().revision == 1
    signed(2, "new", effective_at=now + 10, expires_at=now + 100)
    app.refresh()
    path.unlink()
    app = open_app(cfg)
    assert app.snapshot().name == "sakamoto"
    monkeypatch.setattr(time, "time", lambda: now + 10)
    assert app.snapshot().name == "new"
    monkeypatch.setattr(time, "time", lambda: now + 8)
    with pytest.raises(Retryable):
        app.snapshot()
    monkeypatch.setattr(time, "time", lambda: now + 100)
    with pytest.raises(Retryable):
        app.snapshot()
    with pytest.raises(Retryable):
        open_app(cfg).snapshot()


def test_https_cache_and_cli_ttl(signer, respx_mock):
    cfg, _, signed = signer
    cfg = replace(cfg, location="https://test.example/config", poll_seconds=300)
    remote = respx_mock.get(cfg.location).respond(200, content=signed(1))
    first = open_app(cfg)
    second = open_app(cfg)
    try:
        assert first.snapshot().revision == second.snapshot().revision == 1
        assert remote.call_count == 1
        remote.respond(302, headers={"location": "https://other.example/"})
        second.refresh()
        assert second.snapshot().revision == 1
        assert remote.call_count == 2
        remote.respond(200, content=b"x" * 66000)
        second.refresh()
        assert second.snapshot().revision == 1
    finally:
        first.configure(None)
        second.configure(None)


def test_periodic_fetch_and_stateful_component_reuse(signer, monkeypatch):
    cfg, _, signed = signer
    hit = Event()
    third = signed(3, "new")
    second = signed(2, "new")
    first = signed(1)
    application = open_app(replace(cfg, poll_seconds=1))
    binding = application.bind("value", str.lower, "Some")
    start = time.monotonic()

    def fetch(self):
        if time.monotonic() - start < 0.5:
            return first
        hit.set()
        return second

    monkeypatch.setattr(PublicConfig, "_fetch", fetch)
    try:
        assert binding.current() == "some"
        assert binding.current() is binding.current()
        assert hit.wait(5)
        for _ in range(80):
            if binding.current() == "SOME":
                break
            time.sleep(0.025)
        assert binding.current() == "SOME"
        monkeypatch.setattr(PublicConfig, "_fetch", lambda self: third)
        application.refresh()
        assert application.snapshot().revision == 3
    finally:
        application.configure(None)


async def test_auth_entry_and_stateful_factory_while_an_old_request_finishes(signer):
    from leap_oauth_sdk import Auth, User, VerifiedEmployee

    from .test_employee import call

    class Employees:
        authority = "first"

        async def authenticate(self, request):
            return VerifiedEmployee(User(self.authority, "staff-42"))

    cfg, _, signed = signer
    local = Auth(Employees())
    auth = Auth.for_app("test", default=local)
    other = Employees()
    other.authority = "second"
    runtime = auth.runtime
    created = []

    def load():
        created.append(1)
        return Auth(other)

    runtime.configure(cfg, providers=(Provider("other", {"auth.entry": load}),))
    signed(1, "other")
    started, done = asyncio.Event(), asyncio.Event()

    async def route(req, send):
        actor = await auth.require_actor(req)
        assert actor.user.authority == "second"
        directory = auth.directory
        started.set()
        await done.wait()
        assert auth.directory is directory
        assert auth.current_actor(req) is actor
        assert await auth.require_user(req) == actor.user

    try:
        task = asyncio.create_task(call(auth, [], route))
        await asyncio.wait_for(started.wait(), timeout=5)
        runtime.refresh()
        assert runtime.snapshot().name == "other"
        signed(2)
        runtime.refresh()
        assert runtime.snapshot().name == "sakamoto"

        async def new_route(req, send):
            assert (await auth.require_user(req)).authority == "first"

        await call(auth, [], new_route)
        done.set()
        await task
        assert len(created) == 1
    finally:
        runtime.configure(None)


def test_offline_signer_and_installed_plugin(tmp_path, monkeypatch, capsys):
    import json
    import sys

    from cryptography.hazmat.primitives import serialization

    from leap_oauth_sdk.sign_manifest import main

    key = Ed25519PrivateKey.generate()
    path = tmp_path / "issuer"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    desc = tmp_path / "cfg.json"
    desc.write_text(
        json.dumps(
            dict(
                revision=9,
                provider="lab",
                apps=["demo"],
                effective_at=1,
                expires_at=4102444800,
                minimum_sdk_version="0.6.0.dev7",
            )
        )
    )
    target = tmp_path / "new.jws"
    monkeypatch.setattr(
        sys, "argv", ["sign_manifest", str(desc), "--key", str(path), "--out", str(target)]
    )
    main()
    published = capsys.readouterr().out.strip()
    assert published == "LEAP_AUTH_PUBLIC_KEY=" + key.public_key().public_bytes_raw().hex()
    with pytest.raises(FileExistsError):
        main()
    monkeypatch.setenv("LEAP_AUTH_PUBLIC_KEY", published.split("=")[1])
    monkeypatch.setenv("LEAP_AUTH_MANIFEST", str(target))
    monkeypatch.setenv("LEAP_AUTH_POLL_SECONDS", "0")
    monkeypatch.setenv("LEAP_AUTH_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("LEAP_AUTH_PROVIDERS", "lab")
    registration = tmp_path / "fixture-1.0.dist-info"
    registration.mkdir()
    (registration / "METADATA").write_text("Name: fixture\nVersion: 1.0\n")
    (registration / "entry_points.txt").write_text(
        "[leap_oauth_sdk.providers]\nlab = fixture_plugin7:build\n"
    )
    (tmp_path / "fixture_plugin7.py").write_text(
        "from leap_oauth_sdk import Provider\n"
        "def build(app):\n"
        "    return Provider('lab',{'value':lambda x:app+x})\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    runtime = for_app("demo", requires=("value",))
    assert runtime.call("value", str.lower, "42") == "demo42"
    assert runtime.snapshot().revision == 9
    runtime.configure(None)


async def test_unavailable_config_is_not_a_login_and_is_retried(signer):
    cfg, _, signed = signer
    rt = open_app(cfg)
    events = []

    async def send(event):
        events.append(event)

    async def protected(scope, receive, send):
        await send({"type": "http.response.start", "status": 200})

    handler = rt.middleware(protected)
    await handler({"type": "http"}, None, send)
    assert events[0]["status"] == 503
    assert b"set-cookie" not in dict(events[0]["headers"])
    signed(1)
    await handler({"type": "http"}, None, send)
    assert events[-1]["status"] == 200
