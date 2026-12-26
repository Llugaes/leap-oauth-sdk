from __future__ import annotations

import asyncio
import importlib
import sys
import types
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest

import leap_oauth_sdk.mcp as mcp_module
from leap_oauth_sdk.errors import Forbidden, ReauthRequired
from leap_oauth_sdk.mcp import MCPBinding


@dataclass(frozen=True, slots=True)
class FakePrincipal:
    subject: str
    roles: tuple[str, ...]
    secret_proof: str = field(repr=False)


@dataclass(frozen=True)
class FakeAccessTokenV1:
    token: str
    client_id: str
    scopes: list[str]
    expires_at: int | None = None
    resource: str | None = None


@dataclass(frozen=True)
class FakeAccessTokenV2:
    token: str
    client_id: str
    scopes: list[str]
    expires_at: int | None = None
    resource: str | None = None
    subject: str | None = None
    claims: Mapping[str, Any] | None = None


class FakePydanticAccessTokenV1:
    model_fields: dict[str, object] = {
        "token": object(),
        "client_id": object(),
        "scopes": object(),
        "expires_at": object(),
        "resource": object(),
    }

    def __init__(self, **kwargs: Any) -> None:
        unexpected = set(kwargs) - set(self.model_fields)
        if unexpected:
            raise TypeError(f"Unexpected fields: {unexpected}")
        self.token = kwargs["token"]
        self.client_id = kwargs["client_id"]
        self.scopes = kwargs["scopes"]
        self.expires_at = kwargs.get("expires_at")
        self.resource = kwargs.get("resource")


class FakePydanticAccessTokenV2:
    model_fields: dict[str, object] = {
        "token": object(),
        "client_id": object(),
        "scopes": object(),
        "expires_at": object(),
        "resource": object(),
        "subject": object(),
        "claims": object(),
    }

    def __init__(self, **kwargs: Any) -> None:
        unexpected = set(kwargs) - set(self.model_fields)
        if unexpected:
            raise TypeError(f"Unexpected fields: {unexpected}")
        self.token = kwargs["token"]
        self.client_id = kwargs["client_id"]
        self.scopes = kwargs["scopes"]
        self.expires_at = kwargs.get("expires_at")
        self.resource = kwargs.get("resource")
        self.subject = kwargs.get("subject")
        self.claims = kwargs.get("claims", {})


class FakeRequest:
    def __init__(self, scope: Mapping[str, Any]) -> None:
        self.scope = scope


class FakeRequestContext:
    def __init__(self, request: FakeRequest | None) -> None:
        self.request = request


class FakeContext:
    def __init__(
        self,
        request: FakeRequest | None,
        *,
        raise_outside: type[Exception] | None = None,
    ) -> None:
        self._request_context = None if request is None else FakeRequestContext(request)
        self._raise_outside = raise_outside

    @property
    def request_context(self) -> FakeRequestContext | None:
        if self._raise_outside is not None:
            raise self._raise_outside("Context is not available outside of a request")
        return self._request_context


@contextmanager
def install_fake_mcp(monkeypatch: pytest.MonkeyPatch, access_token_cls: type[Any]):
    mcp_pkg = types.ModuleType("mcp")
    server_pkg = types.ModuleType("mcp.server")
    auth_pkg = types.ModuleType("mcp.server.auth")
    provider_mod = types.ModuleType("mcp.server.auth.provider")
    provider_mod.AccessToken = access_token_cls  # type: ignore[attr-defined]
    for name, module in (
        ("mcp", mcp_pkg),
        ("mcp.server", server_pkg),
        ("mcp.server.auth", auth_pkg),
        ("mcp.server.auth.provider", provider_mod),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    yield access_token_cls


def http_scope(
    token: str | None = None,
    *,
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> dict[str, Any]:
    hdrs = list(headers) if headers is not None else []
    if token is not None:
        hdrs.append((b"authorization", f"Bearer {token}".encode("ascii")))
    return {"type": "http", "method": "POST", "path": path, "headers": hdrs}


async def run_http(
    app: Callable[..., Any],
    scope: dict[str, Any],
    *,
    incoming: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    messages = list(incoming or [{"type": "http.request", "body": b"", "more_body": False}])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    return sent


async def send_ok(send: Callable[..., Any], body: bytes = b"ok") -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def test_import_and_middleware_work_without_mcp_dependency(monkeypatch: pytest.MonkeyPatch):
    for name in list(sys.modules):
        if name == "mcp" or name.startswith("mcp."):
            monkeypatch.delitem(sys.modules, name, raising=False)

    real_import = importlib.import_module

    def block_mcp(name: str, package: str | None = None) -> Any:
        if name == "mcp" or name.startswith("mcp."):
            raise ModuleNotFoundError("No module named 'mcp'", name="mcp")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", block_mcp)

    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-1", ("reader",), "secret-proof")
    seen_before: list[FakePrincipal | None] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        req = FakeRequest(scope)
        with pytest.raises(ModuleNotFoundError):
            binding.access_token("tok-1", principal, client_id="cli-1")
        seen_before.append(binding.get_actor(req))
        await send_ok(send)

    await run_http(binding.middleware(app), http_scope("tok-1"))
    assert seen_before == [None]


@pytest.mark.parametrize(
    ("token_cls", "supports_v2"),
    [
        (FakeAccessTokenV1, False),
        (FakePydanticAccessTokenV1, False),
        (FakeAccessTokenV2, True),
        (FakePydanticAccessTokenV2, True),
    ],
)
async def test_access_token_v1_and_v2_shapes_and_no_principal_leak(
    monkeypatch: pytest.MonkeyPatch, token_cls: type[Any], supports_v2: bool
):
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-alice", ("admin",), "top-secret-proof")
    explicit_claims = {"tenant": "t1", "act": "direct"}
    created: list[Any] = []

    with install_fake_mcp(monkeypatch, token_cls):
        # Standalone verifier (no middleware): returns AccessToken without propagating principal.
        standalone = binding.access_token(
            "tok-standalone",
            principal,
            client_id="cli-standalone",
            scopes=("read",),
            subject="emp-alice",
            claims=explicit_claims,
            expires_at=4_000_000_000,
        )
        assert isinstance(standalone, token_cls)
        assert standalone.token == "tok-standalone"
        assert standalone.client_id == "cli-standalone"
        assert standalone.scopes == ["read"]
        assert standalone.resource is None
        assert binding.get_actor(FakeRequest(http_scope("tok-standalone"))) is None
        with pytest.raises(ReauthRequired):
            binding.current_actor(FakeRequest(http_scope("tok-standalone")))

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            access_token = binding.access_token(
                "tok-alice",
                principal,
                client_id="cli-mcp",
                scopes=["mcp:tools", "mcp:resources"],
                subject="emp-alice",
                claims=explicit_claims,
                expires_at=4_000_000_000,
                resource="https://mcp.example.com/",
            )
            created.append(access_token)
            req = FakeRequest(scope)
            ctx = FakeContext(req)
            assert binding.get_actor(req) is principal
            assert binding.current_actor(ctx) is principal
            await send_ok(send)

        await run_http(binding.middleware(app=app), http_scope("tok-alice"))

    at = created[0]
    assert isinstance(at, token_cls)
    assert at.token == "tok-alice"
    assert at.client_id == "cli-mcp"
    assert at.scopes == ["mcp:tools", "mcp:resources"]
    assert at.expires_at == 4_000_000_000
    assert at.resource == "https://mcp.example.com/"
    assert "top-secret-proof" not in repr(at)
    assert "top-secret-proof" not in repr(vars(at))
    for attr_name in vars(at):
        assert not attr_name.startswith("_")
    if supports_v2:
        assert at.subject == "emp-alice"
        assert at.claims is explicit_claims
    else:
        assert not hasattr(at, "claims")
        assert not hasattr(at, "subject")


async def test_public_routes_and_non_http_scopes_are_unaffected(monkeypatch: pytest.MonkeyPatch):
    binding = MCPBinding[FakePrincipal]()
    observed: list[tuple[str, Any]] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            observed.append(("lifespan", None))
            await send({"type": "lifespan.startup.complete"})
            return
        if scope["type"] == "websocket":
            observed.append(("websocket", None))
            await send({"type": "websocket.close", "code": 1000})
            return
        req = FakeRequest(scope)
        observed.append((scope["path"], binding.get_actor(req)))
        with pytest.raises(ReauthRequired):
            binding.current_actor(req)
        await send_ok(send, b"public")

    wrapped = binding.middleware(app)
    sent_life: list[dict[str, Any]] = []

    async def send_life(msg: dict[str, Any]) -> None:
        sent_life.append(msg)

    async def noop_receive() -> dict[str, Any]:
        return {}

    await wrapped({"type": "lifespan"}, noop_receive, send_life)
    await wrapped({"type": "websocket"}, noop_receive, send_life)
    sent_http = await run_http(wrapped, http_scope(path="/health"))

    assert observed == [("lifespan", None), ("websocket", None), ("/health", None)]
    assert sent_life[0]["type"] == "lifespan.startup.complete"
    assert sent_http[1]["body"] == b"public"


async def test_nested_and_same_layer_middleware_avoid_double_state_and_support_mount(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    other_binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-nested", ("user",), "proof-nested")
    active_counts: list[int] = []

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def inner_mcp(scope: dict[str, Any], receive: Any, send: Any) -> None:
            active_counts.append(len(binding._active))  # pyright: ignore[reportPrivateUsage]
            binding.access_token("tok-nest", principal, client_id="cli-1")
            req = FakeRequest(scope)
            ctx = FakeContext(req)
            assert binding.current_actor(req) is principal
            assert binding.current_actor(ctx) is principal
            assert other_binding.get_actor(req) is None
            with pytest.raises(ReauthRequired):
                other_binding.current_actor(ctx)
            await send_ok(send)

        mounted_inner = binding.middleware(inner_mcp)

        async def outer_router(scope: dict[str, Any], receive: Any, send: Any) -> None:
            # Simulate Starlette Mount shallow-copying scope with rewritten path/root_path.
            child_scope = {**scope, "root_path": "/mcp", "path": "/"}
            await mounted_inner(child_scope, receive, send)

        # Double-wrap outer + mounted inner with the same binding.
        app = binding.middleware(binding.middleware(outer_router))
        scope = http_scope("tok-nest", path="/mcp/")
        await run_http(app, scope)

    assert active_counts == [1]
    assert len(binding._active) == 0  # pyright: ignore[reportPrivateUsage]
    assert binding._scope_key not in scope  # pyright: ignore[reportPrivateUsage]


async def test_concurrent_employees_and_stateful_session_task_and_threadpool(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    alice = FakePrincipal("emp-alice", ("eng",), "proof-alice")
    bob = FakePrincipal("emp-bob", ("ops",), "proof-bob")

    # Persistent MCP session worker spawned outside HTTP requests (lifespan TaskGroup pattern).
    queue: asyncio.Queue[
        tuple[FakeContext, asyncio.Future[tuple[FakePrincipal, FakePrincipal]]]
    ] = asyncio.Queue()

    async def session_worker() -> None:
        while True:
            ctx, fut = await queue.get()
            try:
                in_session_task = binding.current_actor(ctx)
                in_thread = await asyncio.to_thread(binding.current_actor, ctx)
                fut.set_result((in_session_task, in_thread))
            except BaseException as exc:
                fut.set_exception(exc)

    worker = asyncio.create_task(session_worker())
    both_bound = asyncio.Event()
    bound_requests: dict[str, FakeRequest] = {}
    results: dict[str, tuple[FakePrincipal, FakePrincipal]] = {}

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            who = scope["path"].lstrip("/")
            if who == "alice":
                await asyncio.to_thread(binding.access_token, "tok-alice", alice, client_id="cli-a")
            else:
                binding.access_token("tok-bob", bob, client_id="cli-b")

            req = FakeRequest(scope)
            bound_requests[who] = req
            if len(bound_requests) == 2:
                both_bound.set()
            await asyncio.wait_for(both_bound.wait(), timeout=2)

            # Cross-request scope misuse inside a live HTTP task must be rejected.
            other_req = bound_requests["bob" if who == "alice" else "alice"]
            with pytest.raises(Forbidden):
                binding.get_actor(other_req)
            with pytest.raises(Forbidden):
                binding.current_actor(FakeContext(other_req))

            # Dispatch to persistent session worker + threadpool while HTTP request is open.
            fut: asyncio.Future[tuple[FakePrincipal, FakePrincipal]] = (
                asyncio.get_running_loop().create_future()
            )
            await queue.put((FakeContext(req), fut))
            results[who] = await asyncio.wait_for(fut, timeout=2)
            await send_ok(send)

        wrapped = binding.middleware(app)
        try:
            await asyncio.gather(
                run_http(wrapped, http_scope("tok-alice", path="/alice")),
                run_http(wrapped, http_scope("tok-bob", path="/bob")),
            )
        finally:
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker

    assert results["alice"] == (alice, alice)
    assert results["bob"] == (bob, bob)
    # Replaying requests after completion must fail closed.
    assert binding.get_actor(bound_requests["alice"]) is None
    with pytest.raises(ReauthRequired):
        binding.current_actor(FakeContext(bound_requests["bob"]))


async def test_session_worker_spawned_during_initialize_handles_later_request(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    alice = FakePrincipal("emp-alice", ("eng",), "proof-alice")
    bob = FakePrincipal("emp-bob", ("ops",), "proof-bob")
    queue: asyncio.Queue[tuple[FakeContext, asyncio.Future[FakePrincipal | None]]] = asyncio.Queue()
    worker_holder: list[asyncio.Task[None]] = []
    init_ctx_holder: list[FakeContext] = []

    async def session_worker() -> None:
        while True:
            ctx, fut = await queue.get()
            try:
                fut.set_result(binding.get_actor(ctx))
            except BaseException as exc:
                fut.set_exception(exc)

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            req = FakeRequest(scope)
            ctx = FakeContext(req)
            if scope["path"] == "/init":
                binding.access_token("tok-init", alice, client_id="cli-1")
                init_ctx_holder.append(ctx)
                # Spawn persistent worker inheriting Request #1's ContextVar.
                worker_holder.append(asyncio.create_task(session_worker()))
            else:
                binding.access_token("tok-call", bob, client_id="cli-1")
                fut_old: asyncio.Future[FakePrincipal | None] = (
                    asyncio.get_running_loop().create_future()
                )
                await queue.put((init_ctx_holder[0], fut_old))
                assert await asyncio.wait_for(fut_old, timeout=2) is None

                fut_new: asyncio.Future[FakePrincipal | None] = (
                    asyncio.get_running_loop().create_future()
                )
                await queue.put((ctx, fut_new))
                assert await asyncio.wait_for(fut_new, timeout=2) is bob
            await send_ok(send)

        wrapped = binding.middleware(app)
        try:
            await run_http(wrapped, http_scope("tok-init", path="/init"))
            await run_http(wrapped, http_scope("tok-call", path="/call"))
        finally:
            if worker_holder:
                worker_holder[0].cancel()
                with pytest.raises(asyncio.CancelledError):
                    await worker_holder[0]


async def test_unauthenticated_request_cannot_read_other_live_request_or_copied_scope(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    alice = FakePrincipal("emp-alice", ("admin",), "proof-alice")
    alice_ready = asyncio.Event()
    release_alice = asyncio.Event()
    alice_scope_holder: list[dict[str, Any]] = []

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["path"] == "/alice":
                binding.access_token("tok-alice", alice, client_id="cli-a")
                alice_scope_holder.append(scope)
                alice_ready.set()
                await asyncio.wait_for(release_alice.wait(), timeout=2)
                await send_ok(send)
                return

            await asyncio.wait_for(alice_ready.wait(), timeout=2)
            # Even an unauthenticated request cannot pull Alice's actor via Alice's request/ctx.
            with pytest.raises(Forbidden):
                binding.get_actor(FakeRequest(alice_scope_holder[0]))
            # And a copied scope entering middleware on a separate task does not inherit Alice.
            assert binding.get_actor(FakeRequest(scope)) is None
            await send_ok(send)

        wrapped = binding.middleware(app)
        alice_task = asyncio.create_task(run_http(wrapped, http_scope("tok-alice", path="/alice")))
        await asyncio.wait_for(alice_ready.wait(), timeout=2)
        try:
            await run_http(wrapped, http_scope(path="/public"))
            copied_scope = dict(alice_scope_holder[0])
            copied_scope["path"] = "/hijack"
            await run_http(wrapped, copied_scope)
        finally:
            release_alice.set()
            await alice_task


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"authorization", b"Basic dXNlcjpwYXNz")],
        [(b"authorization", b"Bearer ")],
        [(b"authorization", b"Bearer  tok-1")],
        [(b"authorization", b"Bearer tok-1 ")],
        [(b"authorization", b"Bearer tok-1, Bearer tok-2")],
        [(b"authorization", b"Bearer wrong-token")],
        [(b"authorization", b"Bearer tok-1"), (b"authorization", b"Bearer tok-1")],
        [(b"authorization", b"Bearer tok-1"), (b"authorization", b"Bearer tok-2")],
        [(b"authorization", b"Bearer \xff")],
    ],
)
async def test_authorization_header_conflicts_and_mismatches_are_rejected(
    monkeypatch: pytest.MonkeyPatch, headers: list[tuple[bytes, bytes]]
):
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-1", ("user",), "proof-1")

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            with pytest.raises(ReauthRequired):
                binding.access_token("tok-1", principal, client_id="cli-1")
            assert binding.get_actor(FakeRequest(scope)) is None
            await send_ok(send)

        await run_http(binding.middleware(app), http_scope(headers=headers))


async def test_lowercase_bearer_scheme_and_post_bind_header_tamper_and_double_bind(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    p1 = FakePrincipal("emp-1", ("user",), "proof-1")
    p2 = FakePrincipal("emp-2", ("admin",), "proof-2")

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):

        async def tamper_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-1", p1, client_id="cli-1")
            req = FakeRequest(scope)
            assert binding.current_actor(req) is p1
            # Tamper Authorization header after binding.
            scope["headers"] = [(b"authorization", b"Bearer tok-other")]
            with pytest.raises(ReauthRequired):
                binding.get_actor(req)
            # Binding was cleared; even restoring header stays fail-closed.
            scope["headers"] = [(b"authorization", b"bearer tok-1")]
            assert binding.get_actor(req) is None
            with pytest.raises(ReauthRequired):
                binding.current_actor(req)
            await send_ok(send)

        await run_http(
            binding.middleware(tamper_app),
            http_scope(headers=[(b"Authorization", b"bearer tok-1")]),
        )

        async def double_bind_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-1", p1, client_id="cli-1")
            with pytest.raises(Forbidden):
                binding.access_token("tok-1", p2, client_id="cli-1")
            # Conflict clears prior binding fail-closed.
            assert binding.get_actor(FakeRequest(scope)) is None
            await send_ok(send)

        await run_http(binding.middleware(double_bind_app), http_scope("tok-1"))


async def test_streaming_tool_lifecycle_response_start_final_body_and_disconnect(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-stream", ("user",), "proof-stream")

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):
        # 1) Long streaming tool stays authorized across more_body=True, closes on final body.
        async def streaming_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-stream", principal, client_id="cli-s")
            ctx = FakeContext(FakeRequest(scope))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            # Binding after response.start must be rejected.
            with pytest.raises(Forbidden):
                binding.access_token("tok-stream", principal, client_id="cli-s")
            # Streaming chunks before final body still see the live actor.
            await send({"type": "http.response.body", "body": b"chunk1", "more_body": True})
            assert binding.current_actor(ctx) is principal
            await send({"type": "http.response.body", "body": b"chunk2", "more_body": True})
            assert binding.get_actor(ctx) is principal
            # Final body closes proof immediately.
            await send({"type": "http.response.body", "body": b"done", "more_body": False})
            assert binding.get_actor(ctx) is None
            with pytest.raises(ReauthRequired):
                binding.current_actor(ctx)

        await run_http(binding.middleware(streaming_app), http_scope("tok-stream"))

        # 2) Binding attempted for the first time after response.start is rejected.
        async def late_auth_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            with pytest.raises(Forbidden):
                binding.access_token("tok-late", principal, client_id="cli-s")
            assert binding.get_actor(FakeRequest(scope)) is None
            await send({"type": "http.response.body", "body": b"", "more_body": False})

        await run_http(binding.middleware(late_auth_app), http_scope("tok-late"))

        # 3) Client disconnect closes binding immediately.
        async def disconnect_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-disc", principal, client_id="cli-s")
            ctx = FakeContext(FakeRequest(scope))
            assert binding.current_actor(ctx) is principal
            msg = await receive()
            assert msg["type"] == "http.disconnect"
            assert binding.get_actor(ctx) is None
            with pytest.raises(ReauthRequired):
                binding.current_actor(ctx)

        await run_http(
            binding.middleware(disconnect_app),
            http_scope("tok-disc"),
            incoming=[{"type": "http.disconnect"}],
        )

        # 4) Transport send error closes binding immediately.
        async def broken_send_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-err", principal, client_id="cli-s")
            ctx = FakeContext(FakeRequest(scope))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            with pytest.raises(OSError):
                await send({"type": "http.response.body", "body": b"chunk", "more_body": True})
            assert binding.get_actor(ctx) is None

        async def failing_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.body":
                raise OSError("client gone")

        async def noop_receive() -> dict[str, Any]:
            return {"type": "http.disconnect"}

        await binding.middleware(broken_send_app)(http_scope("tok-err"), noop_receive, failing_send)


async def test_expiry_and_dynamic_current_callback(monkeypatch: pytest.MonkeyPatch):
    now = [1000.0]
    monkeypatch.setattr(mcp_module.time, "time", lambda: now[0])
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-exp", ("user",), "proof-exp")

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):
        # 1) Expires mid-request.
        async def expiry_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-exp", principal, client_id="cli-1", expires_at=1010)
            req = FakeRequest(scope)
            assert binding.current_actor(req) is principal
            now[0] = 1010.0
            assert binding.get_actor(req) is None
            with pytest.raises(ReauthRequired):
                binding.current_actor(req)
            await send_ok(send)

        await run_http(binding.middleware(expiry_app), http_scope("tok-exp"))

        # 2) Already expired at binding time: AccessToken returned, principal not propagated.
        now[0] = 2000.0

        async def already_expired_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            at = binding.access_token("tok-old", principal, client_id="cli-1", expires_at=1999)
            assert at.expires_at == 1999
            assert binding.get_actor(FakeRequest(scope)) is None
            with pytest.raises(ReauthRequired):
                binding.current_actor(FakeRequest(scope))
            await send_ok(send)

        await run_http(binding.middleware(already_expired_app), http_scope("tok-old"))

        # 3) Dynamic current callback checked on every read, sticky fail-closed.
        is_live = [True]
        calls = 0

        def check_current() -> bool:
            nonlocal calls
            calls += 1
            return is_live[0]

        async def dynamic_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-dyn", principal, client_id="cli-1", current=check_current)
            assert calls == 0
            req = FakeRequest(scope)
            assert binding.current_actor(req) is principal
            assert calls == 1
            is_live[0] = False
            assert binding.get_actor(req) is None
            assert calls == 2
            # Sticky fail-closed even if config flips back.
            is_live[0] = True
            assert binding.get_actor(req) is None
            assert calls == 2
            await send_ok(send)

        await run_http(binding.middleware(dynamic_app), http_scope("tok-dyn"))

        # 4) Dynamic callback raising RuntimeError or OAuthSDKError clears binding.
        async def failing_check_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            def boom() -> bool:
                raise RuntimeError("config reload error")

            binding.access_token("tok-boom", principal, client_id="cli-1", current=boom)
            req = FakeRequest(scope)
            with pytest.raises(ReauthRequired):
                binding.get_actor(req)
            assert binding.get_actor(req) is None
            await send_ok(send)

        await run_http(binding.middleware(failing_check_app), http_scope("tok-boom"))

        async def forbidden_check_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            def deny() -> bool:
                raise Forbidden("config_revoked", "Configuration revoked")

            binding.access_token("tok-deny", principal, client_id="cli-1", current=deny)
            req = FakeRequest(scope)
            with pytest.raises(Forbidden):
                binding.current_actor(req)
            assert binding.get_actor(req) is None
            await send_ok(send)

        await run_http(binding.middleware(forbidden_check_app), http_scope("tok-deny"))


async def test_cancellation_timeout_exception_and_child_task_cleanup(
    monkeypatch: pytest.MonkeyPatch,
):
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-cancel", ("user",), "proof-cancel")
    leaked_req: list[FakeRequest] = []
    started = asyncio.Event()
    child_done = asyncio.Event()
    child_saw_after_cancel: list[FakePrincipal | None] = []

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):
        # 1) Request cancellation invalidates leaked child task and cleans active registry.
        async def cancellable_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-cancel", principal, client_id="cli-1")
            req = FakeRequest(scope)
            leaked_req.append(req)

            async def detached_child() -> None:
                assert binding.current_actor(req) is principal
                started.set()
                await child_done.wait()
                child_saw_after_cancel.append(binding.get_actor(req))

            asyncio.create_task(detached_child())
            await asyncio.Future()

        task = asyncio.create_task(
            run_http(binding.middleware(cancellable_app), http_scope("tok-cancel"))
        )
        await asyncio.wait_for(started.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        child_done.set()
        await asyncio.sleep(0)
        assert child_saw_after_cancel == [None]
        assert len(binding._active) == 0  # pyright: ignore[reportPrivateUsage]

        # 2) Timeout and unhandled exception both fail closed and clean up.
        async def slow_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-timeout", principal, client_id="cli-1")
            leaked_req.append(FakeRequest(scope))
            await asyncio.sleep(10)

        with pytest.raises(TimeoutError):
            await asyncio.wait_for(
                run_http(binding.middleware(slow_app), http_scope("tok-timeout")), timeout=0.02
            )
        assert binding.get_actor(leaked_req[-1]) is None
        assert len(binding._active) == 0  # pyright: ignore[reportPrivateUsage]

        async def crash_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            binding.access_token("tok-crash", principal, client_id="cli-1")
            leaked_req.append(FakeRequest(scope))
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            await run_http(binding.middleware(crash_app), http_scope("tok-crash"))
        assert binding.get_actor(leaked_req[-1]) is None
        assert len(binding._active) == 0  # pyright: ignore[reportPrivateUsage]

        # 3) Application lifespan exit closes any remaining active states fail-closed.
        req_ready = asyncio.Event()
        shutdown_ready = asyncio.Event()
        release_req = asyncio.Event()
        lifespan_req: list[FakeRequest] = []

        async def app_with_lifespan(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                await send({"type": "lifespan.startup.complete"})
                await shutdown_ready.wait()
                await send({"type": "lifespan.shutdown.complete"})
                return
            binding.access_token("tok-life", principal, client_id="cli-1")
            lifespan_req.append(FakeRequest(scope))
            req_ready.set()
            await release_req.wait()
            await send_ok(send)

        wrapped = binding.middleware(app_with_lifespan)

        async def noop_receive() -> dict[str, Any]:
            return {}

        async def noop_send(msg: dict[str, Any]) -> None:
            return None

        life_task = asyncio.create_task(wrapped({"type": "lifespan"}, noop_receive, noop_send))
        http_task = asyncio.create_task(run_http(wrapped, http_scope("tok-life")))
        await asyncio.wait_for(req_ready.wait(), timeout=2)
        assert binding.current_actor(lifespan_req[0]) is principal
        shutdown_ready.set()
        await asyncio.wait_for(life_task, timeout=2)
        assert binding.get_actor(lifespan_req[0]) is None
        with pytest.raises(ReauthRequired):
            binding.current_actor(lifespan_req[0])
        release_req.set()
        await asyncio.wait_for(http_task, timeout=2)
        assert len(binding._active) == 0  # pyright: ignore[reportPrivateUsage]


def test_context_edge_cases_and_argument_validation(monkeypatch: pytest.MonkeyPatch):
    binding = MCPBinding[FakePrincipal]()
    principal = FakePrincipal("emp-1", ("user",), "proof-1")

    for bad_source in (
        None,
        object(),
        {"type": "http"},
        FakeContext(None),
        FakeContext(None, raise_outside=ValueError),
        FakeContext(None, raise_outside=LookupError),
    ):
        assert binding.get_actor(bad_source) is None
        with pytest.raises(ReauthRequired):
            binding.current_actor(bad_source)

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):
        for bad_kwargs in (
            {"token": "", "principal": principal, "client_id": "cli"},
            {"token": "tok with space", "principal": principal, "client_id": "cli"},
            {"token": "tok,comma", "principal": principal, "client_id": "cli"},
            {"token": "tok\n1", "principal": principal, "client_id": "cli"},
            {"token": "tok", "principal": None, "client_id": "cli"},
            {"token": "tok", "principal": principal, "client_id": ""},
            {"token": "tok", "principal": principal, "client_id": "cli", "scopes": "read"},
            {"token": "tok", "principal": principal, "client_id": "cli", "scopes": [1]},
            {"token": "tok", "principal": principal, "client_id": "cli", "expires_at": True},
            {"token": "tok", "principal": principal, "client_id": "cli", "expires_at": "123"},
            {"token": "tok", "principal": principal, "client_id": "cli", "claims": ["bad"]},
            {"token": "tok", "principal": principal, "client_id": "cli", "current": "not_fn"},
            {"token": "tok", "principal": principal, "client_id": "cli", "subject": ""},
            {"token": "tok", "principal": principal, "client_id": "cli", "resource": ""},
        ):
            with pytest.raises(ValueError):
                binding.access_token(**bad_kwargs)  # type: ignore[arg-type]


def test_server_class_installs_both_layers_on_each_http_app(monkeypatch):
    class Server:
        def streamable_http_app(self, path):
            layers = []
            return types.SimpleNamespace(path=path, layers=layers, add_middleware=layers.append)

    binding = MCPBinding[FakePrincipal]()
    outer = object()
    bound = binding.server_class(Server, outer=outer)
    for path in ("/", "/mcp"):
        app = bound().streamable_http_app(path)
        assert app.path == path
        assert app.layers == [binding.middleware, outer]
    assert not Server().streamable_http_app("/").layers
    with pytest.raises(TypeError):
        binding.server_class(object)

    monkeypatch.setitem(
        sys.modules, "mcp.server.auth.settings", types.SimpleNamespace(AuthSettings=dict)
    )
    issuer = "https://issuer.example"
    resource = "https://service.example/mcp/"
    assert binding.auth_settings(issuer=issuer, resource=resource, required_scopes=("read",)) == {
        "issuer_url": issuer,
        "resource_server_url": resource,
        "required_scopes": ["read"],
    }
    assert binding.auth_settings(issuer=issuer, resource=resource)["required_scopes"] is None
    with pytest.raises(ValueError):
        binding.auth_settings(issuer="", resource=resource)
    with pytest.raises(ValueError):
        binding.auth_settings(issuer=issuer, resource=resource, required_scopes="read")
