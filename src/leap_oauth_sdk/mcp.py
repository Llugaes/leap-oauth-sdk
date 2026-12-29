"""Request-scoped MCP 1.x / 2.x authentication proof binding without requiring MCP."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import secrets
import threading
import time
from collections.abc import Awaitable, Callable, Mapping, MutableMapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, cast

from ._bearer import header_matches, token_digest, validate_token
from .employee import Request, User, check_permission, validate_key
from .errors import Forbidden, OAuthSDKError, ReauthRequired, Retryable
from .facade import EmployeeActor
from .keystone.middleware import ASGIApp
from .providers import bearer_token
from .resource import Resource, ServiceActor, require_proof

type _Message = MutableMapping[str, Any]


def _validate_scopes(scopes: object) -> list[str]:
    if isinstance(scopes, (str, bytes, bytearray)) or not isinstance(scopes, Sequence):
        raise ValueError("scopes must be a sequence of strings")
    result: list[str] = []
    for item in cast(Sequence[object], scopes):
        if not isinstance(item, str):
            raise ValueError("Each scope must be a string")
        result.append(item)
    return result


def _validate_optional_text(value: object, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"Expected {name} to be a nonempty string or None")
    return value


def _validate_expires_at(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("expires_at must be an integer Unix timestamp or None")
    return value


def _validate_claims(value: object) -> Mapping[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("claims must be a mapping or None")
    return cast(Mapping[str, Any], value)


def _validate_current(value: object) -> Callable[[], bool] | None:
    if value is None:
        return None
    if not callable(value):
        raise ValueError("current must be callable or None")
    return cast(Callable[[], bool], value)


def _extract_scope(source: object) -> Mapping[str, Any] | None:
    scope: Any = getattr(source, "scope", None)
    if isinstance(scope, Mapping):
        return cast(Mapping[str, Any], scope)
    try:
        request_context: Any = getattr(source, "request_context", None)
    except (ValueError, LookupError):
        return None
    if request_context is None:
        return None
    request: Any = getattr(request_context, "request", None)
    if request is None:
        return None
    nested_scope: Any = getattr(request, "scope", None)
    if isinstance(nested_scope, Mapping):
        return cast(Mapping[str, Any], nested_scope)
    return None


def _task_finished(task: asyncio.Task[Any] | None) -> bool:
    return task is not None and (task.done() or task.cancelled())


def _load_access_token_class() -> type[Any]:
    module = importlib.import_module("mcp.server.auth.provider")
    access_token_cls: Any = getattr(module, "AccessToken", None)
    if not isinstance(access_token_cls, type):
        raise ImportError("mcp.server.auth.provider.AccessToken is unavailable")
    return access_token_cls


def _accepted_kwargs(cls: type[Any]) -> set[str] | None:
    model_fields: Any = getattr(cls, "model_fields", None)
    if isinstance(model_fields, Mapping):
        return {str(name) for name in cast(Mapping[Any, Any], model_fields)}
    try:
        signature = inspect.signature(cls)
    except (TypeError, ValueError):
        return None
    if any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in signature.parameters.values()
    ):
        return None
    return set(signature.parameters)


def _build_access_token(
    *,
    token: str,
    client_id: str,
    scopes: list[str],
    subject: str | None,
    claims: Mapping[str, Any] | None,
    expires_at: int | None,
    resource: str | None,
) -> Any:
    access_token_cls = _load_access_token_class()
    accepted = _accepted_kwargs(access_token_cls)
    kwargs: dict[str, Any] = {
        "token": token,
        "client_id": client_id,
        "scopes": scopes,
    }
    optional: dict[str, Any] = {
        "expires_at": expires_at,
        "resource": resource,
        "subject": subject,
        "claims": claims,
    }
    for name, value in optional.items():
        if accepted is not None and name not in accepted:
            continue
        if value is not None or name == "expires_at":
            kwargs[name] = value
    return access_token_cls(**kwargs)


@dataclass(slots=True)
class _RequestState[T]:
    req_id: object = field(repr=False)
    scope: _Message | None = field(repr=False)
    task: asyncio.Task[Any] | None = field(repr=False)
    bound: bool = False
    principal: T | None = field(default=None, repr=False)
    token_digest: bytes | None = field(default=None, repr=False)
    expires_at: int | None = None
    current: Callable[[], bool] | None = field(default=None, repr=False)
    started: bool = False
    ended: bool = False

    def clear_binding(self) -> None:
        self.bound = False
        self.principal = None
        self.token_digest = None
        self.expires_at = None
        self.current = None

    def close(self) -> None:
        self.ended = True
        self.scope = None
        self.clear_binding()


class MCPBinding[T]:
    """Bind a verifier-produced principal strictly to one live HTTP MCP request."""

    def __init__(self, resource: Resource | None = None) -> None:
        self._resource = resource
        tag = secrets.token_hex(8)
        self._scope_key = f"_leap_mcp_binding_{id(self):x}_{tag}"
        self._current: ContextVar[_RequestState[T] | None] = ContextVar(
            self._scope_key, default=None
        )
        self._lock = threading.Lock()
        self._active: dict[object, _RequestState[T]] = {}

    @property
    def in_request(self) -> bool:
        """True inside this transport, including late work inherited by child tasks."""
        return self._current.get() is not None

    @property
    def token_verifier(self) -> MCPBinding[T]:
        """A verifier for a configured Resource. Custom projections use access_token()."""
        if self._resource is None:
            raise ValueError("Pass a Resource to use the built-in token verifier")
        return self

    async def verify_token(self, token: str) -> Any | None:
        """MCP TokenVerifier for resource-bound access without extra OAuth scopes."""
        resource = self._resource
        if resource is None or not self.in_request or not resource.in_request:
            return None
        try:
            proof = await asyncio.to_thread(resource.verify, token)
            actor = resource.bind_verified(proof)
            if isinstance(actor, ServiceActor):
                client_id = subject = actor.subject_id
            elif proof.oauth_client_id is not None:
                client_id = proof.oauth_client_id
                subject = actor.user.account
            else:
                raise ValueError("A verified OAuth client ID is required")
            return self.access_token(
                token,
                cast(T, actor),
                client_id=client_id,
                subject=subject,
                expires_at=proof.actor.expires_at,
                current=actor.is_current,
            )
        except (Forbidden, ReauthRequired):
            return None

    @staticmethod
    def auth_settings(
        *, issuer: str, resource: str, required_scopes: Sequence[str] | None = None
    ) -> Any:
        """Configure discovery and the Bearer challenge using the installed MCP framework."""
        settings = importlib.import_module("mcp.server.auth.settings")
        return settings.AuthSettings(
            issuer_url=validate_key(issuer, "issuer URL"),
            resource_server_url=validate_key(resource, "resource URL"),
            required_scopes=None if required_scopes is None else _validate_scopes(required_scopes),
        )

    def server_class[S](
        self, server: type[S], *, outer: Callable[..., Any] | None = None
    ) -> type[S]:
        """Install this binding on every FastMCP 1.x Streamable HTTP app.

        The factory returns a subclass so both standalone and mounted apps are
        covered, without mutating the caller's class or importing FastMCP eagerly.
        """
        build = getattr(server, "streamable_http_app", None)
        if not callable(build):
            raise TypeError("Expected a server with streamable_http_app()")

        def streamable_http_app(instance: S, *args: Any, **kwargs: Any) -> Any:
            app: Any = build(instance, *args, **kwargs)
            app.add_middleware(self.middleware)
            if outer is not None:
                app.add_middleware(outer)
            return app

        bound = type(
            f"Bound{server.__name__}", (server,), {"streamable_http_app": streamable_http_app}
        )
        return cast(type[S], bound)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        """ASGI middleware (compatible with Starlette ``add_middleware`` and direct wrapping)."""

        async def wrapped(scope: _Message, receive: Any, send: Any) -> None:
            scope_type = scope.get("type")
            if scope_type == "lifespan":
                try:
                    await app(scope, receive, send)
                finally:
                    self._close_all()
                return
            if scope_type != "http":
                await app(scope, receive, send)
                return

            if self._is_nested_live(scope):
                await app(scope, receive, send)
                return

            req_id = object()
            active_scope: _Message = dict(scope) if self._scope_key in scope else scope
            active_scope[self._scope_key] = req_id
            state: _RequestState[T] = _RequestState(
                req_id=req_id,
                scope=active_scope,
                task=asyncio.current_task(),
            )
            with self._lock:
                self._active[req_id] = state
            ctx_token = self._current.set(state)

            async def read() -> _Message:
                try:
                    message: _Message = await receive()
                except BaseException:
                    self._close(state)
                    raise
                if message.get("type") == "http.disconnect":
                    self._close(state)
                return message

            async def respond(message: _Message) -> None:
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    with self._lock:
                        state.started = True
                elif msg_type == "http.response.body" and not message.get("more_body"):
                    self._close(state)
                try:
                    await send(message)
                except BaseException:
                    self._close(state)
                    raise

            try:
                await app(active_scope, read, respond)
            except Retryable as exc:
                # A temporary verification failure must not trigger the client's login flow.
                if self._resource is None or state.bound or state.started or state.ended:
                    raise
                body = json.dumps(exc.to_dict()).encode()
                headers = [
                    (b"content-type", b"application/json"),
                    (b"cache-control", b"no-store"),
                    (b"content-length", str(len(body)).encode()),
                ]
                await respond(
                    {"type": "http.response.start", "status": exc.status, "headers": headers}
                )
                await respond(
                    {
                        "type": "http.response.body",
                        "body": b"" if scope.get("method") == "HEAD" else body,
                    }
                )
            finally:
                self._close(state)
                self._current.reset(ctx_token)

        return self._resource.middleware(wrapped) if self._resource is not None else wrapped

    def access_token(
        self,
        token: str,
        principal: T,
        *,
        client_id: str,
        scopes: Sequence[str] = (),
        subject: str | None = None,
        claims: Mapping[str, Any] | None = None,
        expires_at: int | None = None,
        resource: str | None = None,
        current: Callable[[], bool] | None = None,
    ) -> Any:
        """Build ``mcp.server.auth.provider.AccessToken`` and bind ``principal`` if in middleware.

        When called outside ``middleware`` (e.g. a standalone verifier), returns the MCP
        ``AccessToken`` without storing or propagating ``principal``.
        """
        valid_token = validate_token(token)
        if principal is None:
            raise ValueError("principal must not be None")
        valid_client_id = validate_key(client_id, "client_id")
        valid_scopes = _validate_scopes(scopes)
        valid_subject = _validate_optional_text(subject, "subject")
        valid_claims = _validate_claims(claims)
        valid_expires_at = _validate_expires_at(expires_at)
        valid_resource = _validate_optional_text(resource, "resource")
        valid_current = _validate_current(current)

        access_token = _build_access_token(
            token=valid_token,
            client_id=valid_client_id,
            scopes=valid_scopes,
            subject=valid_subject,
            claims=valid_claims,
            expires_at=valid_expires_at,
            resource=valid_resource,
        )
        state = self._current.get()
        if state is None:
            return access_token

        digest = token_digest(valid_token)
        with self._lock:
            self._check_bindable_locked(state)
            bound_scope = state.scope
        if bound_scope is None or not header_matches(bound_scope, digest):
            with self._lock:
                state.clear_binding()
            raise ReauthRequired(
                "mcp_binding_credential_mismatch",
                "Request Authorization Bearer header must uniquely match the verified token",
            )

        if valid_expires_at is not None and time.time() >= valid_expires_at:
            return access_token

        with self._lock:
            self._check_bindable_locked(state)
            state.bound = True
            state.principal = principal
            state.token_digest = digest
            state.expires_at = valid_expires_at
            state.current = valid_current
        return access_token

    def get_actor(self, source: object) -> T | None:
        """Return the bound principal for ``request`` or MCP ``ctx``, or ``None`` if unavailable."""
        target_scope = _extract_scope(source)
        if target_scope is None:
            return None

        ambient = self._current.get()
        req_id = target_scope.get(self._scope_key)
        with self._lock:
            state = self._active.get(req_id) if req_id is not None else None
            ambient_live = (
                ambient is not None and not ambient.ended and not _task_finished(ambient.task)
            )
            if ambient_live and state is not ambient:
                raise Forbidden(
                    "mcp_binding_scope_mismatch",
                    "Request or MCP context does not match the current HTTP request",
                )
            if state is None:
                return None
            if state.ended or _task_finished(state.task):
                self._close_locked(state)
                return None
            if not state.bound:
                return None
            if state.expires_at is not None and time.time() >= state.expires_at:
                state.clear_binding()
                return None
            token_digest = state.token_digest
            current_check = state.current
            principal = state.principal
            bound_scope = state.scope

        if token_digest is None or not header_matches(target_scope, token_digest):
            with self._lock:
                state.clear_binding()
            raise ReauthRequired(
                "mcp_binding_credential_mismatch",
                "Request Authorization credential does not match the bound proof",
            )
        if (
            bound_scope is not None
            and target_scope is not bound_scope
            and not header_matches(bound_scope, token_digest)
        ):
            with self._lock:
                state.clear_binding()
            raise ReauthRequired(
                "mcp_binding_credential_mismatch",
                "Request Authorization credential does not match the bound proof",
            )

        if current_check is not None:
            try:
                still_current = current_check() is True
            except OAuthSDKError:
                with self._lock:
                    state.clear_binding()
                raise
            except Exception as exc:
                with self._lock:
                    state.clear_binding()
                raise ReauthRequired(
                    "mcp_binding_not_current",
                    "Dynamic actor liveness check failed",
                ) from exc
            if not still_current:
                with self._lock:
                    state.clear_binding()
                return None

        with self._lock:
            if state.ended or _task_finished(state.task):
                self._close_locked(state)
                return None
            if (
                not state.bound
                or state.token_digest != token_digest
                or (state.expires_at is not None and time.time() >= state.expires_at)
            ):
                state.clear_binding()
                return None
            return principal

    def current_actor(self, source: object) -> T:
        """Return the bound principal for ``request`` or MCP ``ctx``; else ``ReauthRequired``."""
        actor = self.get_actor(source)
        if actor is None:
            raise ReauthRequired(
                "mcp_binding_required",
                "Authenticated MCP actor is missing or no longer current",
            )
        return actor

    def _is_nested_live(self, scope: Mapping[str, Any]) -> bool:
        req_id = scope.get(self._scope_key)
        if req_id is None:
            return False
        ambient = self._current.get()
        if ambient is None:
            return False
        with self._lock:
            existing = self._active.get(req_id)
            return (
                existing is not None
                and existing is ambient
                and not existing.ended
                and not _task_finished(existing.task)
            )

    def _check_bindable_locked(self, state: _RequestState[T]) -> None:
        if state.ended or _task_finished(state.task):
            self._close_locked(state)
            raise Forbidden(
                "mcp_binding_request_ended",
                "Cannot bind an actor after the HTTP request has ended",
            )
        if state.started:
            raise Forbidden(
                "mcp_binding_response_started",
                "Authenticate before sending response headers",
            )
        if state.bound:
            state.clear_binding()
            raise Forbidden(
                "mcp_binding_conflict",
                "HTTP request already has a bound MCP actor",
            )

    def _close_all(self) -> None:
        with self._lock:
            for state in tuple(self._active.values()):
                self._close_locked(state)

    def _close(self, state: _RequestState[T]) -> None:
        with self._lock:
            self._close_locked(state)

    def _close_locked(self, state: _RequestState[T]) -> None:
        scope = state.scope
        state.close()
        self._active.pop(state.req_id, None)
        if scope is not None:
            scope.pop(self._scope_key, None)


__all__ = ["MCPBinding"]


def employee_transport(
    server: Any,
    binding: MCPBinding[EmployeeActor],
    resource: str,
    current: Callable[[], Resource],
    authorize: Callable[[User], None | Awaitable[None]],
    on_error: Callable[[Request, OAuthSDKError], Any],
) -> ASGIApp:
    """Authenticate before initialize and bind the same verified identity to tool calls."""
    from urllib.parse import urlsplit

    if server.settings.streamable_http_path != urlsplit(resource).path:
        raise ValueError("MCP transport path must match the declared resource")
    if server.settings.auth is not None or not server.settings.stateless_http:
        raise ValueError("Expected a stateless FastMCP server with SDK-managed authentication")

    requests = importlib.import_module("starlette.requests")
    auth = importlib.import_module("starlette.authentication")
    bearer = importlib.import_module("mcp.server.auth.middleware.bearer_auth")
    context = importlib.import_module("mcp.server.auth.middleware.auth_context")
    transport = context.AuthContextMiddleware(server.streamable_http_app())
    path = urlsplit(resource).path.encode("ascii")

    async def gate(scope: _Message, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await transport(scope, receive, send)
            return
        if scope.get("raw_path", scope["path"].encode()) != path:
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return

        request = requests.Request(scope)
        try:
            entry = current()
            token = bearer_token(request)
            proof = await asyncio.to_thread(entry.verify, token)
            actor = require_proof(entry.bind_verified(proof), EmployeeActor)
            if not proof.oauth_client_id:
                raise ReauthRequired("mcp_client_required", "Expected a verified OAuth client")
            await check_permission(authorize(actor.user))
            actor.require_current()
            access = binding.access_token(
                token,
                actor,
                client_id=proof.oauth_client_id,
                subject=actor.user.account,
                expires_at=proof.actor.expires_at,
                current=actor.is_current,
                resource=resource,
            )
        except OAuthSDKError as exc:
            response = await on_error(request, exc)
            await response(scope, receive, send)
            return
        scope["user"] = bearer.AuthenticatedUser(access)
        scope["auth"] = auth.AuthCredentials(access.scopes)
        await transport(scope, receive, send)

    return binding.middleware(gate)
