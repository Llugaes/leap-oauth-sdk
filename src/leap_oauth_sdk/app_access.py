"""Provider-selected HTTP entry points. Keep one selection for the whole request."""

from __future__ import annotations

import asyncio
import importlib
import os
import time
from collections.abc import Awaitable, Callable, Collection, Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, cast, runtime_checkable
from urllib.parse import urlsplit

from .accounts import employee_aliases
from .employee import Request, User, VerifiedEmployee, check_permission
from .employment import company_account, company_role_key, resolve_employee
from .errors import ConfigurationError, Forbidden, OAuthSDKError, ReauthRequired
from .existing import ExistingAccess
from .facade import Auth, EmployeeActor
from .keystone.middleware import ASGIApp
from .mcp import MCPBinding
from .profiles import user_profile
from .relay_box import ConfirmedAction
from .resource import DelegatedActor, Resource
from .resource_declaration import https_url, metadata_path, serve_documents
from .runtime import AppRuntime, Binding, Dispatch, for_app
from .shared import SharedTrust, role_keys


@runtime_checkable
class _Entry(Protocol):
    def middleware(self, app: ASGIApp) -> ASGIApp: ...

    async def require_user(self, request: Request) -> User: ...


@runtime_checkable
class _ProfileEntry(Protocol):
    async def current_user(self, request: Request) -> User | None: ...


@runtime_checkable
class _ProofEntry(Protocol):
    async def verified_employee(self, request: Request) -> VerifiedEmployee | None: ...


@runtime_checkable
class _OwnerEntry(Protocol):
    async def is_owner(self, request: Request) -> bool: ...


@runtime_checkable
class WebActions(Protocol):
    """Trusted-window operations exposed by a capable web provider."""

    @property
    def activation_code(self) -> str: ...

    async def begin_action(
        self,
        request: Request,
        *,
        operation: str,
        context: Mapping[str, str],
        payload: object,
        mode: str = "confirm",
        fields: Mapping[str, str] | None = None,
        require_session: bool = True,
    ) -> dict[str, str]: ...

    async def confirm_action(
        self,
        request: Request,
        *,
        grant: object,
        operation: str,
        context: Mapping[str, str],
        payload: object,
        mode: str = "confirm",
        fields: Mapping[str, str] | None = None,
        require_session: bool = True,
    ) -> ConfirmedAction: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourceEndpoint:
    """A local Provider supplies the verifier, discovery and optional delegation policy."""

    resource: str
    issuer: str
    auth: Auth
    check_delegation: Callable[[DelegatedActor], None | Awaitable[None]] | None = None
    discovery: Callable[[ASGIApp], ASGIApp] | None = None

    def __post_init__(self) -> None:
        https_url(self.issuer)
        origin, path = https_url(self.resource)
        if not path or len(origin + metadata_path(path)) > 2048:
            raise ConfigurationError("Expected a resource URL with an explicit path")

    @property
    def metadata_url(self) -> str:
        origin, path = https_url(self.resource)
        return origin + metadata_path(path)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        protected = self.auth.middleware(app)
        if self.discovery is not None:
            return self.discovery(protected)
        return serve_documents(
            protected,
            {
                urlsplit(self.metadata_url).path: {
                    "resource": self.resource,
                    "authorization_servers": [self.issuer],
                }
            },
        )

    async def require_user(self, request: Request) -> User:
        return await self.auth.require_user(request)


def error_response(exc: OAuthSDKError, *, metadata_url: str | None = None) -> Any:
    """Starlette/FastAPI adapter. Import the optional framework only when used."""
    response = importlib.import_module("starlette.responses")
    headers = {"Cache-Control": "no-store", **exc.headers}
    if exc.status == 401 and metadata_url is not None:
        headers["WWW-Authenticate"] = f'Bearer resource_metadata="{metadata_url}"'
    return response.JSONResponse(exc.to_dict(), status_code=exc.status, headers=headers)


class AppAccess:
    """One web, direct API, employee MCP or delegated endpoint for an application."""

    def __init__(
        self,
        runtime: AppRuntime,
        select: Callable[[], _Entry],
        *,
        kind: Literal["web", "api", "mcp", "obo"],
        target: str,
    ) -> None:
        self._runtime = runtime
        self._select = select
        self._kind = kind
        self._target = target
        self._binding = MCPBinding[EmployeeActor]() if kind == "mcp" else None

    @staticmethod
    def existing(
        app_id: str,
        *,
        features: tuple[str, ...],
        trust: SharedTrust | None = None,
        requires: tuple[str, ...] = (),
        short_lived: bool = False,
    ) -> ExistingAccess:
        """Use existing login paths, session stores and service-specific policies."""
        return ExistingAccess(
            app_id, trust=trust, features=features, requires=requires, short_lived=short_lived
        )

    @classmethod
    def web(cls, app_id: str, *, origin: str) -> AppAccess:
        """Login, callback, logout and current employee at a fixed web origin."""
        from .web_login import sakamoto_web

        office = (
            os.environ.get("LEAP_WEB_MODE") == "relay"
            and os.environ.get("LEAP_RELAY_ALLOW_HTTP") == "1"
            and origin.startswith("http://")
        )
        if https_url("https://" + origin[7:] if office else origin)[1]:
            raise ConfigurationError("Expected an origin without a path")
        runtime = for_app(app_id)
        bound = runtime.bind("app.web", sakamoto_web, origin=origin)

        def selected() -> _Entry:
            entry = cast(object, bound.current())
            if not isinstance(entry, _Entry) or (office and not isinstance(entry, WebActions)):
                raise ConfigurationError("Expected a web login provider")
            return entry

        return cls(runtime, selected, kind="web", target=origin)

    @property
    def actions(self) -> WebActions:
        """Use the same provider selection as the current web request."""
        if self._kind == "web" and self._target.startswith("http://"):
            entry = self._select()
            if isinstance(entry, WebActions):
                return entry
        raise ConfigurationError("The selected web provider has no office approval window")

    @classmethod
    def api(cls, app_id: str, *, resource: str) -> AppAccess:
        return cls._resource_entry(app_id, resource, "api")

    @classmethod
    def mcp(cls, app_id: str, *, resource: str) -> AppAccess:
        return cls._resource_entry(app_id, resource, "mcp")

    @classmethod
    def obo(cls, app_id: str, *, resource: str) -> AppAccess:
        return cls._resource_entry(app_id, resource, "obo")

    @classmethod
    def _resource_entry(
        cls, app_id: str, resource: str, kind: Literal["api", "mcp", "obo"]
    ) -> AppAccess:
        from .sakamoto_access import sakamoto_delegated, sakamoto_employee

        if not https_url(resource)[1]:
            raise ConfigurationError("Expected an explicit resource path")
        runtime = for_app(app_id)
        factory = sakamoto_delegated if kind == "obo" else sakamoto_employee
        bound = runtime.bind("app." + kind, factory, resource=resource)

        def selected() -> ResourceEndpoint:
            endpoint = cast(object, bound.current())
            if not isinstance(endpoint, ResourceEndpoint) or endpoint.resource != resource:
                raise ConfigurationError("Provider returned the wrong resource")
            required = Resource if kind in ("mcp", "obo") else Auth
            if not isinstance(cast(object, endpoint.auth), required):
                raise ConfigurationError("Expected a resource verifier")
            if kind == "obo" and not callable(endpoint.check_delegation):
                raise ConfigurationError("Expected a delegation policy")
            return endpoint

        return cls(runtime, selected, kind=kind, target=resource)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        """Wrap HTTP only. The application's lifespan belongs to the original server."""
        if self._binding is not None:
            raise ConfigurationError("Use mcp_app() to bind a Streamable HTTP server")
        return self._wrap(app)

    def _wrap(self, app: ASGIApp) -> ASGIApp:
        def build(_: Dispatch) -> ASGIApp:
            return self._select().middleware(app)

        routes = Binding(self._runtime, build)

        async def dispatch(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            try:
                selected = routes.current()
            except ConfigurationError:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 503,
                        "headers": [(b"cache-control", b"no-store")],
                    }
                )
                await send({"type": "http.response.body", "body": b"auth_config_unavailable"})
                return
            await selected(scope, receive, send)

        return self._runtime.middleware(dispatch)

    async def error_response(self, request: Request, exc: OAuthSDKError) -> Any:
        """Register as the FastAPI exception handler for OAuthSDKError."""
        entry = self._select()
        url = entry.metadata_url if isinstance(entry, ResourceEndpoint) else None
        return error_response(exc, metadata_url=url)

    async def require_user(self, request: Request) -> User:
        if self._kind == "obo":
            raise Forbidden("delegated_required", "Expected a delegated request")
        entry = self._select()
        if self._custom_employees():
            return await self._custom_employee(entry, request)
        return await entry.require_user(request)

    def _custom_employees(self) -> bool:
        return (
            self._kind == "web"
            and "LEAP_EMPLOYEE_TRUST" in os.environ
            and self._runtime.snapshot().provider is not None
        )

    async def _custom_employee(self, entry: _Entry, request: Request) -> User:
        issued_at = None
        if isinstance(entry, _ProofEntry):
            proof = await entry.verified_employee(request)
            if proof is None or proof.expires_at is not None and proof.expires_at <= time.time():
                raise ReauthRequired("login_required", "Expected a current sign-in")
            user, issued_at = proof.user, proof.issued_at
        else:
            user = await entry.require_user(request)
        await asyncio.to_thread(resolve_employee, user, issued_at=issued_at, check_time=True)
        return user

    async def current_user(self, request: Request) -> User:
        """Display the current employee with optional directory enrichment."""
        if self._kind == "obo":
            raise Forbidden("delegated_required", "Expected a delegated request")
        entry = self._select()
        if isinstance(entry, ResourceEndpoint):
            return await entry.auth.current_user(request)
        if self._custom_employees():
            return user_profile(await self._custom_employee(entry, request))
        if isinstance(entry, _ProfileEntry):
            user = await entry.current_user(request)
            if user is None:
                raise ReauthRequired("login_required", "Sign in through /login")
            return user
        return user_profile(await entry.require_user(request))

    async def is_central_owner(self, request: Request) -> bool:
        """Opt in to a verified Owner decision for the current Web request."""
        if self._kind != "web":
            raise ConfigurationError("Expected a web login entry")
        entry = self._select()
        if self._custom_employees():
            employee = await self._custom_employee(entry, request)
            return await asyncio.to_thread(self._runtime.is_central_owner, employee)
        user = await entry.require_user(request)
        if isinstance(entry, _OwnerEntry):
            return await entry.is_owner(request)
        return self._runtime.is_central_owner(user)

    def account_in(self, user: User, accounts: Collection[str]) -> bool:
        """Match scoped role keys. Only the original source owns legacy account strings."""
        if isinstance(accounts, str):
            raise ConfigurationError("Expected a collection of exact account keys")
        selection = self._runtime.snapshot()
        company = company_account(user)
        if company is not None:
            if company_role_key(company) in accounts:
                return True
            if company.generation:
                return False
        return any(key in accounts for key in role_keys(user)) or (
            selection.provider is None and any(key in accounts for key in employee_aliases(user))
        )

    async def require_delegated(self, request: Request) -> DelegatedActor:
        endpoint = self._select()
        if (
            self._kind != "obo"
            or not isinstance(endpoint, ResourceEndpoint)
            or not isinstance(endpoint.auth, Resource)
            or endpoint.check_delegation is None
        ):
            raise Forbidden("delegated_required", "Expected a delegated endpoint")
        actor = await endpoint.auth.require_delegated(request)
        if actor.audience != self._target:
            raise Forbidden("delegation_target_mismatch", "Unexpected delegation target")
        await check_permission(endpoint.check_delegation(actor))
        actor.require_current()
        return actor

    def mcp_user(self, context: object) -> User:
        """Use only the employee proof bound to this live MCP request."""
        if self._binding is None:
            raise ConfigurationError("Expected an MCP entry")
        return self._binding.current_actor(context).user

    def mcp_app(
        self, server: Any, *, authorize: Callable[[User], None | Awaitable[None]]
    ) -> ASGIApp:
        """Keep one FastMCP transport across changes of issuer and credential format."""
        binding = self._binding
        if binding is None:
            raise ConfigurationError("Expected an MCP entry")
        from .mcp import employee_transport

        def current() -> Resource:
            endpoint = self._select()
            if not isinstance(endpoint, ResourceEndpoint) or not isinstance(
                endpoint.auth, Resource
            ):
                raise ConfigurationError("Expected an MCP resource verifier")
            return endpoint.auth

        transport = employee_transport(
            server, binding, self._target, current, authorize, self.error_response
        )
        return self._wrap(transport)
