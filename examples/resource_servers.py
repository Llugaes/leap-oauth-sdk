"""Employee API, native OAuth MCP and a restricted delegated API."""

import os
from collections.abc import Mapping
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.responses import Response

from leap_oauth_sdk import (
    EmployeeActor,
    Forbidden,
    LeapAuthConfig,
    MCPBinding,
    OAuthSDKError,
    Resource,
    ResourceDeclaration,
    SakamotoResourceProvider,
    require_proof,
)
from leap_oauth_sdk.native import NativeAccessTokenVerifier


def _resource(path: str, channel: str) -> tuple[ResourceDeclaration, Resource]:
    origin = os.environ["APP_ORIGIN"]
    issuer = os.environ["AUTH_ISSUER"]
    tenant = os.environ["FEISHU_TENANT"]
    audience = origin + path
    declaration = ResourceDeclaration(
        origin=origin,
        issuer=issuer,
        name=os.environ["APP_NAME"],
        contacts=(os.environ["APP_CONTACT"],),
        resources=(audience,),
    )
    verifier = NativeAccessTokenVerifier(
        LeapAuthConfig(issuer=issuer, audience=audience),
        expected_feishu_tenant=tenant,
        required_purpose="access",
        allowed_channels=(channel,),
    )
    return declaration, Resource(
        SakamotoResourceProvider(verifier, authority=f"{issuer}/feishu/{tenant}")
    )


def _employee_grants() -> frozenset[str]:
    return frozenset(filter(None, os.environ.get("APP_READERS", "").split(",")))


def _require_reader(account: str, readers: frozenset[str]) -> None:
    if account not in readers:
        raise Forbidden("read_not_allowed", "A local read grant is required")


def _error(exc: OAuthSDKError, declaration: ResourceDeclaration) -> Response:
    headers = {"Cache-Control": "no-store", **exc.headers}
    if exc.status == 401:
        metadata = declaration.metadata_url(declaration.resources[0])
        headers["WWW-Authenticate"] = f'Bearer resource_metadata="{metadata}"'
    return JSONResponse(exc.to_dict(), status_code=exc.status, headers=headers)


def _api(declaration: ResourceDeclaration) -> FastAPI:
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @api.exception_handler(OAuthSDKError)
    async def handle_error(_request: Request, exc: OAuthSDKError) -> Response:
        return _error(exc, declaration)

    return api


def create_api():
    declaration, auth = _resource("/api", "feishu_oauth")
    readers = _employee_grants()
    api = _api(declaration)

    @api.get("/api")
    async def report_status(request: Request):
        user = await auth.require_user(request)
        _require_reader(user.account, readers)
        return {"status": "ready"}

    return declaration.middleware(auth.middleware(api))


def create_mcp():
    from mcp.server.fastmcp import Context, FastMCP
    from mcp.server.transport_security import TransportSecuritySettings

    declaration, auth = _resource("/mcp", "feishu_oauth")
    readers = _employee_grants()
    binding = MCPBinding[EmployeeActor](auth)
    # Context is imported locally to keep MCP an optional example dependency.
    server = binding.server_class(FastMCP)(
        declaration.name,
        auth=binding.auth_settings(issuer=declaration.issuer, resource=declaration.resources[0]),
        token_verifier=binding.token_verifier,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[urlsplit(declaration.origin).netloc],
            allowed_origins=[declaration.origin],
        ),
    )

    @server.tool()
    async def report_status(ctx: Context) -> str:
        actor = require_proof(binding.current_actor(ctx), EmployeeActor)
        _require_reader(actor.user.account, readers)
        return "ready"

    transport = server.streamable_http_app()

    async def employee_gate(scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/mcp":
            try:
                user = await auth.require_user(Request(scope))
                _require_reader(user.account, readers)
            except OAuthSDKError as exc:
                await _error(exc, declaration)(scope, receive, send)
                return
        await transport(scope, receive, send)

    return declaration.middleware(auth.middleware(employee_gate))


def create_obo():
    declaration, auth = _resource("/obo", "obo")
    readers = _employee_grants()
    bot = os.environ["OBO_BOT_CLIENT_ID"]
    parent_audience = os.environ["BOT_SOURCE_AUDIENCE"]
    api = _api(declaration)

    @api.get("/obo")
    async def delegated_report_status(request: Request):
        actor = await auth.require_delegated(request)
        parent = actor.delegation.get("act")
        if (
            actor.client_id != bot
            or actor.delegation.get("parent_aud") != parent_audience
            or not isinstance(parent, Mapping)
            or parent.get("sub") != bot
        ):
            raise Forbidden("delegated_caller_not_allowed", "A registered delegate is required")
        _require_reader(actor.user.account, readers)
        return {"status": "ready"}

    return declaration.middleware(auth.middleware(api))
