"""Run one of three independent ASGI services with Uvicorn's --factory option."""

import os
from urllib.parse import urlsplit

from fastapi import FastAPI, Request

from leap_oauth_sdk import AppAccess, Forbidden, OAuthSDKError, User


def _readers() -> frozenset[str]:
    return frozenset(filter(None, os.environ.get("APP_READERS", "").split(",")))


def _require_reader(access: AppAccess, user: User, readers: frozenset[str]) -> None:
    if not access.account_in(user, readers):
        raise Forbidden("read_not_allowed", "A local read grant is required")


def _api(access: AppAccess) -> FastAPI:
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    api.add_exception_handler(OAuthSDKError, access.error_response)
    return api


def create_api():
    access = AppAccess.api("reports", resource=os.environ["APP_ORIGIN"] + "/api")
    api = _api(access)
    readers = _readers()

    @api.get("/api")
    async def report_status(request: Request):
        _require_reader(access, await access.require_user(request), readers)
        return {"status": "ready"}

    return access.middleware(api)


def create_mcp():
    from mcp.server.fastmcp import Context, FastMCP
    from mcp.server.transport_security import TransportSecuritySettings

    origin = os.environ["APP_ORIGIN"]
    access = AppAccess.mcp("reports", resource=origin + "/mcp")
    readers = _readers()
    server = FastMCP(
        os.environ["APP_NAME"],
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[urlsplit(origin).netloc],
            allowed_origins=[origin],
        ),
    )

    @server.tool()
    async def report_status(ctx: Context) -> str:
        _require_reader(access, access.mcp_user(ctx), readers)
        return "ready"

    return access.mcp_app(server, authorize=lambda user: _require_reader(access, user, readers))


def create_obo():
    access = AppAccess.obo("reports", resource=os.environ["APP_ORIGIN"] + "/obo")
    api = _api(access)
    readers = _readers()

    @api.get("/obo")
    async def delegated_report_status(request: Request):
        actor = await access.require_delegated(request)
        _require_reader(access, actor.user, readers)
        return {"status": "ready"}

    return access.middleware(api)
