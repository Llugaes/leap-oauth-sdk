"""网页示例。首次登录自动登记。"""

import os

from fastapi import FastAPI, Request

from leap_oauth_sdk import AppAccess, Forbidden, OAuthSDKError, employee_account


def create_app():
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    login = AppAccess.web("reports", origin=os.environ["APP_ORIGIN"].rstrip("/"))
    api.add_exception_handler(OAuthSDKError, login.error_response)
    readers = frozenset(filter(None, os.environ.get("APP_READERS", "").split(",")))

    @api.get("/me")
    async def me(request: Request) -> dict[str, str | None]:
        user = await login.current_user(request)
        return {"account": employee_account(user), "name": user.display_name, "email": user.email}

    @api.get("/orders")
    async def orders(request: Request):
        user = await login.require_user(request)
        if not login.account_in(user, readers):
            raise Forbidden("read_not_allowed", "A local read grant is required")
        return {"orders": []}

    return login.middleware(api)


app = create_app()
