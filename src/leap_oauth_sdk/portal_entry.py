"""Compatibility for portals accepting bearer sessions and renewable device credentials."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any, cast
from urllib.parse import urlsplit

import httpx

from ._bearer import validate_token
from .browser import BrowserSSO
from .config import BrowserClientConfig, LeapAuthConfig
from .device import DeviceStart
from .employee import validate_key
from .errors import OAuthSDKError, ReauthRequired, Retryable
from .native import NativeAccessTokenVerifier, NativeIdentity
from .portal import (
    require_portal_native_identity,
    sakamoto_device_credential,
    sakamoto_device_verification_url,
)
from .resource_auth import ResourceCredential
from .runtime import AppRuntime
from .web_entry import BrowserCredentials, sakamoto_refresh_credential


class PortalEntry:
    """Provider operations behind an existing device UI and its legacy HTTP responses."""

    def __init__(self, runtime: AppRuntime) -> None:
        self.runtime = runtime

    def authority(self, default: str) -> str:
        return validate_key(
            self.runtime.call("directory.authority", lambda: default), "directory authority"
        )

    def accepts_refresh(self, token: str, *, browser_only: bool = False) -> bool:
        if browser_only:
            return self.runtime.call("web.credential", sakamoto_refresh_credential, token) is True

        def builtin(value: str) -> bool:
            return value.startswith(("drt1.", "brt1.", "nrt2."))

        return self.runtime.call("device.credential", builtin, token) is True

    async def verify(
        self,
        token: str,
        *,
        audience: str,
        verifier: NativeAccessTokenVerifier,
        browser: BrowserSSO | None,
    ) -> ResourceCredential | NativeIdentity:
        selection = self.runtime.snapshot()
        if selection.provider is None:
            context = await verifier.verify_async(token)
            try:
                require_portal_native_identity(context, browser)
            except (OAuthSDKError, ValueError) as exc:
                raise ReauthRequired("invalid_token", "Invalid portal identity") from exc
            if context.browser_session_id:
                assert browser is not None
                await browser.check_session_async(token, verified=context)
            return context

        try:
            validate_token(token)
        except ValueError as exc:
            raise ReauthRequired("invalid_token", "Expected a bearer credential") from exc
        result = selection.provider.operations["resource.verify"](
            token, audience=audience, allow_probe=False
        )
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, ResourceCredential):
            raise ReauthRequired("invalid_token", "Invalid portal identity")
        result.require_current(audience=audience, allow_probe=False)
        self.runtime.require_unscoped_account(result.user.account)
        return result

    async def metadata(
        self,
        config: LeapAuthConfig,
        client: httpx.AsyncClient,
        *,
        tenant: str,
        max_bytes: int,
    ) -> str:
        async def read(audience: str) -> str:
            response = await client.get(
                config.issuer.rstrip("/") + "/api/identity/resources/metadata",
                params={"aud": audience},
            )
            response.raise_for_status()
            if len(response.content) > max_bytes:
                raise ValueError("metadata oversized")
            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("unexpected resource metadata")
            data = cast(dict[str, Any], payload)
            if (
                data.get("issuer") != config.issuer
                or data.get("audience") != audience
                or data.get("sakamoto_identity_contract") != "feishu_native_v2"
                or data.get("feishu_tenant") != tenant
                or not isinstance(data.get("allowed_purposes"), list)
                or "access" not in data["allowed_purposes"]
            ):
                raise ValueError("identity_contract metadata mismatch")
            return "feishu_native_v2"

        result: Any = self.runtime.call("resource.ensure", read, config.audience)
        return validate_key(await result if inspect.isawaitable(result) else result)

    async def start(
        self,
        default: Callable[[], Awaitable[dict[str, Any]]],
        *,
        audience: str,
        issuer: str,
        profile: str,
    ) -> DeviceStart:
        selected = self.runtime.snapshot()
        if selected.provider is None:
            data = await default()
            start = DeviceStart(
                data["device_code"],
                data["user_code"],
                sakamoto_device_verification_url(data, issuer, profile),
                int(data["expires_in"]),
                int(data["interval"]),
            )
        else:
            start = await selected.provider.operations["device.start"](audience=audience)
            if not isinstance(start, DeviceStart):
                raise ValueError("invalid_device_start")
            parsed = urlsplit(start.verification_uri)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise ValueError("untrusted_verification_url")
        if (
            type(start.expires_in) is not int
            or start.expires_in <= 0
            or type(start.interval) is not int
            or len(validate_key(start.user_code)) > 40
        ):
            raise ValueError("invalid_device_flow")
        validate_key(start.device_code)
        return start

    async def poll(
        self,
        default: Callable[[], Awaitable[dict[str, Any]]],
        code: str,
        *,
        audience: str,
    ) -> dict[str, Any] | BrowserCredentials | None:
        selected = self.runtime.snapshot()
        if selected.provider is None:
            return await default()
        data = await selected.provider.operations["device.poll"](code, audience=audience)
        if data is not None and not isinstance(data, BrowserCredentials):
            raise Retryable("device_response_invalid", "Expected verified device credentials")
        return data

    async def cancel(
        self,
        default: Callable[[], Awaitable[object]],
        code: str,
        *,
        audience: str,
    ) -> None:
        selected = self.runtime.snapshot()
        if selected.provider is None:
            await default()
        else:
            await selected.provider.operations["device.cancel"](code, audience=audience)

    async def logout(
        self,
        default: Callable[[], Awaitable[object]],
        client_id: str,
        token: str,
        *,
        audience: str,
    ) -> None:
        selected = self.runtime.snapshot()
        if selected.provider is None:
            await default()
        else:
            await selected.provider.operations["device.logout"](client_id, token, audience=audience)

    async def refresh(
        self,
        default: Callable[[], Awaitable[dict[str, Any]]],
        client_id: str,
        token: str,
        *,
        audience: str,
    ) -> dict[str, Any] | BrowserCredentials:
        selected = self.runtime.snapshot()
        if selected.provider is None:
            return await default()
        data = await selected.provider.operations["device.refresh"](
            client_id, token, audience=audience
        )
        if not isinstance(data, BrowserCredentials):
            raise Retryable("device_response_invalid", "Expected verified device credentials")
        return data


def portal_clients(
    config: LeapAuthConfig,
    *,
    tenant: str,
    client: httpx.AsyncClient,
    client_id: str,
    redirect_uri: str,
    resource: str,
) -> tuple[NativeAccessTokenVerifier, BrowserSSO | None]:
    verifier = NativeAccessTokenVerifier(
        config,
        expected_feishu_tenant=tenant,
        required_purpose="access",
        allowed_channels={"feishu_oauth"},
        async_http_client=client,
    )
    if not client_id:
        return verifier, None
    browser = BrowserSSO(
        config,
        BrowserClientConfig(client_id=client_id, redirect_uri=redirect_uri, resource=resource),
        verifier,
        token_profile="feishu_native_v2",
        expected_feishu_tenant=tenant,
        async_http_client=client,
    )
    return verifier, browser


def device_session(
    data: dict[str, Any],
    *,
    profile: str,
    expected_client: str | None,
    require_native: bool,
) -> tuple[str, str, str]:
    """Recheck a rotated root against the original device transport, including v1 renewals."""
    token = validate_key(data["access_token"]["token"])
    root = data["root_session"]
    client_id = validate_key(root["client_id"])
    refresh = validate_key(root["refresh_token"])
    if expected_client is not None and client_id != expected_client:
        raise ValueError("device client changed")
    if require_native or profile == "feishu_native_v2":
        if data.get("identity_contract") != "feishu_native_v2" or (
            sakamoto_device_credential(client_id, refresh, profile, transition=True) != profile
        ):
            raise ValueError("native device contract mismatch")
    elif not refresh.startswith("drt1."):
        raise ValueError("v1 device contract mismatch")
    return token, client_id, refresh
