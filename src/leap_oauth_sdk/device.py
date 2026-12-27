"""Sakamoto device authorization and renewable root-session client.

The client deliberately keeps the response envelope as a mapping. Existing client state
files contain fields owned by the authorization server and callers need to preserve those
fields while replacing access and refresh credentials.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import urlsplit

import httpx

from ._client import SakamotoHTTP, Transport
from .errors import InvalidResponse, OAuthSDKError, ReauthRequired

DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0
PRINCIPAL_DEVICE_PATH = "/api/identity/device"
NATIVE_DEVICE_PATH = "/api/v2/feishu/device"
ROOT_REFRESH_PATHS = frozenset(
    {
        PRINCIPAL_DEVICE_PATH + "/refresh",
        NATIVE_DEVICE_PATH + "/refresh",
    }
)
ROOT_REVOKE_PATHS = frozenset(
    {
        PRINCIPAL_DEVICE_PATH + "/session/revoke",
        NATIVE_DEVICE_PATH + "/session/revoke",
    }
)


@dataclass(frozen=True, slots=True)
class DeviceStart:
    """The bounded part of a device authorization response."""

    device_code: str = field(repr=False)
    user_code: str = field(repr=False)
    verification_uri: str
    expires_in: int
    interval: int = 5


def validate_device_start(start: DeviceStart) -> DeviceStart:
    """Reject non-web destinations before a client launches authorization."""
    try:
        url = urlsplit(start.verification_uri)
        if (
            url.scheme in {"https", "http"}
            and url.hostname
            and url.username is None
            and url.password is None
            and not any(ord(char) < 32 for char in start.verification_uri)
        ):
            return start
    except ValueError:
        pass
    raise InvalidResponse("response_invalid", "device verification URL is invalid")


def access_token(payload: Mapping[str, Any]) -> str:
    value = payload.get("access_token")
    token = cast(Mapping[str, Any], value).get("token") if isinstance(value, Mapping) else value
    if not isinstance(token, str) or not token:
        raise InvalidResponse("response_invalid", "access token is missing")
    return token


def wait_for_device(
    start: DeviceStart,
    poll: Callable[[DeviceStart], Mapping[str, Any] | None],
    *,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> Mapping[str, Any]:
    deadline = monotonic() + max(1, start.expires_in)
    while monotonic() < deadline:
        response = poll(start)
        if response is not None:
            return response
        sleep(max(1, start.interval))
    raise ReauthRequired("device_expired", "device flow expired")


class DeviceClient(SakamotoHTTP):
    """Call Sakamoto's device and root-session endpoints.

    ``http_client`` and ``async_http_client`` are optional caller-owned clients.  A
    transport callback is accepted for small synchronous integrations and test doubles.
    """

    def __init__(
        self,
        base_url: str,
        *,
        identity_contract: str = "principal_v1",
        audience: str | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        http_transport: Transport | None = None,
    ) -> None:
        super().__init__(
            base_url, identity_contract, timeout, http_client, async_http_client, http_transport
        )
        self.audience = audience

    @property
    def device_path(self) -> str:
        return (
            NATIVE_DEVICE_PATH
            if self.identity_contract == "feishu_native_v2"
            else PRINCIPAL_DEVICE_PATH
        )

    def start(
        self,
        *,
        audience: str | None = None,
        renewable_session: bool = False,
    ) -> DeviceStart:
        target = audience or self.audience
        if not target:
            raise InvalidResponse("audience_required", "device audience is required")
        payload: dict[str, Any] = {"aud": target}
        if renewable_session:
            payload["renewable_session"] = True
        try:
            response = self._request_sync("POST", self.device_path + "/start", payload=payload)
        except ReauthRequired:
            raise
        except OAuthSDKError as exc:
            if (
                self.identity_contract != "principal_v1"
                or not renewable_session
                or getattr(exc, "upstream_status", None) != 422
            ):
                raise
            response = self._request_sync(
                "POST", PRINCIPAL_DEVICE_PATH + "/start", payload={"aud": target}
            )
        return _device_start(response)

    def poll(self, start: DeviceStart | str) -> Mapping[str, Any] | None:
        device_code = start.device_code if isinstance(start, DeviceStart) else start
        if not device_code:
            raise InvalidResponse("device_code_required", "device code is required")
        response = self._request_sync(
            "POST", self.device_path + "/poll", payload={"device_code": device_code}
        )
        status = response.get("status")
        if status == "pending":
            return None
        if status != "authorized":
            raise InvalidResponse("response_invalid", "device poll response has an invalid status")
        validate_device_contract(response, self.identity_contract)
        return response

    def wait(
        self,
        start: DeviceStart,
        *,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> Mapping[str, Any]:
        return wait_for_device(start, self.poll, sleep=sleep, monotonic=monotonic)

    def upgrade(self, token: str, *, audience: str | None = None) -> Mapping[str, Any]:
        if self.identity_contract != "principal_v1":
            raise ReauthRequired("native_login_required", "native identity requires a fresh login")
        target = audience or self.audience
        if not token or not target:
            raise InvalidResponse("request_invalid", "device upgrade inputs are required")
        return self._request_sync(
            "POST",
            "/api/identity/device/session/upgrade",
            token=token,
            payload={"aud": target},
        )

    def refresh(
        self,
        *,
        client_id: str,
        refresh_token: str,
        endpoint: str | None = None,
    ) -> Mapping[str, Any]:
        path = endpoint if endpoint is not None else self.device_path + "/refresh"
        _validate_root_path(path, ROOT_REFRESH_PATHS, "refresh")
        response = self._request_sync(
            "POST", path, payload={"client_id": client_id, "refresh_token": refresh_token}
        )
        validate_device_contract(response, self.identity_contract)
        _validate_root_binding(response, client_id)
        return response

    def revoke(
        self,
        *,
        client_id: str,
        refresh_token: str,
        endpoint: str | None = None,
    ) -> Mapping[str, Any]:
        path = endpoint if endpoint is not None else self.device_path + "/session/revoke"
        _validate_root_path(path, ROOT_REVOKE_PATHS, "revoke")
        response = self._request_sync(
            "POST", path, payload={"client_id": client_id, "refresh_token": refresh_token}
        )
        if not (
            response.get("revoked") is True
            or (response.get("success") is True and response.get("status") == "revoked")
        ):
            raise InvalidResponse("response_invalid", "root revocation acknowledgement is invalid")
        return response

    def exchange_access_token(self, payload: Mapping[str, Any]) -> str:
        return access_token(payload)

    async def start_async(
        self, *, audience: str | None = None, renewable_session: bool = False
    ) -> DeviceStart:
        target = audience or self.audience
        if not target:
            raise InvalidResponse("audience_required", "device audience is required")
        payload: dict[str, Any] = {"aud": target}
        if renewable_session:
            payload["renewable_session"] = True
        try:
            response = await self._request_async(
                "POST", self.device_path + "/start", payload=payload
            )
        except OAuthSDKError as exc:
            if (
                self.identity_contract != "principal_v1"
                or not renewable_session
                or getattr(exc, "upstream_status", None) != 422
            ):
                raise
            response = await self._request_async(
                "POST", PRINCIPAL_DEVICE_PATH + "/start", payload={"aud": target}
            )
        return _device_start(response)

    async def poll_async(self, start: DeviceStart | str) -> Mapping[str, Any] | None:
        device_code = start.device_code if isinstance(start, DeviceStart) else start
        if not device_code:
            raise InvalidResponse("device_code_required", "device code is required")
        response = await self._request_async(
            "POST", self.device_path + "/poll", payload={"device_code": device_code}
        )
        status = response.get("status")
        if status == "pending":
            return None
        if status != "authorized":
            raise InvalidResponse("response_invalid", "device poll response has an invalid status")
        validate_device_contract(response, self.identity_contract)
        return response

    async def refresh_async(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> Mapping[str, Any]:
        path = endpoint if endpoint is not None else self.device_path + "/refresh"
        _validate_root_path(path, ROOT_REFRESH_PATHS, "refresh")
        response = await self._request_async(
            "POST", path, payload={"client_id": client_id, "refresh_token": refresh_token}
        )
        validate_device_contract(response, self.identity_contract)
        _validate_root_binding(response, client_id)
        return response

    async def revoke_async(
        self, *, client_id: str, refresh_token: str, endpoint: str | None = None
    ) -> Mapping[str, Any]:
        path = endpoint if endpoint is not None else self.device_path + "/session/revoke"
        _validate_root_path(path, ROOT_REVOKE_PATHS, "revoke")
        response = await self._request_async(
            "POST", path, payload={"client_id": client_id, "refresh_token": refresh_token}
        )
        if not (
            response.get("revoked") is True
            or (response.get("success") is True and response.get("status") == "revoked")
        ):
            raise InvalidResponse("response_invalid", "root revocation acknowledgement is invalid")
        return response

    async def upgrade_async(self, token: str, *, audience: str | None = None) -> Mapping[str, Any]:
        if self.identity_contract != "principal_v1":
            raise ReauthRequired("native_login_required", "native identity requires a fresh login")
        target = audience or self.audience
        if not token or not target:
            raise InvalidResponse("request_invalid", "device upgrade inputs are required")
        return await self._request_async(
            "POST", "/api/identity/device/session/upgrade", token=token, payload={"aud": target}
        )

    async def post_device_async(self, action: str, payload: Mapping[str, Any]) -> httpx.Response:
        """Post a device-flow request and preserve the upstream HTTP response.

        This narrow escape hatch is for callers that proxy the device endpoint to a
        browser.  It intentionally leaves status codes and response bodies untouched,
        including the authorization server's 410 response for an expired flow.
        """
        if action in {"start", "poll", "refresh", "session/revoke"}:
            path = f"{self.device_path}/{action}"
        elif action == "revoke":
            path = "/api/identity/device/revoke"
        else:
            raise InvalidResponse("request_invalid", "device action is not allowed")

        url = self.base_url + "/" + path.lstrip("/")
        body = json.dumps(dict(payload), separators=(",", ":")).encode("utf-8")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        client = self._async_http_client or httpx.AsyncClient(
            timeout=self.timeout, follow_redirects=False
        )
        close = self._async_http_client is None
        try:
            return await client.request(
                "POST", url, headers=headers, content=body, follow_redirects=False
            )
        finally:
            if close:
                await client.aclose()


def _device_start(response: Mapping[str, Any]) -> DeviceStart:
    try:
        return DeviceStart(
            device_code=_required_text(response, "device_code"),
            user_code=_required_text(response, "user_code"),
            verification_uri=_required_text(
                response, "verification_uri_complete", fallback="verification_uri"
            ),
            expires_in=_required_int(response, "expires_in", 600),
            interval=_required_int(response, "interval", 5),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidResponse("response_invalid", "device response is incomplete") from exc


def validate_device_contract(response: Mapping[str, Any], expected: str) -> None:
    contract = response.get("identity_contract", "principal_v1")
    if contract != expected:
        error = ReauthRequired("identity_contract_mismatch", "root identity contract mismatch")
        error.__dict__["response"] = dict(response)
        raise error
    if expected == "feishu_native_v2":
        access = response.get("access_token")
        access_mapping = cast(Mapping[str, Any], access) if isinstance(access, Mapping) else None
        if (
            access_mapping is None
            or access_mapping.get("version") != "sakamoto_feishu_access_token.v2"
        ):
            error = ReauthRequired(
                "identity_contract_mismatch", "native identity contract mismatch"
            )
            error.__dict__["response"] = dict(response)
            raise error
    else:
        access = response.get("access_token")
        if (
            isinstance(access, Mapping)
            and cast(Mapping[str, Any], access).get("version", "sakamoto_access_token.v1")
            != "sakamoto_access_token.v1"
        ):
            error = ReauthRequired(
                "identity_contract_mismatch", "v1 root identity contract mismatch"
            )
            error.__dict__["response"] = dict(response)
            raise error


def _validate_root_binding(response: Mapping[str, Any], client_id: str) -> None:
    root = response.get("root_session")
    if not isinstance(root, Mapping):
        raise InvalidResponse("response_invalid", "renewal response lacks root session")
    root_mapping = cast(Mapping[str, Any], root)
    if root_mapping.get("client_id") != client_id:
        raise InvalidResponse("response_invalid", "root renewal client binding mismatch")


def _validate_root_path(path: str, allowed: frozenset[str], operation: str) -> None:
    if path not in allowed:
        raise InvalidResponse("request_invalid", f"root {operation} endpoint is invalid")


def _required_text(payload: Mapping[str, Any], key: str, *, fallback: str | None = None) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        if fallback is not None:
            value = payload.get(fallback)
    if not isinstance(value, str) or not value:
        raise ValueError(key)
    return value


def _required_int(payload: Mapping[str, Any], key: str, default: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool):
        raise ValueError(key)
    return int(value)
