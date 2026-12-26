"""Common Sakamoto endpoint validation, request delivery and response classification."""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Mapping
from typing import Any, cast
from urllib.parse import urlsplit

import httpx

from .errors import (
    ConfigurationError,
    Forbidden,
    InvalidResponse,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
)

Transport = Callable[..., Any]


def send_transport(
    transport: Transport,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    *,
    timeout: float | None = None,
) -> tuple[int, bytes]:
    """Bind a legacy signature before sending. A callback exception must not replay a POST."""
    params = inspect.signature(transport)
    kwargs: dict[str, Any] = {"headers": headers, "body": body}
    if timeout is not None:
        try:
            params.bind(method, url, **kwargs, timeout=timeout)
        except TypeError:
            pass
        else:
            kwargs["timeout"] = timeout
    try:
        params.bind(method, url, **kwargs)
    except TypeError:
        params.bind(method, url, headers, body)
        response = transport(method, url, headers, body)
    else:
        response = transport(method, url, **kwargs)
    return _transport_result(response)


class SakamotoHTTP:
    def __init__(
        self,
        base_url: str,
        identity_contract: str,
        timeout: float,
        http_client: httpx.Client | None,
        async_http_client: httpx.AsyncClient | None,
        http_transport: Transport | None,
    ) -> None:
        if identity_contract not in {"principal_v1", "feishu_native_v2"}:
            raise InvalidResponse("identity_contract_invalid", "identity contract is invalid")
        parts = urlsplit(base_url.rstrip("/"))
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            raise InvalidResponse("url_invalid", "Sakamoto URL is invalid")
        if timeout <= 0:
            raise ConfigurationError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.identity_contract = identity_contract
        self.timeout = timeout
        self._http_client = http_client
        self._async_http_client = async_http_client
        self._http_transport = http_transport

    def _request_sync(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        url = self.base_url + "/" + path.lstrip("/")
        body = json.dumps(dict(payload or {}), separators=(",", ":")).encode("utf-8")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            if self._http_transport is not None:
                status, content = send_transport(self._http_transport, method, url, headers, body)
                return _decode_response(status, content)
            client = self._http_client or httpx.Client(timeout=self.timeout, follow_redirects=False)
            close = self._http_client is None
            try:
                response = client.request(
                    method, url, headers=headers, content=body, follow_redirects=False
                )
                return _decode_response(response.status_code, response.content)
            finally:
                if close:
                    client.close()
        except (httpx.HTTPError, OSError) as exc:
            raise Retryable("auth_upstream_unavailable", "Sakamoto request failed") from exc

    async def _request_async(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        url = self.base_url + "/" + path.lstrip("/")
        body = json.dumps(dict(payload or {}), separators=(",", ":")).encode("utf-8")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        client = self._async_http_client or httpx.AsyncClient(
            timeout=self.timeout, follow_redirects=False
        )
        close = self._async_http_client is None
        try:
            response = await client.request(
                method, url, headers=headers, content=body, follow_redirects=False
            )
            return _decode_response(response.status_code, response.content)
        except (httpx.HTTPError, OSError) as exc:
            raise Retryable("auth_upstream_unavailable", "Sakamoto request failed") from exc
        finally:
            if close:
                await client.aclose()


def _transport_result(response: Any) -> tuple[int, bytes]:
    status: Any
    content: Any
    if isinstance(response, httpx.Response):
        return response.status_code, response.content
    if isinstance(response, tuple):
        status, _, content = cast(tuple[Any, Any, Any], response)
    elif isinstance(response, Mapping):
        mapping = cast(Mapping[str, Any], response)
        status, content = mapping.get("status", 200), mapping.get("body", b"")
    else:
        status = getattr(response, "status", 200)
        content = response.read()
    if isinstance(content, str):
        content = content.encode("utf-8")
    return int(status), bytes(content)


def _decode_response(status: int, content: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(content.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        if status < 200 or status >= 300:
            raise _status_error(status, None) from exc
        raise InvalidResponse("response_invalid", "Sakamoto response is invalid") from exc
    if status < 200 or status >= 300:
        payload_mapping = cast(Mapping[str, Any], payload) if isinstance(payload, Mapping) else None
        detail_mapping: Mapping[str, Any] = {}
        if payload_mapping is not None:
            detail = payload_mapping.get("detail")
            detail_mapping = (
                cast(Mapping[str, Any], detail) if isinstance(detail, Mapping) else payload_mapping
            )
        raise _status_error(status, detail_mapping.get("code") or detail_mapping.get("error"))
    if not isinstance(payload, dict):
        raise InvalidResponse("response_invalid", "Sakamoto response must be an object")
    return cast(dict[str, Any], payload)


def _status_error(status: int, code: Any) -> OAuthSDKError:
    stable = str(code) if isinstance(code, str) and code else "upstream_error"
    if status in {408, 425, 429} or status >= 500:
        error: OAuthSDKError = Retryable(stable, "Sakamoto is temporarily unavailable")
    elif status == 403:
        error = Forbidden(stable, "Sakamoto request is not allowed")
    elif status in {400, 401} or stable in {"invalid_grant", "refresh_revoked", "auth_required"}:
        error = ReauthRequired(stable, "Sakamoto credentials are invalid or expired")
    else:
        error = InvalidResponse(stable, "Sakamoto request returned an error")
    error.upstream_status = status
    return error
