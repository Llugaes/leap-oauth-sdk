"""Side-effect-free Sakamoto entitlement probes and credential checks."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

import httpx

from ._client import send_transport
from .errors import ConfigurationError, Forbidden
from .tokens import AccessTokenContext, AccessTokenVerifier

EligibilityStatus = Literal["allowed", "denied", "unknown"]
DEFAULT_PROBE_TIMEOUT_SECONDS = 20.0
DEFAULT_PROBE_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class EligibilityResult:
    package_id: str
    resource_id: str
    status: EligibilityStatus
    checked_at: str
    error_code: str | None = None
    http_status: int | None = None


@dataclass(frozen=True, slots=True)
class EntitlementProbeDescriptor:
    resource_id: str
    endpoint: str
    connection_id: str | None = None
    audience: str | None = None


@dataclass(frozen=True, slots=True)
class ProbeEvidence:
    """A probe-only identity.  It intentionally has no employee/service actor API."""

    context: AccessTokenContext

    @property
    def audience(self) -> str:
        return self.context.audience

    @property
    def subject_id(self) -> str:
        return self.context.subject_id


class EligibilityClient:
    """Request package eligibility while preserving allowed, denied and unknown."""

    def __init__(
        self,
        *,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        http_transport: Callable[..., Any] | None = None,
        max_workers: int = 8,
        timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
        max_attempts: int = DEFAULT_PROBE_ATTEMPTS,
        attempt_timeout_seconds: float = 8.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout_seconds <= 0 or attempt_timeout_seconds <= 0:
            raise ConfigurationError("probe timeouts must be positive")
        self._http_client = http_client
        self._async_http_client = async_http_client
        self._http_transport = http_transport
        self.max_workers = max(1, min(8, int(max_workers)))
        self.timeout_seconds = float(timeout_seconds)
        self.max_attempts = max(1, int(max_attempts))
        self.attempt_timeout_seconds = float(attempt_timeout_seconds)
        self.clock = clock
        self.sleep = sleep

    def probe(
        self,
        resource_credential: str,
        package_ids: Iterable[str],
        resource: EntitlementProbeDescriptor | None = None,
    ) -> dict[str, EligibilityResult]:
        ids = list(dict.fromkeys(str(package_id) for package_id in package_ids))
        if not resource or not resource.endpoint:
            resource_id = resource.resource_id if resource else ""
            return {
                package_id: EligibilityResult(
                    package_id, resource_id, "unknown", _now(), "endpoint_missing"
                )
                for package_id in ids
            }

        def check_one(package_id: str) -> EligibilityResult:
            return self._probe_one(resource_credential, package_id, resource)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            values = list(executor.map(check_one, ids))
        return {value.package_id: value for value in values}

    check = probe

    async def probe_async(
        self,
        resource_credential: str,
        package_ids: Iterable[str],
        resource: EntitlementProbeDescriptor | None = None,
    ) -> dict[str, EligibilityResult]:
        ids = list(dict.fromkeys(str(package_id) for package_id in package_ids))
        if not resource or not resource.endpoint:
            resource_id = resource.resource_id if resource else ""
            return {
                package_id: EligibilityResult(
                    package_id, resource_id, "unknown", _now(), "endpoint_missing"
                )
                for package_id in ids
            }
        results = [
            await self._probe_one_async(resource_credential, package_id, resource)
            for package_id in ids
        ]
        return {value.package_id: value for value in results}

    check_async = probe_async

    def verify_credential(
        self,
        token: str,
        verifier: AccessTokenVerifier,
        *,
        audience: str | None = None,
    ) -> ProbeEvidence:
        """Verify that a token is an entitlement probe and cannot be used as access."""
        context = verifier.verify(token)
        if context.purpose != "entitlement_probe":
            raise Forbidden(
                "entitlement_probe_required", "an entitlement probe credential is required"
            )
        if audience is not None and context.audience != audience:
            raise Forbidden(
                "entitlement_audience_mismatch", "probe audience does not match the resource"
            )
        return ProbeEvidence(context)

    async def verify_credential_async(
        self,
        token: str,
        verifier: AccessTokenVerifier,
        *,
        audience: str | None = None,
    ) -> ProbeEvidence:
        context = await verifier.verify_async(token)
        if context.purpose != "entitlement_probe":
            raise Forbidden(
                "entitlement_probe_required", "an entitlement probe credential is required"
            )
        if audience is not None and context.audience != audience:
            raise Forbidden(
                "entitlement_audience_mismatch", "probe audience does not match the resource"
            )
        return ProbeEvidence(context)

    verify_probe = verify_credential
    verify_probe_async = verify_credential_async

    def _probe_one(
        self,
        credential: str,
        package_id: str,
        resource: EntitlementProbeDescriptor,
    ) -> EligibilityResult:
        body = _probe_body(package_id, resource)
        deadline = self.clock() + self.timeout_seconds
        for attempt in range(self.max_attempts):
            remaining = deadline - self.clock()
            if remaining <= 0:
                return _unknown(package_id, resource, "probe_timeout")
            try:
                status, content = self._post_sync(
                    resource.endpoint,
                    credential,
                    body,
                    min(self.attempt_timeout_seconds, remaining),
                )
            except (httpx.HTTPError, OSError, TimeoutError):
                if self._retry(attempt, deadline):
                    continue
                return _unknown(package_id, resource, "probe_transport_error")
            result = _probe_response(package_id, resource, status, content)
            if (
                result.error_code == "probe_http_error"
                and _retryable_status(status)
                and self._retry(attempt, deadline)
            ):
                continue
            return result
        return _unknown(package_id, resource, "probe_timeout")

    async def _probe_one_async(
        self,
        credential: str,
        package_id: str,
        resource: EntitlementProbeDescriptor,
    ) -> EligibilityResult:
        body = _probe_body(package_id, resource)
        deadline = self.clock() + self.timeout_seconds
        for attempt in range(self.max_attempts):
            remaining = deadline - self.clock()
            if remaining <= 0:
                return _unknown(package_id, resource, "probe_timeout")
            try:
                status, content = await self._post_async(
                    resource.endpoint,
                    credential,
                    body,
                    min(self.attempt_timeout_seconds, remaining),
                )
            except (httpx.HTTPError, OSError, TimeoutError):
                if self._retry(attempt, deadline):
                    continue
                return _unknown(package_id, resource, "probe_transport_error")
            result = _probe_response(package_id, resource, status, content)
            if (
                result.error_code == "probe_http_error"
                and _retryable_status(status)
                and self._retry(attempt, deadline)
            ):
                continue
            return result
        return _unknown(package_id, resource, "probe_timeout")

    def _post_sync(
        self, endpoint: str, credential: str, body: Mapping[str, Any], request_timeout: float
    ) -> tuple[int, bytes]:
        if self._http_transport is not None:
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + credential,
            }
            encoded = json.dumps(dict(body), separators=(",", ":")).encode("utf-8")
            return send_transport(
                self._http_transport, "POST", endpoint, headers, encoded, timeout=request_timeout
            )
        client = self._http_client or httpx.Client(timeout=request_timeout, follow_redirects=False)
        close = self._http_client is None
        try:
            response = client.post(
                endpoint,
                json=dict(body),
                headers={"Authorization": "Bearer " + credential},
                follow_redirects=False,
                timeout=request_timeout,
            )
            return response.status_code, response.content
        finally:
            if close:
                client.close()

    async def _post_async(
        self,
        endpoint: str,
        credential: str,
        body: Mapping[str, Any],
        request_timeout: float,
    ) -> tuple[int, bytes]:
        if self._http_transport is not None:
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + credential,
            }
            encoded = json.dumps(dict(body), separators=(",", ":")).encode("utf-8")
            return await asyncio.to_thread(
                send_transport,
                self._http_transport,
                "POST",
                endpoint,
                headers,
                encoded,
                timeout=request_timeout,
            )
        client = self._async_http_client or httpx.AsyncClient(
            timeout=request_timeout, follow_redirects=False
        )
        close = self._async_http_client is None
        try:
            response = await client.post(
                endpoint,
                json=dict(body),
                headers={"Authorization": "Bearer " + credential},
                follow_redirects=False,
                timeout=request_timeout,
            )
            return response.status_code, response.content
        finally:
            if close:
                await client.aclose()

    def _retry(self, attempt: int, deadline: float) -> bool:
        if attempt >= self.max_attempts - 1:
            return False
        delay = (0.25, 0.75)[min(attempt, 1)]
        if deadline - self.clock() <= delay:
            return False
        self.sleep(delay)
        return True


EligibilityCoordinator = EligibilityClient
EntitlementProbeClient = EligibilityClient
EligibilityChecker = EligibilityClient


def evaluate_package(
    package_id: str,
    dependency_closure: Iterable[str],
    results: Mapping[str, EligibilityResult | EligibilityStatus],
) -> EligibilityStatus:
    ids = set(dependency_closure) or {package_id}
    statuses = [
        value.status if isinstance(value, EligibilityResult) else value
        for value in (results.get(item, "unknown") for item in ids)
    ]
    if "denied" in statuses:
        return "denied"
    if "unknown" in statuses:
        return "unknown"
    return "allowed"


def _probe_body(package_id: str, resource: EntitlementProbeDescriptor) -> dict[str, Any]:
    if resource.audience:
        return {"skill_id": package_id, "audience": resource.audience}
    return {"package_id": package_id}


def _probe_response(
    package_id: str,
    resource: EntitlementProbeDescriptor,
    status: int,
    content: bytes,
) -> EligibilityResult:
    if status < 200 or status >= 300:
        return EligibilityResult(
            package_id,
            resource.resource_id,
            "unknown",
            _now(),
            "redirect_blocked" if 300 <= status < 400 else "probe_http_error",
            status,
        )
    try:
        payload = json.loads(content.decode("utf-8"))
    except (UnicodeError, ValueError, json.JSONDecodeError):
        return _unknown(package_id, resource, "response_invalid")
    if isinstance(payload, bool):
        allowed = payload
    elif isinstance(payload, dict):
        payload_mapping = cast(dict[str, Any], payload)
        if isinstance(payload_mapping.get("allowed"), bool):
            allowed = bool(payload_mapping["allowed"])
        elif payload_mapping.get("status") in {"unknown", "degraded"}:
            return _unknown(package_id, resource, str(payload_mapping["status"]))
        else:
            return _unknown(package_id, resource, "response_invalid")
    else:
        return _unknown(package_id, resource, "response_invalid")
    return EligibilityResult(
        package_id, resource.resource_id, "allowed" if allowed else "denied", _now()
    )


def _unknown(package_id: str, resource: EntitlementProbeDescriptor, code: str) -> EligibilityResult:
    return EligibilityResult(package_id, resource.resource_id, "unknown", _now(), code)


def _retryable_status(status: int) -> bool:
    return status in {408, 425, 429} or 500 <= status <= 599


def _now() -> str:
    return datetime.now(UTC).isoformat()
