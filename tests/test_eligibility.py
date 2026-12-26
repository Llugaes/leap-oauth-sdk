from __future__ import annotations

import asyncio

import pytest

from leap_oauth_sdk.eligibility import (
    EligibilityClient,
    EligibilityResult,
    EntitlementProbeDescriptor,
    evaluate_package,
)
from leap_oauth_sdk.errors import Forbidden
from leap_oauth_sdk.tokens import AccessTokenContext


def _client(payloads: list[tuple[int, object]]) -> EligibilityClient:
    fixed_by_package = (
        {"a": payloads[0], "b": payloads[1], "c": payloads[2]} if len(payloads) == 3 else None
    )

    def handler(request):
        if fixed_by_package is not None:
            package_id = request.content.decode().split('"skill_id":"', 1)[-1].split('"', 1)[0]
            status, payload = fixed_by_package[package_id]
        else:
            status, payload = payloads.pop(0)
        return __import__("httpx").Response(status, json=payload, request=request)

    import httpx

    return EligibilityClient(
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        max_attempts=2,
        sleep=lambda _: None,
    )


def test_probe_preserves_allowed_denied_and_unknown_and_deduplicates() -> None:
    client = _client(
        [(200, {"allowed": True}), (200, {"allowed": False}), (200, {"unexpected": True})]
    )
    resource = EntitlementProbeDescriptor("runtime", "https://target/probe", audience="runtime")
    result = client.probe("probe-token", ["a", "b", "a", "c"], resource)
    assert result["a"].status == "allowed"
    assert result["b"].status == "denied"
    assert result["c"].status == "unknown"
    assert evaluate_package("a", ["a", "b"], result) == "denied"


def test_probe_unknown_on_missing_endpoint_and_retries_transient_error() -> None:
    client = _client([(503, {"error": "temporary"}), (200, True)])
    resource = EntitlementProbeDescriptor("runtime", "https://target/probe")
    result = client.probe("probe-token", ["a"], resource)
    assert result["a"].status == "allowed"

    missing = EligibilityClient().probe("probe-token", ["a"], None)
    assert missing["a"].error_code == "endpoint_missing"
    assert evaluate_package("a", [], missing) == "unknown"


def test_probe_transport_adapter_and_response_error_branches() -> None:
    calls: list[tuple[str, str, bytes, float | None]] = []

    def transport(method, endpoint, *, headers, body, timeout=None):
        calls.append((method, endpoint, body, timeout))
        return {"status": 401, "body": b"{}"}

    client = EligibilityClient(http_transport=transport, max_attempts=1)
    resource = EntitlementProbeDescriptor("runtime", "https://target/probe")
    result = client.probe("token", ["a"], resource)["a"]
    assert result.status == "unknown" and result.http_status == 401
    assert calls[0][0:2] == ("POST", "https://target/probe")

    class Response:
        status = 200

        def read(self):
            return b'{"allowed":true}'

    assert (
        EligibilityClient(http_transport=lambda *args, **kwargs: Response())
        .probe("token", ["a"], resource)["a"]
        .status
        == "allowed"
    )


def test_probe_timeout_and_all_response_shapes() -> None:
    clock_values = iter([0.0, 30.0])
    timeout_client = EligibilityClient(
        http_transport=lambda *args, **kwargs: (200, {}, b'{"allowed":true}'),
        clock=lambda: next(clock_values),
        max_attempts=1,
    )
    resource = EntitlementProbeDescriptor("runtime", "https://target/probe")
    assert timeout_client.probe("token", ["a"], resource)["a"].error_code == "probe_timeout"

    response_cases = (
        (b"true", "allowed"),
        (b"false", "denied"),
        (b'{"status":"unknown"}', "unknown"),
        (b"[]", "unknown"),
    )
    for body, expected in response_cases:
        client = EligibilityClient(
            http_transport=lambda *args, response_body=body, **kwargs: (200, {}, response_body),
            max_attempts=1,
        )
        assert client.probe("token", ["a"], resource)["a"].status == expected


def test_probe_async_and_probe_credential_validation() -> None:
    class AsyncTransport:
        async def post(self, endpoint, **kwargs):
            return type("Response", (), {"status_code": 200, "content": b'{"allowed":true}'})()

        async def aclose(self):
            return None

    client = EligibilityClient(async_http_client=AsyncTransport())

    class Verifier:
        def __init__(self, context):
            self.context = context

        def verify(self, token):
            return self.context

        async def verify_async(self, token):
            return self.context

    context = AccessTokenContext(
        subject_id="subject",
        audience="runtime",
        issuer="https://issuer",
        jti="jti",
        issued_at=1,
        not_before=1,
        expires_at=10,
        principal_type="service",
        status="active",
        purpose="entitlement_probe",
        source={"channel": "probe"},
    )
    verifier = Verifier(context)
    evidence = client.verify_credential("token", verifier, audience="runtime")
    assert evidence.audience == "runtime" and evidence.subject_id == "subject"

    async def run() -> None:
        result = await client.probe_async(
            "token", ["a"], EntitlementProbeDescriptor("runtime", "https://target/probe")
        )
        assert result["a"].status == "allowed"
        async_evidence = await client.verify_credential_async("token", verifier)
        assert async_evidence.subject_id == "subject"

    asyncio.run(run())
    wrong = AccessTokenContext(
        subject_id="subject",
        audience="runtime",
        issuer="https://issuer",
        jti="jti",
        issued_at=1,
        not_before=1,
        expires_at=10,
        principal_type="service",
        status="active",
        purpose="access",
        source={"channel": "service"},
    )
    with pytest.raises(Forbidden, match="probe"):
        client.verify_credential("token", Verifier(wrong))
    with pytest.raises(Forbidden, match="audience"):
        client.verify_credential("token", verifier, audience="other")


def test_probe_configuration_missing_resource_and_transport_retries() -> None:
    with pytest.raises(ValueError, match="timeouts"):
        EligibilityClient(timeout_seconds=0)
    with pytest.raises(ValueError, match="timeouts"):
        EligibilityClient(attempt_timeout_seconds=0)
    client = EligibilityClient(
        http_transport=lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError())
    )
    missing = client.probe("token", ["a", "a"], EntitlementProbeDescriptor("runtime", ""))
    assert missing["a"].error_code == "endpoint_missing"

    calls = 0

    def failing(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise OSError("offline")

    failed = EligibilityClient(http_transport=failing, max_attempts=2, sleep=lambda _: None)
    result = failed.probe(
        "token", ["a"], EntitlementProbeDescriptor("runtime", "https://target/probe")
    )["a"]
    assert result.error_code == "probe_transport_error" and calls == 2


def test_probe_transport_signature_fallback_and_async_missing_resource() -> None:
    calls = []

    def positional(method, endpoint, headers, body):
        calls.append((method, endpoint, headers, body))
        return 200, {}, b'{"allowed":true}'

    client = EligibilityClient(http_transport=positional)
    resource = EntitlementProbeDescriptor("runtime", "https://target/probe")
    assert client.probe("token", ["a"], resource)["a"].status == "allowed"
    assert calls

    async def run() -> None:
        result = await client.probe_async("token", ["a"], None)
        assert result["a"].error_code == "endpoint_missing"

    asyncio.run(run())


def test_evaluate_package_preserves_tri_state_and_empty_dependency_fallback() -> None:
    allowed = EligibilityResult("a", "r", "allowed", "now")
    assert evaluate_package("a", [], {"a": allowed}) == "allowed"
    assert evaluate_package("a", ["a", "missing"], {"a": "allowed"}) == "unknown"
    assert evaluate_package("a", ["a"], {"a": "denied"}) == "denied"
