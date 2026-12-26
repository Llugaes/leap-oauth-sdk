"""Credential-bearing requests must stay on the configured endpoint and execute once."""

import httpx
import pytest

from leap_oauth_sdk import (
    DelegationClient,
    DeviceClient,
    DeviceStart,
    EligibilityClient,
    EntitlementProbeDescriptor,
    Forbidden,
    InvalidResponse,
    Retryable,
)


def test_callback_failure_after_issue_does_not_repeat_the_request():
    calls = []

    def consumed(method, url, *args, **kwargs):
        calls.append(url)
        raise TypeError("response mapping failed after consumption")

    with pytest.raises(TypeError):
        DeviceClient("https://auth.example.com", http_transport=consumed).refresh(
            client_id="original", refresh_token="private"
        )
    assert len(calls) == 1


async def test_injected_clients_never_redirect_device_delegation_or_probe_credentials():
    requests = []

    def redirect(request):
        requests.append(request.url.path)
        if request.url.path == "/redirect":
            return httpx.Response(200, json={"allowed": True, "access_token": "wrong-target"})
        return httpx.Response(307, headers={"Location": "/redirect"})

    issuer = "https://auth.example.com"
    transport = httpx.MockTransport(redirect)
    target = EntitlementProbeDescriptor("service", issuer + "/probe")
    with httpx.Client(transport=transport, follow_redirects=True) as client:
        delegation = DelegationClient(issuer, http_client=client)
        with pytest.raises(InvalidResponse):
            delegation.exchange("source", "target", "issue")
        probe = EligibilityClient(http_client=client)
        assert probe.probe("credential", ["pkg"], target)["pkg"].error_code == "redirect_blocked"
    async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
        device = DeviceClient(issuer, async_http_client=client)
        assert (
            await device.post_device_async("poll", {"device_code": "opaque"})
        ).status_code == 307
        with pytest.raises(InvalidResponse):
            await device.poll_async("opaque")
        async_probe = EligibilityClient(async_http_client=client)
        result = await async_probe.probe_async("credential", ["pkg"], target)
        assert result["pkg"].error_code == "redirect_blocked"
    assert "/redirect" not in requests
    assert len(requests) == 5


def test_upstream_transient_failure_preserves_login_even_with_misleading_body():
    def fail(method, url, *, headers, body):
        return 503, {}, b'{"error":"invalid_grant"}'

    with pytest.raises(Retryable):
        DeviceClient("https://auth.example.com", http_transport=fail).refresh(
            client_id="original", refresh_token="private"
        )


def test_secrets_are_excluded_from_client_result_repr():
    def exchange(method, url, *, headers, body):
        return 200, {}, b'{"access_token":"sensitive-token"}'

    client = DelegationClient("https://auth.example.com", http_transport=exchange)
    result = client.exchange_result("source", "target", "issue")
    assert result.access_token == "sensitive-token"
    assert "sensitive-token" not in repr(result)
    start = DeviceStart("sensitive-code", "user-code", "https://app.example.com", 90)
    assert "sensitive-code" not in repr(start)
    assert "user-code" not in repr(start)


def test_lineage_binds_software_client_as_well_as_actor_and_employee():
    client = DelegationClient("https://auth.example.com", allowed_audiences={"target"})
    source = {"sub": "employee", "aud": "source", "jti": "first", "exp": 20}
    target = {
        "sub": "employee",
        "aud": "target",
        "exp": 19,
        "client_id": "another-client",
        "source": {"channel": "obo"},
        "act": {"type": "obo", "sub": "proxy", "parent_aud": "source", "parent_jti": "first"},
    }
    with pytest.raises(Forbidden):
        client.validate_lineage(
            source_claims=source,
            target_claims=target,
            expected_actor="proxy",
            target_audience="target",
        )
