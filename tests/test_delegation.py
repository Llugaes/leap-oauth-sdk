from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from leap_oauth_sdk._client import _decode_response, _status_error, _transport_result
from leap_oauth_sdk.delegation import (
    DelegationClient,
    _exchange_payload,
)
from leap_oauth_sdk.errors import Forbidden, InvalidResponse, ReauthRequired, Retryable


def _transport(status: int, payload: dict[str, object]):
    calls: list[tuple[str, str, dict[str, object], str]] = []

    def request(method: str, url: str, *, headers, body):
        calls.append((method, url, json.loads(body), headers["Authorization"]))
        return status, {}, json.dumps(payload).encode()

    request.calls = calls
    return request


def test_native_obo_uses_target_audience_and_issue_credential() -> None:
    transport = _transport(200, {"access_token": {"token": "target-token", "expires_at": 100}})
    client = DelegationClient(
        "https://auth.example", allowed_audiences={"target"}, http_transport=transport
    )

    assert (
        client.exchange("subject-token", "target", "broker-token", ttl_seconds=90) == "target-token"
    )
    method, url, body, authorization = transport.calls[0]
    assert method == "POST"
    assert url.endswith("/api/v2/feishu/token/exchange")
    assert body == {
        "subject_token": "subject-token",
        "audience": "target",
        "purpose": "access",
        "ttl_seconds": 90,
    }
    assert authorization == "Bearer broker-token"


@pytest.mark.parametrize(
    ("contract", "target_key"), [("principal_v1", "target_aud"), ("feishu_native_v2", "audience")]
)
def test_exchange_preserves_legacy_default_and_required_native_purpose(
    contract: str, target_key: str
) -> None:
    transport = _transport(200, {"access_token": {"token": "target-token"}})
    client = DelegationClient(
        "https://auth.example", identity_contract=contract, http_transport=transport
    )
    result = client.exchange_result("source", "target", "broker", ttl_seconds=300, purpose=None)
    assert result.purpose == "access"
    expected = {"subject_token": "source", target_key: "target", "ttl_seconds": 300}
    if contract == "feishu_native_v2":
        expected["purpose"] = "access"
    assert transport.calls[0][2] == expected
    client.exchange("source", "target", "broker", purpose="entitlement_probe")
    assert transport.calls[1][2]["purpose"] == "entitlement_probe"
    with pytest.raises(Forbidden, match="purpose"):
        client.exchange("source", "target", "broker", purpose="")
    assert len(transport.calls) == 2


def test_obo_rejects_unregistered_target_before_network() -> None:
    transport = _transport(200, {"access_token": {"token": "unused"}})
    client = DelegationClient(
        "https://auth.example", allowed_audiences={"target"}, http_transport=transport
    )
    with pytest.raises(Forbidden, match="target"):
        client.exchange("subject", "other", "broker")
    assert transport.calls == []


def test_explicit_empty_audience_allowlist_rejects_every_target() -> None:
    transport = _transport(200, {"access_token": {"token": "unused"}})
    client = DelegationClient(
        "https://auth.example", allowed_audiences=set(), http_transport=transport
    )

    with pytest.raises(Forbidden, match="target"):
        client.exchange("subject", "target", "broker")

    assert transport.calls == []


def test_missing_audience_allowlist_keeps_open_compatibility() -> None:
    transport = _transport(200, {"access_token": {"token": "token"}})
    client = DelegationClient("https://auth.example", http_transport=transport)

    assert client.exchange("subject", "target", "broker") == "token"


def test_lineage_rejects_chaining_and_network_errors_are_retryable() -> None:
    client = DelegationClient("https://auth.example")
    source = {"sub": "employee", "aud": "source", "jti": "jti-source", "act": {"type": "trusted"}}
    target = {
        "sub": "employee",
        "aud": "target",
        "source": {"channel": "obo"},
        "act": {"type": "obo", "sub": "broker", "parent_aud": "source", "parent_jti": "jti-source"},
    }
    client.validate_lineage(
        source_claims=source,
        target_claims=target,
        expected_actor="broker",
        target_audience="target",
    )
    with pytest.raises(Forbidden):
        client.validate_lineage(
            source_claims=source,
            target_claims={**target, "sub": "other"},
            expected_actor="broker",
            target_audience="target",
        )

    failing = DelegationClient(
        "https://auth.example", http_transport=_transport(503, {"detail": {"code": "temporary"}})
    )
    with pytest.raises(Retryable):
        failing.exchange("subject", "target", "broker")


def test_delegation_validates_configuration_payload_and_principal_route() -> None:
    with pytest.raises(InvalidResponse, match="contract"):
        DelegationClient("https://auth.example", identity_contract="other")
    with pytest.raises(InvalidResponse, match="URL"):
        DelegationClient("https://user:pass@auth.example")
    with pytest.raises(ValueError, match="timeout"):
        DelegationClient("https://auth.example", timeout=0)
    with pytest.raises(InvalidResponse, match="inputs"):
        _exchange_payload("", "target", "issue", None, "access", "principal_v1")
    with pytest.raises(InvalidResponse, match="ttl"):
        _exchange_payload("s", "target", "issue", 0, "access", "principal_v1")
    with pytest.raises(InvalidResponse, match="inputs"):
        DelegationClient("https://auth.example").exchange("s", "", "i")
    with pytest.raises(Forbidden, match="purpose"):
        DelegationClient("https://auth.example").exchange("s", "target", "i", purpose="write")

    transport = _transport(200, {"access_token": {"token": "t", "expires_at": 10}})
    client = DelegationClient(
        "https://auth.example", identity_contract="principal_v1", http_transport=transport
    )
    assert client.exchange("s", "target", "i") == "t"
    assert transport.calls[0][1].endswith("/api/identity/access-token/exchange")
    result = client.exchange_result("s", "target", "i")
    assert result.expires_at == 10 and result.raw_response is not None


def test_delegation_lineage_rejects_each_invalid_binding_and_lifetime() -> None:
    client = DelegationClient("https://auth.example")
    source = {"sub": "employee", "aud": "source", "jti": "jti-source", "exp": 10}
    valid = {
        "sub": "employee",
        "aud": "target",
        "exp": 10,
        "source": {"channel": "obo"},
        "act": {"type": "obo", "sub": "broker", "parent_aud": "source", "parent_jti": "jti-source"},
    }
    cases = [
        ({**source, "source": {"channel": "obo"}}, valid),
        (source, {**valid, "source": {"channel": "other"}}),
        (source, {**valid, "act": {"type": "user"}}),
        (source, {**valid, "aud": "other"}),
    ]
    for source_claims, target_claims in cases:
        with pytest.raises(Forbidden):
            client.validate_lineage(
                source_claims=source_claims,
                target_claims=target_claims,
                expected_actor="broker",
                target_audience="target",
            )
    with pytest.raises(Forbidden, match="lifetime"):
        client.validate_lineage(
            source_claims=source,
            target_claims={**valid, "exp": 11},
            expected_actor="broker",
            target_audience="target",
        )
    with pytest.raises(InvalidResponse, match="inputs"):
        client.validate_lineage(
            source_claims=source, target_claims=valid, expected_actor="", target_audience="target"
        )


def test_delegation_async_and_response_decoding_shapes() -> None:
    class AsyncTransport:
        async def request(self, method, url, **kwargs):
            return type("Response", (), {"status_code": 200, "content": b'{"access_token":"t"}'})()

        async def aclose(self):
            return None

    client = DelegationClient("https://auth.example", async_http_client=AsyncTransport())

    async def run() -> None:
        assert await client.exchange_async("s", "target", "i") == "t"
        assert await client.exchange_async("s", "target", "i", ttl_seconds=30) == "t"

    asyncio.run(run())
    assert _transport_result({"status": 200, "body": "{}"}) == (200, b"{}")
    response = type("Response", (), {"status": 200, "read": lambda self: b"{}"})()
    assert _transport_result(response) == (200, b"{}")
    assert _decode_response(200, b'{"ok":true}') == {"ok": True}
    with pytest.raises(InvalidResponse):
        _decode_response(200, b"[]")
    assert isinstance(_status_error(400, "bad"), ReauthRequired)
    assert isinstance(_status_error(403, "bad"), Forbidden)
    assert isinstance(_status_error(503, "bad"), Retryable)
    assert isinstance(_status_error(422, "bad"), InvalidResponse)


def test_delegation_http_clients_and_transport_fallbacks() -> None:
    def handler(request):
        return httpx.Response(200, json={"access_token": "token"}, request=request)

    client = DelegationClient(
        "https://auth.example",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert client.exchange("subject", "target", "issue") == "token"

    calls = []

    def positional(method, url, headers, body):
        calls.append((method, url, headers, body))
        return 200, {}, b'{"access_token":{"token":"token"}}'

    assert (
        DelegationClient("https://auth.example", http_transport=positional).exchange(
            "subject", "target", "issue"
        )
        == "token"
    )
    assert calls

    def failing(request):
        raise httpx.ConnectError("offline", request=request)

    failing_client = DelegationClient(
        "https://auth.example",
        http_client=httpx.Client(transport=httpx.MockTransport(failing)),
    )
    with pytest.raises(Retryable):
        failing_client.exchange("subject", "target", "issue")
