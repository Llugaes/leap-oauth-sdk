from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from leap_oauth_sdk._client import _decode_response, _transport_result
from leap_oauth_sdk.device import (
    DeviceClient,
    DeviceStart,
    _required_int,
    _required_text,
)
from leap_oauth_sdk.errors import InvalidResponse, ReauthRequired, Retryable


def _transport(responses: list[tuple[int, dict[str, object]]]):
    calls: list[tuple[str, str, dict[str, object]]] = []

    def request(method: str, url: str, *, headers, body):
        calls.append((method, url, json.loads(body)))
        status, payload = responses.pop(0)
        return status, {}, json.dumps(payload).encode()

    request.calls = calls
    return request


def test_device_lifecycle_keeps_renewable_session_and_root_binding() -> None:
    transport = _transport(
        [
            (
                200,
                {"device_code": "dc", "user_code": "UC", "verification_uri": "https://auth/device"},
            ),
            (200, {"status": "pending"}),
            (
                200,
                {
                    "status": "authorized",
                    "identity_contract": "principal_v1",
                    "root_session": {"client_id": "device:one"},
                    "access_token": {"version": "sakamoto_access_token.v1"},
                },
            ),
            (
                200,
                {
                    "identity_contract": "principal_v1",
                    "root_session": {"client_id": "device:one", "refresh_token": "new"},
                    "access_token": {"version": "sakamoto_access_token.v1"},
                },
            ),
            (200, {"revoked": True}),
        ]
    )
    client = DeviceClient("https://auth.example", audience="root", http_transport=transport)

    start = client.start(renewable_session=True)
    assert start == DeviceStart("dc", "UC", "https://auth/device", 600, 5)
    assert client.poll(start) is None
    assert client.poll(start)["status"] == "authorized"  # type: ignore[index]
    refreshed = client.refresh(client_id="device:one", refresh_token="old")
    assert refreshed["root_session"]["client_id"] == "device:one"  # type: ignore[index]
    assert client.revoke(client_id="device:one", refresh_token="new")["revoked"] is True
    assert transport.calls[0][2] == {"aud": "root", "renewable_session": True}


def test_device_start_falls_back_to_legacy_v1_endpoint() -> None:
    transport = _transport(
        [
            (422, {"detail": {"code": "device_legacy_upgrade_disabled"}}),
            (
                200,
                {
                    "device_code": "dc",
                    "user_code": "UC",
                    "verification_uri_complete": "https://auth/device?user_code=UC",
                },
            ),
        ]
    )
    client = DeviceClient("https://auth.example", audience="root", http_transport=transport)
    assert client.start(renewable_session=True).verification_uri.endswith("user_code=UC")
    assert transport.calls[1][1].endswith("/api/identity/device/start")


def test_device_rejects_contract_and_revoke_acknowledgement() -> None:
    mismatch = _transport(
        [(200, {"status": "authorized", "identity_contract": "feishu_native_v2"})]
    )
    client = DeviceClient("https://auth.example", http_transport=mismatch)
    with pytest.raises(ReauthRequired, match="contract"):
        client.poll("dc")

    bad_revoke = _transport([(200, {"success": True})])
    client = DeviceClient("https://auth.example", http_transport=bad_revoke)
    with pytest.raises(InvalidResponse, match="acknowledgement"):
        client.revoke(client_id="device:one", refresh_token="old")


def test_device_validates_configuration_and_inputs() -> None:
    with pytest.raises(InvalidResponse, match="contract"):
        DeviceClient("https://auth.example", identity_contract="other")
    with pytest.raises(InvalidResponse, match="URL"):
        DeviceClient("https://user:pass@auth.example")
    with pytest.raises(ValueError, match="timeout"):
        DeviceClient("https://auth.example", timeout=0)
    client = DeviceClient("https://auth.example")
    assert client.device_path.endswith("/api/identity/device")
    with pytest.raises(InvalidResponse, match="audience"):
        client.start()
    with pytest.raises(InvalidResponse, match="device code"):
        client.poll("")
    with pytest.raises(InvalidResponse, match="inputs"):
        client.upgrade("")


def test_device_native_contract_and_root_validation_failures() -> None:
    client = DeviceClient("https://auth.example", identity_contract="feishu_native_v2")
    with pytest.raises(ReauthRequired, match="fresh login"):
        client.upgrade("access", audience="root")
    invalid_poll = _transport(
        [(200, {"status": "authorized", "identity_contract": "principal_v1"})]
    )
    with pytest.raises(ReauthRequired, match="contract"):
        DeviceClient(
            "https://auth.example",
            identity_contract="feishu_native_v2",
            http_transport=invalid_poll,
        ).poll("dc")
    bad_refresh = _transport(
        [
            (
                200,
                {
                    "identity_contract": "principal_v1",
                    "access_token": {"version": "sakamoto_access_token.v1"},
                },
            )
        ]
    )
    with pytest.raises(InvalidResponse, match="root session"):
        DeviceClient("https://auth.example", http_transport=bad_refresh).refresh(
            client_id="c", refresh_token="r"
        )
    with pytest.raises(InvalidResponse, match="endpoint"):
        DeviceClient("https://auth.example").refresh(
            client_id="c", refresh_token="r", endpoint="/unexpected"
        )


def test_device_wait_upgrade_and_exchange_helpers() -> None:
    transport = _transport(
        [
            (200, {"status": "pending"}),
            (
                200,
                {
                    "status": "authorized",
                    "identity_contract": "principal_v1",
                    "access_token": {"version": "sakamoto_access_token.v1"},
                },
            ),
            (200, {"upgraded": True}),
        ]
    )
    client = DeviceClient("https://auth.example", audience="root", http_transport=transport)
    now = iter([0.0, 0.0, 0.0, 0.0, 1.0])
    result = client.wait(
        DeviceStart("dc", "uc", "uri", 5, 1),
        sleep=lambda _: None,
        monotonic=lambda: next(now),
    )
    assert result["status"] == "authorized"
    assert client.upgrade("access") == {"upgraded": True}
    assert client.exchange_access_token({"access_token": {"token": "t"}}) == "t"
    assert client.exchange_access_token({"access_token": "t"}) == "t"
    with pytest.raises(InvalidResponse, match="missing"):
        client.exchange_access_token({})

    expired = DeviceClient(
        "https://auth.example", http_transport=_transport([(200, {"status": "pending"})])
    )
    with pytest.raises(ReauthRequired, match="expired"):
        expired.wait(
            DeviceStart("dc", "uc", "uri", 1),
            sleep=lambda _: None,
            monotonic=iter([0.0, 2.0]).__next__,
        )


def test_device_async_paths_and_transport_shapes() -> None:
    class AsyncTransport:
        def __init__(self) -> None:
            self.responses = [
                {"device_code": "dc", "user_code": "uc", "verification_uri": "uri"},
                {"status": "pending"},
                {
                    "status": "authorized",
                    "identity_contract": "principal_v1",
                    "access_token": {"version": "sakamoto_access_token.v1"},
                },
                {
                    "identity_contract": "principal_v1",
                    "access_token": {"version": "sakamoto_access_token.v1"},
                    "root_session": {"client_id": "c"},
                },
                {"revoked": True},
                {"upgraded": True},
            ]

        async def request(self, method, url, **kwargs):
            content = json.dumps(self.responses.pop(0)).encode()
            return type("Response", (), {"status_code": 200, "content": content})()

        async def aclose(self):
            return None

    async_client = AsyncTransport()
    client = DeviceClient("https://auth.example", audience="root", async_http_client=async_client)

    async def run() -> None:
        start = await client.start_async()
        assert (await client.poll_async(start)) is None
        assert (await client.poll_async(start))["status"] == "authorized"  # type: ignore[index]
        refreshed = await client.refresh_async(client_id="c", refresh_token="r")
        assert refreshed["root_session"]["client_id"] == "c"  # type: ignore[index]
        assert (await client.revoke_async(client_id="c", refresh_token="r"))["revoked"] is True
        assert (await client.upgrade_async("access"))["upgraded"] is True

    asyncio.run(run())
    assert _transport_result({"status": 200, "body": "{}"}) == (200, b"{}")
    response = type("Response", (), {"status": 200, "read": lambda self: b"{}"})()
    assert _transport_result(response) == (200, b"{}")
    assert _required_text({"a": "x"}, "a") == "x"
    assert _required_text({"b": "x"}, "a", fallback="b") == "x"
    assert _required_int({}, "n", 2) == 2
    with pytest.raises(ValueError):
        _required_int({"n": True}, "n", 2)
    with pytest.raises(InvalidResponse):
        _decode_response(200, b"[]")
    with pytest.raises(Retryable):
        _decode_response(503, b"not-json")


def test_device_http_client_and_contract_shape_errors() -> None:
    def handler(request):
        if request.url.path.endswith("/poll"):
            return httpx.Response(
                200,
                json={
                    "status": "authorized",
                    "identity_contract": "principal_v1",
                    "access_token": {"version": "wrong"},
                },
                request=request,
            )
        return httpx.Response(500, json={"detail": {"code": "temporary"}}, request=request)

    client = DeviceClient(
        "https://auth.example",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ReauthRequired, match="v1 root"):
        client.poll("dc")

    with pytest.raises(Retryable, match="temporarily"):
        client.start(audience="root")

    native = DeviceClient(
        "https://auth.example",
        identity_contract="feishu_native_v2",
        http_transport=_transport(
            [(200, {"status": "authorized", "identity_contract": "feishu_native_v2"})]
        ),
    )
    with pytest.raises(ReauthRequired, match="native"):
        native.poll("dc")


def test_device_supports_positional_transport_callback() -> None:
    calls = []

    def positional(method, url, headers, body):
        calls.append((method, url, headers, body))
        return 200, {}, b'{"access_token":{"token":"t"}}'

    client = DeviceClient("https://auth.example", http_transport=positional)
    assert client.exchange_access_token(client._request_sync("POST", "/token")) == "t"
    assert calls


def test_post_device_async_preserves_status_and_selects_device_routes() -> None:
    requests: list[tuple[str, str, bytes, bool]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(
            (
                request.method,
                request.url.path,
                request.content,
                request.extensions.get("follow_redirects", False),
            )
        )
        return httpx.Response(410, json={"error": "device_expired"}, request=request)

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client = DeviceClient(
        "https://auth.example",
        identity_contract="feishu_native_v2",
        async_http_client=async_client,
    )

    async def run() -> None:
        try:
            for action, expected_path in (
                ("start", "/api/v2/feishu/device/start"),
                ("poll", "/api/v2/feishu/device/poll"),
                ("refresh", "/api/v2/feishu/device/refresh"),
                ("session/revoke", "/api/v2/feishu/device/session/revoke"),
                ("revoke", "/api/identity/device/revoke"),
            ):
                response = await client.post_device_async(action, {"device_code": "dc"})
                assert response.status_code == 410
                assert response.json() == {"error": "device_expired"}
                assert requests[-1][0:2] == ("POST", expected_path)
                assert requests[-1][3] is False
        finally:
            await async_client.aclose()

    asyncio.run(run())
    assert [item[2] for item in requests] == [b'{"device_code":"dc"}'] * 5


def test_post_device_async_rejects_unknown_action_without_network() -> None:
    class UnexpectedClient:
        async def request(self, *args, **kwargs):
            raise AssertionError("unknown action must be rejected before network")

    client = DeviceClient(
        "https://auth.example",
        async_http_client=UnexpectedClient(),  # type: ignore[arg-type]
    )

    async def run() -> None:
        with pytest.raises(InvalidResponse, match="action"):
            await client.post_device_async("upgrade", {})

    asyncio.run(run())


def test_post_device_async_closes_short_lived_client(monkeypatch: pytest.MonkeyPatch) -> None:
    class ShortClient:
        instances: list[ShortClient] = []

        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            self.closed = False
            self.__class__.instances.append(self)

        async def request(self, method, url, **kwargs):
            request = httpx.Request(method, url, content=kwargs["content"])
            return httpx.Response(204, request=request)

        async def aclose(self) -> None:
            self.closed = True

    monkeypatch.setattr("leap_oauth_sdk.device.httpx.AsyncClient", ShortClient)
    client = DeviceClient("https://auth.example", identity_contract="principal_v1")

    async def run() -> None:
        response = await client.post_device_async("revoke", {"device_code": "dc"})
        assert response.status_code == 204

    asyncio.run(run())
    assert ShortClient.instances[0].kwargs == {"timeout": 15.0, "follow_redirects": False}
    assert ShortClient.instances[0].closed is True


def test_post_device_async_bubbles_http_errors() -> None:
    class FailingClient:
        async def request(self, method, url, **kwargs):
            request = httpx.Request(method, url)
            raise httpx.ConnectError("offline", request=request)

        async def aclose(self) -> None:
            return None

    client = DeviceClient(
        "https://auth.example",
        async_http_client=FailingClient(),  # type: ignore[arg-type]
    )

    async def run() -> None:
        with pytest.raises(httpx.ConnectError, match="offline"):
            await client.post_device_async("poll", {"device_code": "dc"})

    asyncio.run(run())
