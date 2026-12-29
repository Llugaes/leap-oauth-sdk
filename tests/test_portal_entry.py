"""Portal compatibility through the real runtime; all upstream responses are synthetic."""

from types import SimpleNamespace

import httpx
import pytest

from leap_oauth_sdk import AppRuntime, LeapAuthConfig, Provider, ReauthRequired, Retryable
from leap_oauth_sdk.device import DeviceStart
from leap_oauth_sdk.portal_entry import PortalEntry, device_session
from leap_oauth_sdk.runtime import Dispatch

ORIGIN = "https://identity.example.test"
NATIVE = "feishu_native_v2"


async def test_original_portal_device_and_browser_versions():
    portal = PortalEntry(AppRuntime("portal"))
    assert portal.authority(ORIGIN) == ORIGIN
    for token in ("drt1.old", "brt1.web", "nrt2.native"):
        assert portal.accepts_refresh(token)
        assert portal.accepts_refresh(token, browser_only=True) == token.startswith("brt1.")
    assert not portal.accepts_refresh("unknown")

    async def start():
        return {
            "verification_uri": ORIGIN + "/api/v2/feishu/device/verify",
            "expires_in": 90,
            "interval": 2,
            "device_code": "secret",
            "user_code": "code",
        }

    flow = await portal.start(start, issuer=ORIGIN, profile=NATIVE, audience="portal")
    assert flow.user_code == "code" and flow.expires_in == 90

    async def original():
        return {"status": "pending"}

    assert await portal.poll(original, "secret", audience="portal") == await original()
    assert await portal.refresh(original, "app", "refresh", audience="portal") == await original()
    for client, credential, profile in [
        ("device:1", "drt1.old", "principal_v1"),
        ("native-device:1", "nrt2.renewed", NATIVE),
    ]:
        data = {
            "access_token": {"token": "new"},
            "identity_contract": NATIVE,
            "root_session": {"client_id": client, "refresh_token": credential},
        }
        assert device_session(
            data, profile=profile, expected_client=client, require_native=True
        ) == ("new", client, credential)
        with pytest.raises(ValueError):
            device_session(data, profile=profile, expected_client="other", require_native=True)
        data["identity_contract"] = "principal_v1"
        with pytest.raises(ValueError):
            device_session(data, profile=profile, expected_client=client, require_native=True)


async def test_original_metadata_bound_to_application():
    config = LeapAuthConfig(issuer=ORIGIN, audience="portal")
    body = {
        "issuer": ORIGIN,
        "audience": "portal",
        "feishu_tenant": "tenant",
        "allowed_purposes": ["access"],
        "sakamoto_identity_contract": NATIVE,
    }

    def handle(request):
        assert str(request.url) == ORIGIN + "/api/identity/resources/metadata?aud=portal"
        return httpx.Response(200, json=body)

    portal = PortalEntry(AppRuntime("portal"))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        assert await portal.metadata(config, client, tenant="tenant", max_bytes=1500) == NATIVE
        with pytest.raises(ValueError):
            await portal.metadata(config, client, tenant="wrong", max_bytes=1500)
        with pytest.raises(ValueError):
            await portal.metadata(config, client, tenant="tenant", max_bytes=10)


async def test_alternate_cannot_return_unverified_legacy_payloads():
    async def unexpected(*args, **kwargs):
        return {"status": "authorized"}

    async def start(**kwargs):
        return DeviceStart("a", "b", "http://untrusted.example.test", 100)

    provider = Provider(
        "other",
        {
            "device.poll": unexpected,
            "device.refresh": unexpected,
            "device.start": start,
            "resource.verify": unexpected,
            "directory.authority": lambda: "directory",
        },
    )
    runtime = AppRuntime("portal")
    portal = PortalEntry(runtime)
    with runtime._pin(Dispatch(2, provider)):
        assert portal.authority(ORIGIN) == "directory"
        with pytest.raises(ValueError):
            await portal.start(None, issuer=ORIGIN, audience="portal", profile=NATIVE)
        with pytest.raises(Retryable):
            await portal.poll(None, "a", audience="portal")
        with pytest.raises(Retryable):
            await portal.refresh(None, "client", "opaque", audience="portal")
        with pytest.raises(ReauthRequired):
            await portal.verify("opaque", audience="portal", verifier=None, browser=None)


async def test_cancel_and_logout_use_selected_transport():
    runtime = AppRuntime("portal")
    portal = PortalEntry(runtime)
    calls = []

    async def original():
        calls.append("original")

    async def other(*args, audience):
        calls.append((args, audience))

    async def exercise():
        await portal.cancel(original, "code", audience="portal")
        await portal.logout(original, "app", "root", audience="portal")

    await exercise()
    provider = Provider("other", {"device.cancel": other, "device.logout": other})
    with runtime._pin(Dispatch(2, provider)):
        await exercise()
    assert calls == ["original", "original", (("code",), "portal"), (("app", "root"), "portal")]


async def test_original_verifier_rejects_wrong_profile():
    async def verify_async(token):
        return {"unverified": True}

    portal = PortalEntry(AppRuntime("portal"))
    with pytest.raises(ReauthRequired):
        await portal.verify(
            "token",
            audience="portal",
            verifier=SimpleNamespace(verify_async=verify_async),
            browser=None,
        )
