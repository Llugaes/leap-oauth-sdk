"""Sakamoto portal credential contracts shared by browser and device clients."""

from collections.abc import Mapping
from typing import Protocol
from urllib.parse import urlsplit

from .native import NativeIdentity
from .providers import require_direct


class DirectBrowserSession(Protocol):
    def require_direct_session(self, context: NativeIdentity) -> None: ...


def require_portal_native_identity(context: object, sso: DirectBrowserSession | None) -> None:
    """Check the direct browser or device access-token contract."""
    if not isinstance(context, NativeIdentity) or "act" in context.raw_claims:
        raise ValueError("invalid portal identity")
    if context.browser_session_id:
        if sso is None or not context.raw_claims.get("sid"):
            raise ValueError("missing browser session")
        sso.require_direct_session(context)
        limit = 300
    else:
        require_direct(context)
        if not context.client_id.startswith(("device:", "native-device:")):
            raise ValueError("invalid device client")
        limit = 900
    if not 0 < context.expires_at - context.issued_at <= limit:
        raise ValueError("invalid credential lifetime")


def sakamoto_device_verification_url(data: Mapping[str, object], issuer: str, profile: str) -> str:
    """Require the built-in device flow URL to stay on its issuer and route."""
    value = data.get("verification_uri_complete", data.get("verification_uri"))
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("untrusted_verification_url")
    parsed, origin = urlsplit(value), urlsplit(issuer)
    expected = (
        "/api/v2/feishu/device/verify" if profile == "feishu_native_v2" else "/identity/device"
    )
    if (
        (parsed.scheme, parsed.netloc) != (origin.scheme, origin.netloc)
        or parsed.path != expected
        or parsed.fragment
    ):
        raise ValueError("untrusted_verification_url")
    return value


def sakamoto_device_credential(
    client_id: str, token: str, profile: str, *, transition: bool
) -> str:
    """Select the original device transport using its bound credential pair."""
    if transition or profile == "feishu_native_v2":
        if token.startswith("drt1.") and client_id.startswith("device:"):
            return "principal_v1"
        if token.startswith("nrt2.") and client_id.startswith("native-device:"):
            return "feishu_native_v2"
        raise ValueError("device credential contract mismatch")
    if not token.startswith("drt1."):
        raise ValueError("device credential contract mismatch")
    return profile
