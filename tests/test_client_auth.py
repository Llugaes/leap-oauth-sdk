import time
from collections.abc import Mapping
from typing import Any

import pytest

from leap_oauth_sdk.client_auth import (
    PORTABLE_CONTRACT,
    AuthorityResponseError,
    ClientIdentity,
    ResourcePolicy,
    ResourcePolicyCache,
    authority_json,
    bind_portable_session,
    bind_provider_credential,
    parse_resource_policy,
    read_browser_refresh_token,
    refresh_retryable,
    renewal_successor,
    require_session_dispatch,
    require_session_policy,
    root_session_envelope,
    validate_resource_policy,
    verify_portable_session,
)
from leap_oauth_sdk.device import DeviceClient
from leap_oauth_sdk.errors import Forbidden, InvalidResponse, ReauthRequired


def test_legacy_request_never_replays_an_internal_transport_type_error():
    calls = []

    def transport(method: str, url: str, *, headers: Mapping[str, str], body: bytes):
        calls.append((method, url))
        raise TypeError("transport failed after sending")

    with pytest.raises(TypeError):
        authority_json(transport, "https://issuer.test", "POST", "/device")
    assert calls == [("POST", "https://issuer.test/device")]


@pytest.mark.parametrize(
    ("body", "exact"),
    [
        (b'{"detail":{"code":"identity_cutover_in_progress"}}', True),
        (b'{"detail":{"code":"identity_cutover_in_progress","extra":true}}', False),
        (b'{"detail":{"code":"a","code":"identity_cutover_in_progress"}}', False),
    ],
)
def test_cutover_classification_requires_exact_unambiguous_response(body: bytes, exact: bool):
    with pytest.raises(AuthorityResponseError) as caught:
        authority_json(lambda *args, **kwargs: (503, {}, body), "https://issuer.test", "POST", "/x")
    assert caught.value.upstream_status == 503
    assert caught.value.barrier_exact is exact


def test_cache_is_purpose_scoped_and_fresh_read_never_falls_back():
    issuer = "https://issuer.test"
    policy = ResourcePolicy(issuer, "service", None, "principal_v1")
    cache = ResourcePolicyCache(100, capacity=1)
    key = (issuer, "service", None, "access")
    probe_key = (issuer, "service", None, "entitlement_probe")

    def unavailable():
        raise InvalidResponse("upstream_down", "unavailable")

    assert cache.get(key, fresh=False, load=lambda: policy) == policy
    assert cache.get(key, fresh=False, load=unavailable) == policy
    with pytest.raises(InvalidResponse):
        cache.get(key, fresh=True, load=unavailable)
    with pytest.raises(InvalidResponse):
        cache.get(probe_key, fresh=False, load=unavailable)
    assert cache.get(probe_key, fresh=False, load=lambda: policy) == policy
    with pytest.raises(InvalidResponse):
        cache.get(key, fresh=False, load=unavailable)


def test_exact_authority_metadata_and_portable_session_authority():
    payload = {
        "issuer": "https://issuer.test",
        "audience": "service",
        "resource": "mcp",
        "sakamoto_identity_contract": "feishu_native_v2",
        "feishu_tenant": "tenant",
        "allowed_purposes": ["access"],
    }
    policy = parse_resource_policy(
        payload, issuer="https://issuer.test", audience="service", resource="mcp"
    )
    assert policy.feishu_tenant == "tenant"
    with pytest.raises(InvalidResponse):
        parse_resource_policy(
            payload, issuer="https://issuer.test", audience="service", resource="different"
        )
    with pytest.raises(InvalidResponse):
        parse_resource_policy(
            payload, issuer="https://issuer.test", audience="service", purpose="entitlement_probe"
        )

    reply = {
        "identity_contract": PORTABLE_CONTRACT,
        "authority": "opaque-authority",
        "access_token": {"token": "opaque-access", "expires_at": 123},
        "root_session": {
            "refresh_token": "opaque-refresh",
            "client_id": "client",
            "expires_at": 456,
        },
    }
    portable = ResourcePolicy("opaque-authority", "service", None, PORTABLE_CONTRACT)
    envelope = root_session_envelope(reply)
    assert isinstance(envelope, dict)
    assert "refresh_endpoint" not in envelope and "revoke_endpoint" not in envelope
    bind_portable_session(reply, portable)
    require_session_policy(envelope, portable)
    with pytest.raises(ReauthRequired):
        require_session_policy(envelope, policy)
    with pytest.raises(ReauthRequired):
        bind_portable_session({**reply, "authority": "different"}, portable)
    with pytest.raises(ReauthRequired):
        bind_portable_session(reply, policy)
    with pytest.raises(InvalidResponse):
        root_session_envelope(
            {**reply, "root_session": {**reply["root_session"], "refresh_endpoint": "/refresh"}}
        )


def test_opaque_identity_keeps_audience_expiry_and_browser_boundaries():
    identity = ClientIdentity(
        "employee-42", PORTABLE_CONTRACT, audience="service", expires_at=int(time.time()) + 30
    )
    identity.require(audience="service", browser=False, default_selected=False)
    with pytest.raises(ReauthRequired):
        identity.require(audience="other", browser=False, default_selected=False)
    with pytest.raises(ReauthRequired):
        identity.require(audience="service", browser=False, default_selected=True)
    with pytest.raises(Forbidden):
        identity.require(audience="service", browser=True, default_selected=False)


def test_metadata_must_match_dispatch_and_target():
    default = ResourcePolicy("https://issuer.test", "service", None, "principal_v1")
    portable = ResourcePolicy("opaque-authority", "service", None, PORTABLE_CONTRACT)
    inputs = {"issuer": default.issuer, "audience": "service", "resource": None}
    assert validate_resource_policy(default, **inputs, default_selected=True) is default
    assert validate_resource_policy(portable, **inputs, default_selected=False) is portable
    with pytest.raises(InvalidResponse):
        validate_resource_policy(default, **inputs, default_selected=False)
    with pytest.raises(InvalidResponse):
        validate_resource_policy(portable, **inputs, default_selected=True)
    with pytest.raises(InvalidResponse):
        validate_resource_policy(
            portable, **{**inputs, "audience": "other"}, default_selected=False
        )


def test_portable_device_response_is_verified_before_persisting_subject_and_family():
    now = int(time.time())
    reply = {
        "identity_contract": PORTABLE_CONTRACT,
        "authority": "opaque-authority",
        "subject_id": "untrusted-subject",
        "access_token": {"token": "opaque-access", "expires_at": now + 30},
        "root_session": {
            "client_id": "device",
            "refresh_token": "successor",
            "expires_at": now + 60,
        },
    }
    policy = ResourcePolicy("opaque-authority", "service", None, PORTABLE_CONTRACT)

    def verify(token: str) -> ClientIdentity:
        assert token == "opaque-access"
        return ClientIdentity(
            "user", PORTABLE_CONTRACT, audience="service", expires_at=now + 30, client_id="device"
        )

    result = verify_portable_session(reply, policy, verify=verify, previous_subject="user")
    assert root_session_envelope(result)["subject_id"] == "user"
    with pytest.raises(ReauthRequired):
        verify_portable_session(reply, policy, verify=verify, previous_subject="different")
    with pytest.raises(ReauthRequired):
        verify_portable_session(
            {**reply, "root_session": {**reply["root_session"], "client_id": "different"}},
            policy,
            verify=verify,
        )
    with pytest.raises(InvalidResponse):
        verify_portable_session({**reply, "root_session": "not-an-object"}, policy, verify=verify)


def test_selected_provider_rejects_legacy_credentials_and_routes():
    envelope = {"identity_contract": PORTABLE_CONTRACT}
    require_session_dispatch(envelope, default_selected=False)
    with pytest.raises(ReauthRequired):
        require_session_dispatch(envelope, default_selected=True)
    with pytest.raises(ReauthRequired):
        require_session_dispatch(
            {**envelope, "refresh_endpoint": "/api/identity/device/refresh"}, default_selected=False
        )
    value = bind_provider_credential("opaque", "other")
    assert read_browser_refresh_token(value, "other") == "opaque"
    assert read_browser_refresh_token("brt1.legacy", None) == "brt1.legacy"
    with pytest.raises(ReauthRequired):
        read_browser_refresh_token(value, "wrong")
    with pytest.raises(ReauthRequired):
        read_browser_refresh_token(value, None)
    with pytest.raises(ReauthRequired):
        read_browser_refresh_token("brt1.legacy", "other")
    with pytest.raises(InvalidResponse):
        read_browser_refresh_token("opaque", None)


def test_wrong_refresh_routes_are_refused_before_transport_and_retry_is_bounded_to_class():
    def unexpected(*_args: Any, **_kwargs: Any):
        pytest.fail("invalid endpoint reached the wire")

    client = DeviceClient("https://issuer.test", http_transport=unexpected)
    for path in ("", "/api/identity/device/refresh?wrong=1", "https://foreign.test/refresh"):
        with pytest.raises(InvalidResponse, match="endpoint is invalid"):
            client.refresh(client_id="client", refresh_token="refresh", endpoint=path)
    assert refresh_retryable("temporarily_unavailable", 503)
    assert not refresh_retryable("temporarily_unavailable", 400)
    assert not refresh_retryable("invalid_grant", 503)


def test_native_rotation_never_keeps_a_different_family_or_endpoint():
    envelope = {
        "identity_contract": "feishu_native_v2",
        "client_id": "client",
        "refresh_token": "nrt2.family.before",
        "refresh_endpoint": "/api/v2/feishu/device/refresh",
    }
    root = {
        "client_id": "client",
        "refresh_token": "nrt2.family.after",
        "refresh_endpoint": envelope["refresh_endpoint"],
    }
    response = {"identity_contract": "feishu_native_v2", "root_session": root}
    assert renewal_successor(envelope, response, "feishu_native_v2") == "nrt2.family.after"
    for change in (
        {"client_id": "other"},
        {"refresh_token": "nrt2.other.after"},
        {"refresh_endpoint": "/unexpected"},
    ):
        assert (
            renewal_successor(
                envelope, {**response, "root_session": {**root, **change}}, "feishu_native_v2"
            )
            is None
        )
