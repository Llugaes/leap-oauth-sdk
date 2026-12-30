"""Regression checks at the existing-client SDK boundary."""

import json
import time
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import AppAccess, Provider, PublicConfig, User
from leap_oauth_sdk.client_auth import (
    PORTABLE_CONTRACT,
    ClientIdentity,
    ResourcePolicy,
    ResourcePolicyCache,
    bind_provider_credential,
    read_browser_refresh_token,
    read_client_identity,
    root_session_envelope,
    verify_portable_browser_session,
)
from leap_oauth_sdk.client_compat import (
    ContinuitySakamotoClient,
    DeviceSessions,
    SakamotoClient,
    SakamotoClientError,
    read_client_resource_policy,
)
from leap_oauth_sdk.delegation import PRINCIPAL_EXCHANGE_PATH
from leap_oauth_sdk.delegation_auth import authorize_delegation
from leap_oauth_sdk.device import NATIVE_DEVICE_PATH, PRINCIPAL_DEVICE_PATH, DeviceStart
from leap_oauth_sdk.errors import Forbidden, ReauthRequired, Retryable
from leap_oauth_sdk.native import NativeDisplay, NativeIdentity
from leap_oauth_sdk.runtime import AppRuntime
from leap_oauth_sdk.web_entry import BrowserCredentials

ISSUER = "https://synthetic.invalid"
AUDIENCE = "skillhub"
EXPIRES = int(time.time()) + 3600
SUBJECT = "feishu:user_id:employee"
CLIENT = "device:client"
NATIVE = "feishu_native_v2"


class Authority:
    """Serve a finite recorded sequence of synthetic wire exchanges."""

    def __init__(self):
        self.replies = deque()
        self.requests = []

    def give(self, path, response, *, status=200):
        self.replies.append((path, status, response))

    def __call__(self, method, url, *, headers, body):
        parts = urlsplit(url)
        assert parts.scheme + "://" + parts.netloc == ISSUER
        path, status, response = self.replies.popleft()
        assert parts.path == path
        self.requests.append((method, parts, dict(headers), body))
        if isinstance(response, bytes):
            return status, {}, response
        return status, {}, json.dumps(response).encode()


def native_identity(token, *, channel="feishu_oauth", client_id=CLIENT):
    return NativeIdentity(
        SUBJECT,
        ISSUER,
        AUDIENCE,
        "employee",
        None,
        "active",
        client_id,
        "access",
        "tenant",
        {"channel": channel},
        NativeDisplay(None, None),
        token,
        EXPIRES - 400,
        EXPIRES - 400,
        EXPIRES,
    )


def native_response(token="new-access", refresh="nrt2.family.next", *, contract=NATIVE):
    native = contract == NATIVE
    endpoint = NATIVE_DEVICE_PATH if native else PRINCIPAL_DEVICE_PATH
    version = "sakamoto_feishu_access_token.v2" if native else "sakamoto_access_token.v1"
    return {
        "status": "authorized",
        "identity_contract": contract,
        "access_token": {"token": token, "version": version, "expires_at": EXPIRES},
        "root_session": {
            "client_id": CLIENT,
            "refresh_token": refresh,
            "expires_at": EXPIRES + 60,
            "refresh_endpoint": endpoint + "/refresh",
            "revoke_endpoint": endpoint + "/session/revoke",
        },
    }


def metadata(*, contract=NATIVE, **overrides):
    return {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "feishu_tenant": "tenant",
        "sakamoto_identity_contract": contract,
        "allowed_purposes": ["access"],
        **overrides,
    }


def native_client_and_sessions(authority, *, verify_native=None, legacy_upgrade=True):
    runtime = AppRuntime(AUDIENCE)
    cache = ResourcePolicyCache(60)

    def default_verify(issuer, jwks, audience, tenant, token):
        assert (issuer, jwks, audience, tenant) == (
            ISSUER,
            ISSUER + "/.well-known/jwks.json",
            AUDIENCE,
            "tenant",
        )
        return native_identity(token)

    def client(**settings):
        return ContinuitySakamotoClient(
            ISSUER,
            runtime=runtime,
            verify_native=verify_native or default_verify,
            http_transport=authority,
            **{"audience": AUDIENCE, **settings},
        )

    def policy(client, *, audience, fresh=True):
        return read_client_resource_policy(
            runtime,
            client,
            cache,
            audience=audience,
            resource=None,
            purpose="access",
            fresh=fresh,
        )

    sessions = DeviceSessions(
        runtime=runtime,
        client=client,
        policy=policy,
        cached_policy=lambda client, *, audience: policy(client, audience=audience, fresh=False),
        verify=lambda token, audience: ClientIdentity(SUBJECT, NATIVE),
        audience=AUDIENCE,
        retry_delays=(0, 0),
        legacy_upgrade=legacy_upgrade,
    )
    return client(), sessions


def signed_provider(tmp_path, feature, operations, *, native=False):
    name = f"{feature}-{tmp_path.name}"
    complete = {
        "client": (
            "resource.policy",
            "resource.verify",
            "device.start",
            "device.poll",
            "device.refresh",
            "device.revoke",
            "delegation.exchange",
            "entitlement.probe",
            "entitlement.verify",
            "web.session",
            "directory.search",
            "directory.resolve",
            "directory.validate",
        ),
        "delegation": (
            "delegation.authorize",
            "external.exchange",
            "resource.ensure",
            "identity.key",
        ),
    }

    def unused(*args, **kwargs):
        pytest.fail("unexpected Provider operation")

    provider = Provider("external", {**dict.fromkeys(complete[feature], unused), **operations})
    runtime = AppAccess.existing(name, trust=None, features=(feature,)).runtime
    signer = Ed25519PrivateKey.generate()
    path = tmp_path / "selection.jws"
    source = PublicConfig(str(path), signer.public_key().public_bytes_raw(), tmp_path, 0)
    revision = 0

    def select(*, native):
        nonlocal revision
        revision += 1
        clock = int(time.time())
        path.write_text(
            jwt.encode(
                {
                    "revision": revision,
                    "apps": [name],
                    "provider": "sakamoto" if native else provider.name,
                    "minimum_sdk_version": "0.6.1",
                    "effective_at": clock - 1,
                    "expires_at": clock + 3600,
                },
                signer,
                algorithm="EdDSA",
                headers={"typ": "leap-provider-v1"},
            ),
            encoding="ascii",
        )
        runtime.refresh()
        assert runtime.snapshot().name == ("sakamoto" if native else provider.name)

    runtime.configure(source, providers=(provider,))
    select(native=native)
    return runtime, select


def test_signed_cutover_keeps_device_sessions_with_their_authority(tmp_path):
    policy_issuer = "opaque-authority"
    start = DeviceStart("device-code", "user-code", ISSUER + "/confirm", 15, 1)
    calls = []

    def policy(*, audience, resource, purpose, fresh):
        assert (audience, resource, purpose) == (AUDIENCE, None, "access")
        calls.append(("policy", fresh))
        return ResourcePolicy(policy_issuer, audience, resource, PORTABLE_CONTRACT)

    def begin(*, audience, renewable_session):
        assert audience == AUDIENCE and renewable_session
        calls.append("start")
        return start

    def response(serial):
        return {
            "identity_contract": PORTABLE_CONTRACT,
            "authority": "opaque-authority",
            "access_token": {"token": f"ticket-{serial}", "expires_at": EXPIRES},
            "root_session": {
                "client_id": CLIENT,
                "refresh_token": f"opaque-{serial}",
                "expires_at": EXPIRES + 60,
            },
        }

    def poll(pending):
        assert pending == start
        calls.append("poll")
        return response(1)

    def refresh(*, client_id, refresh_token, endpoint):
        assert (client_id, refresh_token, endpoint) == (CLIENT, "opaque-1", None)
        if "refresh" in calls:
            raise ReauthRequired("invalid_grant", "already rotated")
        calls.append("refresh")
        return response(2)

    def revoke(*, client_id, refresh_token, endpoint):
        assert (client_id, refresh_token, endpoint) == (CLIENT, "opaque-2", None)
        calls.append("revoke")
        return {"revoked": True}

    def verify(token, *, audience, require_browser):
        assert token in {"ticket-1", "ticket-2"} and audience == AUDIENCE and not require_browser
        return ClientIdentity(
            "opaque-staff",
            PORTABLE_CONTRACT,
            audience=audience,
            expires_at=EXPIRES,
            client_id=CLIENT,
        )

    runtime, select = signed_provider(
        tmp_path,
        "client",
        {
            "resource.policy": policy,
            "resource.verify": verify,
            "device.start": begin,
            "device.poll": poll,
            "device.refresh": refresh,
            "device.revoke": revoke,
        },
        native=True,
    )
    cache = ResourcePolicyCache(60)

    def client(**options):
        return SakamotoClient(
            ISSUER,
            runtime=runtime,
            verify_native=lambda *args: pytest.fail("native verify"),
            http_transport=lambda *a, **k: pytest.fail("native transport"),
            **{"audience": AUDIENCE, **options},
        )

    def read(client, *, audience, fresh=True):
        return read_client_resource_policy(
            runtime, client, cache, audience=audience, resource=None, purpose="access", fresh=fresh
        )

    sessions = DeviceSessions(
        runtime=runtime,
        client=client,
        policy=read,
        cached_policy=lambda client, *, audience: read(client, audience=audience, fresh=False),
        verify=lambda token, audience: read_client_identity(
            runtime, verify, token, audience=audience, require_browser=False
        ),
        audience=AUDIENCE,
        retry_delays=(0, 0),
    )
    old = root_session_envelope(native_response())
    assert isinstance(old, dict)
    select(native=False)
    for operate in (lambda: sessions.renew(old, force_refresh=True), lambda: sessions.revoke(old)):
        with pytest.raises(SakamotoClientError, match="another provider"):
            operate()
    assert not calls
    _, first = sessions.login(lambda start: calls.append("show"))
    assert calls == [("policy", True), "start", "show", "poll"]
    saved = root_session_envelope(first)
    assert isinstance(saved, dict) and saved["subject_id"] == "opaque-staff"
    second = sessions.renew(saved, force_refresh=True)
    assert isinstance(second, dict)
    updated = root_session_envelope(second)
    assert isinstance(updated, dict) and updated["refresh_token"] == "opaque-2"
    with pytest.raises(SakamotoClientError, match="already rotated"):
        sessions.renew(saved, force_refresh=True)
    policy_issuer = "wrong-authority"
    with pytest.raises(SakamotoClientError, match="authority does not match"):
        sessions.revoke(updated)
    assert "revoke" not in calls
    policy_issuer = "opaque-authority"
    sessions.revoke(updated)
    assert calls[-1] == "revoke"
    select(native=True)
    with pytest.raises(SakamotoClientError, match="another provider"):
        sessions.renew(updated, force_refresh=True)
    assert calls[-1] == "revoke"


def test_browser_session_requires_same_provider_and_verified_binding():
    access = "browser-access"
    current = BrowserCredentials(
        User("opaque-authority", "employee"),
        access,
        "refresh",
        EXPIRES,
        EXPIRES + 60,
        "session",
        "browser",
        audience=AUDIENCE,
    )
    proof = ClientIdentity(
        "employee",
        PORTABLE_CONTRACT,
        browser_session_id="session",
        expires_at=EXPIRES,
        client_id="browser",
        audience=AUDIENCE,
    )
    assert (
        verify_portable_browser_session(
            current,
            audience=AUDIENCE,
            client_id="browser",
            verify=lambda token: proof if token == access else pytest.fail("wrong access"),
        )
        is current
    )
    with pytest.raises(ReauthRequired, match="binding mismatch"):
        verify_portable_browser_session(
            current,
            audience=AUDIENCE,
            client_id="browser",
            verify=lambda token: replace(proof, browser_session_id="another-session"),
        )
    refresh = bind_provider_credential("refresh", "current")
    assert read_browser_refresh_token(refresh, "current") == "refresh"
    assert read_browser_refresh_token("brt1.native", None) == "brt1.native"
    for value, provider in ((refresh, None), (refresh, "other"), ("brt1.native", "current")):
        with pytest.raises(ReauthRequired, match="another authority"):
            read_browser_refresh_token(value, provider)


def test_probe_delegation_preserves_registered_credential_and_target_boundary():
    authority = Authority()
    client = SakamotoClient(
        ISSUER,
        runtime=AppRuntime(AUDIENCE),
        audience=AUDIENCE,
        http_transport=authority,
        verify_native=lambda *args: pytest.fail("native verify"),
        allowed_audiences=("probe-resource",),
    )
    authority.give(PRINCIPAL_EXCHANGE_PATH, {"access_token": {"token": "probe-ticket"}})
    assert (
        client.exchange_on_behalf_of(
            "subject-ticket",
            "probe-resource",
            "issuer-credential",
            ttl_seconds=45,
            purpose="entitlement_probe",
        )
        == "probe-ticket"
    )
    _, _, headers, body = authority.requests[-1]
    assert headers["Authorization"] == "Bearer issuer-credential"
    assert json.loads(body) == {
        "subject_token": "subject-ticket",
        "target_aud": "probe-resource",
        "ttl_seconds": 45,
        "purpose": "entitlement_probe",
    }
    with pytest.raises(SakamotoClientError) as denied:
        client.exchange_on_behalf_of(
            "subject-ticket",
            "other-resource",
            "issuer-credential",
            ttl_seconds=45,
            purpose="entitlement_probe",
        )
    assert denied.value.code == "delegation_target_rejected"
    assert len(authority.requests) == 1


def test_compat_client_starts_native_device_login_by_default():
    authority = Authority()
    client, _ = native_client_and_sessions(authority)
    authority.give(
        NATIVE_DEVICE_PATH + "/start",
        {"device_code": "code", "user_code": "USER", "verification_uri": ISSUER + "/confirm"},
    )
    assert client.start_device_flow().device_code == "code"
    assert not authority.replies


def test_native_device_login_cache_rotation_and_revocation():
    authority = Authority()
    client, sessions = native_client_and_sessions(authority)
    authority.give("/api/identity/resources/metadata", metadata())
    authority.give(
        NATIVE_DEVICE_PATH + "/start",
        {
            "device_code": "device-code",
            "user_code": "user-code",
            "verification_uri": ISSUER + "/confirm",
            "expires_in": 15,
            "interval": 1,
        },
    )
    payload = native_response("first-access", "nrt2.family.first")
    authority.give(NATIVE_DEVICE_PATH + "/poll", payload)
    seen = []
    started, response = sessions.login(lambda start: seen.append((start, len(authority.requests))))
    assert seen == [(started, 2)] and response == payload
    assert parse_qs(authority.requests[0][1].query) == {"aud": [AUDIENCE]}
    assert json.loads(authority.requests[1][3]) == {"aud": AUDIENCE, "renewable_session": True}
    assert json.loads(authority.requests[2][3]) == {"device_code": "device-code"}
    old = root_session_envelope(response)
    assert isinstance(old, dict)
    assert sessions.renew(old, force_refresh=False) == "first-access"
    assert len(authority.requests) == 3
    authority.give("/api/identity/resources/metadata", metadata())
    authority.give(NATIVE_DEVICE_PATH + "/refresh", native_response())
    renewed = sessions.renew(old, force_refresh=True)
    assert isinstance(renewed, dict) and client.exchange_access_token(renewed) == "new-access"
    current = root_session_envelope(renewed)
    assert isinstance(current, dict)
    authority.give(NATIVE_DEVICE_PATH + "/session/revoke", {"revoked": True})
    sessions.revoke(current)
    assert json.loads(authority.requests[-1][3]) == {
        "client_id": CLIENT,
        "refresh_token": "nrt2.family.next",
    }
    assert old["refresh_token"] == "nrt2.family.first" and not authority.replies


@pytest.mark.parametrize("lost_response", [False, True])
def test_native_renewal_recovers_only_the_same_rotation(lost_response):
    authority = Authority()
    verifications = []

    def verify(issuer, jwks, audience, tenant, token):
        verifications.append(token)
        if not lost_response and len(verifications) == 1:
            raise Retryable("keys_unavailable", "local fixture")
        return native_identity(token)

    _, sessions = native_client_and_sessions(authority, verify_native=verify)
    authority.give("/api/identity/resources/metadata", metadata())
    authority.give("/api/identity/resources/metadata", metadata())
    if lost_response:
        authority.give(
            NATIVE_DEVICE_PATH + "/refresh", {"error": "temporarily_unavailable"}, status=503
        )
    authority.give(NATIVE_DEVICE_PATH + "/refresh", native_response())
    old = root_session_envelope(native_response("first-access", "nrt2.family.first"))
    assert isinstance(old, dict)
    retained = []
    response = sessions.renew(old, force_refresh=True, retain_successor=retained.append)
    assert response == native_response()
    payloads = [
        json.loads(body) for _, url, _, body in authority.requests if url.path.endswith("/refresh")
    ]
    parent = {"client_id": CLIENT, "refresh_token": "nrt2.family.first"}
    assert payloads == [parent, parent] if lost_response else payloads == [parent]
    assert verifications == (["new-access"] if lost_response else ["new-access", "new-access"])
    assert retained == ["nrt2.family.next"]
    assert old["refresh_token"] == "nrt2.family.first"


@pytest.mark.parametrize("legacy_upgrade", [False, True])
def test_retired_device_credentials_are_not_reissued(legacy_upgrade):
    authority = Authority()
    client, sessions = native_client_and_sessions(authority, legacy_upgrade=legacy_upgrade)
    for saved in (
        {"access_token": "old-direct-ticket"},
        {"access_token": "old-access", "expires_at": EXPIRES, "refresh_token": "drt1.family.old"},
    ):
        with pytest.raises(SakamotoClientError) as denied:
            sessions.renew(saved, force_refresh=False)
        assert denied.value.code == "legacy_human_auth_retired"
    with pytest.raises(SakamotoClientError) as denied:
        client.upgrade_root_session("old-direct-ticket", audience=AUDIENCE)
    assert denied.value.status == 410
    assert not authority.requests


def test_device_refresh_and_revoke_use_original_route_for_an_existing_native_session():
    authority = Authority()
    _, sessions = native_client_and_sessions(authority)

    def migrated(token, refresh):
        payload = native_response(token, refresh)
        payload["root_session"].update(
            refresh_endpoint=PRINCIPAL_DEVICE_PATH + "/refresh",
            revoke_endpoint=PRINCIPAL_DEVICE_PATH + "/session/revoke",
        )
        return payload

    old = root_session_envelope(migrated("first-access", "drt1.family.first"))
    authority.give("/api/identity/resources/metadata", metadata())
    authority.give("/api/identity/resources/metadata", metadata())
    authority.give(PRINCIPAL_DEVICE_PATH + "/refresh", migrated("new-access", "drt1.family.next"))
    retained = []
    renewed = sessions.renew(old, force_refresh=True, retain_successor=retained.append)
    assert retained == ["drt1.family.next"]
    current = root_session_envelope(renewed)
    authority.give(PRINCIPAL_DEVICE_PATH + "/session/revoke", {"revoked": True})
    sessions.revoke(current)
    assert json.loads(authority.requests[-1][3])["refresh_token"] == "drt1.family.next"
    assert not authority.replies


@pytest.mark.parametrize("portable", [False, True])
def test_existing_client_only_admits_native_account_keys_from_native_provider(tmp_path, portable):
    proof = ClientIdentity(
        SUBJECT,
        PORTABLE_CONTRACT if portable else NATIVE,
        audience=AUDIENCE,
        expires_at=EXPIRES,
    )
    runtime, _ = signed_provider(
        tmp_path, "client", {"resource.verify": lambda *a, **k: proof}, native=not portable
    )
    if portable:
        with pytest.raises(Forbidden):
            read_client_identity(
                runtime, lambda *a, **k: proof, "ticket", audience=AUDIENCE, require_browser=False
            )
    else:
        assert (
            read_client_identity(
                runtime, lambda *a, **k: proof, "ticket", audience=AUDIENCE, require_browser=False
            )
            is proof
        )


def test_browser_wire_and_directory_retirement():
    authority = Authority()
    client, _ = native_client_and_sessions(authority)
    authority.give("/api/oauth/token", {"access_token": "browser-ticket"})
    assert client.exchange_browser_credential(
        {"grant_type": "authorization_code", "code": "one use"}
    ) == {"access_token": "browser-ticket"}
    assert parse_qs(authority.requests[-1][3].decode()) == {
        "grant_type": ["authorization_code"],
        "code": ["one use"],
    }
    authority.give(
        "/api/oauth/token",
        {"error": "temporarily_unavailable", "error_description": "refresh_rotation_in_progress"},
        status=503,
    )
    with pytest.raises(SakamotoClientError) as uncertain:
        client.exchange_browser_credential(
            {"grant_type": "refresh_token", "refresh_token": "opaque"}
        )
    assert uncertain.value.code == "refresh_rotation_in_progress" and uncertain.value.status == 503
    authority.give("/api/identity/browser/session", {"subject_id": "staff"})
    assert client.browser_session("browser-ticket")["subject_id"] == "staff"
    authority.give("/api/identity/browser/logout", {"revoked": True})
    assert client.logout_browser("browser-ticket", "browser")["revoked"]
    assert json.loads(authority.requests[-1][3]) == {"scope": "browser"}
    authority.give("/api/identity/admin/check", {"admin": True})
    assert client.check_admin_principal("staff", token="directory-ticket")
    for lookup in (
        lambda: client.search_principal_picker("staff", token="directory-ticket"),
        lambda: client.resolve_directory_principal(
            "staff", directory_user=None, token="directory-ticket"
        ),
    ):
        with pytest.raises(SakamotoClientError) as retired:
            lookup()
        assert retired.value.code == "principal_directory_retired" and retired.value.status == 410
    authority.give("/api/principals/validate", {"valid": ["staff"]})
    assert client.validate_principals(["staff", " staff ", ""], token="directory-ticket")[
        "valid"
    ] == ["staff"]
    assert json.loads(authority.requests[-1][3]) == {"subject_ids": ["staff"]}
    assert authority.requests[-1][2]["Authorization"] == "Bearer directory-ticket"


@pytest.mark.parametrize("client_id", ["registered-client", "other-client"])
def test_portable_login_requires_same_verified_client_binding(client_id):
    expires = int(time.time()) + 300
    audience = "skillhub"
    policy = ResourcePolicy("opaque", audience, None, PORTABLE_CONTRACT)
    started = DeviceStart("code", "user-code", "https://authority.example/verify", 500, 2)
    response = {
        "authority": "opaque",
        "identity_contract": PORTABLE_CONTRACT,
        "access_token": {"token": "test-value", "expires_at": expires},
        "root_session": {
            "client_id": "registered-client",
            "refresh_token": "test-value",
            "expires_at": expires + 60,
        },
    }
    order = []

    class Client(SakamotoClient):
        def __init__(self, *, identity_contract=None, **settings):
            if identity_contract is not None:
                assert identity_contract == PORTABLE_CONTRACT

        def start_device_flow(self, *, audience=None, renewable_session=False):
            assert audience == "skillhub" and renewable_session
            order.append("start")
            return started

        def wait_for_device_flow(self, start, *, sleep: Callable[[float], None] = time.sleep):
            assert start is started
            order.append("poll")
            return response

    def on_started(start):
        assert start is started
        order.append("display")

    identity = ClientIdentity(
        "staff",
        PORTABLE_CONTRACT,
        audience=audience,
        expires_at=expires,
        client_id=client_id,
    )
    sessions = DeviceSessions(
        runtime=AppRuntime("compat-test"),
        client=Client,
        policy=lambda *a, **k: policy,
        cached_policy=lambda *a, **k: policy,
        verify=lambda *a: identity,
        audience=audience,
        retry_delays=(),
    )
    if client_id == "registered-client":
        assert sessions.login(on_started) == (started, {**response, "subject_id": "staff"})
    else:
        with pytest.raises(SakamotoClientError, match="device session binding"):
            sessions.login(on_started)
    assert order == ["start", "display", "poll"]


@pytest.mark.asyncio
@pytest.mark.parametrize("use_policy", [True, False])
async def test_delegated_ticket_requires_the_source_policy_callback(use_policy):
    runtime = AppRuntime("compat-test")
    checked = []

    async def exchange(source, target, **options):
        assert source == "source-ticket" and target == "resource"
        if use_policy:
            options["authorize_source"]("staff")
        return "target-ticket"

    async def authorize():
        return await authorize_delegation(
            runtime,
            exchange,
            "source-ticket",
            "resource",
            source_audience="source",
            broker="agent",
            ttl_seconds=120,
            credential=lambda actor, auth: "test-value",
            authorize_source=checked.append,
        )

    if use_policy:
        assert await authorize() == "target-ticket"
        assert checked == ["staff"]
    else:
        with pytest.raises(ValueError, match="authorization incomplete"):
            await authorize()
        assert checked == []
