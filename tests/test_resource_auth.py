import time
from dataclasses import replace
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from leap_oauth_sdk import Forbidden, InvalidResponse, Provider, PublicConfig, ReauthRequired
from leap_oauth_sdk.directory import Candidate, LookupResult, SearchPage
from leap_oauth_sdk.employee import User
from leap_oauth_sdk.resource_auth import (
    BROWSER_OPERATIONS,
    DIRECTORY_OPERATIONS,
    DeviceReply,
    ResourceAuth,
    ResourceBrowserAuth,
    ResourceCredential,
    ResourceRegistration,
    resource_device,
)
from leap_oauth_sdk.web_entry import BrowserCredentials, DirectoryCandidate

ISSUER = "https://issuer.example"
RESOURCE = "https://api.example/mcp"
AUDIENCE = "example-api"
USER = User("example", "employee:1", "Example", "employee@example.test")


@pytest.fixture
def proof():
    return ResourceCredential(USER, AUDIENCE, "employee", int(time.time()) + 600)


@pytest.fixture
def provider(tmp_path, monkeypatch):
    monkeypatch.delenv("LEAP_AUTH_MANIFEST", raising=False)
    monkeypatch.delenv("LEAP_AUTH_PUBLIC_KEY", raising=False)
    app_id = f"resource-{uuid4().hex}"
    operations_required = (*DIRECTORY_OPERATIONS, *BROWSER_OPERATIONS, "device.request")
    auth = ResourceAuth(app_id, requires=operations_required)
    key = Ed25519PrivateKey.generate()
    manifest = tmp_path / "manifest"
    config = PublicConfig(str(manifest), key.public_key().public_bytes_raw(), tmp_path, 0)

    def use(**overrides):
        now = int(time.time())
        payload = dict(
            revision=1,
            apps=[app_id],
            provider="opaque",
            minimum_sdk_version="0.6.0.dev7",
            effective_at=now - 1,
            expires_at=now + 300,
        )
        manifest.write_text(
            jwt.encode(payload, key, algorithm="EdDSA", headers={"typ": "leap-provider-v1"}),
            encoding="ascii",
        )
        operations = {
            name: lambda *args, **kwargs: None for name in (*operations_required, "resource.verify")
        }
        operations.update(
            {
                "resource.issuer": lambda: ISSUER,
                "resource.registration": lambda *, audience, resource: ResourceRegistration(
                    ISSUER, audience, resource
                ),
                **overrides,
            }
        )
        auth.runtime.configure(config, providers=(Provider("opaque", operations),))
        return auth

    yield auth, use
    auth.runtime.configure(None)


def no_default(*args):
    pytest.fail("the built-in provider was called")


async def test_builtin_provider_preserves_existing_results_and_errors(provider):
    auth, _ = provider
    existing = object()
    config = {"legacy": "configuration"}
    browser = ResourceBrowserAuth(auth)
    assert auth.verify("legacy-wire", lambda value: (value, existing), audience=AUDIENCE) == (
        "legacy-wire",
        existing,
    )
    assert auth.issuer(lambda: ISSUER) == ISSUER
    assert auth.registration(audience=AUDIENCE, resource=RESOURCE) is None
    assert auth.directory(query="name") is None
    assert await auth.directory_async(accounts=(USER.account,)) is None
    assert browser.config(lambda: config) is config

    def reject(token):
        raise ReauthRequired("original_error", "Original verification rejected")

    async def session():
        return existing

    async def logout(token, scope):
        assert (token, scope) == ("legacy-token", "browser")

    with pytest.raises(ReauthRequired) as error:
        auth.verify("legacy-wire", reject, audience=AUDIENCE)
    assert error.value.code == "original_error"
    assert (
        await browser.session(
            session,
            grant="refresh_token",
            credential="refresh",
            verifier=None,
            audience=AUDIENCE,
            client_id="client",
        )
        is existing
    )
    await browser.logout(logout, "legacy-token", "browser")


def test_opaque_proof_and_live_owner(provider, proof, monkeypatch):
    _, use = provider
    enabled = [True]
    proof = replace(proof, binding="current-binding", owner_check=lambda: enabled[0])
    seen = []

    def authenticate(token, *, audience, allow_probe):
        seen.append((token, audience, allow_probe))
        return proof

    auth = use(**{"resource.verify": authenticate})
    result = auth.verify("opaque-token", no_default, audience=AUDIENCE)
    assert result is proof and seen == [("opaque-token", AUDIENCE, False)]
    assert result.principal_type == "human" and result.purpose == "access"
    assert result.has_owner() and not result.has_owner_probe()
    enabled[0] = False
    assert not result.has_owner()
    enabled[0] = True
    monkeypatch.setattr(time, "time", lambda: proof.expires_at)
    assert not result.has_owner()


@pytest.mark.parametrize(
    ("override", "error_type", "code"),
    [
        ({"audience": "wrong"}, ReauthRequired, "resource_audience_mismatch"),
        ({"expires_at": True}, InvalidResponse, "resource_proof_invalid"),
        ({"expires_at": 1}, ReauthRequired, "resource_expired"),
        ({"kind": "unknown"}, InvalidResponse, "resource_proof_invalid"),
        ({"user": "not-a-user"}, InvalidResponse, "resource_proof_invalid"),
        ({"groups": ["must be immutable"]}, InvalidResponse, "resource_proof_invalid"),
        ({"scopes": ("",)}, InvalidResponse, "resource_proof_invalid"),
        ({"binding": ""}, InvalidResponse, "resource_proof_invalid"),
        ({"kind": "delegated", "delegated_by": "bot"}, InvalidResponse, "resource_proof_invalid"),
        ({"delegated_by": "bot"}, InvalidResponse, "resource_proof_invalid"),
        ({"kind": "bot", "owner_check": bool}, InvalidResponse, "resource_proof_invalid"),
        ({"owner_probe_check": bool}, InvalidResponse, "resource_proof_invalid"),
        ({"kind": "probe"}, Forbidden, "access_required"),
    ],
)
def test_proof_rejections(provider, proof, override, error_type, code):
    _, use = provider
    auth = use(**{"resource.verify": lambda *args, **kw: replace(proof, **override)})
    with pytest.raises(error_type) as error:
        auth.verify("opaque-token", no_default, audience=AUDIENCE)
    assert error.value.code == code


def test_provider_invalid_return_and_bad_bearer(provider, proof):
    _, use = provider
    result = [("application-result",)]
    auth = use(**{"resource.verify": lambda *a, **kw: result[0]})
    with pytest.raises(InvalidResponse) as error:
        auth.verify("opaque-token", no_default, audience=AUDIENCE)
    assert error.value.code == "resource_proof_invalid"
    result[0] = proof
    with pytest.raises(ReauthRequired) as error:
        auth.verify("", no_default, audience=AUDIENCE)
    assert error.value.code == "resource_bearer_required"


def test_probe_machine_and_delegated_provider_proofs(provider, proof):
    _, use = provider
    probe = replace(proof, kind="probe", owner_probe_check=lambda: True)
    proofs = {
        "probe": probe,
        "service": replace(proof, kind="service"),
        "delegated": replace(proof, kind="delegated", delegated_by="bot", client_id="client"),
    }
    auth = use(**{"resource.verify": lambda token, **kwargs: proofs[token]})
    result = auth.verify("probe", no_default, audience=AUDIENCE, allow_probe=True)
    assert result is probe and result.has_owner_probe() and not result.has_owner()
    assert result.purpose == "entitlement_probe"
    assert auth.verify("service", no_default, audience=AUDIENCE).principal_type == "service"
    assert auth.verify("delegated", no_default, audience=AUDIENCE).delegated_by == "bot"


@pytest.mark.parametrize("issuer", [3, "http://issuer.example", "https://u:p@issuer.example"])
def test_issuer_rejects_unsafe_provider_values(provider, issuer):
    _, use = provider
    auth = use(**{"resource.issuer": lambda: issuer})
    with pytest.raises(InvalidResponse) as error:
        auth.issuer(no_default)
    assert error.value.code == "resource_issuer_invalid"


def test_registration_requires_exact_issuer_resource_and_access(provider):
    _, use = provider
    registration = ResourceRegistration(ISSUER, AUDIENCE, RESOURCE, ("access", "entitlement_probe"))
    selected = [registration]
    auth = use(**{"resource.registration": lambda **kw: selected[0]})
    assert auth.issuer(no_default) == ISSUER
    assert auth.registration(audience=AUDIENCE, resource=RESOURCE) is registration
    for item in (
        None,
        replace(registration, issuer="https://other.example"),
        replace(registration, audience="wrong"),
        replace(registration, resource=None),
        replace(registration, purposes=("entitlement_probe",)),
    ):
        selected[0] = item
        with pytest.raises(InvalidResponse) as error:
            auth.registration(audience=AUDIENCE, resource=RESOURCE)
        assert error.value.code == "resource_registration_mismatch"


def test_directory_projects_confirmed_account_and_binding(provider):
    _, use = provider
    candidate = DirectoryCandidate(USER, "active", binding="directory-binding")

    async def search(query, limit):
        assert (query, limit) == ("employee", 1)
        return SearchPage((candidate,), False)

    auth = use(**{"directory.search": search})
    (account,) = auth.directory(query="employee", limit=1)
    assert account.user is USER and account.active and account.binding == "directory-binding"
    assert account.to_principal() == {
        "subject_id": USER.account,
        "canonical_subject_id": USER.account,
        "identity_contract": "provider",
        "principal_type": "human",
        "status": "active",
        "state": "active",
        "active": True,
        "display_name": USER.display_name,
        "email": USER.email,
    }


async def test_directory_lookup_order_and_invalid_results(provider):
    _, use = provider
    missing = LookupResult("employee:missing", "not_found")
    found = LookupResult(USER.account, "found", Candidate(USER, "inactive"))
    result = [(found, missing)]

    async def lookup(keys):
        assert keys == (USER.account, missing.account)
        return result[0]

    auth = use(**{"directory.lookup": lookup})
    keys = (USER.account, missing.account)
    (account,) = await auth.directory_async(accounts=keys)
    assert account.user is USER and not account.active and account.binding is None
    for value in ((missing, found), (found,), (found, object()), {}):
        result[0] = value
        with pytest.raises(InvalidResponse) as error:
            await auth.directory_async(accounts=keys)
        assert error.value.code == "directory_response_invalid"


@pytest.mark.parametrize(
    "value",
    [
        None,
        SearchPage((Candidate(USER, "active"), Candidate(USER, "inactive")), False),
        SearchPage((object(),), False),
        SearchPage((Candidate("not-a-user", "active"), Candidate(USER, "active")), False),
        SearchPage(
            (DirectoryCandidate(USER, "active", binding=""), Candidate(USER, "active")), False
        ),
        SearchPage((DirectoryCandidate(USER, "active"),), False),
    ],
)
def test_directory_rejects_bad_search_response(provider, value):
    _, use = provider

    async def search(*args):
        return value

    auth = use(**{"directory.search": search})
    with pytest.raises(InvalidResponse) as error:
        auth.directory(query="employee", limit=0 if value and len(value.items) == 1 else 5)
    assert error.value.code == "directory_response_invalid"


def test_directory_rejects_synchronous_wrong_handler(provider):
    _, use = provider
    with pytest.raises(InvalidResponse) as error:
        use().directory(query="employee")
    assert error.value.code == "directory_response_invalid"


@pytest.mark.parametrize(
    "overrides",
    [
        {"enabled": 1},
        {"issuer": None},
        {"client_id": ""},
        {"redirect_uri": "https://x.test/#frag"},
    ],
)
def test_browser_config_rejects_malformed_metadata(provider, overrides):
    _, use = provider
    config = {
        "enabled": True,
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "redirect_uri": "http://127.0.0.1/login",
        "resource": RESOURCE,
        "client_id": "web-client",
    }
    browser = ResourceBrowserAuth(use(**{"web.config": lambda: config}))
    assert browser.config(no_default) is config
    config.update(overrides)
    with pytest.raises(InvalidResponse) as error:
        browser.config(no_default)
    assert error.value.code == "browser_config_invalid"


async def test_browser_provider_callback_refresh_and_logout(provider, proof):
    _, use = provider
    grant = BrowserCredentials(
        USER,
        "opaque-access-1",
        "opaque-refresh-1",
        proof.expires_at,
        proof.expires_at + 300,
        "session-id",
        "web-client",
        audience=AUDIENCE,
    )
    refreshed = replace(grant, access_token="opaque-access-2", refresh_token="opaque-refresh-2")
    pending = [refreshed]
    logged_out = []

    async def callback(code, verifier, *, audience, client_id):
        assert (code, verifier, audience, client_id) == (
            "opaque-code",
            "pkce",
            AUDIENCE,
            "web-client",
        )
        return grant

    async def refresh(token):
        assert token == grant.refresh_token
        return pending[0]

    async def logout(token, scope):
        logged_out.append((token, scope))

    browser = ResourceBrowserAuth(
        use(
            **{
                "web.callback": callback,
                "web.refresh": refresh,
                "web.logout": logout,
            }
        )
    )
    target = dict(audience=AUDIENCE, client_id="web-client")
    assert (
        await browser.session(
            no_default,
            grant="authorization_code",
            credential="opaque-code",
            verifier="pkce",
            **target,
        )
        is grant
    )
    options = dict(grant="refresh_token", credential=grant.refresh_token, verifier=None, **target)
    assert await browser.session(no_default, **options) is refreshed
    wrong_target = "browser_identity_contract_mismatch"
    for value, err, code in (
        (object(), InvalidResponse, "browser_session_invalid"),
        (replace(refreshed, access_token=""), InvalidResponse, "browser_credentials_invalid"),
        (replace(refreshed, expires_at=True), InvalidResponse, "browser_expiry_invalid"),
        (replace(refreshed, auth_expires_at=1), ReauthRequired, "browser_session_expired"),
        (replace(refreshed, audience="wrong"), ReauthRequired, wrong_target),
        (replace(refreshed, client_id="wrong"), ReauthRequired, wrong_target),
    ):
        pending[0] = value
        with pytest.raises(err) as error:
            await browser.session(no_default, **options)
        assert error.value.code == code
    await browser.logout(no_default, refreshed.refresh_token, "current")
    assert logged_out == [(refreshed.refresh_token, "current")]


async def test_device_uses_builtin_result_or_neutral_provider_reply(provider):
    auth, use = provider
    legacy_result = object()
    data = {"device_code": "opaque"}
    reply = DeviceReply(202, {"status": "pending"})
    result = [reply]

    async def builtin(action, payload):
        assert (action, payload) == ("poll", data)
        return legacy_result

    async def device(action, payload):
        assert (action, payload) == ("poll", data)
        return result[0]

    assert await resource_device(auth, builtin, "poll", data) is legacy_result
    use(**{"device.request": device})
    assert await resource_device(auth, no_default, "poll", data) is reply
    for item in (object(), DeviceReply(601, {}), DeviceReply(200, [])):
        result[0] = item
        with pytest.raises(InvalidResponse) as error:
            await resource_device(auth, no_default, "poll", data)
        assert error.value.code == "device_response_invalid"


async def test_device_rejects_a_provider_with_a_synchronous_handler(provider):
    _, use = provider
    auth = use()
    with pytest.raises(InvalidResponse) as error:
        await resource_device(auth, no_default, "start", {})
    assert error.value.code == "device_response_invalid"
