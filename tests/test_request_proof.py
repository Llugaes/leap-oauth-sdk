import asyncio
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from leap_oauth_sdk import (
    AccessTokenVerifier,
    Auth,
    ConfigurationError,
    DelegatedActor,
    DeviceClient,
    EligibilityClient,
    EmployeeActor,
    Forbidden,
    GrantTarget,
    InvalidResponse,
    LeapAuthConfig,
    ReauthRequired,
    RequestProof,
    Resource,
    Retryable,
    SakamotoProvider,
    SakamotoResourceProvider,
    ServiceActor,
    User,
    VerifiedEmployee,
    audit_fields,
    require_proof,
)
from leap_oauth_sdk.keystone import KeystoneWeb
from leap_oauth_sdk.native import DirectoryClient, NativeAccessTokenVerifier
from leap_oauth_sdk.resource import EntitlementProbe, VerifiedResource

from .test_employee import bearer, call, direct, gateway
from .test_keystone import headers
from .test_resource import native


@pytest.mark.parametrize("kind", ["employee", "service", "delegated"])
async def test_one_verification_typed_guards_and_redacted_audit(
    kind, config, claims, key, browser_key, browser_claims
):
    if kind == "service":
        verifier = AccessTokenVerifier(config, jwks={"keys": [key.jwk]})
        token = key.sign(claims(principal_type="service", sub="scheduled-job"))
    else:
        verifier = native(config, browser_key)
        data = browser_claims(client_id="application", sakamoto_platform_owner=True)
        data["person"]["union_id"] = "private-binding"
        if kind == "delegated":
            data.update(
                source={"channel": "obo"},
                act={
                    "type": "obo",
                    "sub": "application",
                    "parent_jti": "secret-parent",
                    "parent_aud": "parent-service",
                },
            )
        token = browser_key.sign(data)
    upstream = SakamotoResourceProvider(verifier, authority="company")
    requests = []

    class Once:
        authority = "company"

        def verify(self, value, *, allow_probe=False):
            requests.append(value)
            return upstream.verify(value, allow_probe=allow_probe)

    entry = Resource(Once())
    guards = {
        "employee": (entry.require_employee, EmployeeActor),
        "service": (entry.require_service, ServiceActor),
        "delegated": (entry.require_delegated, DelegatedActor),
    }

    async def route(request, send):
        for name, (guard, _) in guards.items():
            if name != kind:
                with pytest.raises(Forbidden):
                    await guard(request)
        guard, expected = guards[kind]
        proof = await guard(request)
        assert isinstance(proof, RequestProof)
        assert isinstance(proof, expected)
        assert proof is await entry.require_actor(request)
        assert require_proof(proof, expected) is proof
        fields = audit_fields(proof)
        assert fields["kind"] == kind
        assert fields["platform_owner"] is (kind == "employee")
        if kind == "service":
            assert fields["account"] == "scheduled-job" and fields["authority"] == config.issuer
        else:
            assert fields["authority"] == "company"
            assert fields["account"] == "feishu:user_id:UserOne"
        if kind == "delegated":
            assert fields["delegated_by"] == "application"
        log = json.dumps(dict(fields))
        for private in [token, "private-binding", "secret-parent", "@", "User One", "jti-1"]:
            assert private not in log
        with pytest.raises(TypeError):
            fields["account"] = "someone-else"
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "more_body": True})
        assert await asyncio.to_thread(proof.is_current)
        await send({"type": "http.response.body"})
        with pytest.raises(ReauthRequired):
            require_proof(proof, expected)
        with pytest.raises(ReauthRequired):
            audit_fields(proof)

    await call(entry, [bearer(token)], route)
    assert requests == [token]


async def test_reused_provider_object_cannot_reanimate_old_proof():
    class Cached:
        authority = "issuer"
        result = VerifiedResource(
            ServiceActor("svc", "service", "issuer", "target", 2**35, "access", {})
        )

        def verify(self, token, *, allow_probe=False):
            return self.result

    provider = Cached()
    resource = Resource(provider)
    seen = []

    async def route(req, send):
        current = await resource.require_service(req)
        current.require_current()
        assert all(not old.is_current() for old in seen)
        seen.append(current)

    for _ in range(2):
        await call(resource, [bearer("opaque")], route)
    provider.result = replace(
        provider.result, actor=replace(provider.result.actor, purpose="entitlement_probe")
    )
    with pytest.raises(Forbidden):
        await call(resource, [bearer("opaque")], route)

    async def raw(req, send):
        with pytest.raises(Forbidden):
            resource.verify("opaque", allow_probe=True)

    await call(resource, [bearer("opaque")], raw)
    probe = EntitlementProbe("person", "resource", 2**35)
    assert not isinstance(probe, RequestProof)
    with pytest.raises(Forbidden):
        require_proof(probe, EmployeeActor)
    with pytest.raises(Forbidden):
        audit_fields(probe)


@pytest.mark.parametrize("mode", ["gateway", "bearer", "cookie"])
async def test_identity_headers_bound_for_all_employee_inputs(
    mode, sso, browser_key, browser_claims
):
    class CookieProvider:
        authority = "company"

        async def authenticate(self, req):
            return VerifiedEmployee(User("company", "one"), set_cookie=b"sid=renewed")

    if mode == "gateway":
        entry, initial, changed = gateway(), headers(), headers("Another")
    elif mode == "bearer":
        entry = direct(sso)
        initial = [bearer(browser_key.sign(browser_claims()))]
        changed = [bearer("other")]
    else:
        entry, initial, changed = Auth(CookieProvider()), [(b"cookie", b"sid=a")], []
    events = []

    async def route(req, send):
        proof = await entry.require_employee(req)
        req.scope["headers"] = [*initial, (b"x-request-id", b"new")]
        proof.require_current()
        req.scope["headers"] = changed
        assert not proof.is_current()
        with pytest.raises(ReauthRequired):
            entry.current_actor(req)
        req.scope["headers"] = initial
        assert not proof.is_current()
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body"})

    await call(entry, initial, route, events=events)
    assert not events[0].get("headers")


@pytest.mark.parametrize(
    "raw", [None, [None], [(b"cookie",)], [("cookie", b"user")], [(b"authorization", None)]]
)
async def test_malformed_request_headers_reject_without_an_internal_error(sso, raw):
    with pytest.raises(ReauthRequired):
        await call(direct(sso), raw)

    entry = gateway()

    async def route(req, send):
        actor = await entry.require_employee(req)
        req.scope["headers"] = raw
        assert not actor.is_current()

    await call(entry, headers(), route)


async def test_change_during_authentication_is_rejected_before_admission():
    class Provider:
        authority = "company"

        async def authenticate(self, req):
            req.scope["headers"] = [(b"cookie", b"sid=replaced")]
            return VerifiedEmployee(User("company", "one"))

    with pytest.raises(ReauthRequired):
        await call(Auth(Provider()), [(b"cookie", b"sid=first")])


@pytest.mark.parametrize("side", ["send", "receive"])
async def test_transport_failure_revokes_proof_even_when_application_handles_it(side):
    entry = gateway()

    async def fail(*args):
        raise asyncio.CancelledError

    async def inner(scope, receive, send):
        request = type("Request", (), {"scope": scope})()
        actor = await entry.require_employee(request)
        with pytest.raises(asyncio.CancelledError):
            if side == "send":
                await send({"type": "http.response.start", "status": 200})
            else:
                await receive()
        assert not actor.is_current()

    await entry.middleware(inner)({"type": "http", "headers": headers()}, fail, fail)


async def test_directory_requires_explicit_active_and_expected_binding():
    class Reader:
        authority = "company"
        target = GrantTarget("company", "Case.Id", "on-1")

        async def resolve_for_grant(self, *, account):
            return self.target

    class Provider:
        authority = "company"
        directory = Reader()

        async def authenticate(self, request):
            return VerifiedEmployee(User("company", "editor"))

    entry = Auth(Provider())

    async def route(req, send):
        await entry.require_employee(req)

        async def resolve(**options):
            return await entry.directory.resolve_for_grant(req, account="Case.Id", **options)

        assert await resolve(expected_binding="on-1") == Provider.directory.target
        with pytest.raises(Forbidden):
            await resolve(require_active=True)
        Provider.directory.target = GrantTarget("company", "Case.Id", "on-1", status="active")
        assert await resolve(require_active=True, expected_binding="on-1")
        with pytest.raises(Forbidden):
            await resolve(expected_binding="ON-1")
        Provider.directory.target = GrantTarget("company", "Case.Id", status="inactive")
        with pytest.raises(Forbidden):
            await resolve()
        # dev5 only read the result's authority and account. No new method is required.
        old = SimpleNamespace(authority="company", account="Case.Id")
        Provider.directory.target = old
        assert await resolve() is old
        with pytest.raises(Forbidden):
            await resolve(require_active=True)
        with pytest.raises(Forbidden):
            await resolve(expected_binding="on-1")
        Provider.directory.target = GrantTarget("other", "Case.Id")
        with pytest.raises(InvalidResponse):
            await resolve()

    await call(entry, [], route)


def test_error_decisions_do_not_change_wire_format(sso):
    for cls, status in (
        (ReauthRequired, 401),
        (Forbidden, 403),
        (InvalidResponse, 502),
        (Retryable, 503),
    ):
        error = cls("reason", "description")
        assert error.requires_login is (status == 401)
        assert error.unavailable is (status >= 500)
        assert error.status == status
        assert error.to_dict() == {
            "error": "reason",
            "message": "description",
            "retryable": status == 503,
        }
    with pytest.raises(ConfigurationError) as error:
        SakamotoProvider(sso.verifier, authority="unit")
    assert isinstance(error.value, ValueError)
    with pytest.raises(ConfigurationError):
        gateway().directory.require("resolve_for_grant")


async def test_custom_header_set_is_frozen_at_startup():
    class Custom:
        authority = "example"
        credential_headers = [b"X-Login"]

        async def authenticate(self, request):
            return VerifiedEmployee(User("example", "user"))

    auth = Auth(Custom())
    Custom.credential_headers.clear()
    with pytest.raises(ConfigurationError):
        Auth(Custom())
    Custom.credential_headers = ["cookie"]
    with pytest.raises(ConfigurationError):
        Auth(Custom())

    async def route(req, send):
        actor = await auth.require_employee(req)
        req.scope["headers"].append(bearer("other"))
        actor.require_current()
        req.scope["headers"].append((b"x-login", b"duplicate"))
        assert not actor.is_current()

    await call(auth, [(b"x-login", b"first")], route)


def test_entry_configuration_is_distinct_from_a_login_failure(config):
    with pytest.raises(ConfigurationError):
        LeapAuthConfig(issuer="https://bad.example.com:port", audience="demo")
    with pytest.raises(ConfigurationError):
        NativeAccessTokenVerifier(
            config,
            expected_feishu_tenant="",
            required_purpose="access",
            allowed_channels=("feishu_oauth",),
        )
    with pytest.raises(ConfigurationError):
        DirectoryClient(config, lookup_token="")
    with pytest.raises(ConfigurationError):
        KeystoneWeb(
            issuer="http://example.com",
            client_id="app",
            client_secret="synthetic",
            authority="employees",
            load_session=None,
        )
    with pytest.raises(ConfigurationError):
        EligibilityClient(timeout_seconds=0)
    with pytest.raises(ConfigurationError):
        DeviceClient(config.issuer, timeout=0)
