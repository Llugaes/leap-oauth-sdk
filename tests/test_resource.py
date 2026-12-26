"""Resource authentication and legacy transport binding with real test signatures."""

import asyncio
import threading
from dataclasses import replace

import httpx
import pytest

from leap_oauth_sdk import (
    AccessTokenVerifier,
    Auth,
    EmployeeActor,
    Forbidden,
    MCPBinding,
    OAuthSDKError,
    ReauthRequired,
    RegisteredClaimsPolicy,
    Retryable,
)
from leap_oauth_sdk.native import NativeAccessTokenVerifier
from leap_oauth_sdk.resource import (
    DelegatedActor,
    EntitlementProbe,
    Resource,
    ResourceBrowserVerifier,
    SakamotoResourceProvider,
    ServiceActor,
    select_audience,
    service_actor,
    verify_browser_session_response,
    verify_native,
)

from .conftest import AUDIENCE
from .test_employee import bearer, call


def native(config, key, purpose="access"):
    return NativeAccessTokenVerifier(
        config,
        expected_feishu_tenant="tenant-test",
        allowed_channels=("feishu_oauth", "obo", "feishu_bot"),
        required_purpose=purpose,
        jwks={"keys": [key.jwk]},
    )


def test_audience_selection_only_routes_to_registered_targets(key, claims):
    allowed = ("first", AUDIENCE)
    assert select_audience(key.sign(claims()), allowed) == AUDIENCE
    assert select_audience(key.sign(claims(aud=[AUDIENCE])), allowed) == AUDIENCE
    assert select_audience(key.sign(claims(aud="third")), allowed) == "first"
    with pytest.raises(ValueError):
        select_audience("", ())
    with pytest.raises(ReauthRequired):
        select_audience("bad", allowed)


async def test_dynamic_employee_multiple_clients_one_account(config, browser_key, browser_claims):
    verifier = native(config, browser_key)
    provider = SakamotoResourceProvider(verifier, authority="company")
    entry = Resource(provider)
    actors = []

    async def route(request, send):
        one, two = await asyncio.gather(entry.require_actor(request), entry.require_actor(request))
        assert one is two and isinstance(one, EmployeeActor)
        assert one.has_platform_owner() and one.binding == "bound"
        assert await entry.require_user(request) is one.user
        with pytest.raises(Forbidden):
            await entry.require_probe(request)
        actors.append(one)
        return one.user

    for client in ("dynamic-a", "dynamic-b"):
        data = browser_claims(client_id=client, sakamoto_platform_owner=True)
        data["person"]["union_id"] = "bound"
        token = browser_key.sign(data)
        user = await call(entry, [bearer(token)], route)
        assert await call(Auth(provider), [bearer(token)]) == user
        assert not actors[-1].has_platform_owner()
    assert actors[0].user == actors[1].user
    assert actors[0] is not actors[1]


async def test_online_callback_once_per_request_and_revoked(config, browser_key, browser_claims):
    checks = []

    def check(token, identity):
        checks.append((token, identity.browser_session_id))
        if len(checks) == 2:
            raise ReauthRequired("revoked", "Session revoked")

    token = browser_key.sign(browser_claims(browser_sid="session"))
    verifier = native(config, browser_key)
    provider = SakamotoResourceProvider(
        lambda value: verifier, authority="local", check_session=check
    )
    entry = Resource(provider)

    async def route(request, send):
        await asyncio.gather(entry.require_user(request), entry.require_user(request))

    await call(entry, [bearer(token)], route)
    with pytest.raises(ReauthRequired, match="revoked"):
        await call(entry, [bearer(token)], route)
    assert checks == [(token, "session")] * 2
    with pytest.raises(Forbidden):
        SakamotoResourceProvider(verifier, authority="local").verify(token)


@pytest.mark.parametrize("field", ["aud", "feishu_tenant", "parent_jti", "purpose", "browser_sid"])
async def test_reject_wrong_target_or_non_direct_employee(
    config, browser_key, browser_claims, field
):
    provider = SakamotoResourceProvider(native(config, browser_key), authority="company")
    token = browser_key.sign(browser_claims(**{field: "other"}))
    with pytest.raises(OAuthSDKError):
        await call(Resource(provider), [bearer(token)])


async def test_actor_and_probe_never_interchangeable(config, browser_key, browser_claims):
    access = native(config, browser_key)
    probe = native(config, browser_key, "entitlement_probe")
    entry = Resource(SakamotoResourceProvider(access, probe=lambda _: probe, authority="local"))
    delegated = browser_claims(
        source={"channel": "obo"},
        client_id="agent",
        act={"type": "obo", "sub": "agent", "parent_jti": "previous", "parent_aud": "another"},
    )
    token = browser_key.sign(delegated)

    async def run(request, send):
        actor = await entry.require_actor(request)
        assert isinstance(actor, DelegatedActor)
        actor.require_current()
        assert actor.user.account == delegated["sub"] and actor.client_id == "agent"
        with pytest.raises(Forbidden):
            await entry.require_user(request)

    await call(entry, [bearer(token)], run)
    with pytest.raises(Forbidden):
        await call(entry, [bearer(token)], lambda r, s: entry.require_probe(r))

    eligible = browser_key.sign(
        dict(delegated, purpose="entitlement_probe", sakamoto_platform_owner_probe=True)
    )
    with pytest.raises(Forbidden):
        await call(entry, [bearer(eligible)])

    async def install(request, send):
        proof = await entry.require_probe(request)
        assert isinstance(proof, EntitlementProbe) and proof.platform_owner_probe
        proof.require_current()
        with pytest.raises(Forbidden):
            await entry.require_actor(request)

    await call(entry, [bearer(eligible)], install)
    with pytest.raises(ValueError):
        verify_native(eligible, probe)
    with pytest.raises(ValueError):
        verify_native(eligible, native(replace(config, audience="other"), browser_key), probe=probe)
    with pytest.raises(ReauthRequired):
        verify_native("a" * 20000, access)


async def test_existing_transport_can_admit_only_this_entry_and_request(
    config, browser_key, browser_claims
):
    provider = SakamotoResourceProvider(native(config, browser_key), authority="company")
    entry = Resource(provider)
    token = browser_key.sign(browser_claims())
    other = browser_key.sign(browser_claims(jti="other"))
    previous = [entry.verify(token)]

    async def route(request, send):
        assert entry.in_request
        with pytest.raises(ReauthRequired):
            entry.bind_verified(previous[-1])
        with pytest.raises(ReauthRequired):
            entry.verify(other)
        result = await asyncio.to_thread(entry.verify, token)
        previous.append(result)
        actor = entry.bind_verified(result)
        assert await entry.require_actor(request) is actor
        assert entry.verify(token) is result
        assert entry.bind_verified(result) is actor
        with pytest.raises(ReauthRequired):
            entry.bind_verified(replace(result))
        with pytest.raises(ReauthRequired):
            Resource(provider).verify(token)
        request.scope["headers"] = [bearer(other)]
        assert not actor.is_current()
        with pytest.raises(ReauthRequired):
            entry.current_actor(request)
        with pytest.raises(ReauthRequired):
            entry.bind_verified(result)
        with pytest.raises(ReauthRequired):
            await entry.require_actor(request)

    for _ in range(2):
        await call(entry, [bearer(token)], route)
        assert not entry.in_request
        with pytest.raises(ReauthRequired):
            entry.bind_verified(previous[-1])


@pytest.mark.parametrize("kind", ["service", "bot"])
async def test_machine_identity(config, claims, key, kind):
    verifier = AccessTokenVerifier(config, jwks={"keys": [key.jwk]})
    provider = SakamotoResourceProvider(verifier, authority="company")
    entry = Resource(provider)
    token = key.sign(claims(principal_type=kind))

    actors = []

    async def route(request, send):
        actor = await entry.require_actor(request)
        assert isinstance(actor, ServiceActor)
        actor.require_current()
        actors.append(actor)
        assert actor.principal_type == kind and actor.audience == AUDIENCE
        with pytest.raises(Forbidden):
            await entry.require_user(request)

    await call(entry, [bearer(token)], route)
    assert not actors[0].is_current()
    with pytest.raises(ReauthRequired):
        actors[0].require_current()
    with pytest.raises(ValueError):
        SakamotoResourceProvider(verifier, authority="company", check_session=lambda *_: None)
    with pytest.raises(Forbidden):
        provider.verify(key.sign(claims(principal_type=kind, browser_sid="session")))
    with pytest.raises(ReauthRequired):
        provider.verify(key.sign(claims()))


@pytest.mark.parametrize(
    "change",
    [
        dict(ver="unknown"),
        dict(status="inactive"),
        dict(principal_type="human"),
        dict(purpose="entitlement_probe"),
        dict(sub=" leading"),
        dict(sub=""),
    ],
)
def test_machine_rejections(config, key, claims, change):
    verifier = AccessTokenVerifier(config, jwks={"keys": [key.jwk]})
    data = claims(principal_type="service")
    data.update(change)
    verified = verifier.verify_claims(key.sign(data), policy=RegisteredClaimsPolicy.STRICT)
    with pytest.raises(OAuthSDKError):
        service_actor(verified)


@pytest.mark.parametrize(
    "code,body,error",
    [
        (200, {"active": True, "subject_id": "me", "audience": AUDIENCE}, None),
        (401, None, ReauthRequired),
        (200, {"active": True, "subject_id": "you", "audience": AUDIENCE}, ReauthRequired),
        (200, {"active": True, "subject_id": "me", "audience": "other"}, ReauthRequired),
        (200, {"active": False, "subject_id": "me", "audience": AUDIENCE}, ReauthRequired),
        (200, None, Retryable),
        (503, None, Retryable),
    ],
)
def test_browser_response(code, body, error):
    response = httpx.Response(code, json=body)
    if error is None:
        verify_browser_session_response(response, subject_id="me", audience=AUDIENCE)
    else:
        with pytest.raises(error):
            verify_browser_session_response(response, subject_id="me", audience=AUDIENCE)


async def test_verification_cannot_rebind_after_disconnect(config, browser_key, browser_claims):
    entry = Resource(SakamotoResourceProvider(native(config, browser_key), authority="company"))
    token = browser_key.sign(browser_claims())

    async def route(request, send):
        await entry.require_actor(request)
        await send({"type": "http.response.body", "body": b""})
        with pytest.raises(ReauthRequired):
            entry.verify(token)

    await call(entry, [bearer(token)], route)


async def test_browser_exchange_binds_expected_tenant_and_resource(
    config, browser_key, browser_claims
):
    identity = native(config, browser_key).verify(browser_key.sign(browser_claims()))
    ticks = iter((0.1, 0.2))
    verifier = ResourceBrowserVerifier(
        config,
        expected_feishu_tenant="tenant-test",
        verify_identity=lambda token: identity,
        clock=lambda: next(ticks),
    )
    assert await verifier.verify_async("token") is identity
    assert verifier.verification_seconds == pytest.approx(0.1)
    wrong = ResourceBrowserVerifier(
        config,
        expected_feishu_tenant="other",
        verify_identity=lambda token: identity,
    )
    with pytest.raises(ReauthRequired):
        wrong.verify("token")


async def test_sync_workers_reuse_exactly_one_online_check(config, browser_key, browser_claims):
    checks = []
    probes = []
    token = browser_key.sign(browser_claims(browser_sid="sid"))
    entry = Resource(
        SakamotoResourceProvider(
            native(config, browser_key),
            authority="company",
            probe=lambda raw: probes.append(raw),
            check_session=lambda raw, identity: checks.append(identity.subject_id),
        )
    )

    async def route(request, send):
        first, second = await asyncio.gather(
            asyncio.to_thread(entry.verify, token, allow_probe=True),
            asyncio.to_thread(entry.verify, token, allow_probe=True),
        )
        assert first is second
        assert entry.bind_verified(first) is await entry.require_actor(request)

    await call(entry, [bearer(token)], route)
    assert len(checks) == 1
    assert not probes


async def test_cancelled_waiter_discards_pending_verification(config, browser_key, browser_claims):
    started = asyncio.Event()
    finish = threading.Event()
    loop = asyncio.get_running_loop()
    token = browser_key.sign(browser_claims(browser_sid="sid"))

    def online_check(token, identity):
        loop.call_soon_threadsafe(started.set)
        assert finish.wait(3)

    entry = Resource(
        SakamotoResourceProvider(
            native(config, browser_key), authority="company", check_session=online_check
        )
    )

    async def route(request, send):
        task = asyncio.create_task(entry.require_actor(request))
        try:
            await asyncio.wait_for(started.wait(), 3)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            finish.set()
        assert not entry.in_request
        with pytest.raises(ReauthRequired):
            entry.verify(token)
        with pytest.raises(Forbidden):
            await entry.require_actor(request)

    await call(entry, [bearer(token)], route)


async def test_mcp_resource_verifies_once_with_dynamic_client(
    config, browser_key, browser_claims, monkeypatch
):
    from .test_mcp_binding import FakeAccessTokenV2, FakeRequest, install_fake_mcp

    checked = []
    resource = Resource(
        SakamotoResourceProvider(
            native(config, browser_key),
            authority="company",
            check_session=lambda token, identity: checked.append(identity.subject_id),
        )
    )
    binding = MCPBinding(resource)
    token = browser_key.sign(browser_claims(client_id="dynamic", browser_sid="sid"))
    actors = []

    async def app(scope, receive, send):
        request = FakeRequest(scope)
        assert await binding.token_verifier.verify_token("other") is None
        transport = await binding.token_verifier.verify_token(token)
        actor = binding.current_actor(request)
        actors.append(actor)
        assert actor is await resource.require_actor(request)
        assert transport.client_id == "dynamic"
        assert transport.subject == actor.user.account
        assert checked == [actor.user.account]
        await send({"type": "http.response.body", "body": b""})
        assert binding.get_actor(request) is None

    async def send(message):
        pass

    with install_fake_mcp(monkeypatch, FakeAccessTokenV2):
        with pytest.raises(ValueError):
            _ = MCPBinding().token_verifier
        assert await binding.verify_token(token) is None
        await binding.middleware(app)({"type": "http", "headers": [bearer(token)]}, None, send)
    assert len(actors) == 1 and not actors[0].is_current()


def test_delegation_selects_registered_broker_or_exact_signed_bot(
    config, browser_key, browser_claims
):
    from leap_oauth_sdk import DelegationClient

    verifier = native(config, browser_key)
    direct = verifier.verify(browser_key.sign(browser_claims()))
    assert DelegationClient.source_actor(direct, broker="broker") == ("broker", None)

    def verified(**changes):
        return verifier.verify(browser_key.sign(browser_claims(**changes)))

    bot = verified(
        source={"channel": "feishu_bot"},
        client_id="bot-id",
        act={"type": "trusted_entry", "sub": "bot-id", "auth": "hmac"},
    )
    assert DelegationClient.source_actor(bot, broker="other") == ("bot-id", "hmac")
    delegated = verified(
        source={"channel": "obo"},
        client_id="agent",
        act={"type": "obo", "sub": "agent", "parent_aud": "other", "parent_jti": "first"},
    )
    for denied in (delegated, replace(bot, purpose="entitlement_probe"), replace(bot, actor=None)):
        with pytest.raises(Forbidden):
            DelegationClient.source_actor(denied, broker="broker")


async def test_transient_mcp_check_keeps_session_and_returns_no_challenge(
    config, browser_key, browser_claims
):
    def unavailable(token, identity):
        raise Retryable("session_unavailable", "Session check unavailable")

    entry = Resource(
        SakamotoResourceProvider(
            native(config, browser_key), authority="company", check_session=unavailable
        )
    )
    binding = MCPBinding(entry)
    token = browser_key.sign(browser_claims(browser_sid="temporarily-offline"))
    events = []

    async def app(scope, receive, send):
        await binding.token_verifier.verify_token(token)
        pytest.fail("unavailable session verification must stop before dispatch")

    async def send(message):
        events.append(message)

    await binding.middleware(app)({"type": "http", "headers": [bearer(token)]}, None, send)
    start, end = events
    assert start["status"] == 503
    assert b"www-authenticate" not in dict(start["headers"])
    assert b"session_unavailable" in end["body"] and token.encode() not in end["body"]
    assert not binding.in_request


@pytest.mark.parametrize("kind", ["web", "resource"])
async def test_rejected_session_cannot_succeed_in_a_sibling_consumer(
    config, browser_key, browser_claims, kind
):
    calls = 0

    def reject_once(token, identity):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ReauthRequired("revoked", "Session revoked")

    provider = SakamotoResourceProvider(
        native(config, browser_key), authority="company", check_session=reject_once
    )
    entry = Auth(provider) if kind == "web" else Resource(provider)
    token = browser_key.sign(browser_claims(browser_sid="session"))

    async def route(request, send):
        results = await asyncio.gather(
            entry.require_user(request), entry.require_user(request), return_exceptions=True
        )
        assert calls == 1
        assert all(isinstance(exc, ReauthRequired) and exc.code == "revoked" for exc in results)
        with pytest.raises(ReauthRequired):
            entry.current_actor(request)

    await call(entry, [bearer(token)], route)
    # Only a fresh HTTP request makes another online check.
    await call(entry, [bearer(token)])
    assert calls == 2
