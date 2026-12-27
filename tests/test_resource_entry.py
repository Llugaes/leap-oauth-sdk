from dataclasses import replace
from time import time

import pytest

from leap_oauth_sdk import Forbidden, ReauthRequired, User
from leap_oauth_sdk.employee import VerifiedEmployee
from leap_oauth_sdk.facade import EmployeeActor
from leap_oauth_sdk.resource import DelegatedActor, EntitlementProbe, ServiceActor, VerifiedResource
from leap_oauth_sdk.resource_auth import ResourceAuth, ResourceCredential
from leap_oauth_sdk.resource_entry import CredentialProof, ResourceEntry

from . import test_resource_auth
from .test_employee import bearer, call
from .test_resource_auth import AUDIENCE, USER

resource_provider_fixture = test_resource_auth.provider


class BuiltIn:
    authority = USER.authority

    def __init__(self):
        self.calls = []

    def verify(self, token, *, allow_probe=False):
        self.calls.append((token, allow_probe))
        return VerifiedResource(VerifiedEmployee(USER))


@pytest.fixture
def credential():
    return ResourceCredential(USER, AUDIENCE, "employee", int(time()) + 300)


@pytest.mark.parametrize("invalid", [AUDIENCE, ()])
def test_entry_requires_registered_audiences(invalid):
    with pytest.raises(ValueError, match="registered resource audiences"):
        ResourceEntry(ResourceAuth("example-unconfigured"), BuiltIn(), audiences=invalid)


async def test_builtin_verifier_keeps_original_result_and_probe_argument(resource_provider_fixture):
    auth, _ = resource_provider_fixture
    built_in = BuiltIn()
    entry = ResourceEntry(auth, built_in, audiences=(AUDIENCE,))
    result = entry.verify("built-in-token", allow_probe=True)
    assert type(result) is VerifiedResource and result.employee().user == USER
    assert built_in.calls == [("built-in-token", True)]

    async def route(request, send):
        assert await entry.require_user(request) == USER

    await call(entry, [bearer("built-in-token")], route)
    assert built_in.calls == [("built-in-token", True), ("built-in-token", False)]


async def test_verified_employee_binding_and_owner_follow_request_lifetime(
    resource_provider_fixture, credential
):
    _, use = resource_provider_fixture
    live = [True]
    proof = replace(credential, owner_check=lambda: live[0], binding="directory-key")
    seen = []

    def verify(token, *, audience, allow_probe):
        seen.append((token, audience, allow_probe))
        return proof

    built_in = BuiltIn()
    entry = ResourceEntry(use(**{"resource.verify": verify}), built_in, audiences=(AUDIENCE,))
    outside = entry.verify("opaque")
    assert isinstance(outside, CredentialProof) and outside.credential is proof
    captured = []

    async def route(request, send):
        with pytest.raises(ReauthRequired, match="Unexpected request token"):
            entry.verify("different")
        current = entry.verify("opaque")
        assert current is not outside and current.credential is proof
        with pytest.raises(ReauthRequired, match="Expected this request's proof"):
            entry.bind_verified(outside)
        actor = entry.bind_verified(current)
        assert await entry.require_actor(request) is actor and entry.verify("opaque") is current
        assert isinstance(actor, EmployeeActor) and actor.binding == "directory-key"
        assert actor.user == USER and actor.has_platform_owner()
        live[0] = False
        assert not actor.has_platform_owner()
        captured.append(actor)

    await call(entry, [bearer("opaque")], route)
    [actor] = captured
    assert not actor.is_current() and not actor.has_platform_owner()
    assert seen == [("opaque", AUDIENCE, False)] * 2 and built_in.calls == []


@pytest.mark.parametrize("kind", ["service", "bot", "delegated", "probe"])
async def test_non_employee_actor_is_scoped_and_cannot_be_used_as_owner(
    resource_provider_fixture, credential, kind
):
    _, use = resource_provider_fixture
    credential = replace(
        credential,
        kind=kind,
        client_id="machine-client" if kind == "delegated" else None,
        delegated_by="actor-key" if kind == "delegated" else None,
        owner_probe_check=(lambda: True) if kind == "probe" else None,
    )

    def verify(token, *, audience, allow_probe):
        assert (token, audience) == ("opaque", AUDIENCE)
        return credential

    entry = ResourceEntry(use(**{"resource.verify": verify}), BuiltIn(), audiences=(AUDIENCE,))
    captured = []

    async def route(request, send):
        if kind == "probe":
            actor = await entry.require_probe(request)
            assert isinstance(actor, EntitlementProbe) and actor.platform_owner_probe
            with pytest.raises(Forbidden, match="installation probe"):
                entry.bind_verified(entry.verify("opaque", allow_probe=True))
            captured.append(actor)
            return
        with pytest.raises(Forbidden, match="Direct employee identity required"):
            await entry.require_user(request)
        if kind == "delegated":
            actor = await entry.require_delegated(request)
            assert isinstance(actor, DelegatedActor) and actor.delegation == {"sub": "actor-key"}
            assert actor.client_id == "machine-client" and actor.user == USER
            with pytest.raises(Forbidden, match="Unexpected access actor"):
                await entry.require_service(request)
            captured.append(actor)
            return
        actor = await entry.require_service(request)
        assert isinstance(actor, ServiceActor) and actor.principal_type == kind
        assert actor.subject_id == USER.account and actor.issuer == USER.authority
        with pytest.raises(Forbidden, match="Unexpected access actor"):
            await entry.require_delegated(request)
        captured.append(actor)

    if kind == "probe":
        with pytest.raises(Forbidden, match="installation probe"):
            entry.verify("opaque")
    await call(entry, [bearer("opaque")], route)
    [actor] = captured
    assert not actor.is_current()


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"user": User("outside", USER.account)}, "resource_authority_mismatch"),
        ({"audience": "outside"}, "resource_audience_mismatch"),
        ({"expires_at": 1}, "resource_expired"),
    ],
)
async def test_resource_proof_rejects_unexpected_identity_target_and_expiry(
    resource_provider_fixture, credential, changes, code
):
    _, use = resource_provider_fixture
    credential = replace(credential, **changes)
    auth = use(**{"resource.verify": lambda token, **kwargs: credential})
    built_in = BuiltIn()
    entry = ResourceEntry(auth, built_in, audiences=(AUDIENCE,))
    with pytest.raises(ReauthRequired) as raised:
        await call(entry, [bearer("opaque")])
    assert raised.value.code == code and built_in.calls == []
