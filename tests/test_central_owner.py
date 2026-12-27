from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from leap_oauth_sdk import ReauthRequired, User, role_key

from .test_platform_owner import native
from .test_platform_owner_probe import probe
from .test_roles_v2 import runtime

pytest_plugins = ("tests.test_roles_v2",)


def test_central_owner_revocation_and_local_roles(setup):
    trust, user, _, write, _, _ = setup
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_central_owner(user, platform_owner=False)
    write(3, owners=[], developers=[])
    rt.refresh()
    assert not rt.is_central_owner(user, platform_owner=True)
    assert rt.roles(user, platform_owner=True, local_owner=True).owner
    assert not rt.roles(user, platform_owner=True, local_owner=True).central_owner
    assert not runtime(replace(trust, central_owners=True)).is_central_owner(
        user, platform_owner=True
    )
    assert runtime(trust).is_central_owner(user, platform_owner=True)


def test_missing_roster_does_not_trust_old_platform_flag(setup, tmp_path):
    trust, user, _, _, _, _ = setup
    (tmp_path / "roles-v2.jws").unlink()
    rt = runtime(replace(trust, central_owners=True))
    assert not rt.is_central_owner(user, platform_owner=True)
    assert rt.roles(user, local_owner=True).owner


def test_native_direct_revocation_and_probe_are_separate(setup, key):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    _, identity = native(key)
    _, eligibility = probe(key)
    authority = f"{identity.issuer.rstrip('/')}/feishu/{identity.feishu_tenant}"
    write(2, owners=[role_key(User(authority, identity.person_key))])
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_native_owner(identity)
    assert rt.is_native_owner_probe(eligibility)
    assert not rt.is_native_owner(eligibility, platform_owner=True)
    assert not rt.is_native_owner_probe(identity, platform_owner=True)
    write(3, owners=[])
    rt.refresh()
    assert not rt.is_native_owner(identity, platform_owner=True)
    assert not rt.is_native_owner_probe(eligibility, platform_owner=True)
    assert runtime(trust).is_native_owner(identity, platform_owner=True)
    assert runtime(trust).is_native_owner_probe(eligibility, platform_owner=True)


def test_native_single_tenant_legacy_key_requires_exact_pin(setup, key):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    _, identity = native(key)
    authority = f"{identity.issuer.rstrip('/')}/feishu/{identity.feishu_tenant}"
    write(2, owners=[role_key(User(identity.issuer, identity.person_key))])
    assert not runtime(replace(trust, central_owners=True)).is_native_owner(identity)
    pinned = replace(trust, central_owners=True, single_tenant_authority=authority)
    assert runtime(pinned).is_native_owner(identity)
    wrong = replace(trust, central_owners=True, single_tenant_authority=authority + "x")
    assert not runtime(wrong).is_native_owner(identity)


def test_native_bad_context_rejected(setup, key, monkeypatch):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    _, identity = native(key)
    authority = f"{identity.issuer.rstrip('/')}/feishu/{identity.feishu_tenant}"
    write(2, owners=[role_key(User(authority, identity.person_key))])
    rt = runtime(replace(trust, central_owners=True))
    assert not rt.is_native_owner(replace(identity, feishu_tenant="other"), platform_owner=True)
    assert not rt.is_native_owner(
        replace(identity, issuer="https://other.test"), platform_owner=True
    )
    assert not rt.is_native_owner(replace(identity, user_id="other"), platform_owner=True)
    assert not rt.is_native_owner(replace(identity, status="inactive"), platform_owner=True)
    assert not rt.is_native_owner(replace(identity, actor={"type": "obo"}), platform_owner=True)
    monkeypatch.setattr("leap_oauth_sdk.runtime.time.time", lambda: identity.expires_at)
    assert not rt.is_native_owner(identity, platform_owner=True)


def test_concurrent_reads_converge_after_revocation(setup):
    trust, user, _, write, _, _ = setup
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_central_owner(user)
    with ThreadPoolExecutor(max_workers=4) as pool:
        readers = [pool.submit(rt.is_central_owner, user, platform_owner=True) for _ in range(20)]
        write(3, owners=[], developers=[])
        rt.refresh()
        for result in readers:
            assert isinstance(result.result(), bool)
        after = pool.map(lambda _: rt.is_central_owner(user, platform_owner=True), range(20))
        assert not any(after)


def test_delegated_access_and_malformed_probe_cannot_authorize(setup, key):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    _, direct = native(key)
    _, delegated = native(
        key,
        source={"channel": "obo"},
        act={"type": "obo", "sub": "direct-user", "parent_aud": "hub", "parent_jti": "p"},
    )
    _, eligibility = probe(key)
    authority = f"{direct.issuer.rstrip('/')}/feishu/{direct.feishu_tenant}"
    write(2, owners=[role_key(User(authority, direct.person_key))])
    rt = runtime(replace(trust, central_owners=True))
    assert not rt.is_native_owner(delegated, platform_owner=True)
    assert not rt.is_native_owner_probe(delegated, platform_owner=True)
    actor = dict(eligibility.actor)
    actor["act"] = {"type": "trusted_entry"}
    assert not rt.is_native_owner_probe(replace(eligibility, actor=actor), platform_owner=True)
    assert not rt.is_native_owner(
        replace(direct, not_before=direct.expires_at), platform_owner=True
    )


def test_probe_requires_signed_true_and_current_roster(setup, key, monkeypatch):
    trust, _, _, write, clock, _ = setup
    clock[0] = int(datetime.now(UTC).timestamp())
    verifier, signed_probe = probe(key)
    authority = f"{signed_probe.issuer.rstrip('/')}/feishu/{signed_probe.feishu_tenant}"
    write(2, owners=[role_key(User(authority, signed_probe.person_key))])
    rt = runtime(replace(trust, central_owners=True))
    assert rt.is_native_owner_probe(signed_probe)
    for value in (False, None, 1, "true"):
        _, other = probe(key, sakamoto_platform_owner_probe=value)
        assert not rt.is_native_owner_probe(other, platform_owner=True)
    claims = dict(signed_probe.raw_claims)
    claims.pop("sakamoto_platform_owner_probe")
    missing = verifier.verify(key.sign(claims, typ="at+jwt"))
    assert not rt.is_native_owner_probe(missing, platform_owner=True)
    with monkeypatch.context() as expired:
        expired.setattr("leap_oauth_sdk.runtime.time.time", lambda: signed_probe.expires_at)
        assert not rt.is_native_owner_probe(signed_probe, platform_owner=True)
    write(3, owners=[])
    rt.refresh()
    assert not rt.is_native_owner_probe(signed_probe, platform_owner=True)


def test_native_single_audience_contract(key):
    _, identity = native(key)
    assert identity.raw_claims["aud"] == identity.audience
    with pytest.raises(ReauthRequired):
        native(key, aud=[identity.audience])
