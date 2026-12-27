from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest

from leap_oauth_sdk.delegation import DelegationClient
from leap_oauth_sdk.delegation_auth import DelegationAuthorization
from leap_oauth_sdk.errors import Forbidden, Retryable
from leap_oauth_sdk.native import NativeDisplay, NativeIdentity


def identity(audience: str, *, target: bool = False) -> NativeIdentity:
    actor = (
        {"type": "obo", "sub": "bot", "parent_aud": "source", "parent_jti": "source-jti"}
        if target
        else {"type": "trusted_entry", "sub": "bot", "auth": "issue_token"}
    )
    source = {"channel": "obo" if target else "feishu_bot"}
    claims = {
        "iss": "https://identity.test",
        "feishu_tenant": "tenant",
        "sub": "person",
        "aud": audience,
        "jti": "target-jti" if target else "source-jti",
        "exp": 100,
        "purpose": "access",
        "client_id": "bot",
        "act": actor,
        "source": source,
    }
    return NativeIdentity(
        person_key="person",
        issuer="https://identity.test",
        audience=audience,
        user_id="user",
        union_id=None,
        status="active",
        client_id="bot",
        purpose="access",
        feishu_tenant="tenant",
        source=source,
        display=NativeDisplay(None, None),
        jti=claims["jti"],
        issued_at=1,
        not_before=1,
        expires_at=100,
        actor=actor,
        raw_claims=claims,
    )


def run_exchange(
    *,
    target_contract: str = "feishu_native_v2",
    invalid_lineage: bool = False,
    reject_source: bool = False,
):
    events = []
    source = identity("source")
    target = identity("target", target=True)
    if invalid_lineage:
        target = replace(target, raw_claims={**target.raw_claims, "sub": "another"})

    async def verify(token, audience):
        events.append(("verify", token, audience))
        return source if audience == "source" else target

    async def resource(audience):
        events.append(("source_resource", audience))
        return "feishu_native_v2"

    async def target_resource(audience):
        events.append(("target_resource", audience))
        return target_contract

    async def exchange(**kwargs):
        events.append(("exchange", kwargs["target_aud"], kwargs["issue_token"]))
        return "target-token"

    def credential(actor, method):
        events.append(("credential", actor, method))
        return "test-only-credential"

    def authorize_source(account):
        events.append(("policy", account))
        if reject_source:
            raise ValueError("source denied")

    operation = DelegationAuthorization(
        DelegationClient("https://identity.test", allowed_audiences={"target"}),
        verify=verify,
        require_source=resource,
        require_target=target_resource,
        exchange=exchange,
    )
    result = operation.authorize(
        "source-token",
        "target",
        source_audience="source",
        broker="registered-broker",
        ttl_seconds=60,
        credential=credential,
        authorize_source=authorize_source,
    )
    return result, events


def test_authorization_checks_source_policy_metadata_and_target_lineage() -> None:
    result, events = run_exchange()
    assert asyncio.run(result) == "target-token"
    assert [event[0] for event in events] == [
        "verify",
        "policy",
        "credential",
        "source_resource",
        "target_resource",
        "exchange",
        "verify",
    ]
    assert events[2][1:] == ("bot", "issue_token")


def test_authorization_rejects_source_before_exchange() -> None:
    result, events = run_exchange(reject_source=True)
    with pytest.raises(ValueError, match="source denied"):
        asyncio.run(result)
    assert [event[0] for event in events] == ["verify", "policy"]


def test_authorization_rejects_wrong_target_contract_before_exchange() -> None:
    result, events = run_exchange(target_contract="principal_v1")
    with pytest.raises(Retryable):
        asyncio.run(result)
    assert not any(event[0] == "exchange" for event in events)


def test_authorization_rejects_bad_signed_target_lineage() -> None:
    result, _ = run_exchange(invalid_lineage=True)
    with pytest.raises(Forbidden):
        asyncio.run(result)
