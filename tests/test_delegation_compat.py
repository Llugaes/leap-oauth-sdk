"""Regression checks for the established native and external delegation entries."""

import hashlib
import hmac
import json
from dataclasses import replace

import httpx
import pytest

from leap_oauth_sdk.delegation import DelegationClient
from leap_oauth_sdk.delegation_auth import (
    DelegationAuthorization,
    authorize_delegation,
    bot_issue_credential,
    canonical_feishu_attestation,
    exchange_external_identity,
    exchange_native_feishu_bot,
)
from leap_oauth_sdk.errors import Forbidden, Retryable

from .test_client_compat import ISSUER, SUBJECT, native_identity, signed_provider


@pytest.mark.parametrize("subject", ["staff", SUBJECT])
@pytest.mark.parametrize("native", [False, True])
async def test_delegation_checks_the_exact_account_before_business_policy(
    tmp_path, subject, native
):
    checked = []

    async def authorize(source, target, **settings):
        assert (source, target) == ("source-ticket", "resource")
        settings["authorize_source"](subject)
        return "target-ticket"

    async def external(identity, *, audience):
        assert identity == {"subject": "event-id"} and audience == "application"
        return "external-ticket", subject

    runtime, _ = signed_provider(
        tmp_path,
        "delegation",
        {"delegation.authorize": authorize, "external.exchange": external},
        native=native,
    )

    async def delegate():
        return await authorize_delegation(
            runtime,
            authorize,
            "source-ticket",
            "resource",
            source_audience="application",
            broker="broker",
            ttl_seconds=60,
            credential=lambda actor, auth: "issue-token",
            authorize_source=checked.append,
        )

    async def login():
        return await exchange_external_identity(
            runtime,
            external,
            {"subject": "event-id"},
            audience="application",
        )

    if not native and subject == SUBJECT:
        with pytest.raises(Forbidden, match="native directory"):
            await delegate()
        with pytest.raises(Forbidden, match="native directory"):
            await login()
        assert not checked
    else:
        assert await delegate() == "target-ticket"
        assert checked == [subject]
        assert await login() == ("external-ticket", subject)


@pytest.mark.parametrize("valid_lineage", [True, False])
async def test_native_authorize_verifies_lineage_and_scopes_credentials(valid_lineage):
    source = replace(
        native_identity("source"),
        audience="application",
        raw_claims={
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": "application",
            "jti": "request-id",
            "feishu_tenant": "tenant",
            "source": {"channel": "feishu_oauth"},
        },
    )
    target = replace(
        native_identity("target"),
        audience="resource",
        raw_claims={
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": "resource",
            "feishu_tenant": "tenant",
            "source": {"channel": "obo"},
            "act": {
                "type": "obo",
                "sub": "broker",
                "parent_aud": "application",
                "parent_jti": "request-id" if valid_lineage else "other-request",
            },
        },
    )
    events = []

    async def verify(token, audience):
        events.append(("verify", token, audience))
        return {("source-ticket", "application"): source, ("target-ticket", "resource"): target}[
            token, audience
        ]

    async def require_source(audience):
        events.append(("source", audience))

    async def require_target(audience):
        events.append(("target", audience))
        return "feishu_native_v2"

    async def exchange(**request):
        assert request == {
            "client": client,
            "subject_token": "source-ticket",
            "target_aud": "resource",
            "ttl_seconds": 60,
            "issue_token": "registered-token",
        }
        events.append(("exchange",))
        return "target-ticket"

    def credential(actor, auth):
        assert (actor, auth) == ("broker", None)
        events.append(("credential",))
        return "registered-token"

    client = DelegationClient(ISSUER, identity_contract="feishu_native_v2")
    authorization = DelegationAuthorization(
        client,
        verify=verify,
        require_source=require_source,
        require_target=require_target,
        exchange=exchange,
    )

    async def invoke():
        return await authorization.authorize(
            "source-ticket",
            "resource",
            source_audience="application",
            broker="broker",
            ttl_seconds=60,
            credential=credential,
            authorize_source=lambda subject: events.append(("policy", subject)),
        )

    if valid_lineage:
        assert await invoke() == "target-ticket"
    else:
        with pytest.raises(Forbidden, match="lineage"):
            await invoke()
    assert events == [
        ("verify", "source-ticket", "application"),
        ("policy", SUBJECT),
        ("credential",),
        ("source", "application"),
        ("target", "resource"),
        ("exchange",),
        ("verify", "target-ticket", "resource"),
    ]


@pytest.mark.parametrize("status", [200, 403, 503])
@pytest.mark.parametrize("use_issue_token", [False, True])
async def test_native_bot_sends_registered_evidence_and_verifies_target(
    monkeypatch,
    status,
    use_issue_token,
):
    requests = []
    verified = []

    def handle(request):
        requests.append(request)
        return httpx.Response(status, json={"access_token": {"token": "bot-access"}})

    async_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **options: async_client(
            transport=httpx.MockTransport(handle),
            **options,
        ),
    )

    async def require_resource(audience):
        assert audience == "application" and not requests

    async def verify(token, audience):
        verified.append((token, audience))
        return native_identity(token, channel="feishu_bot")

    async def invoke():
        return await exchange_native_feishu_bot(
            {
                "tenant": "tenant",
                "subject_type": "open_id" if use_issue_token else "user_id",
                "subject": "opaque-open" if use_issue_token else "employee",
                "app_id": "feishu-app",
            },
            audience="application",
            tenant="tenant",
            client_id="bot",
            base_url=ISSUER,
            timeout_seconds=2,
            read_issue_token=lambda: "issue" if use_issue_token else "",
            read_secret=lambda: "synthetic-attestation",
            require_resource=require_resource,
            verify=verify,
        )

    if status == 200:
        assert await invoke() == ("bot-access", SUBJECT)
        assert verified == [("bot-access", "application")]
    elif status == 503:
        with pytest.raises(Retryable, match="temporarily unavailable"):
            await invoke()
    else:
        with pytest.raises(ValueError, match="rejected"):
            await invoke()
    (request,) = requests
    assert request.method == "POST" and request.url.path == "/api/v2/feishu/bot/exchange"
    payload = json.loads(request.content)
    assert payload["tenant_key"] == "tenant" and payload["aud"] == "application"
    if use_issue_token:
        assert request.headers["Authorization"] == "Bearer issue"
        assert payload["open_id"] == "opaque-open" and payload["app_id"] == "feishu-app"
        assert "signature" not in payload
    else:
        assert "Authorization" not in request.headers
        assert payload["feishu_user_id"] == "employee" and payload["client_id"] == "bot"
        expected = hmac.digest(
            b"synthetic-attestation",
            canonical_feishu_attestation(payload).encode(),
            hashlib.sha256,
        ).hex()
        assert payload["signature"] == expected
    if status != 200:
        assert not verified


def test_bot_credential_reads_registered_secret_only_for_verified_actor():
    read = []

    def secret():
        read.append("read")
        return "synthetic"

    assert (
        bot_issue_credential(
            "configured", actor="bot", auth="hmac", client_id="bot", read_secret=secret
        )
        == "configured"
    )
    with pytest.raises(ValueError, match="configured client"):
        bot_issue_credential("", actor="other", auth="hmac", client_id="bot", read_secret=secret)
    assert not read
    assert (
        bot_issue_credential("", actor="bot", auth="hmac", client_id="bot", read_secret=secret)
        == "skt_bot.synthetic"
    )
    assert read == ["read"]
