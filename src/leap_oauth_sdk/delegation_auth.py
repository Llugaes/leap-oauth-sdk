"""Verified, target-bound delegation using Sakamoto's native identity contract."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import unicodedata
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, cast

import httpx

from ._bearer import validate_token
from .delegation import DelegationClient
from .errors import InvalidResponse, Retryable
from .native import NativeIdentity
from .runtime import AppRuntime


class DelegationAuthorization:
    """Verify both ends of an exchange before returning a delegated credential.

    Applications provide trusted metadata and credential readers. They retain their
    own authorization policy in ``authorize_source`` and never derive a target or
    credential from an unverified token.
    """

    def __init__(
        self,
        client: DelegationClient,
        *,
        verify: Callable[[str, str], Awaitable[NativeIdentity]],
        require_source: Callable[[str], Awaitable[Any]],
        require_target: Callable[[str], Awaitable[str]],
        exchange: Callable[..., Awaitable[str]] | None = None,
    ) -> None:
        self.client = client
        self._verify = verify
        self._require_source = require_source
        self._require_target = require_target
        self._exchange = exchange

    async def authorize(
        self,
        subject_token: str,
        target_audience: str,
        *,
        source_audience: str,
        broker: str | None,
        ttl_seconds: int,
        credential: Callable[[str, str | None], str],
        authorize_source: Callable[[str], None],
    ) -> str:
        """Return a verified target token, or raise before any business call."""
        if not subject_token or not source_audience or not target_audience:
            raise InvalidResponse("request_invalid", "Delegation inputs are required")
        source = await self._verify(subject_token, source_audience)
        actor, auth_method = self.client.source_actor(source, broker=broker)
        authorize_source(source.person_key)
        issue_token = credential(actor, auth_method)
        if not issue_token:
            raise InvalidResponse("request_invalid", "Delegation credential is required")
        await self._require_source(source_audience)
        if await self._require_target(target_audience) != "feishu_native_v2":
            raise Retryable("delegation_target_unavailable", "Target identity contract unavailable")
        if self._exchange is None:
            token = await self.client.exchange_async(
                subject_token,
                target_audience,
                issue_token,
                ttl_seconds=ttl_seconds,
                purpose="access",
            )
        else:
            token = await self._exchange(
                client=self.client,
                subject_token=subject_token,
                target_aud=target_audience,
                ttl_seconds=ttl_seconds,
                issue_token=issue_token,
            )
        target = await self._verify(token, target_audience)
        self.client.validate_lineage(
            source_claims=source.raw_claims,
            target_claims=target.raw_claims,
            expected_actor=actor,
            target_audience=target_audience,
        )
        return token


async def authorize_delegation(
    runtime: AppRuntime,
    default: Callable[..., Awaitable[str]],
    subject_token: str,
    target: str,
    *,
    source_audience: str,
    broker: str | None,
    ttl_seconds: int,
    credential: Callable[[str, str | None], str],
    authorize_source: Callable[[str], None],
) -> str:
    """Run the selected verifier/exchange and require its application policy check."""
    policy_checked = False

    def authorize(subject: str) -> None:
        nonlocal policy_checked
        if not isinstance(cast(object, subject), str) or not subject.strip():
            raise ValueError("OBO source identity missing")
        authorize_source(runtime.require_unscoped_account(subject))
        policy_checked = True

    with runtime.pin():
        token = await runtime.call(
            "delegation.authorize",
            default,
            subject_token,
            target,
            source_audience=source_audience,
            broker=broker,
            ttl_seconds=ttl_seconds,
            credential=credential,
            authorize_source=authorize,
        )
        if not policy_checked:
            raise ValueError("OBO authorization incomplete")
        validate_token(token)
        return token


def exact_identity_text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(unicodedata.category(char) == "Cc" for char in value)
    ):
        raise ValueError("identity value must be exact nonempty text")
    return value


async def exchange_external_identity(
    runtime: AppRuntime,
    default: Callable[..., Awaitable[tuple[str, str]]],
    identity: Mapping[str, str],
    *,
    audience: str,
) -> tuple[str, str]:
    """Keep external admission and its returned subject on the selected provider."""
    with runtime.pin():
        result = await runtime.call("external.exchange", default, identity, audience=audience)
        if not isinstance(cast(object, result), tuple) or len(result) != 2:
            raise ValueError("invalid exchanged identity")
        token, subject = result
        validate_token(token)
        return token, runtime.require_unscoped_account(exact_identity_text(subject))


def bot_issue_credential(
    configured: str,
    *,
    actor: str,
    auth: str,
    client_id: str | None,
    read_secret: Callable[[], str],
) -> str:
    """Use the registered credential for a verified bot actor only."""
    if configured or auth != "hmac":
        return configured
    if client_id is None or client_id != exact_identity_text(actor):
        raise ValueError("HMAC Bot source does not match configured client")
    secret = read_secret()
    if not secret:
        raise ValueError("HMAC Bot registered secret unavailable")
    return f"skt_{client_id}.{secret}"


def canonical_feishu_attestation(payload: Mapping[str, Any]) -> str:
    def clean(key: str) -> str:
        value = payload.get(key)
        return value.strip() if isinstance(value, str) else ""

    signed_payload: dict[str, Any] = {
        "timestamp": payload.get("timestamp"),
        **{key: clean(key) for key in ("aud", "feishu_user_id", "nonce")},
        **{
            key: clean(key) or None
            for key in ("display_name", "email", "open_id", "tenant_key", "union_id")
        },
    }
    if client_id := clean("client_id"):
        signed_payload["client_id"] = client_id
    return json.dumps(signed_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


async def exchange_native_feishu_bot(
    identity: Mapping[str, str],
    *,
    audience: str,
    tenant: str | None,
    client_id: str | None,
    base_url: str,
    timeout_seconds: float,
    read_issue_token: Callable[[], str],
    read_secret: Callable[[], str],
    require_resource: Callable[[str], Awaitable[Any]],
    verify: Callable[[str, str], Awaitable[NativeIdentity]],
) -> tuple[str, str]:
    """Exchange registered Feishu Bot evidence and verify the returned person."""
    event_tenant = exact_identity_text(identity.get("tenant"))
    if event_tenant != tenant:
        raise ValueError("native event tenant mismatch")
    payload: dict[str, Any] = {"aud": audience, "tenant_key": event_tenant}
    id_type = identity.get("subject_type")
    user_id = None
    if id_type == "user_id":
        user_id = exact_identity_text(identity.get("subject"))
        payload["feishu_user_id"] = user_id
    elif id_type == "open_id":
        payload["open_id"] = exact_identity_text(identity.get("subject"))
        payload["app_id"] = exact_identity_text(identity.get("app_id"))
    else:
        raise ValueError("native sender identifier type required")
    await require_resource(audience)
    issue_token = read_issue_token()
    headers: dict[str, str] = {}
    if issue_token:
        headers["Authorization"] = "Bearer " + issue_token
    else:
        secret = read_secret()
        if not secret or user_id is None or not client_id:
            raise ValueError("native HMAC requires configured client and exact user_id")
        payload.update(
            client_id=client_id, timestamp=int(time.time()), nonce=secrets.token_urlsafe(24)
        )
        payload["signature"] = hmac.new(
            secret.encode(),
            canonical_feishu_attestation(payload).encode(),
            hashlib.sha256,
        ).hexdigest()
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
            response = await client.post(
                base_url + "/api/v2/feishu/bot/exchange",
                json=payload,
                headers=headers,
            )
        response.raise_for_status()
        body = response.json()
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {429, 500, 502, 503, 504}:
            raise Retryable(
                "external_identity_unavailable", "native identity temporarily unavailable"
            ) from None
        raise ValueError("native Bot identity rejected") from None
    except (httpx.HTTPError, ValueError):
        raise Retryable(
            "external_identity_unavailable", "native identity temporarily unavailable"
        ) from None
    access = cast(dict[str, Any], body).get("access_token") if isinstance(body, dict) else None
    token = cast(dict[str, Any], access).get("token") if isinstance(access, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("native Bot response missing token")
    verified = await verify(token, audience)
    if verified.source.get("channel") != "feishu_bot":
        raise ValueError("native Bot source mismatch")
    if user_id is not None and verified.user_id != user_id:
        raise ValueError("native Bot person mismatch")
    return token, verified.person_key
