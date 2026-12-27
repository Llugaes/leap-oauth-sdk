"""Verified, target-bound delegation using Sakamoto's native identity contract."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from .delegation import DelegationClient
from .errors import InvalidResponse, Retryable
from .native import NativeIdentity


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
