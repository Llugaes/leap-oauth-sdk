"""Restricted Sakamoto on-behalf-of token exchange."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast

import httpx

from ._client import SakamotoHTTP, Transport
from .employee import validate_key
from .errors import Forbidden, InvalidResponse
from .native import NativeIdentity
from .providers import require_direct

DEFAULT_EXCHANGE_TIMEOUT_SECONDS = 15.0
PRINCIPAL_EXCHANGE_PATH = "/api/identity/access-token/exchange"
NATIVE_EXCHANGE_PATH = "/api/v2/feishu/token/exchange"


@dataclass(frozen=True, slots=True)
class DelegatedToken:
    """A target-bound token returned by an OBO exchange."""

    access_token: str = field(repr=False)
    audience: str
    purpose: str = "access"
    expires_at: int | None = None
    raw_response: Mapping[str, Any] | None = field(default=None, repr=False)


class DelegationClient(SakamotoHTTP):
    """Exchange a verified subject token for one explicitly selected target.

    The caller supplies the trusted issue credential and target allowlist.  The SDK
    never derives either value from an incoming token or a user supplied URL.
    """

    def __init__(
        self,
        base_url: str,
        *,
        identity_contract: str = "feishu_native_v2",
        allowed_audiences: frozenset[str] | set[str] | tuple[str, ...] | None = None,
        timeout: float = DEFAULT_EXCHANGE_TIMEOUT_SECONDS,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        http_transport: Transport | None = None,
    ) -> None:
        super().__init__(
            base_url, identity_contract, timeout, http_client, async_http_client, http_transport
        )
        self.allowed_audiences = None if allowed_audiences is None else frozenset(allowed_audiences)

    @property
    def exchange_path(self) -> str:
        return (
            NATIVE_EXCHANGE_PATH
            if self.identity_contract == "feishu_native_v2"
            else PRINCIPAL_EXCHANGE_PATH
        )

    def exchange(
        self,
        subject_token: str,
        target_audience: str,
        issue_token: str,
        *,
        ttl_seconds: int | None = None,
        purpose: str | None = "access",
    ) -> str:
        return self.exchange_result(
            subject_token, target_audience, issue_token, ttl_seconds=ttl_seconds, purpose=purpose
        ).access_token

    def exchange_result(
        self,
        subject_token: str,
        target_audience: str,
        issue_token: str,
        *,
        ttl_seconds: int | None = None,
        purpose: str | None = "access",
    ) -> DelegatedToken:
        request = _exchange_payload(
            subject_token,
            target_audience,
            issue_token,
            ttl_seconds,
            purpose,
            self.identity_contract,
        )
        effective_purpose = self._check_target(target_audience, purpose)
        response = self._request_sync(
            "POST", self.exchange_path, token=issue_token, payload=request
        )
        token = _extract_token(response)
        access = response.get("access_token")
        access_mapping = cast(Mapping[str, Any], access) if isinstance(access, Mapping) else None
        expires_at: Any = (
            access_mapping.get("expires_at")
            if access_mapping is not None
            else response.get("expires_at")
        )
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            expires_at = None
        return DelegatedToken(token, target_audience, effective_purpose, expires_at, response)

    async def exchange_async(
        self,
        subject_token: str,
        target_audience: str,
        issue_token: str,
        *,
        ttl_seconds: int | None = None,
        purpose: str | None = "access",
    ) -> str:
        request = _exchange_payload(
            subject_token,
            target_audience,
            issue_token,
            ttl_seconds,
            purpose,
            self.identity_contract,
        )
        self._check_target(target_audience, purpose)
        response = await self._request_async(
            "POST", self.exchange_path, token=issue_token, payload=request
        )
        return _extract_token(response)

    @staticmethod
    def source_actor(identity: NativeIdentity, *, broker: str | None) -> tuple[str, str | None]:
        """Choose the registered broker or the verified bot's own client and auth method."""
        if identity.source.get("channel") != "feishu_bot":
            require_direct(identity)
            return validate_key(broker, "registered broker"), None
        actor = identity.actor
        if (
            identity.purpose != "access"
            or identity.source.get("exchange_channel") == "obo"
            or actor is None
            or actor.get("type") != "trusted_entry"
            or actor.get("sub") != identity.client_id
            or actor.get("auth") not in ("issue_token", "hmac")
        ):
            raise Forbidden("delegation_source_invalid", "Verified bot identity required")
        return identity.client_id, actor["auth"]

    def validate_lineage(
        self,
        *,
        source_claims: Mapping[str, Any],
        target_claims: Mapping[str, Any],
        expected_actor: str,
        target_audience: str,
    ) -> None:
        """Validate the signed OBO lineage after the target verifies the new token."""
        if not expected_actor or not target_audience:
            raise InvalidResponse("request_invalid", "OBO lineage inputs are required")
        self._check_target(target_audience, "access")
        source_actor = _mapping(source_claims.get("act"))
        source = _mapping(source_claims.get("source"))
        target = _mapping(target_claims.get("source"))
        actor = _mapping(target_claims.get("act"))
        if (
            not all(
                isinstance(source_claims.get(k), str) and source_claims[k]
                for k in ("sub", "jti", "aud")
            )
            or source.get("channel") == "obo"
            or source.get("exchange_channel") == "obo"
            or source_actor.get("type") == "obo"
            or source_claims.get("purpose", "access") != "access"
            or target_claims.get("purpose", "access") != "access"
            or target.get("channel") != "obo"
            or actor.get("type") != "obo"
            or actor.get("sub") != expected_actor
            or actor.get("parent_aud") != source_claims.get("aud")
            or actor.get("parent_jti") != source_claims.get("jti")
            or any(
                target_claims.get(k) != source_claims.get(k)
                for k in ("iss", "feishu_tenant", "sub")
            )
            or target_claims.get("client_id", expected_actor) != expected_actor
            or target_claims.get("aud") != target_audience
        ):
            raise Forbidden("delegation_lineage_invalid", "OBO identity or lineage is invalid")
        source_exp = source_claims.get("exp")
        target_exp = target_claims.get("exp")
        if source_exp is not None and (
            type(source_exp) is not int or type(target_exp) is not int or target_exp > source_exp
        ):
            raise Forbidden(
                "delegation_lifetime_invalid", "delegated token exceeds source lifetime"
            )

    def _check_target(self, target_audience: str, purpose: str | None) -> str:
        # An omitted legacy purpose requests ordinary access.
        if purpose is None:
            purpose = "access"
        if not target_audience.strip():
            raise InvalidResponse("request_invalid", "OBO target audience is required")
        if purpose not in {"access", "entitlement_probe"}:
            raise Forbidden("delegation_purpose_rejected", "OBO purpose is not allowed")
        if self.allowed_audiences is not None and target_audience not in self.allowed_audiences:
            raise Forbidden("delegation_target_rejected", "OBO target audience is not allowed")
        return purpose


def _mapping(value: object) -> Mapping[str, Any]:
    return cast(Mapping[str, Any], value) if isinstance(value, Mapping) else {}


def _exchange_payload(
    subject_token: str,
    target_audience: str,
    issue_token: str,
    ttl_seconds: int | None,
    purpose: str | None,
    identity_contract: str,
) -> dict[str, Any]:
    if not subject_token or not target_audience or not issue_token:
        raise InvalidResponse("request_invalid", "OBO exchange inputs are required")
    payload: dict[str, Any] = {
        "subject_token": subject_token,
        "audience" if identity_contract == "feishu_native_v2" else "target_aud": target_audience,
    }
    if purpose is not None:
        payload["purpose"] = purpose
    elif identity_contract == "feishu_native_v2":
        payload["purpose"] = "access"
    if ttl_seconds is not None:
        if isinstance(ttl_seconds, bool) or int(ttl_seconds) <= 0:
            raise InvalidResponse("request_invalid", "OBO ttl must be positive")
        payload["ttl_seconds"] = int(ttl_seconds)
    return payload


def _extract_token(response: Mapping[str, Any]) -> str:
    value = response.get("access_token")
    if isinstance(value, Mapping):
        token_value: Any = cast(Mapping[str, Any], value).get("token")
    elif isinstance(value, str):
        token_value = value
    else:
        token_value = None
    if not isinstance(token_value, str) or not token_value.strip():
        raise InvalidResponse("response_invalid", "OBO response is missing access_token")
    return token_value.strip()
