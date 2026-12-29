"""Provider-selected delegation and the built-in Sakamoto Bot policy."""

import os
from collections.abc import Callable, Mapping
from typing import cast

import httpx

from ._bearer import validate_token
from .config import LeapAuthConfig
from .delegation import DelegationClient
from .employee import validate_setting
from .errors import ConfigurationError, Forbidden, InvalidResponse
from .native import NativeAccessTokenVerifier
from .resource import DelegatedActor, verify_native
from .resource_declaration import https_url
from .runtime import for_app


def delegated_token(app_id: str, *, subject_token: str, target: str) -> str:
    """Exchange a subject credential for an exact HTTPS target from trusted configuration."""
    https_url(target)
    runtime = for_app(app_id, requires=("app.exchange",))
    with runtime.pin() as selection:
        token = selection.call(
            "app.exchange", _sakamoto_default, subject_token=subject_token, target=target
        )
        try:
            return validate_token(token)
        except ValueError as exc:
            raise InvalidResponse(
                "delegation_response_invalid", "Expected a delegated bearer credential"
            ) from exc


def check_bot(actor: DelegatedActor, *, bot: str, source_audience: str) -> None:
    """Check the registered caller and source lineage of a verified Sakamoto actor."""
    proof = actor.delegation
    parent_claim: object = proof.get("act")
    parent: Mapping[str, object] = (
        cast(Mapping[str, object], parent_claim) if isinstance(parent_claim, Mapping) else {}
    )
    parent_jti = proof.get("parent_jti")
    if (
        actor.channel != "obo"
        or actor.client_id != bot
        or proof.get("type") != "obo"
        or proof.get("sub") != bot
        or proof.get("parent_aud") != source_audience
        or not isinstance(parent_jti, str)
        or not parent_jti
        or parent.get("type") != "trusted_entry"
        or parent.get("sub") != bot
        or parent.get("auth") not in ("issue_token", "hmac")
    ):
        raise Forbidden("delegated_caller_not_allowed", "A registered delegate is required")


def bot_policy() -> Callable[[DelegatedActor], None]:
    """Bind the built-in resource policy to the deployment's registered Bot and source."""
    bot = validate_setting(os.getenv("OBO_BOT_CLIENT_ID"), "OBO_BOT_CLIENT_ID")
    source_audience = validate_setting(os.getenv("BOT_SOURCE_AUDIENCE"), "BOT_SOURCE_AUDIENCE")

    def require_bot(actor: DelegatedActor) -> None:
        check_bot(actor, bot=bot, source_audience=source_audience)

    return require_bot


def _sakamoto_default(*, subject_token: str, target: str) -> str:
    return _sakamoto_exchange(
        subject_token=subject_token,
        target=target,
        issue_token=validate_setting(os.getenv("BOT_ISSUE_TOKEN"), "BOT_ISSUE_TOKEN"),
        issuer=validate_setting(os.getenv("AUTH_ISSUER"), "AUTH_ISSUER"),
        tenant=validate_setting(os.getenv("FEISHU_TENANT"), "FEISHU_TENANT"),
        bot=validate_setting(os.getenv("OBO_BOT_CLIENT_ID"), "OBO_BOT_CLIENT_ID"),
        source_audience=validate_setting(os.getenv("BOT_SOURCE_AUDIENCE"), "BOT_SOURCE_AUDIENCE"),
    )


def _verifier(issuer: str, tenant: str, audience: str, channel: str) -> NativeAccessTokenVerifier:
    return NativeAccessTokenVerifier(
        LeapAuthConfig(issuer=issuer, audience=audience),
        expected_feishu_tenant=tenant,
        required_purpose="access",
        allowed_channels=(channel,),
    )


def _sakamoto_exchange(
    *,
    subject_token: str,
    issue_token: str,
    issuer: str,
    tenant: str,
    bot: str,
    source_audience: str,
    target: str,
) -> str:
    for value in (issuer, target):
        endpoint = httpx.URL(value)
        if endpoint.scheme != "https" or not endpoint.host or endpoint.userinfo:
            raise ConfigurationError("Use trusted HTTPS endpoints for the issuer and target")
    source = verify_native(subject_token, _verifier(issuer, tenant, source_audience, "feishu_bot"))
    exchange = DelegationClient(issuer, allowed_audiences={target})
    actor, _ = exchange.source_actor(source, broker=None)
    if actor != bot:
        raise Forbidden("delegated_caller_not_allowed", "Invalid source Bot")
    token = exchange.exchange(subject_token, target, issue_token)
    verified = verify_native(token, _verifier(issuer, tenant, target, "obo"))
    exchange.validate_lineage(
        source_claims=source.raw_claims,
        target_claims=verified.raw_claims,
        expected_actor=bot,
        target_audience=target,
    )
    return token


def legacy_call(
    *,
    subject_token: str,
    issue_token: str,
    issuer: str,
    tenant: str,
    bot: str,
    source_audience: str,
    target: str,
) -> dict[str, str]:
    """Compatibility entry for callers of the 0.6.3 OBO example."""
    token = _sakamoto_exchange(
        subject_token=subject_token,
        issue_token=issue_token,
        issuer=issuer,
        tenant=tenant,
        bot=bot,
        source_audience=source_audience,
        target=target,
    )
    response = httpx.get(target, headers={"Authorization": f"Bearer {token}"}, timeout=10)
    response.raise_for_status()
    return response.json()
