"""Call the example delegated API from an existing registered Bot."""

import os
from getpass import getpass

import httpx

from leap_oauth_sdk import ConfigurationError, DelegationClient, Forbidden, LeapAuthConfig
from leap_oauth_sdk.native import NativeAccessTokenVerifier
from leap_oauth_sdk.resource import verify_native


def _verifier(issuer: str, tenant: str, audience: str, channel: str):
    return NativeAccessTokenVerifier(
        LeapAuthConfig(issuer=issuer, audience=audience),
        expected_feishu_tenant=tenant,
        required_purpose="access",
        allowed_channels=(channel,),
    )


def call(
    *,
    subject_token: str,
    issue_token: str,
    issuer: str,
    tenant: str,
    bot: str,
    source_audience: str,
    target: str,
) -> dict[str, str]:
    """Exchange the Bot's signed employee assertion and call a configured HTTPS target."""
    for url in (issuer, target):
        endpoint = httpx.URL(url)
        if endpoint.scheme != "https" or not endpoint.host or endpoint.userinfo:
            raise ConfigurationError("Use trusted HTTPS endpoints for the issuer and target")
    source = verify_native(subject_token, _verifier(issuer, tenant, source_audience, "feishu_bot"))
    exchange = DelegationClient(issuer, allowed_audiences={target})
    actor, _ = exchange.source_actor(source, broker=None)
    if actor != bot:
        raise Forbidden("delegated_caller_not_allowed", "Invalid source Bot")
    # No metadata read or registration request precedes the actual first exchange.
    token = exchange.exchange(subject_token, target, issue_token)
    verified = verify_native(token, _verifier(issuer, tenant, target, "obo"))
    exchange.validate_lineage(
        source_claims=source.raw_claims,
        target_claims=verified.raw_claims,
        expected_actor=bot,
        target_audience=target,
    )
    response = httpx.get(target, headers={"Authorization": f"Bearer {token}"}, timeout=10)
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    result = call(
        subject_token=getpass("Source employee token issued to this Bot: "),
        issue_token=os.environ["BOT_ISSUE_TOKEN"],
        issuer=os.environ["AUTH_ISSUER"],
        tenant=os.environ["FEISHU_TENANT"],
        bot=os.environ["OBO_BOT_CLIENT_ID"],
        source_audience=os.environ["BOT_SOURCE_AUDIENCE"],
        target=os.environ["APP_ORIGIN"] + "/obo",
    )
    print(result)
