"""Default factories for AppAccess. Only the selected adapter reads these settings."""

import os
from collections.abc import Callable

from .app_access import ResourceEndpoint
from .config import LeapAuthConfig
from .errors import ConfigurationError
from .native import NativeAccessTokenVerifier
from .obo import bot_policy
from .resource import DelegatedActor, Resource, SakamotoResourceProvider
from .resource_declaration import ResourceDeclaration, deployment_contact, https_url


def _resource(
    resource: str, check_delegation: Callable[[DelegatedActor], None] | None
) -> ResourceEndpoint:
    try:
        issuer = os.environ["AUTH_ISSUER"].rstrip("/")
        tenant = os.environ["FEISHU_TENANT"]
        declaration = ResourceDeclaration(
            origin=https_url(resource)[0],
            issuer=issuer,
            name=os.environ["APP_NAME"],
            contacts=(deployment_contact(),),
            resources=(resource,),
        )
    except KeyError as exc:
        raise ConfigurationError(f"Missing resource setting: {exc.args[0]}") from exc
    channel = "obo" if check_delegation is not None else "feishu_oauth"
    verifier = NativeAccessTokenVerifier(
        LeapAuthConfig(issuer=issuer, audience=resource),
        expected_feishu_tenant=tenant,
        required_purpose="access",
        allowed_channels=(channel,),
    )
    return ResourceEndpoint(
        resource=resource,
        issuer=issuer,
        auth=Resource(SakamotoResourceProvider(verifier, authority=f"{issuer}/feishu/{tenant}")),
        check_delegation=check_delegation,
        discovery=declaration.middleware,
    )


def sakamoto_employee(*, resource: str) -> ResourceEndpoint:
    return _resource(resource, None)


def sakamoto_delegated(*, resource: str) -> ResourceEndpoint:
    return _resource(resource, bot_policy())
