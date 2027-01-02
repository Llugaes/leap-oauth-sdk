"""Bind a provider-dispatched resource verification to the existing HTTP proof."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import cast

from .employee import Request, VerifiedEmployee
from .errors import ReauthRequired
from .native import NativeAccessTokenVerifier, NativeIdentity
from .providers import bearer_token
from .resource import (
    DelegatedActor,
    EntitlementProbe,
    Resource,
    ResourceProvider,
    SakamotoResourceProvider,
    ServiceActor,
    VerifiedResource,
)
from .resource_auth import ResourceAuth, ResourceCredential


@dataclass(frozen=True, slots=True, repr=False)
class CredentialProof(VerifiedResource):
    """The same request-bound proof as the native resource produces."""

    credential: ResourceCredential | None = None


def _proof(credential: ResourceCredential) -> VerifiedResource:
    user = credential.user
    if credential.kind == "employee":
        actor = VerifiedEmployee(
            user,
            expires_at=credential.expires_at,
            binding=credential.binding,
            issued_at=credential.issued_at,
            owner_check=credential.has_owner,
        )
    elif credential.kind == "delegated":
        actor = DelegatedActor(
            user,
            cast(str, credential.client_id),
            "delegated",
            credential.audience,
            credential.expires_at,
            {"sub": credential.delegated_by},
            issued_at=credential.issued_at,
        )
    elif credential.kind == "probe":
        actor = EntitlementProbe(
            user.account,
            credential.audience,
            credential.expires_at,
            credential.has_owner_probe(),
            username=user.username,
        )
    else:
        actor = ServiceActor(
            user.account,
            credential.kind,
            user.authority,
            credential.audience,
            credential.expires_at,
            credential.purpose,
            {},
        )
    return CredentialProof(actor, credential=credential, client_id=credential.client_id)


class _Provider:
    def __init__(
        self, dispatch: ResourceAuth, default: ResourceProvider, *, audiences: Sequence[str]
    ) -> None:
        if isinstance(audiences, str) or not audiences:
            raise ValueError("Expected registered resource audiences")
        self._dispatch = dispatch
        self._default = default
        self._audience = audiences[0]

    credential_headers = frozenset({b"authorization"})

    @property
    def authority(self) -> str:
        return self._default.authority

    def verify(self, token: str, *, allow_probe: bool = False) -> VerifiedResource:
        def fallback(token: str) -> VerifiedResource:
            return self._default.verify(token, allow_probe=allow_probe)

        value = self._dispatch.verify(
            token, fallback, audience=self._audience, allow_probe=allow_probe
        )
        if not isinstance(value, ResourceCredential):
            return value
        if value.user.authority != self.authority:
            raise ReauthRequired("resource_authority_mismatch", "Unexpected resource authority")
        return _proof(value)

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        value = await asyncio.to_thread(self.verify, bearer_token(request))
        return value.employee()


class ResourceEntry(Resource):
    """Reuse the original request scope and proof for every registered provider."""

    def __init__(
        self, dispatch: ResourceAuth, default: ResourceProvider, *, audiences: Sequence[str]
    ) -> None:
        super().__init__(_Provider(dispatch, default, audiences=audiences))

    @classmethod
    def for_native(
        cls,
        dispatch: ResourceAuth,
        *,
        authority: str,
        audiences: Sequence[str],
        verify_material: Callable[[str, str], NativeAccessTokenVerifier],
        check_session: Callable[[str, NativeIdentity], None] | None = None,
    ) -> ResourceEntry:
        """Keep original key rotation and session policy while the SDK selects the verifier."""
        return cls(
            dispatch,
            SakamotoResourceProvider(
                lambda token: verify_material(token, "access"),
                authority=authority,
                probe=lambda token: verify_material(token, "entitlement_probe"),
                check_session=check_session,
            ),
            audiences=audiences,
        )
