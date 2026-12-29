"""Built-in OAuth compatibility for existing resource transports."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import httpx
import jwt

from .browser import SESSION_PATH
from .config import LeapAuthConfig
from .directory import LookupResult, SearchPage
from .errors import ReauthRequired, Retryable
from .native import DirectoryClient, DirectoryPerson, NativeAccessTokenVerifier, NativeIdentity
from .resource import verify_browser_session_response, verify_native
from .runtime import AppRuntime
from .web_entry import DirectoryCandidate, DirectoryEntry, directory_candidate

_LEGACY_TOKEN_ERRORS = (
    (jwt.ExpiredSignatureError, "access_token_expired"),
    (jwt.ImmatureSignatureError, "access_token_not_yet_valid"),
    (jwt.InvalidAudienceError, "access_token_bad_audience"),
    (jwt.InvalidIssuerError, "access_token_bad_issuer"),
    (jwt.InvalidSignatureError, "access_token_signature_invalid"),
    (jwt.MissingRequiredClaimError, "access_token_claim_missing"),
    (jwt.DecodeError, "access_token_malformed"),
)


def native_resource_verifier(
    config: LeapAuthConfig,
    *,
    tenant: str,
    purpose: str = "access",
    channels: tuple[str, ...] = ("feishu_oauth", "feishu_bot", "obo"),
    jwks: dict[str, Any] | None = None,
) -> NativeAccessTokenVerifier:
    return NativeAccessTokenVerifier(
        config,
        expected_feishu_tenant=tenant,
        required_purpose=purpose,
        allowed_channels=channels,
        jwks=jwks,
    )


def verify_native_resource(
    token: str,
    config: LeapAuthConfig,
    *,
    tenant: str,
    jwks: dict[str, Any],
    allow_probe: bool,
    channels: tuple[str, ...] = ("feishu_oauth", "feishu_bot", "obo"),
) -> NativeIdentity:
    access = native_resource_verifier(config, tenant=tenant, channels=channels, jwks=jwks)
    probe = (
        native_resource_verifier(
            config, tenant=tenant, purpose="entitlement_probe", channels=channels, jwks=jwks
        )
        if allow_probe
        else None
    )
    return verify_native(token, access, probe=probe)


def verify_legacy_resource(
    token: str,
    *,
    key: Any,
    algorithm: str,
    audience: str,
    issuer: str,
    leeway: int,
) -> dict[str, Any]:
    """Preserve the legacy PyJWT validation order and error codes for existing clients."""
    try:
        return jwt.decode(
            token,
            key=key,
            algorithms=[algorithm],
            audience=audience,
            issuer=issuer,
            leeway=leeway,
            options={"require": ["exp", "iat", "nbf", "iss", "sub", "aud", "jti"]},
        )
    except jwt.InvalidTokenError as exc:
        code = next(
            (code for kind, code in _LEGACY_TOKEN_ERRORS if isinstance(exc, kind)),
            "access_token_claim_invalid",
        )
        raise ReauthRequired(code, "Invalid legacy access token") from exc


def native_authority(issuer: str, tenant: str) -> str:
    return f"{issuer.rstrip('/')}/feishu/{tenant}"


def browser_session_response(
    token: str,
    *,
    issuer: str,
    timeout: float,
    client: httpx.Client | None = None,
) -> httpx.Response:
    url = issuer.rstrip("/") + SESSION_PATH
    headers = {"Authorization": "Bearer " + token}
    try:
        if client is None:
            return httpx.post(url, headers=headers, timeout=timeout)
        # Do not attach cookie state from a pooled client to another employee's request.
        return client.send(
            httpx.Request(
                "POST",
                url,
                headers=headers,
                extensions={"timeout": httpx.Timeout(timeout).as_dict()},
            )
        )
    except httpx.HTTPError as exc:
        raise Retryable("browser_session_unavailable", "Browser session check unavailable") from exc


def check_browser_session(
    token: str, *, issuer: str, subject_id: str, audience: str, timeout: float
) -> None:
    verify_browser_session_response(
        browser_session_response(token, issuer=issuer, timeout=timeout),
        subject_id=subject_id,
        audience=audience,
    )


class NativeDirectoryEntry(DirectoryEntry):
    """Existing directory methods mapped to the public Provider directory contract."""

    def __init__(
        self,
        runtime: AppRuntime,
        *,
        authority: str,
        source: Callable[[], AbstractAsyncContextManager[DirectoryClient]],
    ) -> None:
        super().__init__(
            runtime, authority=authority, check_account=runtime.require_unscoped_account
        )
        self._dispatch = runtime
        self._source = source

    def candidate(self, person: DirectoryPerson) -> DirectoryCandidate:
        return directory_candidate(self.authority, person)

    async def find(self, query: str, limit: int) -> SearchPage:
        async def built_in(query: str, limit: int) -> SearchPage:
            async with self._source() as directory:
                result = await directory.search_async(query, limit=limit)
            return SearchPage(tuple(self.candidate(item) for item in result.items), result.has_more)

        with self._dispatch.pin():
            return await self.search(built_in, query=query, limit=limit)

    async def profiles(self, accounts: list[str]) -> tuple[LookupResult, ...]:
        async def built_in(keys: tuple[str, ...]) -> tuple[LookupResult, ...]:
            async with self._source() as directory:
                rows = await directory.batch_async(keys)
            return tuple(
                LookupResult(
                    row.person_key,
                    row.state,
                    self.candidate(row.person) if row.person is not None else None,
                )
                for row in rows
            )

        with self._dispatch.pin():
            return await self.lookup_many(built_in, accounts=accounts)

    async def find_one(self, key: str, *, by_account: bool) -> DirectoryCandidate:
        async def built_in(key: str, by_account: bool) -> DirectoryCandidate:
            async with self._source() as directory:
                person = await (
                    directory.resolve_async(person_key=key)
                    if by_account
                    else directory.resolve_async(user_id=key)
                )
            return self.candidate(person)

        with self._dispatch.pin():
            return await self.resolve(built_in, key, by_account=by_account)
