"""Standalone authorization-code sign-in. The application owns its local session."""

from __future__ import annotations

import asyncio
import hmac
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode

import httpx

from ..browser import AuthorizationRequest, prepare_authorization
from ..config import split_endpoint
from ..employee import Request, User, VerifiedEmployee, validate_setting
from ..errors import ConfigurationError, Forbidden, InvalidResponse, ReauthRequired, Retryable
from .identity import parse_profile

SessionReader = Callable[[Request], Awaitable[tuple[User, int] | tuple[User, int, int] | None]]


def _https(url: str, *, callback: bool = False) -> str:
    parsed = split_endpoint(validate_setting(url, "HTTPS URL"))
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in url
        or "#" in url
        or "\\" in url
        or any(ch.isspace() for ch in url)
        or (callback and parsed.port not in (None, 443))
        or (not callback and parsed.path not in ("", "/"))
    ):
        raise ConfigurationError("Expected a registered HTTPS endpoint")
    return url if callback else url.rstrip("/")


def _success(response: httpx.Response) -> None:
    if response.status_code == 200:
        return
    if response.status_code in (408, 429) or response.status_code >= 500:
        raise Retryable("keystone_unavailable", "Login service unavailable")
    if response.status_code == 403:
        raise Forbidden("keystone_access_denied", "Sign-in denied")
    if response.status_code in (400, 401):
        raise ReauthRequired("keystone_authorization_invalid", "Invalid authorization")
    raise InvalidResponse("keystone_response_invalid", "Unexpected login response")


class KeystoneWeb:
    """Server-side PKCE client and provider for an authenticated application session.

    Save the authorization request in the initiating browser's server-side session.
    The callback consumes that exact pending request atomically before any exchange.
    Store the returned User and a local expiry. For employment continuity
    also persist the verified sign-in time as the third item. Login conveys no Owner grant.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str,
        authority: str,
        load_session: SessionReader,
        redirect_uri: str | None = None,
        backchannel: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ):
        self._issuer = _https(issuer)
        self._client_id = validate_setting(client_id, "client ID")
        self._basic = httpx.BasicAuth(
            self._client_id, validate_setting(client_secret, "client secret")
        )
        self._authority = validate_setting(authority, "authority")
        self._load_session = load_session
        self._redirect = (
            {"redirect_uri": _https(redirect_uri, callback=True)}
            if redirect_uri is not None
            else {}
        )
        self._backend = self._issuer if backchannel is None else _https(backchannel)
        self._transport = transport

    @property
    def authority(self) -> str:
        return self._authority

    def start(self) -> AuthorizationRequest:
        def build_url(state: str, challenge: str) -> str:
            query = urlencode(
                {
                    "client_id": self._client_id,
                    "response_type": "code",
                    "scope": "profile",
                    "state": state,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    **self._redirect,
                }
            )
            return f"{self._issuer}/oauth/authorize?{query}"

        return prepare_authorization(build_url)

    def callback(
        self,
        code: str | None,
        *,
        state: str,
        consume: Callable[[], AuthorizationRequest | None],
        error: str | None = None,
    ) -> User:
        pending = consume()
        if pending is None or not state.isascii() or not hmac.compare_digest(pending.state, state):
            raise ReauthRequired("keystone_state_invalid", "Missing or mismatched browser state")
        if error is not None or not code:
            raise Forbidden("keystone_access_denied", "Sign-in denied")
        try:
            with httpx.Client(
                transport=self._transport, trust_env=False, follow_redirects=False
            ) as client:
                exchange = client.post(
                    self._backend + "/oauth/token",
                    auth=self._basic,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "code_verifier": pending.code_verifier,
                        **self._redirect,
                    },
                )
                _success(exchange)
                token = _access_token(exchange)
                profile = client.get(
                    self._backend + "/oauth/userinfo",
                    headers={"Authorization": "Bearer " + token},
                )
                _success(profile)
        except httpx.HTTPError:
            raise Retryable("keystone_unavailable", "Login service unavailable") from None
        account = parse_profile(profile.content, self._client_id)
        return User(
            self.authority,
            account.username,
            account.display_name,
            avatar=account.avatar,
            username=account.username,
        )

    async def callback_async(
        self,
        code: str | None,
        *,
        state: str,
        consume: Callable[[], AuthorizationRequest | None],
        error: str | None = None,
    ) -> User:
        return await asyncio.to_thread(
            self.callback, code, state=state, consume=consume, error=error
        )

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        session = await self._load_session(request)
        if session is None:
            raise ReauthRequired("keystone_login_required", "Local sign-in required")
        user, expires_at = session[:2]
        issued_at = session[2] if len(session) == 3 else None
        if (
            user.authority != self.authority
            or type(expires_at) is not int
            or issued_at is not None
            and (type(issued_at) is not int or not 0 < issued_at < expires_at)
        ):
            raise ReauthRequired("keystone_session_invalid", "Invalid local session")
        return VerifiedEmployee(user, expires_at=expires_at, issued_at=issued_at)


def _access_token(response: httpx.Response) -> str:
    try:
        body: Any = response.json()
        value = body["access_token"]
        if (
            isinstance(value, str)
            and value
            and value.isascii()
            and value.isprintable()
            and " " not in value
            and str(body.get("token_type", "Bearer")).lower() == "bearer"
        ):
            return value
    except (ValueError, RecursionError, KeyError, TypeError):
        pass
    raise InvalidResponse("keystone_token_invalid", "Invalid token response")
