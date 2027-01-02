"""Provider-dispatched browser credentials and employee sessions."""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field, replace
from time import time
from typing import Any, Literal, Protocol

from ._bearer import validate_token
from .browser import AuthorizationRequest, LogoutScope
from .cookie_session import CookieSession
from .directory import Candidate, GrantTarget, LookupResult, SakamotoDirectory, SearchPage
from .employee import EmployeeProvider, Request, User, VerifiedEmployee, validate_key
from .errors import Forbidden, InvalidResponse, ReauthRequired
from .native import DirectoryPerson, parse_person_key, select_native_profile, valid_user_id
from .web import WebSession


class Dispatch(Protocol):
    def call[**P, T](
        self, operation: str, default: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
    ) -> T: ...


@dataclass(frozen=True, slots=True)
class BrowserCredentials:
    """A verified browser sign-in with opaque credentials."""

    user: User
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: int
    auth_expires_at: int
    session_id: str
    client_id: str
    binding: str | None = field(default=None, repr=False)
    owner_check: Callable[[], bool] | None = field(default=None, repr=False)
    audience: str = ""
    issued_at: int | None = field(default=None, kw_only=True)

    def require_live(self) -> None:
        try:
            validate_token(self.access_token)
            validate_token(self.refresh_token)
            validate_key(self.session_id, "session ID")
            validate_key(self.client_id, "client ID")
            if self.binding is not None:
                validate_key(self.binding, "account binding")
            if self.owner_check is not None and not callable(self.owner_check):
                raise ValueError("Expected an Owner check")
        except ValueError as exc:
            raise InvalidResponse(
                "browser_credentials_invalid", "Invalid browser credentials"
            ) from exc
        if type(self.expires_at) is not int or type(self.auth_expires_at) is not int:
            raise InvalidResponse("browser_expiry_invalid", "Invalid browser expiry")
        if min(self.expires_at, self.auth_expires_at) <= time():
            raise ReauthRequired("browser_session_expired", "Browser session expired")

        from .employment import resolve_employee

        resolve_employee(self.user, issued_at=self.issued_at, check_time=True)

    def to_browser_payload(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "token_type": "Bearer",
            "expires_at": self.expires_at,
            "refresh_token": self.refresh_token,
        }

    @classmethod
    def from_web_session(
        cls, session: WebSession, *, client_id: str, owner_check: Callable[[], bool] | None = None
    ) -> "BrowserCredentials":
        return cls(
            session.user,
            session.access_token,
            session.refresh_token,
            session.expires_at,
            session.auth_expires_at or 0,
            session.identity.browser_session_id or "",
            client_id,
            session.identity.union_id,
            owner_check,
            session.identity.audience,
            issued_at=session.identity.issued_at,
        )


class BrowserEntry:
    """Select the browser implementation before interpreting provider credentials."""

    def __init__(self, runtime: Dispatch) -> None:
        self._runtime = runtime

    def start(
        self, default: Callable[[bool], AuthorizationRequest], *, explicit: bool = False
    ) -> AuthorizationRequest:
        return self._runtime.call("web.start", default, explicit)

    async def callback(
        self,
        default: Callable[[str, str], Awaitable[BrowserCredentials]],
        code: str,
        *,
        code_verifier: str,
        audience: str,
        client_id: str,
    ) -> BrowserCredentials:
        async def fallback(
            code: str, verifier: str, *, audience: str, client_id: str
        ) -> BrowserCredentials:
            return await default(code, verifier)

        value = await self._runtime.call(
            "web.callback", fallback, code, code_verifier, audience=audience, client_id=client_id
        )
        value.require_live()
        if value.audience != audience or value.client_id != client_id:
            raise ReauthRequired("browser_target_mismatch", "Unexpected browser target")
        return value

    async def logout(
        self,
        default: Callable[[str, LogoutScope], Awaitable[None]],
        access_token: str,
        *,
        scope: LogoutScope,
    ) -> None:
        await self._runtime.call("web.logout", default, access_token, scope)


@dataclass(frozen=True, slots=True)
class BrowserCookieAccess:
    """Application-owned cookie storage exposed to a browser provider."""

    load: Callable[[], CookieSession | None]
    save: Callable[[CookieSession, User], bytes]


@dataclass(frozen=True, slots=True)
class BrowserCookieProof:
    """The provider checked the current sign-in, possibly with rotated credentials."""

    credentials: BrowserCredentials
    original: CookieSession


class BrowserCookieProvider:
    """Produce the existing request-bound Auth proof from a provider cookie session."""

    credential_headers = frozenset({b"cookie"})

    def __init__(
        self,
        runtime: Dispatch,
        default: EmployeeProvider | None,
        *,
        access: Callable[[Request], BrowserCookieAccess],
        audience: str,
        client_id: str,
        directory: object = None,
        authority: str | None = None,
    ) -> None:
        self._runtime = runtime
        self._default = default
        self._access = access
        self._audience = audience
        self._client_id = client_id
        self.directory = directory
        self._authority = validate_key(
            authority
            if authority is not None
            else (default.authority if default is not None else ""),
            "browser authority",
        )

    @property
    def authority(self) -> str:
        return self._authority

    async def authenticate(self, request: Request) -> VerifiedEmployee:
        access = self._access(request)
        built_in: list[VerifiedEmployee] = []

        async def fallback(
            load: Callable[[], CookieSession | None], *, audience: str, client_id: str
        ) -> BrowserCookieProof | VerifiedEmployee:
            if self._default is None:
                raise ReauthRequired("browser_session_missing", "Missing browser session")
            verified = await self._default.authenticate(request)
            built_in.append(verified)
            return verified

        result = await self._runtime.call(
            "web.cookie", fallback, access.load, audience=self._audience, client_id=self._client_id
        )
        if built_in and result is built_in[0]:
            return built_in[0]
        if not isinstance(result, BrowserCookieProof):
            raise InvalidResponse(
                "browser_session_invalid", "Expected browser session verification"
            )
        before = access.load()
        credentials = result.credentials
        credentials.require_live()
        if (
            before is None
            or before != result.original
            or (
                credentials.user.account != before.subject_id
                or credentials.session_id != before.browser_session_id
                or credentials.user.authority != self.authority
                or credentials.audience != self._audience
                or credentials.client_id != self._client_id
                or before.auth_expires_at is None
                or before.auth_expires_at <= time()
            )
        ):
            raise ReauthRequired("browser_session_mismatch", "Unexpected browser session")
        after = replace(
            before,
            access_token=credentials.access_token,
            refresh_token=credentials.refresh_token,
            expires_at=credentials.expires_at,
            auth_expires_at=min(before.auth_expires_at, credentials.auth_expires_at),
        )
        return VerifiedEmployee(
            credentials.user,
            expires_at=min(after.expires_at, after.auth_expires_at or 0),
            binding=credentials.binding,
            issued_at=credentials.issued_at,
            owner_check=credentials.owner_check,
            set_cookie=access.save(after, credentials.user) if after != before else None,
            cookie_session=after,
        )


def sakamoto_account(account: str, kind: Literal["account", "binding"]) -> str:
    """The strict format used by existing Sakamoto role stores."""
    if kind == "account":
        parse_person_key(account)
    elif not valid_user_id(account):
        raise ValueError("Invalid identity binding")
    return account


def account_key(
    runtime: Dispatch, value: str, *, kind: Literal["account", "binding"] = "account"
) -> str:
    """Validate opaque persistent role keys without rewriting them."""
    exact = validate_key(value, kind)
    if runtime.call("identity.key", sakamoto_account, exact, kind) != exact:
        raise ValueError("Identity validator changed the role key")
    return exact


def sakamoto_cookie_access_expiry(
    access_token: str, expires_at: int, *, native_payload: bool
) -> int:
    """Force one refresh of an old encrypted cookie carrying a legacy access token."""
    if not native_payload and (not access_token or not select_native_profile(access_token)):
        return 0
    return expires_at


def sakamoto_refresh_credential(value: str) -> bool:
    return value.startswith("brt1.")


@dataclass(frozen=True, slots=True)
class DirectoryCandidate(Candidate):
    """An employee profile plus optional provider locator and binding for display."""

    locator: str | None = None
    binding: str | None = field(default=None, repr=False)


def directory_candidate(authority: str, person: DirectoryPerson) -> DirectoryCandidate:
    return DirectoryCandidate(
        User(
            authority,
            person.person_key,
            person.name,
            person.email,
            person.avatar_url,
            username=person.username,
        ),
        person.status,
        tuple(part.name for part in person.department_path if part.name),
        locator=person.user_id,
        binding=person.union_id,
        departments=person.department_path,
    )


class DirectoryEntry:
    """A reader that returns identities in an application's configured authority."""

    def __init__(
        self,
        runtime: Dispatch,
        *,
        authority: str,
        check_account: Callable[[str], str] | None = None,
    ) -> None:
        self._runtime = runtime
        self._check_account = check_account
        self.authority = validate_key(authority, "directory authority")

    def _check(self, candidate: Candidate) -> None:
        if self._check_account is not None:
            self._check_account(candidate.user.account)
        if candidate.user.authority != self.authority:
            raise InvalidResponse("directory_authority_mismatch", "Unexpected directory authority")

    async def search(
        self, default: Callable[[str, int], Awaitable[SearchPage]], *, query: str, limit: int
    ) -> SearchPage:
        page = await self._runtime.call("directory.search", default, query, limit)
        for item in page.items:
            self._check(item)
        return page

    async def lookup_many(
        self,
        default: Callable[[tuple[str, ...]], Awaitable[tuple[LookupResult, ...]]],
        *,
        accounts: Sequence[str],
    ) -> tuple[LookupResult, ...]:
        if isinstance(accounts, str) or len(accounts) > 100:
            raise ValueError("Expected a sequence of at most 100 accounts")
        keys = tuple(dict.fromkeys(accounts))
        rows = await self._runtime.call("directory.lookup", default, keys)
        if tuple(row.account for row in rows) != keys:
            raise InvalidResponse("directory_accounts_mismatch", "Unexpected directory accounts")
        for row in rows:
            if row.candidate is not None:
                self._check(row.candidate)
        return rows

    async def resolve(
        self,
        default: Callable[[str, bool], Awaitable[DirectoryCandidate]],
        key: str,
        *,
        by_account: bool,
    ) -> DirectoryCandidate:
        validate_key(key)
        candidate = await self._runtime.call("directory.resolve", default, key, by_account)
        self._check(candidate)
        if (candidate.user.account if by_account else candidate.locator) != key:
            raise InvalidResponse("directory_account_mismatch", "Unexpected resolved account")
        return candidate

    async def grant(
        self, default: Callable[[str], Awaitable[GrantTarget]], *, account: str
    ) -> GrantTarget:
        if self._check_account is not None:
            self._check_account(account)
        target = await self._runtime.call("directory.grant", default, validate_key(account))
        target.require_match(authority=self.authority, account=account)
        return target


class SiteDirectory:
    """Dispatch the standard site directory operations against an optional legacy reader."""

    def __init__(self, entry: DirectoryEntry, default: SakamotoDirectory | None = None) -> None:
        self.entry = entry
        self.authority = entry.authority
        self.default = default

    def _reader(self) -> SakamotoDirectory:
        if self.default is None:
            raise Forbidden("directory_unavailable", "Employee directory is not configured")
        return self.default

    async def search(self, *, query: str, limit: int) -> SearchPage:
        async def search(query: str, limit: int) -> SearchPage:
            return await self._reader().search(query=query, limit=limit)

        return await self.entry.search(search, query=query, limit=limit)

    async def lookup_many(self, *, accounts: Sequence[str]) -> tuple[LookupResult, ...]:
        async def lookup(accounts: tuple[str, ...]) -> tuple[LookupResult, ...]:
            return await self._reader().lookup_many(accounts=accounts)

        return await self.entry.lookup_many(lookup, accounts=accounts)

    async def resolve_for_grant(self, *, account: str) -> GrantTarget:
        async def grant(account: str) -> GrantTarget:
            return await self._reader().resolve_for_grant(account=account)

        return await self.entry.grant(grant, account=account)
