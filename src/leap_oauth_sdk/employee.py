"""Provider-neutral employee identity and the trusted adapter contract."""

import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from .cookie_session import CookieSession
from .errors import ConfigurationError, Forbidden


async def check_permission(result: None | Awaitable[None]) -> None:
    """Allow only normal completion of a guard. Reject accidental boolean policies."""
    if inspect.isawaitable(result):
        result = await result
    if result is not None:
        raise Forbidden("permission_denied", "Expected a successful authorization check")


class Request(Protocol):
    """Compatible with an ASGI framework request, including Starlette's Request."""

    @property
    def scope(self) -> Mapping[str, Any]: ...


def validate_key(value: object, name: str = "identity key") -> str:
    if not isinstance(value, str) or not value or value.strip() != value or not value.isprintable():
        raise ValueError(f"Expected a nonempty, exact {name}")
    return value


def validate_setting(value: object, name: str) -> str:
    try:
        return validate_key(value, name)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class User:
    """Display and account data. Never use an instance as proof of a login."""

    authority: str
    account: str
    display_name: str | None = None
    email: str | None = None
    avatar: str | None = None
    department_path: tuple[str, ...] = field(default=(), kw_only=True, compare=False)
    username: str | None = field(default=None, kw_only=True, compare=False)

    @property
    def label(self) -> str:
        """Primary display text. The exact account is only a last resort."""
        return (self.display_name or "").strip() or (self.email or "").strip() or self.account

    def __post_init__(self) -> None:
        validate_key(self.authority)
        validate_key(self.account)
        if self.username is not None:
            validate_key(self.username, "username")


@dataclass(frozen=True, slots=True)
class VerifiedEmployee:
    """Only a trusted provider may supply evidence to the current request."""

    user: User
    issued_at: int | None = field(default=None, kw_only=True)
    expires_at: int | None = None
    binding: str | None = field(default=None, repr=False)
    owner_check: Callable[[], bool] | None = field(default=None, repr=False)
    set_cookie: bytes | None = field(default=None, repr=False)
    cookie_session: CookieSession | None = field(default=None, kw_only=True, repr=False)
    clear_recovery: bytes | None = field(default=None, kw_only=True, repr=False)


class EmployeeProvider(Protocol):
    @property
    def authority(self) -> str: ...

    async def authenticate(self, request: Request) -> VerifiedEmployee: ...
