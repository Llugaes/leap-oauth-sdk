"""Error taxonomy shared by every SDK call.

Callers only need to handle four categories. Each carries a stable ``code`` for logs and
API responses, and a suggested local HTTP ``status``. Messages never contain tokens,
response bodies or other credential material.
"""

from __future__ import annotations


class ConfigurationError(ValueError):
    """Invalid entry configuration. Fix it at startup, outside a user's login flow."""


class OAuthSDKError(Exception):
    """Base class. Prefer catching one of the four categories below."""

    status: int = 500
    upstream_status: int | None = None
    retryable: bool = False

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, message={self.message!r})"

    @property
    def requires_login(self) -> bool:
        """Only a rejected credential calls for a new login."""
        return isinstance(self, ReauthRequired)

    @property
    def unavailable(self) -> bool:
        """Keep credentials on all upstream failures. Only retryable permits a retry."""
        return self.status >= 500

    def to_dict(self) -> dict[str, str | bool]:
        """JSON body for the service's own error response; read by ``leap-sso.js``."""
        return {"error": self.code, "message": self.message, "retryable": self.retryable}

    @property
    def headers(self) -> dict[str, str]:
        """Suggested response headers (``Retry-After`` for retryable errors)."""
        return {"Retry-After": "1"} if self.retryable else {}


class Retryable(OAuthSDKError):
    """Temporary upstream condition: keep credentials and retry later (HTTP 503)."""

    status = 503
    retryable = True


class ReauthRequired(OAuthSDKError):
    """Credentials are invalid, expired or revoked: clear them and sign in again (HTTP 401)."""

    status = 401


class Forbidden(OAuthSDKError):
    """Identity is known but not allowed here: show a permission error, not a re-login (403)."""

    status = 403


class InvalidResponse(OAuthSDKError):
    """Upstream answered with an unexpected shape, or the SDK is misconfigured (HTTP 502)."""

    status = 502
