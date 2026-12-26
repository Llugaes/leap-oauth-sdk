"""Business-side SDK for Sakamoto OAuth and Keystone gateway identity."""

from pathlib import Path

from .browser import (
    ROTATION_IN_PROGRESS,
    AuthorizationRequest,
    BrowserSession,
    BrowserSSO,
    LogoutScope,
    classify_response,
)
from .config import DEFAULT_TOKEN_VERSION, BrowserClientConfig, LeapAuthConfig
from .cookie_session import (
    CookieCipher,
    CookieCodec,
    CookieRecoveryRequired,
    CookieResolution,
    CookieSession,
    CookieSessionManager,
)
from .directory import Candidate, DirectoryDepartment, GrantTarget, LookupResult, SearchPage
from .employee import EmployeeProvider, User, VerifiedEmployee
from .errors import Forbidden, InvalidResponse, OAuthSDKError, ReauthRequired, Retryable
from .facade import Auth, EmployeeActor, EmployeeDirectory
from .members import (
    JsonFileMemberStore,
    Member,
    MemberChange,
    MemberError,
    MemberPolicy,
    MemberService,
    MemberSnapshot,
    MemberStore,
    StoredMembers,
    version_conflict,
)
from .principals import (
    PickerResult,
    PrincipalCandidate,
    PrincipalDirectory,
    PrincipalSelectionError,
    PrincipalStatus,
)
from .providers import BrowserCookie, KeystoneProvider, SakamotoProvider
from .tokens import (
    AccessTokenContext,
    AccessTokenVerifier,
    RegisteredClaimsPolicy,
    VerifiedTokenClaims,
)

__version__ = "0.6.0.dev4"


def static_dir() -> Path:
    """Directory holding ``leap-sso.js``; mount it as static files in your web framework."""
    return Path(__file__).with_name("static")


__all__ = [
    "DEFAULT_TOKEN_VERSION",
    "ROTATION_IN_PROGRESS",
    "AccessTokenContext",
    "AccessTokenVerifier",
    "Auth",
    "AuthorizationRequest",
    "BrowserClientConfig",
    "BrowserCookie",
    "BrowserSSO",
    "BrowserSession",
    "Candidate",
    "CookieCipher",
    "CookieCodec",
    "CookieRecoveryRequired",
    "CookieResolution",
    "CookieSession",
    "CookieSessionManager",
    "DirectoryDepartment",
    "EmployeeActor",
    "EmployeeDirectory",
    "EmployeeProvider",
    "Forbidden",
    "GrantTarget",
    "InvalidResponse",
    "JsonFileMemberStore",
    "KeystoneProvider",
    "LeapAuthConfig",
    "LogoutScope",
    "LookupResult",
    "Member",
    "MemberChange",
    "MemberError",
    "MemberPolicy",
    "MemberService",
    "MemberSnapshot",
    "MemberStore",
    "OAuthSDKError",
    "PickerResult",
    "PrincipalCandidate",
    "PrincipalDirectory",
    "PrincipalSelectionError",
    "PrincipalStatus",
    "ReauthRequired",
    "RegisteredClaimsPolicy",
    "Retryable",
    "SakamotoProvider",
    "SearchPage",
    "StoredMembers",
    "User",
    "VerifiedEmployee",
    "VerifiedTokenClaims",
    "__version__",
    "classify_response",
    "static_dir",
    "version_conflict",
]
