"""Business-side SDK for Sakamoto OAuth and Keystone gateway identity."""

from pathlib import Path

from .accounts import employee_account, employee_aliases, employee_subject
from .app_access import AppAccess, ResourceEndpoint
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
    SessionStore,
)
from .delegation import DelegatedToken, DelegationClient
from .device import DeviceClient, DeviceStart
from .directory import Candidate, DirectoryDepartment, GrantTarget, LookupResult, SearchPage
from .eligibility import EligibilityClient, EligibilityResult, EntitlementProbeDescriptor
from .employee import EmployeeProvider, User, VerifiedEmployee
from .employment import CompanyAccount, company_account, company_role_key, company_scope
from .errors import (
    ConfigurationError,
    Forbidden,
    InvalidResponse,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
)
from .facade import ApplicationAuth, Auth, EmployeeActor, EmployeeDirectory
from .mcp import MCPBinding
from .members import (
    JsonFileMemberStore,
    Member,
    MemberChange,
    MemberDirectory,
    MemberError,
    MemberPolicy,
    MemberService,
    MemberSnapshot,
    MemberStore,
    StoredMembers,
    version_conflict,
)
from .obo import delegated_token
from .principals import (
    PickerResult,
    PrincipalCandidate,
    PrincipalSelectionError,
    PrincipalStatus,
)
from .profiles import complete_profile, complete_profiles, user_profile
from .providers import BrowserCookie, KeystoneProvider, SakamotoProvider, StoredBrowser
from .public_config import PublicConfig
from .relay import RelayLogin
from .resource import (
    DelegatedActor,
    EntitlementProbe,
    RequestProof,
    Resource,
    ResourceBrowserVerifier,
    ResourceProvider,
    SakamotoResourceProvider,
    ServiceActor,
    audit_fields,
    require_proof,
)
from .resource_declaration import ResourceDeclaration
from .runtime import AppRuntime, Provider, for_app
from .shared import Roles, SharedTrust, role_key
from .tokens import (
    AccessTokenContext,
    AccessTokenVerifier,
    RegisteredClaimsPolicy,
    VerifiedTokenClaims,
)
from .web import WebAuth, WebSession

__version__ = "0.7.2.dev1"


def static_dir() -> Path:
    """Directory holding ``leap-sso.js``; mount it as static files in your web framework."""
    return Path(__file__).with_name("static")


__all__ = [
    "DEFAULT_TOKEN_VERSION",
    "ROTATION_IN_PROGRESS",
    "AccessTokenContext",
    "AccessTokenVerifier",
    "AppAccess",
    "AppRuntime",
    "ApplicationAuth",
    "Auth",
    "AuthorizationRequest",
    "BrowserClientConfig",
    "BrowserCookie",
    "BrowserSSO",
    "BrowserSession",
    "Candidate",
    "CompanyAccount",
    "ConfigurationError",
    "CookieCipher",
    "CookieCodec",
    "CookieRecoveryRequired",
    "CookieResolution",
    "CookieSession",
    "CookieSessionManager",
    "DelegatedActor",
    "DelegatedToken",
    "DelegationClient",
    "DeviceClient",
    "DeviceStart",
    "DirectoryDepartment",
    "EligibilityClient",
    "EligibilityResult",
    "EmployeeActor",
    "EmployeeDirectory",
    "EmployeeProvider",
    "EntitlementProbe",
    "EntitlementProbeDescriptor",
    "Forbidden",
    "GrantTarget",
    "InvalidResponse",
    "JsonFileMemberStore",
    "KeystoneProvider",
    "LeapAuthConfig",
    "LogoutScope",
    "LookupResult",
    "MCPBinding",
    "Member",
    "MemberChange",
    "MemberDirectory",
    "MemberError",
    "MemberPolicy",
    "MemberService",
    "MemberSnapshot",
    "MemberStore",
    "OAuthSDKError",
    "PickerResult",
    "PrincipalCandidate",
    "PrincipalSelectionError",
    "PrincipalStatus",
    "Provider",
    "PublicConfig",
    "ReauthRequired",
    "RegisteredClaimsPolicy",
    "RelayLogin",
    "RequestProof",
    "Resource",
    "ResourceBrowserVerifier",
    "ResourceDeclaration",
    "ResourceEndpoint",
    "ResourceProvider",
    "Retryable",
    "SakamotoProvider",
    "SakamotoResourceProvider",
    "SearchPage",
    "ServiceActor",
    "Roles",
    "SessionStore",
    "SharedTrust",
    "StoredBrowser",
    "StoredMembers",
    "User",
    "VerifiedEmployee",
    "VerifiedTokenClaims",
    "WebAuth",
    "WebSession",
    "__version__",
    "audit_fields",
    "classify_response",
    "complete_profile",
    "complete_profiles",
    "delegated_token",
    "company_account",
    "company_role_key",
    "company_scope",
    "employee_account",
    "employee_aliases",
    "employee_subject",
    "for_app",
    "require_proof",
    "role_key",
    "static_dir",
    "user_profile",
    "version_conflict",
]
