"""Provider selection for applications with established HTTP, storage or client contracts."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from functools import cached_property
from typing import Literal

from .cookie_session import CookieCipher, SessionStore
from .directory import LookupResult, SakamotoDirectory, validate_lookup_rows
from .employee import Request, User
from .errors import ConfigurationError
from .keystone.middleware import ASGIApp
from .portal_entry import PortalEntry
from .profiles import complete_profile, user_profile
from .resource_auth import (
    BROWSER_OPERATIONS,
    DIRECTORY_OPERATIONS,
    RESOURCE_ISSUER_OPERATION,
    RESOURCE_OPERATION,
    RESOURCE_REGISTRATION_OPERATION,
    ResourceAuth,
    ResourceBrowserAuth,
)
from .runtime import Binding, Dispatch, for_app
from .shared import SharedTrust
from .sites import BearerSite, BrowserConfiguration, StoredSite
from .web_entry import BrowserEntry, DirectoryEntry, SiteDirectory, account_key

# Validate every operation an application needs before accepting a new signed selection.
_FEATURES = {
    "cookie": (
        "web.start",
        "web.callback",
        "web.logout",
        "web.cookie",
        "identity.key",
        *DIRECTORY_OPERATIONS,
        "directory.grant",
        "resource.metadata",
    ),
    "stored": ("web.stored",),
    "bearer": ("web.bearer", "web.owner"),
    "resource": (RESOURCE_OPERATION, RESOURCE_ISSUER_OPERATION, RESOURCE_REGISTRATION_OPERATION),
    "browser": BROWSER_OPERATIONS,
    "directory": DIRECTORY_OPERATIONS,
    "portal": (
        RESOURCE_OPERATION,
        RESOURCE_ISSUER_OPERATION,
        RESOURCE_REGISTRATION_OPERATION,
        "resource.ensure",
        "identity.key",
        "web.credential",
        "device.credential",
        "device.start",
        "device.poll",
        "device.cancel",
        "device.refresh",
        "device.logout",
        "directory.authority",
        "directory.available",
        "directory.grant",
        *BROWSER_OPERATIONS,
        *DIRECTORY_OPERATIONS,
    ),
    "client": (
        "resource.policy",
        "resource.verify",
        "device.start",
        "device.poll",
        "device.refresh",
        "device.upgrade",
        "device.revoke",
        "delegation.exchange",
        "entitlement.probe",
        "entitlement.verify",
        "web.session",
        "directory.search",
        "directory.resolve",
        "directory.validate",
    ),
    "delegation": ("delegation.authorize", "external.exchange", "resource.ensure", "identity.key"),
}


class ExistingAccess:
    """Keep application-owned routes and sessions while selecting one provider per operation."""

    def __init__(
        self,
        app_id: str,
        *,
        trust: SharedTrust | None,
        features: tuple[str, ...],
        requires: tuple[str, ...],
        short_lived: bool,
    ) -> None:
        try:
            operations = tuple(op for key in features for op in _FEATURES[key])
        except KeyError as exc:
            raise ConfigurationError("Unknown application authentication feature") from exc
        self.runtime = for_app(app_id, requires=operations + requires)
        if {"portal", "resource", "client", "delegation"}.intersection(features):
            self.runtime.protect_unscoped_grants()
        if trust is not None:
            self.runtime.use_shared(trust, short_lived=short_lived)

    @cached_property
    def browser(self) -> BrowserEntry:
        return BrowserEntry(self.runtime)

    @cached_property
    def portal(self) -> PortalEntry:
        return PortalEntry(self.runtime)

    @cached_property
    def resource(self) -> ResourceAuth:
        return ResourceAuth(self.runtime.app)

    @cached_property
    def resource_browser(self) -> ResourceBrowserAuth:
        return ResourceBrowserAuth(self.resource)

    def directory(self, *, authority: str) -> DirectoryEntry:
        return DirectoryEntry(
            self.runtime, authority=authority, check_account=self.runtime.require_unscoped_account
        )

    async def site_profile(
        self, site: StoredSite | BearerSite, user: User, *, require_active: bool = False
    ) -> User:
        """Fill display fields for a verified site session. Never change its account."""
        if getattr(site, "authority", None) != user.authority:
            return user_profile(user)
        reader = getattr(site, "directory", None)
        if isinstance(site, StoredSite):
            reader = SakamotoDirectory(site.directory_client, authority=site.authority)
        if reader is None or not callable(getattr(reader, "lookup_many", None)):
            reader = SiteDirectory(self.directory(authority=user.authority))
        if getattr(reader, "authority", None) != user.authority:
            return user_profile(user)

        async def lookup(*, accounts: tuple[str, ...]) -> tuple[LookupResult, ...]:
            rows: tuple[LookupResult, ...] = await reader.lookup_many(accounts=accounts)
            validate_lookup_rows(rows)
            if require_active and any(
                row.candidate is None or row.candidate.status != "active" for row in rows
            ):
                return ()
            return rows

        return await complete_profile(user, lookup=lookup)

    async def site_owner_accounts(self, site: StoredSite) -> tuple[frozenset[str], bool]:
        """List signed site accounts for display, checking legacy issuer-only aliases."""
        with self.pin() as selected:
            if selected.provider is not None:
                owners = await self.runtime.central_owner_accounts_async(
                    None, authority=site.authority
                )
                return owners, True
            owners = await self.runtime.central_owner_accounts_async(
                site.directory_client, authority=site.directory_authority
            )
            aliases = frozenset(
                key for key in owners if self.runtime.is_central_owner(User(site.authority, key))
            )
            return aliases, aliases == owners

    def account_key(self, value: str, *, kind: Literal["account", "binding"] = "account") -> str:
        return account_key(self.runtime, value, kind=kind)

    def stored_site(
        self,
        settings: BrowserConfiguration,
        *,
        store: SessionStore,
        read_key: Callable[[Request], str | None],
        cipher: CookieCipher,
        directory_url: str | Callable[[], str],
        directory_token: str | Callable[[], str],
    ) -> Binding[StoredSite]:
        return self.runtime.bind(
            "web.stored",
            StoredSite,
            settings,
            store=store,
            read_key=read_key,
            cipher=cipher,
            directory_url=directory_url,
            directory_token=directory_token,
        )

    def bearer_site(self, settings: BrowserConfiguration) -> Binding[BearerSite]:
        return self.runtime.bind("web.bearer", BearerSite, settings)

    def middleware(self, app: ASGIApp) -> ASGIApp:
        return self.runtime.middleware(app)

    def pin(self) -> AbstractContextManager[Dispatch]:
        return self.runtime.pin()
