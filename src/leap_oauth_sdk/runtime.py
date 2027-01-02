"""Per-application provider selection. Only local code supplies executable operations."""

from __future__ import annotations

import inspect
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from importlib.metadata import entry_points
from types import MappingProxyType
from typing import Any, cast
from weakref import WeakKeyDictionary

from .employee import User, validate_key
from .employment import (
    company_account,
    company_role_key,
    company_scope,
    employment_policy,
)
from .errors import ConfigurationError, Forbidden, InvalidResponse, Retryable
from .keystone.middleware import ASGIApp
from .native import (
    NATIVE_TOKEN_VERSION,
    PERSON_KEY_PREFIX,
    DirectoryClient,
    NativeIdentity,
    native_owner_current,
    parse_person_key,
    valid_user_id,
)
from .public_config import PublicConfig, Schedule
from .shared import (
    RolePolicyV2,
    Roles,
    SharedState,
    SharedTrust,
    resolve_roles,
    role_key,
)

_LOG = logging.getLogger(__name__)
_NAME = re.compile(r"[a-z][a-z0-9._-]{0,79}")


@dataclass(frozen=True, slots=True)
class Provider:
    """Locally installed implementations of named, versioned SDK operations."""

    name: str
    operations: Mapping[str, Callable[..., Any]]

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name) or self.name == "sakamoto":
            raise ConfigurationError("Invalid or reserved provider name")
        if not self.operations or not all(
            _NAME.fullmatch(key) and callable(value) for key, value in self.operations.items()
        ):
            raise ConfigurationError("Invalid provider operations")
        object.__setattr__(self, "operations", MappingProxyType(dict(self.operations)))


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class Dispatch:
    """One immutable selection, safe to carry through a request or job."""

    revision: int = 0
    provider: Provider | None = None

    @property
    def name(self) -> str:
        return self.provider.name if self.provider else "sakamoto"

    def call[T, **P](
        self, operation: str, default: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
    ) -> T:
        if self.provider is None:
            return default(*args, **kwargs)
        handler = self.provider.operations.get(operation)
        if handler is None:
            raise ConfigurationError(f"Unsupported provider operation: {operation}")
        return cast(Callable[P, T], handler)(*args, **kwargs)


_DEFAULT = Dispatch()
_SEED = Dispatch(1)


@dataclass(slots=True)
class _Pin:
    selection: Dispatch
    active: bool = True


class Binding[T]:
    """Construct stateful clients once per selected revision, never per request."""

    def __init__(self, runtime: AppRuntime, factory: Callable[[Dispatch], T]) -> None:
        self._runtime = runtime
        self._factory = factory
        self._lock = threading.RLock()
        self._clients: WeakKeyDictionary[Dispatch, T] = WeakKeyDictionary()

    def current(self) -> T:
        selection = self._runtime.snapshot()
        with self._lock:
            if selection not in self._clients:
                self._clients[selection] = self._factory(selection)
            return self._clients[selection]


def _installed(app: str) -> tuple[Provider, ...]:
    """Only local deployments can opt in to an installed package's entry point."""
    allowed = os.getenv("LEAP_AUTH_PROVIDERS", "")
    if not allowed:
        return ()
    providers: list[Provider] = []
    for name in allowed.split(","):
        if not _NAME.fullmatch(name) or name == "sakamoto":
            raise ConfigurationError("Invalid provider allowlist")
        matches = tuple(entry_points(group="leap_oauth_sdk.providers", name=name))
        if len(matches) != 1:
            raise ConfigurationError("Missing or ambiguous local provider")
        provider = matches[0].load()(app)
        if not isinstance(provider, Provider) or provider.name != name:
            raise ConfigurationError("Provider registration mismatch")
        providers.append(provider)
    return tuple(providers)


class AppRuntime:
    """One selection per application. A configured remote never falls back to a login source."""

    def __init__(self, app: str) -> None:
        if not _NAME.fullmatch(app):
            raise ConfigurationError("Invalid authentication application name")
        self.app = app
        self._requirements: set[str] = set()
        self._unscoped_grants = False
        self._providers: dict[str, Provider] = {}
        self._bound = ContextVar[_Pin | None](f"leap.auth.{app}", default=None)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._shared: SharedState | None = None
        self._source: PublicConfig | None = None
        self._schedule: Schedule | None = None
        self._pid = 0
        self._revision: int = 0
        self._loaded: Dispatch | None = None

    def protect_unscoped_grants(self) -> None:
        """Reserve pre-existing native keys in stores without an authority column."""
        self._unscoped_grants = True

    def require_unscoped_account(self, account: str) -> str:
        """Reject a foreign principal before an existing flat ACL or allowlist is used."""
        if (
            self._unscoped_grants
            and self.snapshot().provider is not None
            and validate_key(account).casefold().startswith(PERSON_KEY_PREFIX)
        ):
            raise Forbidden("account_namespace_conflict", "Account belongs to the native directory")
        return account

    def require(self, *operations: str) -> None:
        if not all(_NAME.fullmatch(op) for op in operations):
            raise ConfigurationError("Invalid authentication operation")
        with self._lock:
            self._requirements.update(operations)
            # Adding a supported operation must preserve clients such as pending web logins.
            if self._loaded is not None and self._loaded.provider is not None:
                if not self._requirements.issubset(self._loaded.provider.operations):
                    self._loaded = None

    def configure(
        self, source: PublicConfig | None, *, providers: tuple[Provider, ...] = ()
    ) -> None:
        """Configure local trust at startup. Downloaded documents cannot install code."""
        registry = {p.name: p for p in providers}
        if len(registry) != len(providers):
            raise ConfigurationError("Duplicate provider name")
        with self._lock:
            if (
                source is not None
                and self._shared
                and source.public_key == self._shared.trust.roles_key
            ):
                raise ConfigurationError("Provider and roles require separate keys")
            self._stop.set()
            self._stop = threading.Event()
            # An explicit selection replaces only the login source. None is a full reset.
            if source is None:
                self._shared = None
            self._source = source
            self._providers = registry
            self._schedule = None
            self._loaded = None
            self._pid = self._revision = 0

    def use_shared(self, trust: SharedTrust, *, short_lived: bool = False) -> None:
        """Use independent signed rosters even with an explicit authentication manifest."""
        trust = replace(
            trust,
            location=os.getenv("LEAP_AUTH_SHARED_LOCATION", trust.location),
            roles_location=os.getenv("LEAP_AUTH_ROLES_LOCATION", trust.roles_location),
        )
        with self._lock:
            if self._source is not None and self._source.public_key == trust.roles_key:
                raise ConfigurationError("Provider and roles require separate keys")
            if self._shared is None:
                shared = SharedState(self.app, trust, short_lived)
                if self._source is None:
                    installed = _installed(self.app)
                    if installed:
                        self.configure(shared.strict_selection(), providers=installed)
                if self._pid:
                    self._stop.set()
                    self._stop = threading.Event()
                    self._pid = 0
                self._shared = shared
            elif self._shared.trust != trust:
                raise ConfigurationError("Conflicting shared trust for this application")
            elif short_lived and not self._pid:
                self._shared.short_lived = True

    def configuration_status(self) -> dict[str, str | int]:
        """Read the selected revision without forcing a download."""
        from . import __version__

        revision, provider, source = 0, "sakamoto", "local"
        try:
            selected = self.snapshot()
            revision, provider = selected.revision, selected.name
            if self._source is not None:
                source = "remote" if self._schedule and self._schedule.remote else "cache"
            elif self._shared is not None:
                active, source = self._shared.current()
                if active != revision:
                    source = "seed" if revision == 1 else "cache"
        except (ConfigurationError, Retryable):
            provider, source = "unavailable", "unavailable"
        policy = self._shared.policy() if self._shared else None
        return dict(
            revision=revision,
            provider=provider,
            source=source,
            sdk_version=__version__,
            roles_revision=policy.revision if policy else 0,
        )

    def configuration_headers(self) -> dict[str, str]:
        state = self.configuration_status()
        return {
            "X-Leap-Auth-Revision": str(state["revision"]),
            "X-Leap-Auth-Provider": str(state["provider"]),
            "X-Leap-Auth-Source": str(state["source"]),
            "X-Leap-Auth-SDK": str(state["sdk_version"]),
            "X-Leap-Auth-Roles": str(state["roles_revision"]),
        }

    def roles(
        self,
        user: User,
        *,
        platform_owner: bool = False,
        local_owner: bool = False,
        local_developer: bool = False,
        exclude_developer: bool = False,
    ) -> Roles:
        """Include central Owners and local roles. Developer grants are local only."""
        self.snapshot()
        return resolve_roles(
            user,
            self._shared.policy() if self._shared else None,
            platform_owner=platform_owner
            if not (self._shared and self._shared.trust.central_owners)
            else False,
            local_owner=local_owner,
            local_developer=local_developer,
            exclude_developer=exclude_developer,
        )

    def is_central_owner(self, user: User, *, platform_owner: bool = False) -> bool:
        """Check central Owner membership for an already authenticated employee."""
        return self.roles(user, platform_owner=platform_owner).central_owner

    def is_central_developer(self, user: User) -> bool:
        """Compatibility for older callers. Developer access is now business-local."""
        return False

    def refresh_roles_for_write(self) -> None:
        """Require a fresh active central roster before a privileged membership write."""
        shared = self._shared
        if shared is None or not shared.trust.central_owners:
            return
        shared.refresh_roles_for_write()
        employment = employment_policy(force=True)
        if employment is not None:
            policy = shared.policy()
            if policy is None or policy.revision != employment.roles_revision:
                raise Retryable("owner_accounts_mismatch", "Employment and owner revisions differ")
        if self._shared is not shared:
            raise Retryable("auth_roles_unavailable", "Central owner roster is unavailable")

    def _owner_roster(self) -> SharedState:
        shared = self._shared
        if shared is None or not shared.trust.central_owners or shared.trust.roles_version != 2:
            raise Retryable("owner_accounts_unavailable", "Central owner roster is unavailable")
        return shared

    def _owner_accounts_policy(
        self, reader: DirectoryClient | None, authority: str, shared: SharedState
    ) -> RolePolicyV2:
        try:
            validate_key(authority)
            if self.snapshot().provider is None:
                if not isinstance(reader, DirectoryClient):
                    raise ValueError("Invalid native reader")
                prefix = reader.config.issuer.rstrip("/") + "/feishu/"
                tenant = authority.removeprefix(prefix)
                if (
                    not authority.startswith(prefix)
                    or not valid_user_id(tenant)
                    or any(char in tenant for char in "/?#")
                ):
                    raise ValueError("Invalid native authority")
        except ValueError as exc:
            raise InvalidResponse(
                "owner_accounts_invalid", "Invalid owner directory authority"
            ) from exc
        if self._shared is not shared:
            raise Retryable("owner_accounts_unavailable", "Central owner roster is unavailable")
        policy = shared.policy()
        if not isinstance(policy, RolePolicyV2):
            raise Retryable("owner_accounts_unavailable", "Central owner roster is unavailable")
        return policy

    def _owner_accounts_result(
        self,
        reader: DirectoryClient | None,
        authority: str,
        shared: SharedState,
        policy: RolePolicyV2,
        payload: dict[str, Any],
    ) -> frozenset[str]:
        if not isinstance(cast(object, payload), dict):
            raise InvalidResponse("owner_accounts_invalid", "Invalid owner directory response")
        accounts = payload.get("accounts")
        revision = payload.get("revision")
        if (
            payload.keys() != {"revision", "authority", "accounts"}
            or type(revision) is not int
            or revision <= 0
            or payload.get("authority") != authority
            or not isinstance(accounts, list)
            or not accounts
        ):
            raise InvalidResponse("owner_accounts_invalid", "Invalid owner directory response")
        try:
            entries = cast(list[object], accounts)
            if not all(isinstance(account, str) for account in entries):
                raise ValueError("Invalid account")
            persons = cast(list[str], entries)
            native = self.snapshot().provider is None
            for account in persons:
                if native:
                    parse_person_key(account)
                else:
                    validate_key(account)
            unique = frozenset(persons)
        except (ValueError, TypeError) as exc:
            raise InvalidResponse(
                "owner_accounts_invalid", "Invalid owner directory response"
            ) from exc
        if len(unique) != len(persons):
            raise InvalidResponse("owner_accounts_invalid", "Invalid owner directory response")
        if not native and company_scope(authority):
            company = employment_policy()
            assert company is not None
            keys: set[str] = set()
            for name in unique:
                verified = company_account(User(authority, name, username=name))
                if verified is None:
                    raise Retryable("owner_accounts_mismatch", "Owner account is unverified")
                keys.add(company_role_key(verified))
            if (
                revision != policy.revision
                or revision != company.roles_revision
                or keys != set(company.owners)
                or not policy.owners.issuperset(company.owners.values())
                or len(company.owners) * 2 != len(policy.owners)
                or self._shared is not shared
                or shared.policy() != policy
            ):
                raise Retryable(
                    "owner_accounts_mismatch", "Owner directory and signed roster differ"
                )
            return unique
        required = frozenset(role_key(User(authority, account)) for account in unique)
        aliases = (
            frozenset(role_key(User(reader.config.issuer, account)) for account in unique)
            if native and reader is not None
            else frozenset[str]()
        )
        if (
            revision != policy.revision
            or not required <= policy.owners
            or not policy.owners <= required | aliases
        ):
            raise Retryable("owner_accounts_mismatch", "Owner directory and signed roster differ")
        if self._shared is not shared or shared.policy() != policy:
            raise Retryable("owner_accounts_mismatch", "Owner directory and signed roster differ")
        return unique

    def central_owner_accounts(
        self, reader: DirectoryClient | None, *, authority: str
    ) -> frozenset[str]:
        """Read verified owner accounts for a protected display; never use as authorization."""
        shared = self._owner_roster()
        with self.pin() as selected:
            policy = self._owner_accounts_policy(reader, authority, shared)
            if selected.provider is None:
                assert reader is not None
                payload = reader._send("GET", "/central-owners")  # pyright: ignore[reportPrivateUsage]
            else:
                payload = self._provider_accounts(selected.provider, authority)
                if inspect.isawaitable(payload):
                    if inspect.iscoroutine(payload):
                        payload.close()
                    raise ConfigurationError("Owner directory requires an async reader")
            return self._owner_accounts_result(reader, authority, shared, policy, payload)

    async def central_owner_accounts_async(
        self, reader: DirectoryClient | None, *, authority: str
    ) -> frozenset[str]:
        """Asynchronously read verified owner accounts for a protected display."""
        shared = self._owner_roster()
        with self.pin() as selected:
            policy = self._owner_accounts_policy(reader, authority, shared)
            if selected.provider is None:
                assert reader is not None
                payload = await reader._send_async("GET", "/central-owners")  # pyright: ignore[reportPrivateUsage]
            else:
                payload = self._provider_accounts(selected.provider, authority)
                if inspect.isawaitable(payload):
                    payload = await payload
            return self._owner_accounts_result(reader, authority, shared, policy, payload)

    @staticmethod
    def _provider_accounts(provider: Provider, authority: str) -> Any:
        read = provider.operations.get("directory.owners")
        if read is None:
            raise Retryable("owner_accounts_unavailable", "Owner directory is unavailable")
        return read(authority=authority)

    def _native_roster_owner(self, identity: NativeIdentity) -> bool:
        authority = f"{identity.issuer.rstrip('/')}/feishu/{identity.feishu_tenant}"
        if self.is_central_owner(User(authority, identity.person_key, username=identity.username)):
            return True
        trust = self._shared.trust if self._shared else None
        return bool(
            trust
            and not company_scope(authority)
            and trust.single_tenant_authority == authority
            and self.is_central_owner(
                User(identity.issuer, identity.person_key, username=identity.username)
            )
        )

    @staticmethod
    def _valid_native_identity(identity: object) -> bool:
        if not isinstance(identity, NativeIdentity):
            return False
        try:
            matches_subject = parse_person_key(identity.person_key) == identity.user_id
        except ValueError:
            return False
        claims = identity.raw_claims
        now = time.time()
        return bool(
            matches_subject
            and identity.issuer
            and identity.issuer == claims.get("iss")
            and identity.audience
            and identity.audience == claims.get("aud")
            and identity.feishu_tenant
            and identity.feishu_tenant == claims.get("feishu_tenant")
            and identity.person_key == claims.get("sub")
            and identity.username == claims.get("username")
            and identity.status in {"active", "unknown"}
            and isinstance(claims.get("person"), dict)
            and claims["person"].get("user_id") == identity.user_id
            and claims["person"].get("status") == identity.status
            and claims.get("ver") == NATIVE_TOKEN_VERSION
            and all(
                type(value) is int
                for value in (identity.issued_at, identity.not_before, identity.expires_at)
            )
            and identity.issued_at <= now
            and identity.not_before <= now < identity.expires_at
            and claims.get("iat") == identity.issued_at
            and claims.get("nbf") == identity.not_before
            and claims.get("exp") == identity.expires_at
            and claims.get("purpose") == identity.purpose
            and claims.get("client_id") == identity.client_id
            and claims.get("act") == identity.actor
            and claims.get("source") == identity.source
        )

    def is_native_owner(self, identity: NativeIdentity, *, platform_owner: bool = False) -> bool:
        """Evaluate a verified direct employee, never a delegated or probe token."""
        if not self._valid_native_identity(identity) or self.snapshot().provider is not None:
            return False
        if (
            identity.purpose != "access"
            or identity.source.get("channel") != "feishu_oauth"
            or identity.actor is not None
            or "act" in identity.raw_claims
            or "parent_jti" in identity.raw_claims
        ):
            return False
        if self._shared and self._shared.trust.central_owners:
            return native_owner_current(identity, check_roster=False) and self._native_roster_owner(
                identity
            )
        return platform_owner is True and native_owner_current(identity)

    def is_native_owner_probe(
        self, identity: NativeIdentity, *, platform_owner: bool = False
    ) -> bool:
        """Evaluate installation eligibility only, never business access."""
        if not self._valid_native_identity(identity) or self.snapshot().provider is not None:
            return False
        actor = identity.actor
        if (
            identity.purpose != "entitlement_probe"
            or identity.source.get("channel") != "obo"
            or actor is None
            or actor.get("type") != "obo"
            or actor.get("sub") != identity.client_id
            or "act" in actor
            or not actor.get("parent_aud")
            or not actor.get("parent_jti")
            or "sakamoto_platform_owner" in identity.raw_claims
            or identity.raw_claims.get("sakamoto_platform_owner_probe") is not True
        ):
            return False
        if self._shared and self._shared.trust.central_owners:
            return native_owner_current(identity, check_roster=False) and self._native_roster_owner(
                identity
            )
        return platform_owner is True and native_owner_current(identity)

    def is_central_owner_key(self, digest: str) -> bool:
        """Protect a managed roster entry. This check cannot authenticate an actor."""
        self.snapshot()
        policy = self._shared.policy() if self._shared else None
        return policy is not None and digest in policy.owners

    def bind[T, **P](
        self, operation: str, default: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
    ) -> Binding[T]:
        self.require(operation)
        return Binding(self, lambda selection: selection.call(operation, default, *args, **kwargs))

    def middleware(self, app: ASGIApp) -> ASGIApp:
        """Pin a revision for the whole request, including asynchronous continuations."""

        async def wrapped(scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            try:
                selection = self.snapshot()
            except (Retryable, ConfigurationError):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 503,
                        "headers": [(b"cache-control", b"no-store"), (b"retry-after", b"5")],
                    }
                )
                await send({"type": "http.response.body", "body": b"auth_config_unavailable"})
                return
            with self._pin(selection):
                await app(scope, receive, send)

        return wrapped

    def _resolve(self, name: str, revision: int) -> Dispatch:
        if name == "sakamoto":
            return Dispatch(revision)
        provider = self._providers.get(name)
        if provider is None:
            raise ConfigurationError("Selected provider is not installed")
        missing = self._requirements.difference(provider.operations)
        if missing:
            raise ConfigurationError("Missing provider operations: " + ", ".join(sorted(missing)))
        return Dispatch(revision, provider)

    def _check(self, name: str) -> None:
        self._resolve(name, 0)

    def refresh(self, *, force: bool = True) -> None:
        """Read the verified schedule. The periodic refresh fetches outside the request lock."""
        with self._lock:
            source = self._source
            shared = self._shared
        if shared is not None:
            shared.update(force=force, roles_only=source is not None)
        if source is not None:
            self._refresh_source(source, force=force)

    def _refresh_source(self, source: PublicConfig, *, force: bool) -> None:
        schedule = source.read(self.app, self._check, force=force)
        with self._lock:
            if source is self._source and (
                self._schedule is None or schedule.revision >= self._schedule.revision
            ):
                self._schedule = schedule

    def _poll(self, interval: int, refresh: Callable[[], None], *, immediate: bool) -> None:
        stop = self._stop

        def run() -> None:
            if not immediate and stop.wait(interval):
                return
            while not stop.is_set():
                try:
                    refresh()
                except (ConfigurationError, Retryable):
                    _LOG.warning("Configuration update unavailable for %s", self.app)
                if stop.wait(interval):
                    break

        threading.Thread(target=run, name=f"leap-config-{self.app}", daemon=True).start()

    def _start(self) -> None:
        with self._lock:
            source, shared = self._source, self._shared
            if self._pid == os.getpid():
                return
            short_lived = shared is not None and shared.short_lived
            if shared is not None:
                shared.update(
                    force=False, cache_only=not short_lived, roles_only=source is not None
                )
            if source is not None:
                self._refresh_source(source, force=False)
            if not short_lived:
                if source is not None and source.poll_seconds:
                    self._poll(
                        source.poll_seconds,
                        lambda: self._refresh_source(source, force=True),
                        immediate=False,
                    )
                if shared is not None:
                    self._poll(
                        shared.trust.poll_seconds,
                        lambda: shared.update(force=True, roles_only=source is not None),
                        immediate=True,
                    )
            self._pid = os.getpid()

    def snapshot(self) -> Dispatch:
        bound = self._bound.get()
        if bound is not None and bound.active:
            return bound.selection
        if self._source is None and self._shared is None:
            return _DEFAULT
        if self._pid != os.getpid():
            self._start()
        with self._lock:
            if self._source is None and self._shared is not None:
                revision, _ = self._shared.current()
                if revision == 1:
                    return _SEED
                if self._loaded is None or revision != self._loaded.revision:
                    self._loaded = Dispatch(revision)
                return self._loaded
            if self._schedule is None:
                raise Retryable("auth_config_unavailable", "No trusted provider configuration")
            selected = self._schedule.active(int(time.time()))
            if selected.revision < self._revision:
                raise Retryable("auth_config_clock", "Provider activation clock moved backwards")
            self._revision = selected.revision
            if self._loaded is None or self._revision != self._loaded.revision:
                self._loaded = self._resolve(selected.provider, self._revision)
            return self._loaded

    @contextmanager
    def pin(self) -> Generator[Dispatch]:
        """Keep all decisions in one operation on the same revision, including across awaits."""
        with self._pin(self.snapshot()) as selection:
            yield selection

    @contextmanager
    def _pin(self, selection: Dispatch) -> Generator[Dispatch]:
        pin = _Pin(selection)
        token = self._bound.set(pin)
        try:
            yield selection
        finally:
            pin.active = False
            self._bound.reset(token)

    def call[T, **P](
        self, operation: str, default: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
    ) -> T:
        return self.snapshot().call(operation, default, *args, **kwargs)


_apps: dict[str, AppRuntime] = {}
_apps_lock = threading.RLock()


def for_app(app: str, *, requires: tuple[str, ...] = ()) -> AppRuntime:
    """Return the process-wide runtime. Without a configured manifest there is no IO."""
    with _apps_lock:
        if app not in _apps:
            runtime = AppRuntime(app)
            source = PublicConfig.from_env()
            runtime.configure(source, providers=_installed(app) if source else ())
            _apps[app] = runtime
        result = _apps[app]
    if requires:
        result.require(*requires)
    return result
