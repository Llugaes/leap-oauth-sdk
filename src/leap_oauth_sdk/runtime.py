"""Per-application provider selection. Only local code supplies executable operations."""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from importlib.metadata import entry_points
from types import MappingProxyType
from typing import Any, cast
from weakref import WeakKeyDictionary

from .errors import ConfigurationError, Retryable
from .keystone.middleware import ASGIApp
from .public_config import PublicConfig, Schedule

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
        self._providers: dict[str, Provider] = {}
        self._bound = ContextVar[_Pin | None](f"leap.auth.{app}", default=None)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._source: PublicConfig | None = None
        self._schedule: Schedule | None = None
        self._pid = 0
        self._revision: int = 0
        self._loaded: Dispatch | None = None

    def require(self, *operations: str) -> None:
        if not all(_NAME.fullmatch(op) for op in operations):
            raise ConfigurationError("Invalid authentication operation")
        with self._lock:
            if not self._requirements.issuperset(operations):
                self._requirements.update(operations)
                self._loaded = None

    def configure(
        self, source: PublicConfig | None, *, providers: tuple[Provider, ...] = ()
    ) -> None:
        """Configure local trust at startup. Downloaded documents cannot install code."""
        registry = {p.name: p for p in providers}
        if len(registry) != len(providers):
            raise ConfigurationError("Duplicate provider name")
        with self._lock:
            self._stop.set()
            self._stop = threading.Event()
            self._source = source
            self._providers = registry
            self._schedule = None
            self._loaded = None
            self._pid = self._revision = 0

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
        if source is None:
            return
        schedule = source.read(self.app, self._check, force=force)
        with self._lock:
            if source is self._source and (
                self._schedule is None or schedule.revision >= self._schedule.revision
            ):
                self._schedule = schedule

    def _poll(self, stop: threading.Event, interval: int) -> None:
        while not stop.wait(interval):
            try:
                self.refresh()
            except (ConfigurationError, Retryable):
                _LOG.warning("Provider configuration update unavailable for %s", self.app)

    def _start(self) -> None:
        with self._lock:
            source = self._source
            if source is None or self._pid == os.getpid():
                return
            # Start on first use, including after a pre-fork server has created workers.
            self.refresh(force=False)
            if source.poll_seconds:
                threading.Thread(
                    target=self._poll,
                    args=(self._stop, source.poll_seconds),
                    name=f"leap-config-{self.app}",
                    daemon=True,
                ).start()
            self._pid = os.getpid()

    def snapshot(self) -> Dispatch:
        bound = self._bound.get()
        if bound is not None and bound.active:
            return bound.selection
        if self._source is None:
            return _DEFAULT
        if self._pid != os.getpid():
            self._start()
        with self._lock:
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
