"""Static discovery for same-origin Sakamoto OAuth resource declarations."""

import json
import os
import re
import unicodedata
from collections.abc import Awaitable, Callable, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from .errors import ConfigurationError
from .keystone.middleware import ASGIApp

_CLIENT_PATH = "/.well-known/sakamoto-client.json"
_METADATA_PATH = "/.well-known/oauth-protected-resource"
_MAX_DOCUMENT_BYTES = 5120
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_URI_PATH = re.compile(r"(?:[a-zA-Z0-9/._~!$&'()+,;=:@-]|%[a-fA-F0-9]{2})*")

type _Document = dict[str, str | list[str]]
type _Message = MutableMapping[str, Any]


def deployment_contact() -> str:
    """Keep the original contact for deployments that already advertise it."""
    if "APP_CONTACT" in os.environ:
        return os.environ["APP_CONTACT"]
    developer = os.environ.get("APP_DEVELOPER", "")
    if not _valid_username(developer):
        raise ConfigurationError("Expected APP_DEVELOPER or APP_CONTACT")
    return "username:" + developer


def _valid_username(value: str) -> bool:
    return len(value) <= 64 and bool(re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", value))


def https_url(value: object) -> tuple[str, str]:
    # Match the registration service's exact public HTTPS resource URL rules.
    error = ConfigurationError("Expected a canonical HTTPS URL")
    if (
        not isinstance(value, str)
        or not value.startswith("https://")
        or not value.isascii()
        or len(value) > 2048
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\?#" for char in value)
    ):
        raise error
    try:
        parts = urlsplit(value)
    except ValueError:
        raise error from None
    host = parts.hostname
    if not host or parts.netloc != host or len(host) > 253:
        raise error
    labels = host.split(".")
    if (
        len(labels) < 2
        or not any(char.isalpha() for char in labels[-1])
        or any(_DNS_LABEL.fullmatch(label) is None for label in labels)
        or _URI_PATH.fullmatch(parts.path) is None
    ):
        raise error
    try:
        segments = [unquote(segment, errors="strict") for segment in parts.path.split("/")]
    except UnicodeDecodeError:
        raise error from None
    if any(
        segment in {".", ".."}
        or any(char in "/\\%*" or unicodedata.category(char).startswith("C") for char in segment)
        for segment in segments
    ):
        raise error
    return f"https://{host}", parts.path


def _encode(document: _Document) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode("ascii")


def metadata_path(path: str) -> str:
    return _METADATA_PATH + ("" if path == "/" else path)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourceDeclaration:
    """Describe an application's native OAuth resources and optional same-origin callbacks.

    Mount the generated documents on the public application origin, outside its
    authentication middleware. The issuer registers resources and the application grants access.
    """

    issuer: str
    origin: str
    name: str
    contacts: Sequence[str]
    resources: Sequence[str]
    redirect_uris: Sequence[str] = ()

    def __post_init__(self) -> None:
        https_url(self.issuer)
        _, origin_path = https_url(self.origin)
        if origin_path:
            raise ConfigurationError("origin must not have a path")
        if not self.name.strip() or len(self.name) > 200:
            raise ConfigurationError("Expected an application name of up to 200 characters")
        if any(
            isinstance(values, str)
            for values in (self.contacts, self.resources, self.redirect_uris)
        ):
            raise ConfigurationError("Contacts, resources and callbacks require sequences")
        object.__setattr__(self, "contacts", tuple(self.contacts))
        object.__setattr__(self, "resources", tuple(self.resources))
        object.__setattr__(self, "redirect_uris", tuple(self.redirect_uris))
        if not 1 <= len(self.contacts) <= 20 or any(
            (
                "@" not in contact
                and not (contact.startswith("username:") and _valid_username(contact[9:]))
            )
            or len(contact) > 320
            or any(char.isspace() for char in contact)
            for contact in self.contacts
        ):
            raise ConfigurationError("Expected one to 20 contact emails or username references")
        if not (self.resources or self.redirect_uris):
            raise ConfigurationError("Expected at least one resource or callback")
        if len(self.resources) > 4 or len(self.resources) != len(set(self.resources)):
            raise ConfigurationError("Expected up to four distinct resources")
        if len(self.redirect_uris) > 20 or len(self.redirect_uris) != len(set(self.redirect_uris)):
            raise ConfigurationError("Expected up to 20 distinct callbacks")
        resource_paths = {self._app_path(uri) for uri in self.resources}
        callback_paths = {self._app_path(uri) for uri in self.redirect_uris}
        discovery_paths = {_CLIENT_PATH}
        for path in resource_paths:
            discovery_path = metadata_path(path)
            if len(self.origin + discovery_path) > 2048:
                raise ConfigurationError("Derived protected resource metadata URL is too long")
            discovery_paths.add(discovery_path)
        if (resource_paths | callback_paths) & discovery_paths:
            raise ConfigurationError("Resources and callbacks must not use their discovery paths")
        if len(_encode(self.manifest())) > _MAX_DOCUMENT_BYTES:
            raise ConfigurationError("Application manifest exceeds 5120 bytes")

    def _app_path(self, value: str) -> str:
        origin, path = https_url(value)
        if origin != self.origin or not path:
            raise ConfigurationError("Resource and callback URLs need an explicit same-origin path")
        return path

    @property
    def client_id(self) -> str:
        return self.origin + _CLIENT_PATH

    def manifest(self) -> _Document:
        # Initial registration selects native v2. A contract override would also
        # request a migration if this URL belonged to an older application.
        return {
            "client_id": self.client_id,
            "client_name": self.name,
            "contacts": list(self.contacts),
            "redirect_uris": list(self.redirect_uris),
            "resources": list(self.resources),
        }

    def metadata_url(self, resource: str) -> str:
        if resource not in self.resources:
            raise ConfigurationError("Resource is not declared by this application")
        return self.origin + metadata_path(self._app_path(resource))

    def metadata(self, resource: str) -> _Document:
        if resource not in self.resources:
            raise ConfigurationError("Resource is not declared by this application")
        return {"resource": resource, "authorization_servers": [self.issuer]}

    def middleware(self, app: ASGIApp) -> ASGIApp:
        """Serve the documents on exact GET/HEAD paths and delegate other requests."""
        documents = {_CLIENT_PATH: self.manifest()}
        for resource in self.resources:
            documents[metadata_path(self._app_path(resource))] = self.metadata(resource)
        return serve_documents(app, documents)


def serve_documents(app: ASGIApp, documents: dict[str, _Document]) -> ASGIApp:
    bodies = {path.encode("ascii"): _encode(document) for path, document in documents.items()}

    async def discovery(
        scope: _Message,
        receive: Callable[[], Awaitable[_Message]],
        send: Callable[[_Message], Awaitable[None]],
    ) -> None:
        if scope["type"] == "http" and scope.get("method") in {"GET", "HEAD"}:
            raw_path = scope.get("raw_path")
            if raw_path is None:
                path: str = scope["path"]
                # ASGI raw_path is optional. Decoded paths cannot prove exact URI encoding.
                if path.isascii() and "%" not in path:
                    raw_path = path.encode("ascii")
            body = bodies.get(raw_path) if isinstance(raw_path, bytes) else None
            if body is not None:
                headers = [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ]
                await send({"type": "http.response.start", "status": 200, "headers": headers})
                await send(
                    {
                        "type": "http.response.body",
                        "body": b"" if scope["method"] == "HEAD" else body,
                    }
                )
                return
        await app(scope, receive, send)

    return discovery
