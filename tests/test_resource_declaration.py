import httpx
import pytest

from leap_oauth_sdk import ConfigurationError, ResourceDeclaration

ORIGIN = "https://app.example.com"
ISSUER = "https://auth.example.com"
MANIFEST = "/.well-known/sakamoto-client.json"
METADATA = "/.well-known/oauth-protected-resource"


def declared(**changes):
    return ResourceDeclaration(
        **{
            "issuer": ISSUER,
            "origin": ORIGIN,
            "name": "Example 名称",
            "contacts": ["owner@example.com"],
            "resources": [ORIGIN + "/api/", ORIGIN + "/mcp", ORIGIN + "/"],
            **changes,
        }
    )


async def fallback(scope, receive, send):
    await send({"type": "http.response.start", "status": 404, "headers": []})
    await send({"type": "http.response.body", "body": b"fallback"})


async def test_exact_paths_and_fixed_origin_with_valid_get_head_and_fallback():
    declaration = declared()
    transport = httpx.ASGITransport(app=declaration.middleware(fallback))
    async with httpx.AsyncClient(
        transport=transport, base_url="https://evil.example.com"
    ) as client:
        response = await client.get(MANIFEST, headers={"X-Forwarded-Host": "evil.example.com"})
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/json"
        assert response.json() == {
            "client_id": ORIGIN + MANIFEST,
            "client_name": "Example 名称",
            "contacts": ["owner@example.com"],
            "redirect_uris": [],
            "resources": [ORIGIN + "/api/", ORIGIN + "/mcp", ORIGIN + "/"],
        }
        manifest_head = await client.head(MANIFEST)
        assert manifest_head.content == b""
        assert manifest_head.headers["content-length"] == str(len(response.content))
        for suffix, resource in zip(("/api/", "/mcp", ""), declaration.resources, strict=True):
            assert declaration.metadata_url(resource) == ORIGIN + METADATA + suffix
            result = await client.get(METADATA + suffix)
            head = await client.head(METADATA + suffix)
            assert result.status_code == head.status_code == 200
            assert result.json() == {"resource": resource, "authorization_servers": [ISSUER]}
            assert result.headers["content-length"] == head.headers["content-length"]
            assert head.content == b""
        for path in (METADATA + "/api", METADATA + "/mcp/", METADATA + "/", "/api/"):
            result = await client.get(path)
            assert result.status_code == 404
        assert (await client.post(MANIFEST)).text == "fallback"


async def test_encoded_path_exact_even_when_decoded_paths_match():
    slug = ORIGIN + "/caf%C3%A9/"
    declaration = declared(resources=[slug])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=declaration.middleware(fallback)), base_url=ORIGIN
    ) as client:
        assert (await client.get(METADATA + "/caf%C3%A9/")).json()["resource"] == slug
        assert (await client.get(METADATA + "/caf%c3%a9/")).status_code == 404


async def test_raw_path_is_optional_for_unescaped_routes_and_lifespan_passes_through():
    messages = []

    async def send(message):
        messages.append(message)

    async def receive():
        raise AssertionError("Discovery does not consume a request body")

    async def app(scope, _receive, _send):
        assert scope == {"type": "lifespan"}
        await send({"type": "lifespan.startup.complete"})

    middleware = declared().middleware(app)
    await middleware({"type": "lifespan"}, receive, send)
    assert messages == [{"type": "lifespan.startup.complete"}]
    await middleware({"type": "http", "path": MANIFEST, "method": "GET"}, receive, send)
    assert messages[1]["status"] == 200


def test_manifest_copies_configuration_and_supports_same_origin_callbacks():
    callbacks = [ORIGIN + "/callback"]
    contacts = ["owner@example.com"]
    declaration = declared(redirect_uris=callbacks, contacts=contacts)
    contacts.clear()
    callbacks.clear()
    first = declaration.manifest()
    first["contacts"] = []
    manifest = declaration.manifest()
    assert manifest["contacts"] == ["owner@example.com"]
    assert manifest["redirect_uris"] == [ORIGIN + "/callback"]
    web_only = declared(resources=[], redirect_uris=[ORIGIN + "/callback"])
    assert web_only.manifest()["resources"] == []
    for method in (declaration.metadata, declaration.metadata_url):
        with pytest.raises(ConfigurationError, match="not declared"):
            method(ORIGIN + "/api")


@pytest.mark.parametrize(
    "resource",
    [
        "http://app.example.com/api",
        "https://APP.example.com/api",
        "https://app.example.com:443/api",
        "https://user@app.example.com/api",
        "https://evil.example.com/api",
        ORIGIN,
        ORIGIN + "/api?",
        ORIGIN + "/api#fragment",
        ORIGIN + "/api\\move",
        ORIGIN + "/api\n",
        ORIGIN + "/../api",
        ORIGIN + "/%2E/api",
        ORIGIN + "/encoded%2fslash",
        ORIGIN + "/too%2520far",
        ORIGIN + "/invalid%ff",
        ORIGIN + "/bare%",
        ORIGIN + "/api%00",
        ORIGIN + "/café",
        ORIGIN + "/*",
        ORIGIN + MANIFEST,
        ORIGIN + "/" + "x" * 2010,
    ],
)
def test_reject_invalid_resource_urls(resource):
    with pytest.raises(ConfigurationError):
        declared(resources=[resource])


@pytest.mark.parametrize(
    "changes",
    [
        {"origin": ORIGIN + "/"},
        {"origin": "https://127.0.0.1"},
        {"issuer": "http://auth.example.com"},
        {"issuer": "https://-auth.example.com"},
        {"issuer": "https://["},
        {"resources": [], "redirect_uris": []},
        {"resources": ORIGIN + "/api"},
        {"resources": [ORIGIN + "/api"] * 2},
        {"resources": [f"{ORIGIN}/{i}" for i in range(5)]},
        {"redirect_uris": ["https://evil.example.com/callback"]},
        {"redirect_uris": [ORIGIN + "/callback*"]},
        {"redirect_uris": [ORIGIN + "/callback"] * 2},
        {"redirect_uris": [ORIGIN + METADATA + "/api/"]},
        {"contacts": []},
        {"contacts": [""]},
        {"contacts": ["name @example.com"]},
        {"name": " "},
        {"resources": [f"{ORIGIN}/{i}/" + "a" * 1300 for i in range(4)]},
    ],
)
def test_reject_invalid_declarations(changes):
    with pytest.raises(ConfigurationError):
        declared(**changes)
