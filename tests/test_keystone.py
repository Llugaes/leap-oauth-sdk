import asyncio
import base64
import json
from dataclasses import FrozenInstanceError

import httpx
import pytest

from leap_oauth_sdk import Forbidden, InvalidResponse, ReauthRequired
from leap_oauth_sdk.keystone import KeystoneAuth, KeystoneUser

APP = (b"X-Keystone-App", b"reports")
USER = b"X-Keystone-User"
AUTH = KeystoneAuth(app_id="reports")


def encode(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def headers(username="case.user", **fields):
    payload = json.dumps({"username": username, **fields}, ensure_ascii=False)
    return [APP, (USER, encode(payload.encode()))]


def test_exact_account_and_optional_profile():
    raw = headers("Case.User1", display_name="同名", avatar="https://example.com/a")
    raw.extend([(b"X-Access-User", b"legacy"), (b"cookie", b"a"), (b"cookie", b"b")])
    user = AUTH.require_user(iter(raw))
    assert user == KeystoneUser(
        app_id="reports", username="Case.User1", display_name="同名", avatar="https://example.com/a"
    )
    with pytest.raises(FrozenInstanceError):
        user.username = "other"
    assert AUTH.require_user(headers(display_name=None, avatar=None)) == KeystoneUser(
        app_id="reports", username="case.user"
    )


def test_untrusted_extra_fields_cannot_set_privileges():
    user = AUTH.require_user(headers(is_owner=True, roles=["admin"], user_id="someone"))
    assert user == KeystoneUser(app_id="reports", username="case.user")
    assert not hasattr(user, "is_owner")
    assert not hasattr(user, "user_id")


@pytest.mark.parametrize("app_id", ["", "  ", "reports ", "x,y", "x\nz", None, 1])
def test_invalid_configuration(app_id):
    with pytest.raises(ValueError):
        KeystoneAuth(app_id=app_id)


def test_no_fallback_to_cookies_bearer_or_legacy_header(sso, browser_key, browser_claims):
    token = browser_key.sign(browser_claims())
    native = sso.verifier.verify(token)
    assert native.person_key == "feishu:user_id:UserOne"
    other = [(b"cookie", b"session=old"), (b"authorization", b"Bearer " + token.encode())]
    other.append((b"x-access-user", headers()[1][1]))
    with pytest.raises(ReauthRequired):
        AUTH.require_user([APP, *other])
    assert AUTH.require_user(headers() + other).username == "case.user"
    assert sso.verifier.verify(token).person_key == native.person_key


def test_no_lossy_mappings():
    with pytest.raises(TypeError):
        AUTH.require_user(dict(headers()))


@pytest.mark.parametrize("marker", [b"user", b"human"])
def test_explicit_employee(marker):
    raw = headers() + [(b"x-access-principal", marker)]
    assert AUTH.require_user(raw).username == "case.user"


def test_app_id_required_and_case_sensitive():
    with pytest.raises(InvalidResponse):
        AUTH.require_user(headers()[1:])
    with pytest.raises(Forbidden):
        KeystoneAuth(app_id="Reports").require_user(headers())


@pytest.mark.parametrize(
    "extra",
    [
        (b"x-keySTONE-APP", b"reports"),
        (b"X-keystone-user", headers()[1][1]),
        (b"x-keystone-app", b"other"),
    ],
)
def test_repeated_identity_header_rejected(extra):
    with pytest.raises(InvalidResponse):
        AUTH.require_user(headers() + [extra])


@pytest.mark.parametrize(
    "marker",
    [
        (b"x-access-principal", b"machine"),
        (b"x-keystone-agent-id", b"robot"),
        (b"x-access-principal", b"unknown"),
    ],
)
def test_only_employees_allowed(marker):
    with pytest.raises(Forbidden):
        AUTH.require_user([APP, marker])
    with pytest.raises(InvalidResponse):
        AUTH.require_user(headers() + [marker])


@pytest.mark.parametrize(
    "name",
    [None, 1, [], "", " ali", "ali ", "a\nb", "a\x00b", "a\x7fb", "a\u202eb", "a\u2028b"],
)
def test_username_rejected_without_normalization(name):
    with pytest.raises(InvalidResponse):
        AUTH.require_user(headers(name))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"!",
        b"xxxxx",
        headers()[1][1] + b"=",
        b"A" * 16385,
        encode(b"{}"),
        encode(b"[]"),
        encode(b"null"),
        encode(b'{"username":"\xff"}'),
        encode(b'{"username":"\\ud800"}'),
        encode(b'{"username":"a","username":"b"}'),
        encode(b'{"username":"a","avatar":false}'),
        encode(b'{"username":"a","display_name":3}'),
        encode(b'{"username":"a","extra":NaN}'),
        encode(b"[" * 3000 + b"]" * 3000),
    ],
)
def test_invalid_user_envelope(raw):
    with pytest.raises(InvalidResponse) as caught:
        AUTH.require_user([APP, (USER, raw)])
    assert caught.value.status == 502


async def test_isolated_request_state_and_streaming():
    original_state = {"other": "kept"}
    reached = asyncio.Event()
    identities = []

    async def app(scope, receive, send):
        assert scope["state"]["other"] == "kept"
        identities.append(scope["state"]["keystone_user"])
        if len(identities) == 2:
            reached.set()
        await asyncio.wait_for(reached.wait(), timeout=2)
        user = scope["state"]["keystone_user"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"hello ", "more_body": True})
        await send({"type": "http.response.body", "body": user.username.encode()})

    protected = AUTH.protect(app)

    async def shared_state(scope, receive, send):
        scope["state"] = original_state
        await protected(scope, receive, send)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=shared_state), base_url="https://app.example.com"
    ) as client:
        responses = await asyncio.gather(
            client.get("/", headers=headers("first")),
            client.post("/mcp", headers=headers("second")),
        )
    assert [response.text for response in responses] == ["hello first", "hello second"]
    assert original_state == {"other": "kept"}


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        ([], 401),
        ([(b"x-keystone-app", b"wrong"), headers()[1]], 403),
        ([APP, (USER, b"not-a-credential")], 502),
        (headers() + [APP], 502),
    ],
)
async def test_middleware_denies_before_dispatch(raw, status):
    async def app(scope, receive, send):
        pytest.fail("Protected app must not run")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=AUTH.protect(app)), base_url="https://app.example.com"
    ) as client:
        response = await client.post("/mcp", headers=raw)
    assert response.status_code == status
    assert response.json()["error"].startswith("keystone_")
    assert response.json()["retryable"] is False
    assert response.headers["cache-control"] == "no-store"
    assert response.headers.get("www-authenticate") == ("Bearer" if status == 401 else None)
    assert "not-a-credential" not in response.text


async def test_lifespan_forwarded_and_websocket_closed():
    messages = []

    async def app(scope, receive, send):
        assert scope["type"] == "lifespan"
        await send({"type": "lifespan.startup.complete"})

    async def send(message):
        messages.append(message)

    protected = AUTH.protect(app)
    await protected({"type": "lifespan"}, None, send)
    await protected({"type": "websocket"}, None, send)
    assert messages == [
        {"type": "lifespan.startup.complete"},
        {"type": "websocket.close", "code": 1008},
    ]


async def test_downstream_errors_are_not_handled_as_gateway_failures():
    async def app(scope, receive, send):
        raise Forbidden("local_role", "business denied")

    with pytest.raises(Forbidden, match="business denied"):
        await AUTH.protect(app)({"type": "http", "headers": headers()}, None, None)


async def test_missing_user_head_response():
    messages = []

    async def send(msg):
        messages.append(msg)

    async def app(scope, receive, send):
        pytest.fail("Protected app must not run")

    protected = AUTH.protect(app)
    await protected({"type": "http", "method": "HEAD"}, None, send)
    assert messages[0]["status"] == 401
    assert messages[1]["body"] == b""
    await protected({"type": "http", "method": "GET"}, None, send)
    length = int(dict(messages[0]["headers"])[b"content-length"])
    assert length == len(messages[3]["body"]) > 0
    with pytest.raises(ValueError, match="Unsupported ASGI scope"):
        await protected({"type": "unknown"}, None, send)
