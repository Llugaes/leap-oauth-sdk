import hashlib
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from role_console.mirror import Mirror, MirrorError

URL = "https://mirror.example.test/leap-auth/v1/roles.jws"
HEADERS = {"Content-Type": "application/jose", "Cache-Control": "no-store"}
MISSING = {"detail": "missing_document"}


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def make_mirror(key, request):
    def make(handle):
        mirror = Mirror(URL, key, transport=httpx.MockTransport(handle))
        request.addfinalizer(mirror.close)
        return mirror

    return make


def document(key, revision, *, typ="leap-roles-v1", **changes):
    now = int(time.time())
    claims = {
        "revision": revision,
        "provider": "sakamoto",
        "effective_at": now - 120,
        "expires_at": now + 120,
        "owners": [],
        "developers": [],
        "apps": {},
    }
    return jwt.encode(claims | changes, key, algorithm="EdDSA", headers={"typ": typ}).encode()


def reply(current):
    if current is None:
        return httpx.Response(404, json=MISSING)
    return httpx.Response(200, headers=HEADERS, content=current)


def test_read_accepts_expired_history_and_explicit_missing(make_mirror, key):
    old = document(key, 2, expires_at=int(time.time()) - 60)
    mirror = make_mirror(lambda request: reply(old))
    assert mirror.read() == old
    assert make_mirror(lambda request: reply(None)).read() is None


@pytest.mark.parametrize(
    "old_fields",
    [
        {"developers": ["d" * 64]},
        {"apps": {"alpha": {"owners": ["a" * 64], "developers": [], "exclude_developers": []}}},
    ],
)
def test_retired_role_bytes_are_readable_but_never_written(make_mirror, key, old_fields):
    previous = document(key, 2, **old_fields)
    candidate = document(key, 3, **old_fields)
    calls = []

    def handle(request):
        calls.append(request.method)
        return reply(previous)

    mirror = make_mirror(handle)
    assert mirror.read() == previous
    with pytest.raises(MirrorError, match="^mirror_retired_roles$"):
        mirror.publish(previous, candidate)
    assert calls == ["GET"]


@pytest.mark.parametrize(
    "url",
    [
        "http://host.example.test/roles.jws",
        "https:///roles.jws",
        "https://user:secret@host.example.test/roles.jws",
        "https://@host.example.test/roles.jws",
        "https://host.example.test:65536/roles.jws",
        "https://host.example.test/roles.jws?",
        "https://host.example.test/roles.jws#",
        "https://host.example.test/roles.jws?token=secret",
        "https://host.example.test/roles.jws#evidence",
        "https://host.example.test/provider.jws",
    ],
)
def test_requires_fixed_https_roles_url(key, url):
    with pytest.raises(MirrorError, match="^mirror_invalid_url$"):
        Mirror(url, key)


@pytest.mark.parametrize(
    ("status", "detail"),
    [(404, "not_found"), (500, "missing_document"), (403, "missing_document")],
)
def test_other_status_does_not_look_missing(make_mirror, status, detail):
    mirror = make_mirror(lambda request: httpx.Response(status, json={"detail": detail}))
    with pytest.raises(MirrorError, match="^mirror_read_rejected$"):
        mirror.read()


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Type": "application/jose", "Cache-Control": "no-store-other"},
        {"Content-Type": "text/html", "Cache-Control": "no-store"},
        HEADERS | {"Content-Encoding": "gzip"},
    ],
)
def test_rejects_unexpected_download_headers(make_mirror, key, headers):
    class UnreadBody(httpx.SyncByteStream):
        def __iter__(self):
            pytest.fail("download body should be rejected before reading")

    mirror = make_mirror(lambda request: httpx.Response(200, headers=headers, stream=UnreadBody()))
    with pytest.raises(MirrorError, match="^mirror_invalid_response$"):
        mirror.read()


def test_download_limit_stops_streaming(make_mirror):
    class LargeBody(httpx.SyncByteStream):
        def __iter__(self):
            yield b"x" * 65_536
            yield b"x"
            pytest.fail("read continued past its size limit")

    mirror = make_mirror(lambda request: httpx.Response(200, headers=HEADERS, stream=LargeBody()))
    with pytest.raises(MirrorError, match="^mirror_document_too_large$"):
        mirror.read()


@pytest.mark.parametrize(
    "corruption", ["wrong-signing-key", "malformed", "wrong-version", "bad-roles", "bootstrap"]
)
def test_read_verifies_signature_and_v1_shape(make_mirror, key, corruption):
    bad = {
        "wrong-signing-key": document(Ed25519PrivateKey.generate(), 2),
        "malformed": b"not a compact JWS",
        "wrong-version": document(key, 2, typ="leap-roles-v2"),
        "bad-roles": document(key, 2, owners={"admin": True}),
        "bootstrap": document(key, 1),
    }[corruption]
    mirror = make_mirror(lambda request: reply(bad))
    with pytest.raises(MirrorError, match="^mirror_invalid_document$"):
        mirror.read()


@pytest.mark.parametrize("first_publish", [True, False])
def test_signed_cas_and_exact_byte_idempotence(make_mirror, key, first_publish):
    previous = None if first_publish else document(key, 2, expires_at=int(time.time()) - 60)
    data = document(key, 2 if first_publish else 3)
    current = previous
    calls = []

    def handle(request):
        nonlocal current
        assert str(request.url) == URL
        calls.append(request.method)
        if request.method == "GET":
            assert request.headers["Cache-Control"] == "no-cache"
            return reply(current)

        assert request.method == "PUT"
        assert request.headers["Content-Type"] == "application/jose"
        assert request.content == data
        proof = jwt.decode(
            request.headers["X-Leap-Publish"],
            key.public_key(),
            algorithms=["EdDSA"],
            audience="leap-config-replica-v1",
            issuer="leap-config-publisher",
            options={"require": ["iat", "exp", "sub", "previous", "sha256"]},
        )
        assert proof["sub"] == "roles"
        assert 0 < proof["exp"] - proof["iat"] <= 120
        assert proof["previous"] == (hashlib.sha256(previous).hexdigest() if previous else "")
        assert proof["sha256"] == hashlib.sha256(data).hexdigest()
        current = data
        return httpx.Response(204)

    mirror = make_mirror(handle)
    mirror.publish(previous, data)
    mirror.publish(previous, data)
    assert current == data
    assert calls == ["GET", "PUT", "GET", "GET"]


def test_already_installed_expired_bytes_are_idempotent(make_mirror, key):
    expired = document(key, 2, expires_at=int(time.time()) - 60)

    def handle(request):
        assert request.method == "GET"
        return reply(expired)

    make_mirror(handle).publish(None, expired)


@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("stale-previous", "mirror_revision_conflict"),
        ("missing-previous", "mirror_revision_conflict"),
        ("gap", "mirror_revision_conflict"),
        ("expired", "mirror_invalid_document"),
        ("future", "mirror_invalid_document"),
        ("wrong-key", "mirror_invalid_document"),
    ],
)
def test_refuses_bad_write_before_sending_proof(make_mirror, key, fault, code):
    old = document(key, 2)
    now = int(time.time())
    previous, candidate = {
        "stale-previous": (document(key, 2, expires_at=now + 121), document(key, 3)),
        "missing-previous": (None, document(key, 3)),
        "gap": (old, document(key, 4)),
        "expired": (old, document(key, 3, expires_at=now)),
        "future": (old, document(key, 3, effective_at=now + 60)),
        "wrong-key": (old, document(Ed25519PrivateKey.generate(), 3)),
    }[fault]

    def handle(request):
        assert request.method == "GET"
        return reply(old)

    with pytest.raises(MirrorError, match=f"^{code}$"):
        make_mirror(handle).publish(previous, candidate)


def test_competing_publish_between_get_and_put_is_not_retried(make_mirror, key):
    previous = current = document(key, 2)
    data = document(key, 3)
    other = document(key, 3, expires_at=int(time.time()) + 121)
    calls = []

    def handle(request):
        nonlocal current
        calls.append(request.method)
        if request.method == "GET":
            return reply(current)
        assert request.method == "PUT"
        current = other
        return httpx.Response(409)

    with pytest.raises(MirrorError, match="^mirror_revision_conflict$"):
        make_mirror(handle).publish(previous, data)
    assert current == other
    assert calls == ["GET", "PUT"]


@pytest.mark.parametrize(
    ("result", "committed"), [(None, True), (None, False), (204, False), (504, True), (504, False)]
)
def test_terminal_readback_after_put(make_mirror, key, result, committed):
    current = None
    data = document(key, 2)
    calls = []

    def handle(request):
        nonlocal current
        calls.append(request.method)
        if request.method == "GET":
            return reply(current)
        if committed:
            current = request.content
        if result is None:
            raise httpx.WriteTimeout("internal detail", request=request)
        return httpx.Response(result)

    mirror = make_mirror(handle)
    if committed:
        mirror.publish(None, data)
        assert current == data
    else:
        with pytest.raises(MirrorError, match="^mirror_write_unconfirmed$"):
            mirror.publish(None, data)
    assert calls == ["GET", "PUT", "GET"]


def test_retry_after_unavailable_readback_keeps_committed_bytes(make_mirror, key):
    current = None
    data = document(key, 2)
    calls = []

    def handle(request):
        nonlocal current
        calls.append(request.method)
        if calls == ["GET", "PUT", "GET"]:
            raise httpx.ReadTimeout("internal detail", request=request)
        if request.method == "GET":
            return reply(current)
        current = request.content
        return httpx.Response(204)

    mirror = make_mirror(handle)
    with pytest.raises(MirrorError, match="^mirror_read_unavailable$"):
        mirror.publish(None, data)
    mirror.publish(None, data)
    assert current == data
    assert calls == ["GET", "PUT", "GET", "GET"]


@pytest.mark.parametrize("during_write", [True, False])
def test_never_follows_redirect_or_sends_proof_to_another_host(make_mirror, key, during_write):
    calls = []

    def handle(request):
        assert str(request.url) == URL
        calls.append(request.method)
        if during_write and request.method == "GET":
            return reply(None)
        return httpx.Response(307, headers={"Location": "https://other.example.test/roles.jws"})

    mirror = make_mirror(handle)
    if during_write:
        with pytest.raises(MirrorError, match="^mirror_write_rejected$"):
            mirror.publish(None, document(key, 2))
        assert calls == ["GET", "PUT"]
    else:
        with pytest.raises(MirrorError, match="^mirror_read_rejected$"):
            mirror.read()
        assert calls == ["GET"]


def test_read_timeout_has_sanitized_error(make_mirror):
    def handle(request):
        raise httpx.ReadTimeout("internal detail", request=request)

    with pytest.raises(MirrorError, match="^mirror_read_unavailable$"):
        make_mirror(handle).read()
