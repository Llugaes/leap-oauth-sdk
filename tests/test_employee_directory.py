from __future__ import annotations

import json
import pickle
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

import httpx
import pytest

from leap_oauth_sdk import (
    DirectoryDepartment,
    Forbidden,
    InvalidResponse,
    LeapAuthConfig,
    OAuthSDKError,
    ReauthRequired,
    Retryable,
)
from leap_oauth_sdk.directory import (
    Candidate,
    GrantTarget,
    LookupResult,
    SakamotoDirectory,
    SearchPage,
)
from leap_oauth_sdk.employee import User
from leap_oauth_sdk.native import (
    DirectoryClient,
    GrantPerson,
)
from leap_oauth_sdk.native import (
    DirectoryDepartment as NativeDirectoryDepartment,
)

from .test_native_directory import profile

AUTHORITY = "sakamoto:https://auth.example.com"


@asynccontextmanager
async def make_directory(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    authority: str = AUTHORITY,
):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = DirectoryClient(
            LeapAuthConfig(issuer="https://auth.example.com", audience="business"),
            lookup_token="synthetic-directory-reader",
            async_http_client=http,
        )
        yield SakamotoDirectory(client, authority=authority)


def test_types_are_immutable_and_enforce_invariants():
    user = User(authority=AUTHORITY, account="feishu:user_id:u1", display_name="Alice")
    candidate = Candidate(user=user, status="active", department_path=("Tech", "Data"))
    page = SearchPage(items=(candidate,), has_more=True)
    found = LookupResult(account="feishu:user_id:u1", state="found", candidate=candidate)
    target = GrantTarget(authority=AUTHORITY, account="feishu:user_id:u1", binding="on_secret")

    assert hash(candidate) == hash(
        Candidate(user=user, status="active", department_path=("Tech", "Data"))
    )
    assert hash(page) is not None
    assert hash(found) is not None
    assert hash(target) is not None

    assert "on_secret" not in repr(target)
    assert target.binding == "on_secret"
    assert target != GrantTarget(
        authority=AUTHORITY, account="feishu:user_id:u1", binding="on_other"
    )
    assert GrantTarget(authority=AUTHORITY, account="feishu:user_id:u1").binding is None

    with pytest.raises(FrozenInstanceError):
        candidate.status = "inactive"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        page.has_more = False  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        found.state = "conflict"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        target.binding = None  # type: ignore[misc]

    for bad_status in ("", " active", "active ", "a\nb"):
        with pytest.raises(ValueError):
            Candidate(user=user, status=bad_status)
    for bad_path in (("",), ("  ",), ("Tech", "")):
        with pytest.raises(ValueError):
            Candidate(user=user, status="active", department_path=bad_path)

    with pytest.raises(ValueError):
        LookupResult(account="feishu:user_id:u1", state="found", candidate=None)
    with pytest.raises(ValueError):
        LookupResult(account="feishu:user_id:u2", state="found", candidate=candidate)
    for non_found in ("not_found", "invalid", "conflict"):
        assert LookupResult(account="feishu:user_id:u1", state=non_found).candidate is None
        with pytest.raises(ValueError):
            LookupResult(account="feishu:user_id:u1", state=non_found, candidate=candidate)
    with pytest.raises(ValueError):
        LookupResult(account="feishu:user_id:u1", state="")
    with pytest.raises(ValueError):
        LookupResult(account=123, state="invalid")  # type: ignore[arg-type]
    assert LookupResult(account=" bad ", state="invalid", candidate=None).account == " bad "

    for bad in ("", " x", "x ", "x\ny", "a\u200db"):
        with pytest.raises(ValueError):
            GrantTarget(authority=bad, account="feishu:user_id:u1")
        with pytest.raises(ValueError):
            GrantTarget(authority=AUTHORITY, account=bad)
        with pytest.raises(ValueError):
            GrantTarget(authority=AUTHORITY, account="feishu:user_id:u1", binding=bad)


async def test_directory_authority_and_keyword_only_contract():
    async with make_directory(lambda request: httpx.Response(200, json={})) as directory:
        assert directory.authority == AUTHORITY
        with pytest.raises(TypeError):
            await directory.search("Example")  # type: ignore[misc]
        with pytest.raises(TypeError):
            await directory.lookup_many(["feishu:user_id:u1"])  # type: ignore[misc]
        with pytest.raises(TypeError):
            await directory.resolve_for_grant("feishu:user_id:u1")  # type: ignore[misc]

    client = DirectoryClient(
        LeapAuthConfig(issuer="https://auth.example.com", audience="business"),
        lookup_token="synthetic-directory-reader",
    )
    with pytest.raises(TypeError):
        SakamotoDirectory(client, AUTHORITY)  # type: ignore[misc]
    for bad_authority in ("", "  ", AUTHORITY + " ", "auth\n1", "a\u200db", None, 1):
        with pytest.raises(ValueError):
            SakamotoDirectory(client, authority=bad_authority)  # type: ignore[arg-type]


async def test_search_maps_candidates_departments_and_no_display_backfill():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.method == "GET"
        assert request.url.path == "/api/v2/feishu/users/search"
        assert request.headers["authorization"] == "Bearer synthetic-directory-reader"
        assert dict(request.url.params) == {"q": "Example", "limit": "5"}
        return httpx.Response(
            200,
            json={
                "items": [
                    profile(
                        person_key="feishu:user_id:Ab:01",
                        user_id="Ab:01",
                        union_id="on_secret",
                        name="Alice",
                        email="alice@example.com",
                        avatar_url="https://img.example.com/a.png",
                        department_path=[
                            {"id": "od_root", "name": "Tech"},
                            {"id": "od_hidden", "name": None},
                            {"id": "od_blank", "name": "   "},
                            {"id": "od_data", "name": " Data "},
                        ],
                        status="active",
                    ),
                    profile(
                        person_key="feishu:user_id:u2",
                        user_id="u2",
                        union_id=None,
                        name=None,
                        email=None,
                        avatar_url=None,
                        department_path=[{"id": "od_only_id", "name": None}],
                        status="inactive",
                    ),
                ],
                "has_more": True,
            },
        )

    async with make_directory(handler) as directory:
        page = await directory.search(query="Example", limit=5)

    assert len(seen) == 1
    assert page == SearchPage(
        items=(
            Candidate(
                user=User(
                    authority=AUTHORITY,
                    account="feishu:user_id:Ab:01",
                    display_name="Alice",
                    email="alice@example.com",
                    avatar="https://img.example.com/a.png",
                ),
                status="active",
                department_path=("Tech", "Data"),
            ),
            Candidate(
                user=User(
                    authority=AUTHORITY,
                    account="feishu:user_id:u2",
                    display_name=None,
                    email=None,
                    avatar=None,
                ),
                status="inactive",
                department_path=(),
            ),
        ),
        has_more=True,
    )
    assert page.items[0].departments == (
        DirectoryDepartment("od_root", "Tech"),
        DirectoryDepartment("od_hidden", None),
        DirectoryDepartment("od_blank", "   "),
        DirectoryDepartment("od_data", " Data "),
    )
    assert page.items[1].departments == (DirectoryDepartment("od_only_id", None),)
    assert not hasattr(page.items[0], "binding")
    assert not hasattr(page.items[0], "union_id")
    assert "on_secret" not in repr(page)


async def test_search_rejects_invalid_inputs_and_invalid_upstream_profiles():
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"items": [], "has_more": False})

    async with make_directory(handler) as directory:
        for bad_kwargs in (
            {"query": ""},
            {"query": "a"},
            {"query": "  "},
            {"query": "a\nb"},
            {"query": "x" * 65},
            {"query": 123},
            {"query": "ab", "limit": 0},
            {"query": "ab", "limit": 31},
            {"query": "ab", "limit": True},
            {"query": "ab", "limit": "5"},
        ):
            with pytest.raises(ValueError):
                await directory.search(**bad_kwargs)  # type: ignore[arg-type]
    assert requests == 0

    for bad_payload in (
        {"items": [profile(open_id="ou_1")], "has_more": False},
        {
            "items": [profile(person_key="feishu:user_id:a\u200db", user_id="a\u200db")],
            "has_more": False,
        },
        {"items": [profile(status="pending")], "has_more": False},
        {"items": [], "has_more": "yes"},
    ):
        async with make_directory(
            lambda request, body=bad_payload: httpx.Response(200, json=body)
        ) as directory:
            with pytest.raises(InvalidResponse):
                await directory.search(query="Example")


async def test_lookup_many_preserves_states_and_deduplicated_order():
    sent_bodies: list[dict[str, object]] = []
    keys = [
        "feishu:user_id:u2",
        "feishu:user_id:missing",
        "bad-key",
        "feishu:user_id:conflict",
        "feishu:user_id:u1",
        "feishu:user_id:u2",
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/v2/feishu/users/batch"
        sent_bodies.append(json.loads(request.content))
        # Deliberately return rows out of request order.
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "person_key": "feishu:user_id:u1",
                        "state": "found",
                        "person": profile(
                            person_key="feishu:user_id:u1",
                            user_id="u1",
                            name="First",
                            department_path=[
                                {"id": "first", "name": None},
                                {"id": "od_data", "name": "Data"},
                                {"id": "leaf", "name": ""},
                            ],
                            status="active",
                        ),
                    },
                    {"person_key": "feishu:user_id:conflict", "state": "conflict", "person": None},
                    {"person_key": "bad-key", "state": "invalid"},
                    {"person_key": "feishu:user_id:missing", "state": "not_found"},
                    {
                        "person_key": "feishu:user_id:u2",
                        "state": "found",
                        "person": profile(
                            person_key="feishu:user_id:u2",
                            user_id="u2",
                            name=None,
                            email=None,
                            department_path=[],
                            status="inactive",
                        ),
                    },
                ]
            },
        )

    async with make_directory(handler) as directory:
        assert await directory.lookup_many(accounts=()) == ()
        assert sent_bodies == []
        results = await directory.lookup_many(accounts=keys)

    assert sent_bodies == [
        {
            "person_keys": [
                "feishu:user_id:u2",
                "feishu:user_id:missing",
                "bad-key",
                "feishu:user_id:conflict",
                "feishu:user_id:u1",
            ]
        }
    ]
    assert [(row.account, row.state) for row in results] == [
        ("feishu:user_id:u2", "found"),
        ("feishu:user_id:missing", "not_found"),
        ("bad-key", "invalid"),
        ("feishu:user_id:conflict", "conflict"),
        ("feishu:user_id:u1", "found"),
    ]
    assert results[0].candidate == Candidate(
        user=User(authority=AUTHORITY, account="feishu:user_id:u2"),
        status="inactive",
        department_path=(),
    )
    assert results[1].candidate is None
    assert results[2].candidate is None
    assert results[3].candidate is None
    assert results[0].candidate.departments == ()
    assert results[4].candidate.departments == (
        DirectoryDepartment("first", None),
        DirectoryDepartment("od_data", "Data"),
        DirectoryDepartment("leaf", ""),
    )
    assert results[4].candidate == Candidate(
        user=User(
            authority=AUTHORITY,
            account="feishu:user_id:u1",
            display_name="First",
            email="example@example.com",
        ),
        status="active",
        department_path=("Data",),
    )


@pytest.mark.parametrize("state", ["conflict", "not_found", "invalid"])
async def test_lookup_many_rejects_non_found_row_carrying_person_profile(state: str):
    key = "feishu:user_id:u1"
    payload = {"results": [{"person_key": key, "state": state, "person": profile()}]}

    async with make_directory(lambda request: httpx.Response(200, json=payload)) as directory:
        with pytest.raises(InvalidResponse) as caught:
            await directory.lookup_many(accounts=[key])
    assert not isinstance(caught.value, ReauthRequired)


async def test_lookup_many_rejects_bad_inputs_and_malformed_batch_payloads():
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"results": []})

    async with make_directory(handler) as directory:
        for bad_accounts in (
            "feishu:user_id:u1",
            b"feishu:user_id:u1",
            {"feishu:user_id:u1"},
            [123],
            [f"feishu:user_id:u{i}" for i in range(101)],
        ):
            with pytest.raises(ValueError):
                await directory.lookup_many(accounts=bad_accounts)  # type: ignore[arg-type]
    assert requests == 0

    keys = ["feishu:user_id:u1", "feishu:user_id:u2"]
    for bad_payload in (
        {"results": [{"person_key": keys[0], "state": "found", "person": profile()}]},
        {"items": [profile()], "invalid_keys": [keys[1]]},
        {
            "results": [
                {"person_key": keys[0], "state": "found", "person": None},
                {"person_key": keys[1], "state": "not_found"},
            ]
        },
        {
            "results": [
                {
                    "person_key": "feishu:user_id:a\u200db",
                    "state": "found",
                    "person": profile(
                        person_key="feishu:user_id:a\u200db",
                        user_id="a\u200db",
                    ),
                }
            ]
        },
    ):
        req_keys = (
            ["feishu:user_id:a\u200db"]
            if len(bad_payload.get("results", [])) == 1
            and bad_payload["results"][0]["person_key"] == "feishu:user_id:a\u200db"
            else keys
        )
        async with make_directory(
            lambda request, body=bad_payload: httpx.Response(200, json=body)
        ) as directory:
            with pytest.raises(InvalidResponse):
                await directory.lookup_many(accounts=req_keys)


@pytest.mark.parametrize(
    ("status", "union_id"),
    [
        ("active", "on_1"),
        ("unknown", "on_1"),
        ("unknown", None),
        ("active", None),
    ],
)
async def test_resolve_for_grant_fresh_exact_lookup_keeps_binding_and_allows_unknown(
    status: str, union_id: str | None
):
    requests: list[tuple[str, str, dict[str, object] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        requests.append((request.method, request.url.path, body))
        if request.method == "GET":
            return httpx.Response(
                200,
                json={"items": [profile(status="active", union_id="on_stale")], "has_more": False},
            )
        return httpx.Response(
            200,
            json={
                "person": profile(
                    person_key="feishu:user_id:Ab:01",
                    user_id="Ab:01",
                    status=status,
                    union_id=union_id,
                )
            },
        )

    async with make_directory(handler) as directory:
        await directory.search(query="Example")
        target = await directory.resolve_for_grant(account="feishu:user_id:Ab:01")
        again = await directory.resolve_for_grant(account="feishu:user_id:Ab:01")

    assert target == GrantTarget(
        authority=AUTHORITY,
        account="feishu:user_id:Ab:01",
        binding=union_id,
    )
    assert target.status == status
    assert again == target
    assert again.status == status
    assert requests == [
        ("GET", "/api/v2/feishu/users/search", None),
        ("POST", "/api/v2/feishu/users/resolve", {"person_key": "feishu:user_id:Ab:01"}),
        ("POST", "/api/v2/feishu/users/resolve", {"person_key": "feishu:user_id:Ab:01"}),
    ]


async def test_resolve_for_grant_rejects_inactive_wrong_account_and_uncertain():
    # Even if search showed active, fresh resolve sees inactive and rejects.
    def inactive_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200, json={"items": [profile(status="active")], "has_more": False}
            )
        return httpx.Response(200, json={"person": profile(status="inactive")})

    async with make_directory(inactive_handler) as directory:
        page = await directory.search(query="Example")
        assert page.items[0].status == "active"
        with pytest.raises(Forbidden) as caught:
            await directory.resolve_for_grant(account="feishu:user_id:u1")
        assert caught.value.code == "native_person_inactive"

    # Wrong account (different id or different case) must be rejected without fallback.
    for returned_id in ("u2", "U1"):
        calls = 0

        def mismatch_handler(request: httpx.Request, uid: str = returned_id) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200,
                json={"person": profile(person_key=f"feishu:user_id:{uid}", user_id=uid)},
            )

        async with make_directory(mismatch_handler) as directory:
            with pytest.raises(InvalidResponse):
                await directory.resolve_for_grant(account="feishu:user_id:u1")
        assert calls == 1

    # Uncertain / rejected locator statuses (400/404/409/422) -> Forbidden, no fallback.
    for status_code in (400, 404, 409, 422):
        calls = 0

        def rejected_handler(request: httpx.Request, code: int = status_code) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(code, json={"detail": {"code": "ambiguous_or_missing"}})

        async with make_directory(rejected_handler) as directory:
            with pytest.raises(Forbidden):
                await directory.resolve_for_grant(account="feishu:user_id:u1")
        assert calls == 1

    # Uncertain / malformed 200 payloads and non-printable union_id -> InvalidResponse.
    for bad_payload in (
        {"person": None},
        {"person": profile(status="conflict")},
        {"person": profile(union_id="on\n1")},
    ):
        async with make_directory(
            lambda request, body=bad_payload: httpx.Response(200, json=body)
        ) as directory:
            with pytest.raises(InvalidResponse):
                await directory.resolve_for_grant(account="feishu:user_id:u1")


async def test_resolve_for_grant_rejects_non_exact_accounts_without_network_or_fallback():
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"person": profile()})

    async with make_directory(handler) as directory:
        for bad_account in (
            "",
            " feishu:user_id:u1",
            "feishu:user_id:u1 ",
            "u1",
            "example@example.com",
            "on_1",
            "feishu:user_id:",
            "feishu:user_id:u\n1",
            "feishu:user_id:a\u200db",
        ):
            with pytest.raises(ValueError):
                await directory.resolve_for_grant(account=bad_account)
    assert requests == 0


async def test_resolve_for_grant_defense_in_depth_on_mismatched_client_grant():
    class MismatchedClient:
        async def resolve_for_grant_async(self, *, person_key: str) -> GrantPerson:
            assert person_key == "feishu:user_id:u1"
            return GrantPerson(person_key="feishu:user_id:u2", union_id="on_2")

    directory = SakamotoDirectory(MismatchedClient(), authority=AUTHORITY)  # type: ignore[arg-type]
    with pytest.raises(InvalidResponse):
        await directory.resolve_for_grant(account="feishu:user_id:u1")


@pytest.mark.parametrize(
    ("status_code", "expected_error", "expected_status", "expected_code", "expected_retryable"),
    [
        (401, InvalidResponse, 502, "native_directory_reader_rejected", False),
        (403, InvalidResponse, 502, "native_directory_reader_rejected", False),
        (302, InvalidResponse, 502, "native_directory_response_invalid", False),
        (429, Retryable, 503, "native_directory_unavailable", True),
        (500, Retryable, 503, "native_directory_unavailable", True),
        (502, Retryable, 503, "native_directory_unavailable", True),
        (503, Retryable, 503, "native_directory_unavailable", True),
    ],
)
@pytest.mark.parametrize("operation", ["search", "lookup_many", "resolve_for_grant"])
async def test_upstream_outage_vs_reader_config_never_triggers_reauth(
    status_code: int,
    expected_error: type[OAuthSDKError],
    expected_status: int,
    expected_code: str,
    expected_retryable: bool,
    operation: str,
):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        headers = {"location": "https://other.example.com"} if status_code == 302 else {}
        return httpx.Response(
            status_code,
            headers=headers,
            json={"detail": {"code": "directory_error"}},
        )

    async with make_directory(handler) as directory:
        with pytest.raises(expected_error) as caught:
            if operation == "search":
                await directory.search(query="Example")
            elif operation == "lookup_many":
                await directory.lookup_many(accounts=["feishu:user_id:u1"])
            else:
                await directory.resolve_for_grant(account="feishu:user_id:u1")

    assert calls == 1
    assert not isinstance(caught.value, ReauthRequired)
    assert caught.value.status == expected_status
    assert caught.value.code == expected_code
    assert caught.value.retryable is expected_retryable


@pytest.mark.parametrize("operation", ["search", "lookup_many", "resolve_for_grant"])
async def test_transport_errors_are_retryable_and_never_reauth(operation: str):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream down", request=request)

    async with make_directory(handler) as directory:
        with pytest.raises(Retryable) as caught:
            if operation == "search":
                await directory.search(query="Example")
            elif operation == "lookup_many":
                await directory.lookup_many(accounts=["feishu:user_id:u1"])
            else:
                await directory.resolve_for_grant(account="feishu:user_id:u1")

    assert not isinstance(caught.value, ReauthRequired)
    assert caught.value.status == 503
    assert caught.value.retryable is True


def test_candidate_departments_preserves_construction_equality_hash_and_validation():
    assert DirectoryDepartment is NativeDirectoryDepartment
    user = User(authority=AUTHORITY, account="feishu:user_id:u1", display_name="Alice")
    nodes = (
        DirectoryDepartment(id="od_root", name="Tech"),
        DirectoryDepartment(id="od_hidden", name=None),
        DirectoryDepartment(id="od_blank", name="   "),
        DirectoryDepartment(id="od_empty", name=""),
    )

    legacy = Candidate(user, "active", ("Tech",))
    with_nodes = Candidate(user, "active", ("Tech",), departments=nodes)

    assert legacy.departments == ()
    assert with_nodes.departments == nodes
    assert with_nodes == legacy
    assert hash(with_nodes) == hash(legacy)
    assert Candidate(user, "active", ("Other",), departments=nodes) != with_nodes

    with pytest.raises(TypeError):
        Candidate(user, "active", ("Tech",), nodes)  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        with_nodes.departments = ()  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        with_nodes.departments[0].name = "Changed"  # type: ignore[misc]

    for bad_departments in (
        list(nodes),
        ({"id": "od_root", "name": "Tech"},),
        ("Tech",),
        (DirectoryDepartment(id="", name="Tech"),),
        (DirectoryDepartment(id=" od_root", name="Tech"),),
        (DirectoryDepartment(id="od_root ", name="Tech"),),
        (DirectoryDepartment(id="od_root", name=123),),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError):
            Candidate(user=user, status="active", departments=bad_departments)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kind, args",
    [(GrantPerson, ("user", "on_secret")), (GrantTarget, ("company", "user", "on_secret"))],
)
def test_status_preserves_existing_constructors_and_equality(kind, args):
    legacy = kind(*args)
    active = kind(*args, status="active")
    assert legacy.status == "unknown"
    assert active == legacy and hash(active) == hash(legacy) and repr(active) == repr(legacy)
    assert kind(*args[:-1], "other") != active
    with pytest.raises(TypeError):
        kind(*args, "active")
    with pytest.raises(FrozenInstanceError):
        active.status = "inactive"
    assert replace(active).status == "active"
    assert pickle.loads(pickle.dumps(active)).status == "active"
    if kind is GrantPerson:
        assert (
            active.to_dict() == legacy.to_dict() == {"person_key": "user", "union_id": "on_secret"}
        )


@pytest.mark.parametrize(
    "status, error",
    [
        (None, InvalidResponse),
        ("inactive", Forbidden),
        ("pending", InvalidResponse),
        ("ACTIVE", InvalidResponse),
        ("", InvalidResponse),
        (42, InvalidResponse),
    ],
)
async def test_custom_directory_reader_respects_status(status, error):
    class Reader:
        async def resolve_for_grant_async(self, *, person_key):
            return SimpleNamespace(person_key=person_key, union_id="on_hidden", status=status)

    directory = SakamotoDirectory(Reader(), authority=AUTHORITY)
    with pytest.raises(error):
        await directory.resolve_for_grant(account="feishu:user_id:u1")


async def test_legacy_directory_status_defaults_to_unknown():
    class Reader:
        async def resolve_for_grant_async(self, *, person_key):
            return SimpleNamespace(person_key=person_key, union_id="on_hidden")

    directory = SakamotoDirectory(Reader(), authority=AUTHORITY)
    account = "feishu:user_id:u1"
    target = await directory.resolve_for_grant(account=account)
    assert target.status == "unknown"
    target.require_match(authority=AUTHORITY, account=account, expected_binding="on_hidden")
    # A previously serialized slotted target has no status field.
    object.__delattr__(target, "status")
    target.require_match(authority=AUTHORITY, account=account)
    with pytest.raises(Forbidden):
        target.require_match(authority=AUTHORITY, account=account, require_active=True)


@pytest.mark.parametrize(
    "changes, error, code",
    [
        ({"authority": "OTHER"}, InvalidResponse, "grant_target_mismatch"),
        ({"account": "User"}, InvalidResponse, "grant_target_mismatch"),
        ({"status": "inactive"}, Forbidden, "grant_target_inactive"),
        ({"status": "unknown"}, Forbidden, "grant_target_active_required"),
        ({"status": "Pending"}, InvalidResponse, "grant_target_status_invalid"),
        ({"binding": None}, Forbidden, "grant_target_binding_mismatch"),
        ({"binding": "on_SECRET"}, Forbidden, "grant_target_binding_mismatch"),
    ],
)
def test_grant_guard_rejects_changed_identity_without_leaking_binding(changes, error, code):
    active = GrantTarget(AUTHORITY, "user", "on_secret", status="active")
    expected = dict(
        authority=AUTHORITY, account="user", expected_binding="on_secret", require_active=True
    )
    active.require_match(**expected)
    with pytest.raises(error) as caught:
        replace(active, **changes).require_match(**expected)
    assert caught.value.code == code
    assert "secret" not in str(caught.value.to_dict()).lower()


@pytest.mark.parametrize("key", ["authority", "account", "expected_binding"])
def test_grant_guard_checks_exact_inputs_without_exposing_values(key):
    target = GrantTarget(AUTHORITY, "one", status="inactive")
    for invalid in ("", " bad", "bad ", "bad\nkey", "a\u200db", 123, b"bad"):
        args = {"authority": AUTHORITY, "account": "one", key: invalid}
        with pytest.raises(ValueError) as caught:
            target.require_match(**args)
        assert "bad" not in str(caught.value)
    with pytest.raises(ValueError):
        target.require_match(authority=AUTHORITY, account="one", require_active=1)
