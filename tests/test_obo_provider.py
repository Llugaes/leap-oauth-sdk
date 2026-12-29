"""Verify both the provider-neutral exchange and the signed native adapter."""

import time
from dataclasses import replace
from uuid import uuid4

import jwt
import pytest

from leap_oauth_sdk import (
    AppRuntime,
    ConfigurationError,
    Forbidden,
    InvalidResponse,
    Provider,
    PublicConfig,
    ReauthRequired,
    delegated_token,
)
from leap_oauth_sdk import runtime as runtime_module
from leap_oauth_sdk.employee import User
from leap_oauth_sdk.obo import bot_policy, check_bot
from leap_oauth_sdk.resource import DelegatedActor
from leap_oauth_sdk.runtime import for_app

from .conftest import ISSUER, JWKS_URL

ORIGIN = "https://app.example.com"
TARGET = ORIGIN + "/obo"
BOT = "example-bot"
ENTRY = "example-bot-entry"
ACCOUNT = "feishu:user_id:UserOne"
ACT = {"type": "trusted_entry", "sub": BOT, "auth": "issue_token"}
LINEAGE = {
    "type": "obo",
    "sub": BOT,
    "parent_aud": ENTRY,
    "parent_jti": "initial",
    "act": ACT,
}
LEGACY_ENV = {
    "AUTH_ISSUER": ISSUER,
    "FEISHU_TENANT": "tenant-test",
    "OBO_BOT_CLIENT_ID": BOT,
    "BOT_SOURCE_AUDIENCE": ENTRY,
    "BOT_ISSUE_TOKEN": "synthetic-issue",
}


@pytest.fixture(autouse=True)
def isolate_env(monkeypatch):
    for name in (*LEGACY_ENV, "LEAP_AUTH_PUBLIC_KEY", "LEAP_AUTH_MANIFEST", "LEAP_AUTH_PROVIDERS"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def installed_provider(key, tmp_path):
    runtimes = []

    def configure(*providers, app_id=None):
        app_id = app_id or f"exchange-{uuid4().hex}"
        runtime = for_app(app_id)
        runtimes.append(runtime)
        path = tmp_path / f"{app_id}.jws"
        source = PublicConfig(
            str(path), key.private_key.public_key().public_bytes_raw(), tmp_path, 0
        )

        def sign(revision, provider):
            now = int(time.time())
            manifest = {
                "revision": revision,
                "apps": [app_id],
                "provider": provider,
                "minimum_sdk_version": "0.6.0.dev7",
                "effective_at": now - 1,
                "expires_at": now + 300,
            }
            path.write_text(
                jwt.encode(
                    manifest,
                    key.private_key,
                    algorithm="EdDSA",
                    headers={"typ": "leap-provider-v1"},
                ),
                encoding="ascii",
            )

        runtime.configure(source, providers=providers)
        sign(1, providers[0].name)
        return app_id, runtime, sign

    yield configure
    for runtime in runtimes:
        runtime.configure(None)


def test_switches_provider_without_sakamoto_settings_and_pins_operation(installed_provider):
    calls = []

    def first(*, subject_token, target):
        calls.append((subject_token, target))
        sign(2, "alternative")
        runtime.refresh()
        assert runtime.snapshot().name == "first"
        return "first-token"

    def second(*, subject_token, target):
        calls.append((subject_token, target))
        return "alternative-token"

    app, runtime, sign = installed_provider(
        Provider("first", {"app.exchange": first}),
        Provider("alternative", {"app.exchange": second}),
    )
    assert delegated_token(app, subject_token="subject", target=TARGET) == "first-token"
    assert runtime.snapshot().name == "alternative"
    assert delegated_token(app, subject_token="subject", target=TARGET) == "alternative-token"
    assert calls == [("subject", TARGET), ("subject", TARGET)]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "http://app.example.com/obo",
        "https:///obo",
        "https://user@app.example.com/obo",
        "https://@app.example.com/obo",
        "https://app..example.com/obo",
        "https://%61pp.example.com/obo",
        TARGET + "?",
        TARGET + "#",
        TARGET + " ",
        TARGET + "\n",
        TARGET + r"\unexpected",
        TARGET + "/%ZZ",
        ORIGIN + "/draft/../obo",
        ORIGIN + "/draft/%2e%2e/obo",
        ORIGIN + "/bad%00/obo",
        "https://app.example.com:8443/obo",
        "https://app.example.com:65536/obo",
        "https://app.example.com:bad/obo",
    ],
)
def test_rejects_malformed_target_before_dispatch(target, installed_provider):
    def exchange(**_):
        pytest.fail("Provider called with an invalid target")

    app, _, _ = installed_provider(Provider("test", {"app.exchange": exchange}))
    with pytest.raises(ConfigurationError, match="canonical HTTPS URL"):
        delegated_token(app, subject_token="subject", target=target)


@pytest.mark.parametrize("response", [None, 123, "", " ", "bad\nheader", "a,b"])
def test_provider_output_must_be_usable_as_bearer(response, installed_provider):
    app, _, _ = installed_provider(Provider("test", {"app.exchange": lambda **_: response}))
    with pytest.raises(InvalidResponse) as error:
        delegated_token(app, subject_token="subject", target=TARGET)
    assert error.value.code == "delegation_response_invalid"


def test_unavailable_or_denied_provider_is_not_replaced_by_sakamoto(installed_provider):
    def deny(**_):
        raise Forbidden("alternate_denied", "Access denied")

    app, _, _ = installed_provider(Provider("external", {"app.exchange": deny}))
    with pytest.raises(Forbidden) as error:
        delegated_token(app, subject_token="subject", target=TARGET)
    assert error.value.code == "alternate_denied"
    app, _, _ = installed_provider(Provider("external", {"other": deny}))
    with pytest.raises(ConfigurationError, match=r"app\.exchange"):
        delegated_token(app, subject_token="subject", target=TARGET)


def test_default_adapter_verifies_native_source_and_result_on_real_exchange(
    monkeypatch, browser_key, browser_claims, respx_mock
):
    for name, value in LEGACY_ENV.items():
        monkeypatch.setenv(name, value)
    respx_mock.get(JWKS_URL).respond(json={"keys": [browser_key.jwk]})
    source_claims = browser_claims(
        aud=ENTRY,
        client_id=BOT,
        source={"channel": "feishu_bot"},
        jti="initial",
        act=ACT,
    )
    source = browser_key.sign(source_claims)
    delegated_claims = browser_claims(
        aud=TARGET,
        client_id=BOT,
        source={"channel": "obo"},
        act=LINEAGE,
        exp=source_claims["exp"],
    )
    native_token = browser_key.sign(delegated_claims)
    exchange = respx_mock.post(
        ISSUER + "/api/v2/feishu/token/exchange",
        headers={"Authorization": "Bearer synthetic-issue"},
        json={"subject_token": source, "audience": TARGET, "purpose": "access"},
    ).respond(json={"access_token": {"token": native_token}})

    assert delegated_token("default-obo", subject_token=source, target=TARGET) == native_token
    assert exchange.call_count == 1
    direct = browser_key.sign(browser_claims(aud=ENTRY, client_id=BOT))
    with pytest.raises(ReauthRequired):
        delegated_token("default-obo", subject_token=direct, target=TARGET)
    assert exchange.call_count == 1

    wrong = browser_key.sign({**delegated_claims, "act": {**LINEAGE, "parent_jti": "different"}})
    exchange.respond(json={"access_token": {"token": wrong}})
    with pytest.raises(Forbidden, match="lineage"):
        delegated_token("default-obo", subject_token=source, target=TARGET)
    assert exchange.call_count == 2


def test_bot_policy_keeps_its_configured_source_and_caller(monkeypatch):
    for name, value in LEGACY_ENV.items():
        monkeypatch.setenv(name, value)
    valid = DelegatedActor(User("example", ACCOUNT), BOT, "obo", TARGET, 1, LINEAGE)
    policy = bot_policy()
    monkeypatch.setenv("OBO_BOT_CLIENT_ID", "another")
    assert policy(valid) is None
    assert check_bot(valid, bot=BOT, source_audience=ENTRY) is None
    assert policy(replace(valid, delegation={**LINEAGE, "act": {**ACT, "auth": "hmac"}})) is None

    for actor in (
        replace(valid, channel="feishu_bot"),
        replace(valid, client_id="another"),
        replace(valid, delegation={**LINEAGE, "type": "trusted_entry"}),
        replace(valid, delegation={**LINEAGE, "sub": "another"}),
        replace(valid, delegation={**LINEAGE, "parent_aud": "another"}),
        replace(valid, delegation={**LINEAGE, "parent_jti": None}),
        replace(valid, delegation={**LINEAGE, "parent_jti": ""}),
        replace(valid, delegation={**LINEAGE, "act": None}),
        replace(valid, delegation={**LINEAGE, "act": {**ACT, "type": "obo"}}),
        replace(valid, delegation={**LINEAGE, "act": {**ACT, "sub": "another"}}),
        replace(valid, delegation={**LINEAGE, "act": {**ACT, "auth": "unknown"}}),
    ):
        with pytest.raises(Forbidden, match="registered delegate"):
            policy(actor)
    monkeypatch.delenv("BOT_SOURCE_AUDIENCE")
    with pytest.raises(ConfigurationError, match="BOT_SOURCE_AUDIENCE"):
        bot_policy()


def test_example_report_uses_public_app_exchange_and_real_http_request(
    monkeypatch, installed_provider, respx_mock
):
    from examples.obo_call import report

    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setitem(runtime_module._apps, "reports", AppRuntime("reports"))
    calls = []

    def exchange(*, subject_token, target):
        calls.append((subject_token, target))
        return "test-credential"

    installed_provider(Provider("test", {"app.exchange": exchange}), app_id="reports")
    business = respx_mock.get(TARGET, headers={"Authorization": "Bearer test-credential"}).respond(
        json={"status": "ready"}
    )
    assert report("employee-source") == {"status": "ready"}
    assert calls == [("employee-source", TARGET)]
    assert business.call_count == 1
