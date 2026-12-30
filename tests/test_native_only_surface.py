import base64
import importlib
import json

import pytest

from leap_oauth_sdk import DEFAULT_TOKEN_VERSION, BrowserSSO


@pytest.mark.parametrize("profile", ["principal_v1", "transition", "dual"])
def test_browser_rejects_retired_human_profiles(config, browser_client, profile):
    with pytest.raises(ValueError, match="unsupported browser token profile"):
        BrowserSSO(
            config,
            browser_client,
            token_profile=profile,
            expected_feishu_tenant="tenant-test",
        )


def test_machine_wire_version_is_unchanged():
    assert DEFAULT_TOKEN_VERSION == "sakamoto_access_token.v1"


def test_retired_apis_and_recovery_modules_are_absent():
    import leap_oauth_sdk as sdk

    for name in (
        "DualAccessTokenVerifier",
        "TransitionAccessTokenVerifier",
        "TransitionIdentity",
        "MigrationIdentityMap",
        "PrincipalDirectory",
        "SelfBindingResolver",
        "verify_identity_binding_export",
    ):
        assert name not in sdk.__all__ and not hasattr(sdk, name)
    for module in ("self_binding", "transition", "identity_binding_export"):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(f"leap_oauth_sdk.{module}")
    from leap_oauth_sdk import account_migration, members, principals

    assert callable(account_migration.plan_accounts)
    assert not hasattr(principals, "PrincipalDirectory")
    assert callable(members.MemberService)


def test_native_selector_keeps_header_and_envelope_bounds(monkeypatch):
    from leap_oauth_sdk import OAuthSDKError
    from leap_oauth_sdk.browser import select_native_profile
    from leap_oauth_sdk.native import select_native_profile as native_selector

    assert select_native_profile is native_selector
    header = base64.urlsafe_b64encode(json.dumps({"typ": "at+jwt"}).encode()).rstrip(b"=").decode()
    assert select_native_profile(header + ".e30.signature") is True
    assert select_native_profile("e30.e30.signature") is False

    def must_not_parse(*args, **kwargs):
        pytest.fail("profile selection parsed the whole token")

    monkeypatch.setattr("jwt.get_unverified_header", must_not_parse)
    for token in (
        None,
        "e" * (1024 * 1024) + ".",
        header + "." + "e" * (1024 * 1024),
        base64.urlsafe_b64encode(b"[" * 3000).decode() + ".e30.signature",
    ):
        with pytest.raises(OAuthSDKError):
            select_native_profile(token)
