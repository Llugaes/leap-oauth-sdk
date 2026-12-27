import pytest

from leap_oauth_sdk.portal import sakamoto_device_credential, sakamoto_device_verification_url


def test_device_credentials_keep_legacy_and_native_binding():
    assert (
        sakamoto_device_credential("device:a", "drt1.token", "feishu_native_v2", transition=False)
        == "principal_v1"
    )
    assert (
        sakamoto_device_credential(
            "native-device:a", "nrt2.token", "feishu_native_v2", transition=False
        )
        == "feishu_native_v2"
    )
    with pytest.raises(ValueError):
        sakamoto_device_credential("device:a", "nrt2.token", "feishu_native_v2", transition=False)


def test_device_verification_url_is_bound_to_issuer_and_route():
    good = {"verification_uri": "https://issuer.test/api/v2/feishu/device/verify?user_code=x"}
    assert (
        sakamoto_device_verification_url(good, "https://issuer.test", "feishu_native_v2")
        == good["verification_uri"]
    )
    for bad in (
        None,
        42,
        "",
        "https://attacker.test/api/v2/feishu/device/verify",
        "https://issuer.test/identity/device",
        "https://issuer.test/api/v2/feishu/device/verify#fragment",
    ):
        with pytest.raises(ValueError):
            sakamoto_device_verification_url(
                {"verification_uri": bad}, "https://issuer.test", "feishu_native_v2"
            )
