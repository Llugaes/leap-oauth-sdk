from pathlib import Path

from leap_oauth_sdk import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_new_web_integration_starts_login_without_prior_registration():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    guide = readme.split("## 新业务接入网页登录", 1)[1].split("\n## ", 1)[0]
    assert "自动登记" in guide
    assert "/applications" not in guide
    assert "/manifest/register" not in guide
    assert f"leap-oauth-sdk=={__version__}" in guide
    assert guide.count("python -m uvicorn web_login:app") == 1
    setup, verification = guide.split("python -m uvicorn web_login:app")
    for key in (
        "APP_ORIGIN",
        "APP_NAME",
        "APP_DEVELOPER",
        "AUTH_ISSUER",
        "FEISHU_TENANT",
        "COOKIE_SECRET",
    ):
        assert f"export {key}=" in setup
    assert verification.index("`/login`") < verification.index("/api/identity/resources/metadata")
    assert "签发服务所在网络" in setup and "已有受管网页" in setup
    for code in (
        "manifest_timeout",
        "manifest_dns_failed",
        "manifest_dns_not_public",
        "manifest_connection_failed",
        "manifest_owner_required",
        "native_owner_directory_unavailable",
        "consent_revision_conflict",
    ):
        assert code in verification
    assert "APP_CONTACT" in setup
    relay = readme.split("## 浏览器中转登录", 1)[1].split("\n## ", 1)[0]
    for name in ("LEAP_WEB_MODE=relay", "APP_DEVELOPER", "LEAP_RELAY_STORE", "LEAP_RELAY_JWKS"):
        assert f"export {name}" in relay
    assert "relay_developer_confirmation_required" in relay and "/auth/callback" in relay
