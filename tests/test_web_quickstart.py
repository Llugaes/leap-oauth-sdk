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
        "APP_CONTACT",
        "AUTH_ISSUER",
        "FEISHU_TENANT",
        "COOKIE_SECRET",
    ):
        assert f"export {key}=" in setup
    assert verification.index("`/login`") < verification.index("/api/identity/resources/metadata")
    assert "manifest_timeout" in verification
