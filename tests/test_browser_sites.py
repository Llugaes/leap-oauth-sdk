"""Stored and bearer deployments against the existing browser protocol."""

import httpx
import pytest
import respx

from leap_oauth_sdk import ConfigurationError, CookieCipher, ReauthRequired
from leap_oauth_sdk.sites import BearerSite, BrowserSettings, StoredSite, validate_browser_owner
from leap_oauth_sdk.testing import MemorySessionStore, employee_trust

from .conftest import JWKS_URL, LOGOUT_URL, SESSION_URL, TOKEN_URL
from .test_cookie_session import ACTIVE, SECRET


@respx.mock
async def test_stored_site_and_existing_bearer(config, browser_client, browser_key, token_response):
    issued = token_response(refresh_token="brt1.original")
    respx.get(JWKS_URL).respond(200, json={"keys": [browser_key.jwk]})
    token = respx.post(TOKEN_URL).respond(200, json=issued)
    online = respx.post(SESSION_URL).respond(200, json=ACTIVE)
    logout = respx.post(LOGOUT_URL).respond(200, json={})
    store = MemorySessionStore()
    async with httpx.AsyncClient() as http:
        settings = BrowserSettings(config, browser_client, "tenant-test", http)
        site = BearerSite(settings)
        assert site.config()["client_id"] == browser_client.client_id
        who = await site.verify(issued["access_token"])
        assert who.user.account == ACTIVE["subject_id"] and not who.platform_owner
        user, data = await site.callback("code", "v" * 43)
        assert data["refresh_token"] == "brt1.original"
        assert user == who
        other, _ = await site.refresh("brt1.original")
        assert other == who
        with pytest.raises(ValueError):
            await site.refresh("unsupported")
        assert token.call_count == 2
        await site.logout(issued["access_token"], "current")
        assert logout.call_count == 1

        def create():
            return StoredSite(
                settings,
                store=store,
                read_key=lambda _: "key",
                cipher=CookieCipher(SECRET),
                directory_url="https://directory.example.com",
                directory_token="directory-test",
            )

        signed_in = await create().web.callback_async("code", code_verifier="v" * 43)
        store.issue("key", signed_in.stored_payload, signed_in.auth_expires_at)
        recovered = await create().resolve("key")
        assert recovered.user == signed_in.user
        assert recovered.session_id == "bsid-1"
        with employee_trust("spec", (site.authority,)):
            employee_site = create()
            assert employee_site.authority == employee_site.directory_authority == site.authority
            # Resolve the original persisted session, including its old subject.
            again = await employee_site.resolve("key")
            assert again.user.account == recovered.user.account
            assert again.session_id == recovered.session_id
            assert token.call_count == 3
        online.respond(401)
        with pytest.raises(ReauthRequired):
            await create().resolve("key")


def test_validate_browser_contract_and_account():
    validate_browser_owner("feishu_native_v2", ACTIVE["subject_id"])
    with pytest.raises(ConfigurationError):
        validate_browser_owner("unknown", None)
    with pytest.raises(ValueError):
        validate_browser_owner("feishu_native_v2", "not-a-native-account")
