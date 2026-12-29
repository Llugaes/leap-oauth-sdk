"""Browser roundtrip with synthetic IdP, real routes, cookies, SDK and SQLite."""

import json
import os
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import conftest as auth
import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.responses import RedirectResponse
from leap_oauth_sdk import BrowserClientConfig, BrowserSSO, LeapAuthConfig, User, role_key
from leap_oauth_sdk.native import DirectoryClient
from playwright.sync_api import expect, sync_playwright

from role_console.app import Access, create_app
from role_console.identity import Identity
from role_console.publisher import Publisher
from role_console.roster import Roster


def tls(root):
    key = ec.generate_private_key(ec.SECP256R1())
    owner = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(owner)
        .issuer_name(owner)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(seconds=60))
        .not_valid_after(now + timedelta(minutes=10))
        .sign(key, hashes.SHA256())
    )
    (root / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (root / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class Directory(auth.Issuer):
    def handle(self, request):
        if not request.url.path.endswith("/search"):
            return super().handle(request)
        query = request.url.params["q"]
        items = [p for p in self.people.values() if query in p["name"] or query in p["email"]]
        return httpx.Response(self.directory_status, json={"items": items, "has_more": False})


@pytest.fixture
def service(tmp_path, monkeypatch, request):
    tls(tmp_path)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = "https://127.0.0.1:" + str(listener.getsockname()[1])
        monkeypatch.setattr(auth, "ORIGIN", origin)
        monkeypatch.setattr(auth, "CLIENT_ID", origin + "/auth/callback")
        monkeypatch.setattr(auth, "ISSUER", origin.replace("127.0.0.1", "localhost"))
        issuer = Directory()
        issuer.people.clear()
        for uid, name in [
            ("lin.nan", "林楠"),
            ("nan.lin2", "林楠"),
            ("he.shu", "何舒"),
            ("su.qiao", "苏乔"),
        ]:
            person = dict(auth.profile(uid), name=name)
            if uid == "nan.lin2":
                person.pop("department_path")
            issuer.people[person["person_key"]] = person
        issuer.claims["person"] = {
            "name": "李文清",
            "user_id": "AliceOne",
            "status": "active",
            "union_id": "union-AliceOne",
            "email": "wenqing.li@example.test",
        }
        upstream = httpx.AsyncClient(transport=httpx.MockTransport(issuer.handle))
        config = LeapAuthConfig(auth.ISSUER, auth.AUDIENCE)
        sso = BrowserSSO(
            config,
            BrowserClientConfig(auth.CLIENT_ID, origin + "/auth/callback", origin + "/"),
            expected_feishu_tenant=auth.TENANT,
            async_http_client=upstream,
        )
        directory = DirectoryClient(
            config, lookup_token="synthetic-directory-reader", async_http_client=upstream
        )
        identity = Identity(
            sso, directory, authority=auth.AUTHORITY, cookie_secret="browser-isolated-" * 3
        )
        roster = Roster(tmp_path / "roster.db", Ed25519PrivateKey.generate())
        roster.initialize()
        historical = dict(
            at=int(time.time()),
            actor={"key": "a" * 64, "name": "历史管理员"},
            person={"key": "b" * 64, "name": "历史开发者"},
            scope="alpha",
            action="exclude-dev",
        )
        with roster.transaction(write=True) as db:
            db.execute("UPDATE policies SET event=? WHERE revision=1", (json.dumps(historical),))
            if getattr(request, "param", None) == "imported":
                key = role_key(User(auth.AUTHORITY, "feishu:user_id:lin.nan"))
                raw = roster.sign(auth.owner_rules([key]), 1, int(time.time()), legacy=False)
                db.execute("UPDATE policies SET document=? WHERE revision=1", (raw,))
        pub = Publisher(roster, tmp_path / "export")
        app = create_app(identity, Access(origin, {"alpha": "Alpha", "beta": "Beta"}), pub)

        @app.get("/api/oauth/authorize")
        def authorize(state: str, code_challenge: str):
            code = issuer.add_code(state, code_challenge)
            values = urlencode({"state": state, "code": code})
            return RedirectResponse(origin + "/auth/callback?" + values, status_code=303)

        server = uvicorn.Server(
            uvicorn.Config(
                app,
                log_level="warning",
                timeout_graceful_shutdown=2,
                ssl_keyfile=str(tmp_path / "tls.key"),
                ssl_certfile=str(tmp_path / "tls.crt"),
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                assert thread.is_alive() and time.monotonic() < deadline
                time.sleep(0.05)
            yield origin, issuer, pub
        finally:
            server.should_exit = True
            thread.join(timeout=6)
            assert not thread.is_alive()


@pytest.mark.parametrize("width", [1366, 375])
def test_browser_permissions(service, width, tmp_path):
    origin, issuer, pub = service
    out = Path(os.getenv("ROLE_QA_OUTPUT", tmp_path))
    out.mkdir(exist_ok=True, parents=True)
    errors = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("HEADLESS_SHELL"))
        page = browser.new_page(viewport={"width": width, "height": 820}, ignore_https_errors=True)
        page.set_default_timeout(6000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(origin)
        page.get_by_role("link", name="登录").click()
        find = page.locator
        expect(find("#username")).to_have_text("李文清")
        expect(find("#table")).to_contain_text("当前名单为空")
        assert find('[data-tab="app"]').count() == 0
        assert find("#role, #action").count() == 0

        def screenshot(name):
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            expect(find("#toast")).to_be_hidden()
            assert find("#add").evaluate("button => button.scrollWidth <= button.clientWidth")
            page.screenshot(path=str(out / f"{name}-{width}.png"), full_page=True)

        def submit(label):
            previous = pub.roster.snapshot()["revision"]
            expect(find("#confirm")).to_have_text(label)
            find("#confirm").click()
            expect(find("#editor")).not_to_be_visible()
            expect(find("#status")).to_contain_text(f"版本 {previous + 1} ·")
            assert pub.roster.snapshot()["revision"] == previous + 1

        def add(name, email):
            find("#add").click()
            find("#query").fill(name)
            find("#results button").filter(has_text=email).click()
            expect(find("#selected")).to_contain_text(email)
            submit("确认添加 Owner")

        find("#add").click()
        find("#query").fill("无匹配")
        expect(find("#results")).to_contain_text("未找到")
        find("#query").fill("林")
        expect(find("#results")).to_contain_text("请至少输入两个字符")
        issuer.directory_status = 503
        find("#query").fill("林楠")
        expect(find("#results")).to_contain_text("暂时无法")
        assert find("#query").input_value() == "林楠"
        issuer.directory_status = 200
        find("#query").clear()
        find("#query").fill("林楠")
        expect(find("#results button")).to_have_count(2)
        expect(find("#results")).not_to_contain_text("Engineering")
        expect(find("#results")).not_to_contain_text("feishu:user_id:")
        screenshot("search")
        page.keyboard.press("Tab")
        page.keyboard.press("Enter")
        expect(find("#selected")).to_contain_text("lin.nan@")
        find("#again").click()
        find("#results button").last.click()
        expect(find("#selected")).to_contain_text("nan.lin2@")
        submit("确认添加 Owner")
        expect(find("#toast")).to_be_visible()
        add("何舒", "he.shu@")
        add("苏乔", "su.qiao@")
        find("#add").click()
        find("#query").fill("苏乔")
        find("#results button").filter(has_text="su.qiao@").click()
        expect(find("#impact")).to_have_text("此人已经是中央 Owner。")
        expect(find("#confirm")).to_be_disabled()
        find("#cancel").click()
        expect(find("#table")).not_to_contain_text("lin.nan@")
        expect(find("#table")).to_contain_text("nan.lin2@")
        expect(find("#table")).to_contain_text("中央 Owner")
        find("#filter").fill("苏乔")
        expect(find("tbody tr")).to_have_count(1)
        find("#filter").fill("")
        expect(find("tbody tr")).to_have_count(3)
        expect(find("#status")).to_contain_text("已发布")
        expect(find("#table")).not_to_contain_text("feishu:user_id:")
        expect(find("#table")).not_to_contain_text("Engineering")
        screenshot("central")
        add("林楠", "lin.nan@")
        for email in ("he.shu@", "su.qiao@", "nan.lin2@"):
            find("tbody tr").filter(has_text=email).get_by_role("button").click()
            expect(find("#cancel")).to_be_focused()
            submit("确认移除 Owner")
            expect(find("#table")).not_to_contain_text(email)
        find("tbody tr").filter(has_text="lin.nan@").get_by_role("button").click()
        find("#confirm").click()
        expect(find("#error")).to_have_text("至少保留一位身份已核实的中央 Owner。")
        assert pub.roster.snapshot()["revision"] == 8
        find('[data-tab="log"]').click()
        expect(find("tbody tr")).to_have_count(8)
        expect(find("tbody tr").last).to_contain_text("排除 Dev")
        expect(find("tbody tr").last).to_contain_text("历史开发者")
        expect(find("tbody tr").last).to_contain_text("Alpha")
        assert find("tbody button").count() == 0
        screenshot("history")
        page.reload()
        expect(find("#table")).to_contain_text("lin.nan@")
        expect(find("#table")).not_to_contain_text("nan.lin2@")
        expect(find("#table")).not_to_contain_text("历史开发者")
        expect(find("#table")).not_to_contain_text("he.shu@")
        expect(find("#table")).not_to_contain_text("su.qiao@")
        with page.expect_response(origin + "/auth/logout") as logout:
            find("#account button").click()
        assert logout.value.request.headers.get("origin") == origin
        assert logout.value.status == 303
        expect(page.get_by_role("link", name="登录")).to_be_visible()
        assert not errors
        assert issuer.revoked and pub.exported == 8
        receipt = dict(
            width=width,
            revision=pub.exported,
            errors=errors,
            events=[event["action"] for event in pub.roster.snapshot()["events"]],
        )
        (out / f"qa-{width}.json").write_text(json.dumps(receipt), "utf8")
        browser.close()


@pytest.mark.parametrize("service", ["imported"], indirect=True)
def test_browser_attach_imported_owner(service):
    origin, _, pub = service
    account = "feishu:user_id:lin.nan"
    key = role_key(User(auth.AUTHORITY, account))
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("HEADLESS_SHELL"))
        page = browser.new_page(ignore_https_errors=True)
        page.set_default_timeout(6000)
        page.goto(origin)
        page.get_by_role("link", name="登录").click()
        expect(page.locator("#username")).to_have_text("李文清")
        page.locator("#add").click()
        page.locator("#query").fill("林楠")
        page.locator("#results button").filter(has_text="lin.nan@").click()
        expect(page.locator("#confirm")).to_have_text("确认补充资料")
        page.locator("#confirm").click()
        expect(page.locator("#editor")).not_to_be_visible()
        expect(page.locator("#table")).to_contain_text("lin.nan@")
        with pub.roster.transaction() as db:
            assert db.execute("SELECT key FROM people WHERE key=?", (key,)).fetchone()
        page.locator("tbody tr").filter(has_text="lin.nan@").get_by_role("button").click()
        page.locator("#confirm").click()
        expect(page.locator("#error")).to_contain_text("至少保留一位")
        browser.close()
