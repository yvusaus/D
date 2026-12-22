import json
import os
import shutil
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402
import function  # noqa: E402


def fake_credential():
    return SimpleNamespace(
        get_token=lambda scope: SimpleNamespace(token="token-value")
    )


class FakeSession:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code
        self.trust_env = True
        self.proxies = None
        self.url = None

    def get(self, url, headers=None, timeout=None):
        self.url = url
        payload, status_code = self.payload, self.status_code

        class Response:
            pass

        response = Response()
        response.status_code = status_code
        response.json = lambda: payload
        return response


def subs(*items):
    return {"value": [
        {"subscriptionId": sid, "displayName": name, "state": state}
        for sid, name, state in items
    ]}


class ResolveSubscriptionTests(unittest.TestCase):
    def test_single_enabled_uses_proxy(self):
        session = FakeSession(subs(("sub-1", "Azure for Students", "Enabled")))
        proxies = {"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"}
        result = function.resolve_subscription_id(
            fake_credential(), proxies=proxies, session=session
        )
        self.assertEqual(result, "sub-1")
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, proxies)
        self.assertIn("/subscriptions?api-version=2022-12-01", session.url)

    def test_direct_ignores_env_proxies(self):
        session = FakeSession(subs(
            ("sub-1", "学生订阅", "Enabled"),
            ("sub-2", "旧订阅", "Disabled"),
        ))
        result = function.resolve_subscription_id(fake_credential(), session=session)
        self.assertEqual(result, "sub-1")
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, {})

    def test_multiple_enabled_lists_names(self):
        session = FakeSession(subs(
            ("sub-1", "订阅甲", "Enabled"),
            ("sub-2", "订阅乙", "Enabled"),
        ))
        with self.assertRaises(function.SubscriptionLookupError) as ctx:
            function.resolve_subscription_id(fake_credential(), session=session)
        self.assertIn("订阅甲", str(ctx.exception))
        self.assertIn("订阅乙", str(ctx.exception))
        self.assertIn("手动填写要用的 sub_id", str(ctx.exception))

    def test_none_enabled(self):
        session = FakeSession(subs(("sub-1", "旧订阅", "Disabled")))
        with self.assertRaises(function.SubscriptionLookupError):
            function.resolve_subscription_id(fake_credential(), session=session)
        session = FakeSession({"value": []})
        with self.assertRaises(function.SubscriptionLookupError):
            function.resolve_subscription_id(fake_credential(), session=session)

    def test_http_failure(self):
        session = FakeSession({}, status_code=403)
        with self.assertRaises(function.SubscriptionLookupError) as ctx:
            function.resolve_subscription_id(fake_credential(), session=session)
        self.assertIn("HTTP 403", str(ctx.exception))


class ExtractParseTests(unittest.TestCase):
    def run_parse(self, text):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "const m=require(process.argv[1]);"
            "console.log(JSON.stringify(m.parseExtractedCredential(process.argv[2])));"
        )
        output = subprocess.check_output(
            [node, "-e", script,
             str(PROJECT_ROOT / "azure" / "static" / "extract.js"), text],
            text=True,
        )
        return json.loads(output)

    def test_old_style_json(self):
        result = self.run_parse(json.dumps({
            "appId": "cid", "displayName": "azure-cli-2026",
            "password": "secret", "tenant": "tid",
        }))
        self.assertTrue(result["ok"])
        self.assertEqual(result["client_id"], "cid")
        self.assertEqual(result["tenant_id"], "tid")
        self.assertEqual(result["client_secret"], "secret")

    def test_aliases_and_surrounding_text(self):
        result = self.run_parse(
            'Creating...\n{"client_id":"cid","tenant_id":"tid","client_secret":"s"}\nDone'
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["client_secret"], "s")

    def test_invalid_and_missing(self):
        self.assertFalse(self.run_parse("not json")["ok"])
        self.assertFalse(self.run_parse('{"appId":"cid"}')["ok"])
        self.assertFalse(self.run_parse("")["ok"])


class SubscriptionAppTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        app_module.login_ip_attempts.clear()
        app_module.login_account_attempts.clear()
        self.context = app_module.app.app_context()
        self.context.push()
        app_module.db.drop_all()
        app_module.db.create_all()
        user = app_module.User(username="admin")
        user.set_password("password")
        app_module.db.session.add(user)
        app_module.db.session.commit()
        self.client = app_module.app.test_client()

    def tearDown(self):
        app_module.db.session.remove()
        app_module.db.drop_all()
        self.context.pop()

    def csrf_token(self):
        with self.client.session_transaction() as client_session:
            return client_session["_csrf_token"]

    def login(self):
        self.client.get("/login")
        response = self.client.post("/login", data={
            "csrf_token": self.csrf_token(),
            "username": "admin",
            "password": "password",
        })
        if response.status_code == 302:
            self.client.get(response.headers["Location"])

    def form(self, **overrides):
        data = {
            "csrf_token": self.csrf_token(),
            "account": "azure@example.com",
            "client_id": str(uuid.uuid4()),
            "client_secret": "new-secret",
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": "",
        }
        data.update(overrides)
        return data

    def test_add_without_subscription_auto_resolves(self):
        self.login()
        resolved = str(uuid.uuid4())
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "resolve_subscription_id",
                             return_value=resolved) as resolve, \
                patch.object(app_module.function, "validate_credential") as validate, \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]):
            response = self.client.post("/account/add", data=self.form())
        self.assertEqual(response.status_code, 302)
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.subscription_id, resolved)
        resolve.assert_called_once_with(ANY, proxies=None)
        validate.assert_called_once_with(resolved, ANY, proxies=None)

    def test_add_multiple_subscriptions_does_not_save(self):
        self.login()
        error = function.SubscriptionLookupError(
            "这个账号能访问多个订阅（订阅甲、订阅乙），请手动填写要用的 sub_id"
        )
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "resolve_subscription_id",
                             side_effect=error):
            response = self.client.post("/account/add", data=self.form())
        self.assertEqual(response.status_code, 200)
        self.assertIn("订阅甲".encode(), response.data)
        self.assertEqual(app_module.Credential.query.count(), 0)

    def test_modal_shows_extract_box_and_optional_subscription(self):
        self.login()
        response = self.client.get("/?modal=add")
        self.assertEqual(response.status_code, 200)
        self.assertIn("粘贴提取结果".encode(), response.data)
        self.assertIn(b"az ad sp create-for-rbac --role contributor", response.data)
        self.assertNotIn(b'name="subscription_id"', response.data)
        self.assertLess(response.data.index("API 出站代理".encode()), response.data.index("粘贴提取结果".encode()))
