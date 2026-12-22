import os
import sys
import unittest
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402
import function  # noqa: E402


def fake_credential():
    return SimpleNamespace(
        get_token=lambda *a, **k: SimpleNamespace(token="fake-token")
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


class FetchSubscriptionStatusTests(unittest.TestCase):
    def test_parse_full_payload_and_proxy(self):
        session = FakeSession({
            "subscriptionId": "sub-1",
            "displayName": "Azure for Students",
            "state": "Enabled",
            "subscriptionPolicies": {
                "spendingLimit": "On",
                "quotaId": "MSDNDevTest_2014-09-01",
            },
        })
        proxies = {"http": "socks5h://127.0.0.1:1080",
                   "https": "socks5h://127.0.0.1:1080"}
        result = function.fetch_subscription_status(
            "sub-1", fake_credential(), proxies=proxies, session=session)
        self.assertEqual(result["state"], "Enabled")
        self.assertEqual(result["display_name"], "Azure for Students")
        self.assertEqual(result["spending_limit"], "On")
        self.assertEqual(result["quota_id"], "MSDNDevTest_2014-09-01")
        self.assertIn("/subscriptions/sub-1?api-version=", session.url)
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, proxies)

    def test_missing_policies_yields_none(self):
        session = FakeSession({"state": "Disabled", "displayName": "x"})
        result = function.fetch_subscription_status(
            "sub-1", fake_credential(), session=session)
        self.assertEqual(result["state"], "Disabled")
        self.assertIsNone(result["spending_limit"])
        self.assertIsNone(result["quota_id"])
        self.assertEqual(session.proxies, {})

    def test_http_error_raises_chinese(self):
        session = FakeSession({"error": {}}, status_code=404)
        with self.assertRaises(RuntimeError) as ctx:
            function.fetch_subscription_status(
                "sub-1", fake_credential(), session=session)
        self.assertIn("查询订阅状态失败", str(ctx.exception))
        self.assertIn("404", str(ctx.exception))

    def test_token_failure_raises_chinese(self):
        def boom(*a, **k):
            raise RuntimeError("bad secret detail")
        credential = SimpleNamespace(get_token=boom)
        with self.assertRaises(RuntimeError) as ctx:
            function.fetch_subscription_status("sub-1", credential)
        self.assertIn("凭据可能已失效", str(ctx.exception))


class SubscriptionStatusAppTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        app_module.cost_cache.clear()
        app_module.vm_cache.clear()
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
        return response

    def add_credential(self, **overrides):
        values = {
            "account": "学生号",
            "email": "lena@example.com",
            "client_id": str(uuid.uuid4()),
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": str(uuid.uuid4()),
        }
        values.update(overrides)
        credential = app_module.Credential(**values)
        credential.set_client_secret("plain-secret")
        app_module.db.session.add(credential)
        app_module.db.session.commit()
        return credential

    def test_refresh_route_saves_state(self):
        self.login()
        credential = self.add_credential()
        with patch.object(
                app_module.function, "fetch_subscription_status",
                return_value={"state": "Disabled", "display_name": "x",
                              "spending_limit": None, "quota_id": None}) as fetch:
            response = self.client.post(
                "/account/{}/subscription-status".format(credential.id),
                data={"csrf_token": self.csrf_token(), "page": "1",
                      "per_page": "10"})
        self.assertEqual(response.status_code, 302)
        fetch.assert_called_once()
        app_module.db.session.expire_all()
        record = app_module.Credential.query.get(credential.id)
        self.assertEqual(record.subscription_state, "Disabled")
        self.assertIsNotNone(record.subscription_state_checked_at)

    def test_refresh_failure_keeps_old_state(self):
        self.login()
        checked = datetime(2026, 12, 20, 8, 0, 0)
        credential = self.add_credential(
            subscription_state="Enabled",
            subscription_state_checked_at=checked)
        with patch.object(
                app_module.function, "fetch_subscription_status",
                side_effect=RuntimeError("查询订阅状态失败（HTTP 401）")):
            response = self.client.post(
                "/account/{}/subscription-status".format(credential.id),
                data={"csrf_token": self.csrf_token()})
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        record = app_module.Credential.query.get(credential.id)
        self.assertEqual(record.subscription_state, "Enabled")
        self.assertEqual(record.subscription_state_checked_at, checked)

    def test_list_shows_chinese_badges(self):
        self.login()
        self.add_credential(account="正常号", subscription_state="Enabled",
                            subscription_state_checked_at=datetime.utcnow())
        self.add_credential(account="停用号", subscription_state="Disabled")
        self.add_credential(account="没查号")
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("订阅状态", html)
        self.assertIn("正常", html)
        self.assertIn("已停用", html)
        self.assertIn("未查询", html)
        self.assertIn("text-bg-success", html)
        self.assertIn("text-bg-danger", html)
        self.assertIn("bi-arrow-clockwise", html)
        self.assertIn("上次查询", html)

    def test_add_account_stores_subscription_state(self):
        self.login()
        with patch.object(app_module.function, "create_credential_object",
                          return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]), \
                patch.object(app_module.function, "fetch_subscription_status",
                             return_value={"state": "Warn",
                                           "display_name": "x",
                                           "spending_limit": "On",
                                           "quota_id": None}):
            response = self.client.post("/account/add", data={
                "csrf_token": self.csrf_token(),
                "account": "学生号",
                "client_id": str(uuid.uuid4()),
                "client_secret": "new-secret",
                "tenant_id": str(uuid.uuid4()),
                "subscription_id": str(uuid.uuid4()),
            })
        self.assertEqual(response.status_code, 302)
        record = app_module.Credential.query.one()
        self.assertEqual(record.subscription_state, "Warn")
        self.assertIsNotNone(record.subscription_state_checked_at)

    def test_add_account_status_failure_does_not_block(self):
        self.login()
        with patch.object(app_module.function, "create_credential_object",
                          return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]), \
                patch.object(app_module.function, "fetch_subscription_status",
                             side_effect=RuntimeError("查询订阅状态失败")):
            response = self.client.post("/account/add", data={
                "csrf_token": self.csrf_token(),
                "account": "学生号",
                "client_id": str(uuid.uuid4()),
                "client_secret": "new-secret",
                "tenant_id": str(uuid.uuid4()),
                "subscription_id": str(uuid.uuid4()),
            })
        self.assertEqual(response.status_code, 302)
        record = app_module.Credential.query.one()
        self.assertIsNone(record.subscription_state)


if __name__ == "__main__":
    unittest.main()
