import base64
import json
import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402
import function  # noqa: E402


def make_id_token(tid):
    def enc(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return "{}.{}.sig".format(enc({"alg": "none"}), enc({"tid": tid}))


def fake_session(status=200, payload=None):
    session = MagicMock()
    response = MagicMock()
    response.status_code = status
    response.json.return_value = payload or {}
    session.post.return_value = response
    return session


class PasswordLoginTests(unittest.TestCase):
    def test_success_returns_tokens_and_tenant(self):
        tid = str(uuid.uuid4())
        session = fake_session(payload={
            "access_token": "at", "refresh_token": "rt",
            "expires_in": 3600, "id_token": make_id_token(tid),
        })
        result = function.password_login(
            "lena@example.com", "pw", proxies={"https": "socks5h://127.0.0.1:1"},
            session=session)
        self.assertEqual(result["refresh_token"], "rt")
        self.assertEqual(result["tenant_id"], tid)
        args, kwargs = session.post.call_args
        self.assertIn("login.microsoftonline.com/organizations", args[0])
        self.assertEqual(kwargs["data"]["grant_type"], "password")
        self.assertEqual(kwargs["data"]["client_id"], function.AZURE_CLI_CLIENT_ID)
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, {"https": "socks5h://127.0.0.1:1"})

    def test_wrong_password_message_without_password(self):
        session = fake_session(status=400, payload={
            "error": "invalid_grant",
            "error_description": "AADSTS50126: Error validating credentials",
            "error_codes": [50126],
        })
        with self.assertRaises(RuntimeError) as ctx:
            function.password_login("lena@example.com", "topsecret", session=session)
        self.assertIn("密码不正确", str(ctx.exception))
        self.assertNotIn("topsecret", str(ctx.exception))

    def test_mfa_message(self):
        session = fake_session(status=400, payload={
            "error_description": "AADSTS50076: MFA required",
            "error_codes": [50076],
        })
        with self.assertRaises(RuntimeError) as ctx:
            function.password_login("lena@example.com", "pw", session=session)
        self.assertIn("多重验证", str(ctx.exception))


class RefreshTokenCredentialTests(unittest.TestCase):
    def test_refresh_caches_and_callback(self):
        session = fake_session(payload={
            "access_token": "at1", "refresh_token": "rt2", "expires_in": 3600,
        })
        seen = []
        cred = function.RefreshTokenCredential(
            "tid", "rt1", on_refresh=seen.append, session=session)
        token = cred.get_token("https://management.azure.com/.default")
        self.assertEqual(token.token, "at1")
        self.assertEqual(seen, ["rt2"])
        # 缓存期内不再请求
        cred.get_token()
        self.assertEqual(session.post.call_count, 1)
        data = session.post.call_args.kwargs["data"]
        self.assertEqual(data["grant_type"], "refresh_token")
        self.assertEqual(data["refresh_token"], "rt1")

    def test_refresh_failure_message(self):
        session = fake_session(status=400, payload={
            "error_description": "AADSTS700082: refresh token expired",
        })
        cred = function.RefreshTokenCredential("tid", "rt", session=session)
        with self.assertRaises(RuntimeError) as ctx:
            cred.get_token()
        self.assertIn("重新填邮箱+密码", str(ctx.exception))


class FormModeTests(unittest.TestCase):
    def setUp(self):
        self.context = app_module.app.app_context()
        self.context.push()
        app_module.db.drop_all()
        app_module.db.create_all()

    def tearDown(self):
        app_module.db.session.remove()
        app_module.db.drop_all()
        self.context.pop()

    def test_user_mode_when_three_blank(self):
        values, errors = app_module.credential_form_data({
            "account": "a", "email": "lena@example.com", "azure_password": "pw",
            "tenant_id": "", "client_id": "", "client_secret": "",
        })
        self.assertEqual(errors, [])
        self.assertEqual(values["auth_type"], "user")

    def test_sp_mode_when_three_filled(self):
        values, errors = app_module.credential_form_data({
            "account": "a", "email": "", "azure_password": "",
            "tenant_id": str(uuid.uuid4()), "client_id": str(uuid.uuid4()),
            "client_secret": "s",
        })
        self.assertEqual(errors, [])
        self.assertEqual(values["auth_type"], "sp")

    def test_neither_filled_errors(self):
        _, errors = app_module.credential_form_data({
            "account": "a", "email": "lena@example.com", "azure_password": "",
            "tenant_id": "", "client_id": "", "client_secret": "",
        })
        self.assertTrue(any("两种填法选一种" in e for e in errors))

    def test_partial_sp_errors(self):
        _, errors = app_module.credential_form_data({
            "account": "a", "email": "", "azure_password": "",
            "tenant_id": str(uuid.uuid4()), "client_id": "", "client_secret": "",
        })
        self.assertTrue(any("填全" in e for e in errors))


class AddEditFlowTests(unittest.TestCase):
    def setUp(self):
        self.context = app_module.app.app_context()
        self.context.push()
        app_module.db.drop_all()
        app_module.db.create_all()
        user = app_module.User(username="admin")
        user.set_password("password")
        app_module.db.session.add(user)
        app_module.db.session.commit()
        self.client = app_module.app.test_client()
        self.client.get("/login")
        with self.client.session_transaction() as s:
            token = s["_csrf_token"]
        self.client.post("/login", data={
            "csrf_token": token, "username": "admin", "password": "password"})
        self.client.get("/")

    def tearDown(self):
        app_module.db.session.remove()
        app_module.db.drop_all()
        self.context.pop()

    def csrf(self):
        with self.client.session_transaction() as s:
            return s["_csrf_token"]

    def add_user_account(self):
        tid = str(uuid.uuid4())
        with patch.object(app_module.function, "password_login",
                          return_value={"access_token": "at",
                                        "refresh_token": "rt-secret",
                                        "tenant_id": tid}) as login, \
                patch.object(app_module.function, "create_user_credential_object",
                             return_value=object()), \
                patch.object(app_module.function, "resolve_subscription_id",
                             return_value=str(uuid.uuid4())), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]):
            response = self.client.post("/account/add", data={
                "csrf_token": self.csrf(), "account": "学生号",
                "email": "lena@example.com", "azure_password": "account-pw",
                "tenant_id": "", "client_id": "", "client_secret": "",
            })
        return response, login, tid

    def test_add_user_mode_stores_refresh_not_password(self):
        response, login, tid = self.add_user_account()
        self.assertEqual(response.status_code, 302)
        login.assert_called_once()
        record = app_module.Credential.query.one()
        self.assertEqual(record.auth_type, "user")
        self.assertEqual(record.client_id, "lena@example.com")
        self.assertEqual(record.tenant_id, tid)
        self.assertEqual(record.get_client_secret(), "rt-secret")
        self.assertNotIn("account-pw", record.client_secret)
        html = self.client.get("/").data.decode()
        self.assertIn("登录授权", html)
        self.assertIn(">密码</label>", html)
        self.assertNotIn("邮箱（可不填）", html)

    def test_edit_user_rename_only_skips_login(self):
        self.add_user_account()
        record = app_module.Credential.query.one()
        with patch.object(app_module.function, "password_login") as login, \
                patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post(
                "/account/{}/edit".format(record.id), data={
                    "csrf_token": self.csrf(), "account": "改名",
                    "email": "new@example.com", "azure_password": "",
                    "tenant_id": "", "client_id": "", "client_secret": "",
                })
        self.assertEqual(response.status_code, 302)
        login.assert_not_called()
        validate.assert_not_called()
        app_module.db.session.expire_all()
        record = app_module.Credential.query.one()
        self.assertEqual(record.account, "改名")
        self.assertEqual(record.email, "new@example.com")
        self.assertEqual(record.client_id, "new@example.com")
        self.assertEqual(record.get_client_secret(), "rt-secret")

    def test_edit_user_new_password_relogins(self):
        self.add_user_account()
        record = app_module.Credential.query.one()
        with patch.object(app_module.function, "password_login",
                          return_value={"access_token": "at",
                                        "refresh_token": "rt-new",
                                        "tenant_id": record.tenant_id}) as login, \
                patch.object(app_module.function, "create_user_credential_object",
                             return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]):
            response = self.client.post(
                "/account/{}/edit".format(record.id), data={
                    "csrf_token": self.csrf(), "account": record.account,
                    "email": "lena@example.com", "azure_password": "new-pw",
                    "tenant_id": "", "client_id": "", "client_secret": "",
                })
        self.assertEqual(response.status_code, 302)
        login.assert_called_once()
        app_module.db.session.expire_all()
        record = app_module.Credential.query.one()
        self.assertEqual(record.get_client_secret(), "rt-new")

    def test_azure_credential_user_mode(self):
        self.add_user_account()
        record = app_module.Credential.query.one()
        cred = app_module.azure_credential(record)
        self.assertIsInstance(cred, function.RefreshTokenCredential)
        self.assertEqual(cred.refresh_token, "rt-secret")


if __name__ == "__main__":
    unittest.main()
