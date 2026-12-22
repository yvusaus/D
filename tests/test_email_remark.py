import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402


class EmailRemarkTests(unittest.TestCase):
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
            "account": "学生号",
            "email": "lena@example.com",
            "client_id": str(uuid.uuid4()),
            "client_secret": "new-secret",
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": str(uuid.uuid4()),
        }
        data.update(overrides)
        return data

    def add_account(self, **overrides):
        self.login()
        with patch.object(app_module.function, "create_credential_object",
                          return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(app_module.function, "fetch_allowed_locations",
                             return_value=["southeastasia"]):
            return self.client.post("/account/add", data=self.form(**overrides))

    def test_add_saves_email_and_list_shows_without_remark(self):
        response = self.add_account()
        self.assertEqual(response.status_code, 302)
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.email, "lena@example.com")
        self.assertIsNone(credential.remark)
        response = self.client.get("/")
        self.assertIn("lena@example.com".encode(), response.data)
        self.assertIn("邮箱".encode(), response.data)
        self.assertNotIn("备注".encode(), response.data)
        self.assertNotIn(b'name="remark"', response.data)

    def test_add_without_email_ok(self):
        response = self.add_account(email="")
        self.assertEqual(response.status_code, 302)
        credential = app_module.Credential.query.one()
        self.assertIsNone(credential.email)
        self.assertIsNone(credential.remark)

    def test_invalid_email_rejected(self):
        response = self.add_account(email="not-an-email")
        self.assertEqual(response.status_code, 200)
        self.assertIn("邮箱格式不正确".encode(), response.data)
        self.assertEqual(app_module.Credential.query.count(), 0)

    def test_edit_without_remark_field_preserves_existing_remark(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        credential.remark = "旧备注"
        app_module.db.session.commit()
        data = self.form(
            account=credential.account, email="new@example.com",
            client_id=credential.client_id, client_secret="",
            tenant_id=credential.tenant_id, subscription_id="",
        )
        self.assertNotIn("remark", data)
        response = self.client.post(
            "/account/{}/edit".format(credential.id), data=data)
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.remark, "旧备注")

    def test_edit_email_only_skips_azure_validation(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        data = self.form(
            account=credential.account,
            email="new@example.com",
            client_id=credential.client_id,
            client_secret="",
            tenant_id=credential.tenant_id,
            subscription_id="",
        )
        with patch.object(app_module.function, "create_credential_object") as create, \
                patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post(
                "/account/{}/edit".format(credential.id), data=data)
        self.assertEqual(response.status_code, 302)
        create.assert_not_called()
        validate.assert_not_called()
        app_module.db.session.expire_all()
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.email, "new@example.com")
        self.assertEqual(credential.get_allowed_locations(), ["southeastasia"])

    def test_edit_can_clear_email(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        credential.remark = "旧备注"
        app_module.db.session.commit()
        data = self.form(
            account=credential.account, email="",
            client_id=credential.client_id, client_secret="",
            tenant_id=credential.tenant_id, subscription_id="",
        )
        response = self.client.post(
            "/account/{}/edit".format(credential.id), data=data)
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        credential = app_module.Credential.query.one()
        self.assertIsNone(credential.email)
        self.assertEqual(credential.remark, "旧备注")

    def test_edit_modal_refills_email_without_remark(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        response = self.client.get(
            "/?modal=edit&credential_id={}".format(credential.id))
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'value="lena@example.com"', response.data)
        self.assertIn(b'data-email="lena@example.com"', response.data)
        self.assertNotIn("备注".encode(), response.data)
        self.assertNotIn(b'name="remark"', response.data)

    def test_rename_account_success_without_azure_validation(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        with patch.object(app_module.function, "create_credential_object") as create, \
                patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post(
                "/account/{}/rename".format(credential.id),
                data={"csrf_token": self.csrf_token(),
                      "account": "新名字", "page": "1", "per_page": "10"})
        self.assertEqual(response.status_code, 302)
        create.assert_not_called()
        validate.assert_not_called()
        app_module.db.session.expire_all()
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.account, "新名字")
        response = self.client.get("/")
        self.assertIn("新名字".encode(), response.data)
        self.assertIn("账号名称已修改".encode(), response.data)
        self.assertIn(b"account-rename-btn", response.data)

    def test_rename_empty_name_rejected(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        response = self.client.post(
            "/account/{}/rename".format(credential.id),
            data={"csrf_token": self.csrf_token(), "account": "   "})
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        self.assertEqual(
            app_module.Credential.query.one().account, "学生号")
        response = self.client.get("/")
        self.assertIn("账号名称不能为空".encode(), response.data)

    def test_rename_too_long_rejected(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        response = self.client.post(
            "/account/{}/rename".format(credential.id),
            data={"csrf_token": self.csrf_token(), "account": "x" * 121})
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        self.assertEqual(
            app_module.Credential.query.one().account, "学生号")

    def test_rename_requires_login(self):
        self.add_account()
        credential = app_module.Credential.query.one()
        anon = app_module.app.test_client()
        anon.get("/login")
        with anon.session_transaction() as anon_session:
            token = anon_session["_csrf_token"]
        response = anon.post(
            "/account/{}/rename".format(credential.id),
            data={"csrf_token": token, "account": "未登录改名"})
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])
        app_module.db.session.expire_all()
        self.assertEqual(
            app_module.Credential.query.one().account, "学生号")

    def test_migration_adds_columns_idempotent(self):
        from sqlalchemy import inspect, text
        with app_module.db.engine.begin() as connection:
            connection.execute(text("ALTER TABLE credential DROP COLUMN email"))
            connection.execute(text("ALTER TABLE credential DROP COLUMN remark"))
        app_module.migrate_credential_email_remark()
        app_module.migrate_credential_email_remark()
        columns = {c["name"] for c in inspect(app_module.db.engine)
                   .get_columns("credential")}
        self.assertIn("email", columns)
        self.assertIn("remark", columns)


if __name__ == "__main__":
    unittest.main()
