import os
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, patch

from sqlalchemy import inspect, text

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402
import cost_management  # noqa: E402
import function  # noqa: E402
import proxy_support  # noqa: E402


class ProxyUrlTests(unittest.TestCase):
    def test_url_encodes_credentials(self):
        url = proxy_support.build_proxy_url(
            "http", "proxy.example.com", 8080, "user@corp", "p@ss:word/x"
        )
        self.assertEqual(
            url, "http://user%40corp:p%40ss%3Aword%2Fx@proxy.example.com:8080"
        )

    def test_ipv6_host_is_bracketed(self):
        self.assertEqual(
            proxy_support.build_proxy_url("socks5h", "2001:db8::1", 1080),
            "socks5h://[2001:db8::1]:1080",
        )
        self.assertEqual(
            proxy_support.build_proxy_url("socks5", "[2001:db8::1]", 1080, "u", "p"),
            "socks5://u:p@[2001:db8::1]:1080",
        )

    def test_host_validation(self):
        for good in ("1.2.3.4", "2001:db8::1", "[2001:db8::1]", "proxy.example.com", "localhost"):
            self.assertTrue(proxy_support.validate_host(good), good)
        for bad in ("", "http://x.com", "a b.com", "-bad.com", "host:8080", "user@host", "a/b"):
            self.assertFalse(proxy_support.validate_host(bad), bad)

    def test_proxy_test_success_and_failure_hide_password(self):
        class FakeResponse:
            status_code = 200

            def json(self):
                return {"ip": "203.0.113.9"}

        class FakeSession:
            trust_env = True

            def get(self, url, proxies=None, timeout=None):
                self.url = url
                self.proxies = proxies
                self.timeout = timeout
                return FakeResponse()

        session = FakeSession()
        result = proxy_support.test_proxy(
            "http://u:secret@proxy.example.com:8080", session=session
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["exit_ip"], "203.0.113.9")
        self.assertEqual(session.proxies["https"], "http://u:secret@proxy.example.com:8080")
        self.assertFalse(session.trust_env)
        self.assertEqual(session.url, proxy_support.PROXY_TEST_URL)

        class FailingSession:
            trust_env = True

            def get(self, url, proxies=None, timeout=None):
                raise proxy_support.requests.ConnectionError(
                    "failed via http://u:secret@proxy.example.com:8080"
                )

        result = proxy_support.test_proxy(
            "http://u:secret@proxy.example.com:8080", session=FailingSession()
        )
        self.assertFalse(result["ok"])
        self.assertNotIn("secret", result["message"])


class FunctionProxyTests(unittest.TestCase):
    PROXIES = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}

    @patch.object(function, "ClientSecretCredential")
    def test_credential_receives_proxies(self, credential_class):
        function.create_credential_object("t", "c", "s", proxies=self.PROXIES)
        credential_class.assert_called_once_with(
            tenant_id="t", client_id="c", client_secret="s",
            use_env_settings=False, proxies=self.PROXIES,
        )

    @patch.object(function, "ComputeManagementClient")
    @patch.object(function, "NetworkManagementClient")
    @patch.object(function, "ResourceManagementClient")
    def test_management_clients_receive_proxies(self, resource_cls, network_cls, compute_cls):
        resource_cls.return_value.resource_groups.list.return_value = iter([])
        compute_cls.return_value.virtual_machines.list_all.return_value = []
        function.validate_credential("sub", object(), proxies=self.PROXIES)
        function.list_vms("sub", object(), proxies=self.PROXIES)
        function.start_vm("sub", object(), "rg", "vm", proxies=self.PROXIES)
        for cls in (resource_cls, network_cls, compute_cls):
            for call in cls.call_args_list:
                self.assertEqual(call.kwargs["proxies"], self.PROXIES)
                self.assertFalse(call.kwargs["use_env_settings"])

    @patch.object(function, "ComputeManagementClient")
    def test_direct_ignores_env_proxies(self, compute_cls):
        function.start_vm("sub", object(), "rg", "vm")
        compute_cls.assert_called_once_with(ANY, "sub", use_env_settings=False)


class CostProxyTests(unittest.TestCase):
    def test_cost_session_uses_account_proxy(self):
        class FakeResponse:
            status_code = 204
            headers = {}

            def json(self):
                return {}

        class FakeSession:
            trust_env = True
            proxies = {"http": "http://env-proxy:1"}

            def post(self, url, **kwargs):
                return FakeResponse()

        credential = SimpleNamespace(
            get_token=lambda scope: SimpleNamespace(token="token")
        )
        session = FakeSession()
        proxies = {"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"}
        cost_management.get_cost_overview("sub", credential, session=session, proxies=proxies)
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, proxies)

        session2 = FakeSession()
        cost_management.get_cost_overview("sub", credential, session=session2)
        self.assertFalse(session2.trust_env)
        self.assertEqual(session2.proxies, {})


class ProxyAppTests(unittest.TestCase):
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

    def add_proxy(self, name="proxy-a", password="proxy-secret", **overrides):
        proxy = app_module.Proxy(
            name=name, scheme="http", host="proxy.example.com", port=8080,
            username="user", **overrides,
        )
        proxy.set_password(password)
        app_module.db.session.add(proxy)
        app_module.db.session.commit()
        return proxy

    def add_credential(self, proxy_id=None):
        credential = app_module.Credential(
            account="test@example.com",
            client_id=str(uuid.uuid4()),
            tenant_id=str(uuid.uuid4()),
            subscription_id=str(uuid.uuid4()),
            proxy_id=proxy_id,
        )
        credential.set_client_secret("plain-secret")
        app_module.db.session.add(credential)
        app_module.db.session.commit()
        return credential

    def test_change_account_proxy_from_list(self):
        self.login()
        proxy = self.add_proxy(name="us-s5")
        credential = self.add_credential()
        response = self.client.post(
            "/account/{}/proxy".format(credential.id),
            data={"csrf_token": self.csrf_token(), "proxy_id": str(proxy.id)},
        )
        self.assertEqual(response.status_code, 302)
        app_module.db.session.expire_all()
        self.assertEqual(
            app_module.Credential.query.get(credential.id).proxy_id, proxy.id)
        # 切回直连
        self.client.post(
            "/account/{}/proxy".format(credential.id),
            data={"csrf_token": self.csrf_token(), "proxy_id": ""},
        )
        app_module.db.session.expire_all()
        self.assertIsNone(
            app_module.Credential.query.get(credential.id).proxy_id)
        # 不存在的代理不生效
        self.client.post(
            "/account/{}/proxy".format(credential.id),
            data={"csrf_token": self.csrf_token(), "proxy_id": "9999"},
        )
        app_module.db.session.expire_all()
        self.assertIsNone(
            app_module.Credential.query.get(credential.id).proxy_id)
        # 列表里有更换代理下拉
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("account-proxy-select", html)
        self.assertIn("us-s5", html)

    def test_proxy_page_requires_login(self):
        response = self.client.get("/proxies")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_proxy_crud_and_password_encrypted_not_rendered(self):
        self.login()
        response = self.client.post("/proxies/add", data={
            "csrf_token": self.csrf_token(),
            "name": "hk-proxy", "scheme": "socks5h",
            "host": "proxy.example.com", "port": "1080",
            "username": "user", "password": "top-secret-pw",
        })
        self.assertEqual(response.status_code, 302)
        proxy = app_module.Proxy.query.one()
        self.assertTrue(app_module.credential_cipher.is_encrypted(proxy.password))
        self.assertEqual(proxy.get_password(), "top-secret-pw")

        page = self.client.get("/proxies")
        self.assertEqual(page.status_code, 200)
        self.assertIn("hk-proxy".encode(), page.data)
        self.assertNotIn(b"top-secret-pw", page.data)
        edit_page = self.client.get("/proxies?modal=edit&proxy_id={}".format(proxy.id))
        self.assertNotIn(b"top-secret-pw", edit_page.data)

        # Edit with blank password keeps it; clear_password removes it.
        self.client.post("/proxies/{}/edit".format(proxy.id), data={
            "csrf_token": self.csrf_token(),
            "name": "hk-proxy-2", "scheme": "http",
            "host": "1.2.3.4", "port": "8080", "username": "user2", "password": "",
        })
        app_module.db.session.refresh(proxy)
        self.assertEqual(proxy.name, "hk-proxy-2")
        self.assertEqual(proxy.get_password(), "top-secret-pw")

        self.client.post("/proxies/{}/edit".format(proxy.id), data={
            "csrf_token": self.csrf_token(),
            "name": "hk-proxy-2", "scheme": "http",
            "host": "1.2.3.4", "port": "8080", "username": "user2",
            "password": "", "clear_password": "1",
        })
        app_module.db.session.refresh(proxy)
        self.assertEqual(proxy.get_password(), "")

        response = self.client.post(
            "/proxies/{}/delete".format(proxy.id),
            data={"csrf_token": self.csrf_token()},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(app_module.Proxy.query.count(), 0)

    def test_proxy_validation_and_duplicate_name(self):
        self.login()
        self.add_proxy()
        response = self.client.post("/proxies/add", data={
            "csrf_token": self.csrf_token(),
            "name": "proxy-a", "scheme": "ftp",
            "host": "http://bad host", "port": "99999",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("代理名称已存在".encode(), response.data)
        self.assertIn("代理协议无效".encode(), response.data)
        self.assertIn("代理主机/IP 格式不正确".encode(), response.data)
        self.assertIn("代理端口".encode(), response.data)
        self.assertEqual(app_module.Proxy.query.count(), 1)

    def test_delete_proxy_in_use_is_blocked(self):
        self.login()
        proxy = self.add_proxy()
        credential = self.add_credential(proxy_id=proxy.id)
        response = self.client.post(
            "/proxies/{}/delete".format(proxy.id),
            data={"csrf_token": self.csrf_token()},
            follow_redirects=True,
        )
        self.assertIn("正在被 1 个 Azure 账号使用".encode(), response.data)
        self.assertEqual(app_module.Proxy.query.count(), 1)

        # Unbind, then deletion works.
        credential.proxy_id = None
        app_module.db.session.commit()
        self.client.post(
            "/proxies/{}/delete".format(proxy.id),
            data={"csrf_token": self.csrf_token()},
        )
        self.assertEqual(app_module.Proxy.query.count(), 0)

    def test_account_bind_and_unbind_proxy_with_validation_proxy(self):
        self.login()
        proxy = self.add_proxy()
        form = {
            "csrf_token": self.csrf_token(),
            "account": "azure@example.com",
            "client_id": str(uuid.uuid4()),
            "client_secret": "new-secret",
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": str(uuid.uuid4()),
            "proxy_id": str(proxy.id),
        }
        with patch.object(app_module.function, "create_credential_object", return_value=object()) as create_cred, \
                patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post("/account/add", data=form)
        self.assertEqual(response.status_code, 302)
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.proxy_id, proxy.id)
        expected = proxy.proxies()
        self.assertEqual(create_cred.call_args.kwargs["proxies"], expected)
        self.assertEqual(validate.call_args.kwargs["proxies"], expected)

        index = self.client.get("/")
        self.assertIn(b"proxy-a", index.data)

        form.update({
            "csrf_token": self.csrf_token(),
            "client_secret": "",
            "proxy_id": "",
        })
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post(
                "/account/{}/edit".format(credential.id), data=form
            )
        self.assertEqual(response.status_code, 302)
        app_module.db.session.refresh(credential)
        self.assertIsNone(credential.proxy_id)
        self.assertIsNone(validate.call_args.kwargs["proxies"])

    def test_account_rejects_unknown_proxy(self):
        self.login()
        form = {
            "csrf_token": self.csrf_token(),
            "account": "azure@example.com",
            "client_id": str(uuid.uuid4()),
            "client_secret": "new-secret",
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": str(uuid.uuid4()),
            "proxy_id": "9999",
        }
        with patch.object(app_module.function, "validate_credential") as validate:
            response = self.client.post("/account/add", data=form)
        self.assertEqual(response.status_code, 200)
        self.assertIn("所选代理不存在".encode(), response.data)
        validate.assert_not_called()
        self.assertEqual(app_module.Credential.query.count(), 0)

    def test_proxy_test_route_stores_result(self):
        self.login()
        proxy = self.add_proxy()
        fake = {"ok": True, "exit_ip": "203.0.113.9", "elapsed_ms": 42, "message": "连接成功"}
        with patch.object(app_module.proxy_support, "test_proxy", return_value=fake) as test_proxy:
            response = self.client.post(
                "/proxies/{}/test".format(proxy.id),
                data={"csrf_token": self.csrf_token()},
                follow_redirects=True,
            )
        test_proxy.assert_called_once_with(proxy.url())
        self.assertIn("测试成功".encode(), response.data)
        self.assertIn(b"203.0.113.9", response.data)
        app_module.db.session.refresh(proxy)
        self.assertTrue(proxy.last_test_ok)
        self.assertEqual(proxy.last_test_exit_ip, "203.0.113.9")

    def test_proxy_change_clears_user_caches(self):
        self.login()
        proxy = self.add_proxy()
        credential = self.add_credential(proxy_id=proxy.id)
        app_module.vm_cache[credential.id] = {"vms": []}
        app_module.cost_cache[credential.id] = {"overview": {}}
        self.client.post("/proxies/{}/edit".format(proxy.id), data={
            "csrf_token": self.csrf_token(),
            "name": "proxy-a", "scheme": "http",
            "host": "5.6.7.8", "port": "8080", "username": "user", "password": "",
        })
        self.assertNotIn(credential.id, app_module.vm_cache)
        self.assertNotIn(credential.id, app_module.cost_cache)

    def test_legacy_database_migration_adds_proxy(self):
        # Simulate a pre-proxy database: drop new column/table, re-run schema setup.
        credential_id = self.add_credential().id
        engine = app_module.db.engine
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE proxy"))
            connection.execute(text(
                "CREATE TABLE credential_new AS SELECT id, account, client_id, "
                "client_secret, tenant_id, subscription_id, cost_api_status, "
                "updated_at FROM credential"
            ))
            connection.execute(text("DROP TABLE credential"))
            connection.execute(text("ALTER TABLE credential_new RENAME TO credential"))
        app_module.db.session.remove()
        app_module.ensure_database_schema()
        app_module.ensure_database_schema()  # idempotent
        columns = {c["name"] for c in inspect(engine).get_columns("credential")}
        self.assertIn("proxy_id", columns)
        self.assertIn("proxy", inspect(engine).get_table_names())
        migrated = app_module.Credential.query.get(credential_id)
        self.assertIsNone(migrated.proxy_id)


if __name__ == "__main__":
    unittest.main()
