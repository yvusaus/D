import os
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import inspect, text

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ.setdefault("AZURE_MANAGER_MASTER_KEY", "test-master-key-for-isolated-app-tests-only")
os.environ.setdefault("AZURE_MANAGER_DATABASE_URI", "sqlite:///:memory:")
os.environ.setdefault("AZURE_MANAGER_SECURE_COOKIE", "false")

import app as app_module  # noqa: E402
import function  # noqa: E402

POLICY_ID = "/providers/Microsoft.Authorization/policyDefinitions/" + function.ALLOWED_LOCATIONS_POLICY_ID


def assignment(values, param="listOfAllowedLocations", definition_id=POLICY_ID):
    return {
        "properties": {
            "policyDefinitionId": definition_id,
            "parameters": {param: {"value": values}},
        }
    }


class ParseAllowedLocationsTests(unittest.TestCase):
    def test_both_parameter_names(self):
        self.assertEqual(
            function.parse_allowed_locations({"value": [assignment(["SoutheastAsia", "eastasia"])]}),
            ["southeastasia", "eastasia"],
        )
        self.assertEqual(
            function.parse_allowed_locations(
                {"value": [assignment(["japaneast"], param="allowedLocations")]}
            ),
            ["japaneast"],
        )

    def test_intersection_of_multiple_assignments(self):
        payload = {"value": [
            assignment(["southeastasia", "eastasia", "japaneast"]),
            assignment(["eastasia", "japaneast", "koreacentral"], param="allowedLocations"),
        ]}
        self.assertEqual(
            function.parse_allowed_locations(payload), ["eastasia", "japaneast"]
        )

    def test_no_policy_returns_none(self):
        self.assertIsNone(function.parse_allowed_locations({"value": []}))
        other = assignment(["eastus"], definition_id="/providers/Microsoft.Authorization/policyDefinitions/other")
        self.assertIsNone(function.parse_allowed_locations({"value": [other]}))
        self.assertIsNone(function.parse_allowed_locations({}))

    def test_fetch_uses_proxy_and_parses(self):
        class FakeResponse:
            status_code = 200

            def json(self):
                return {"value": [assignment(["southeastasia", "unknownregion"])]}

        class FakeSession:
            trust_env = True
            proxies = None

            def get(self, url, headers=None, timeout=None):
                self.url = url
                self.headers = headers
                return FakeResponse()

        credential = SimpleNamespace(
            get_token=lambda scope: SimpleNamespace(token="tok")
        )
        session = FakeSession()
        proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
        result = function.fetch_allowed_locations(
            "sub-id", credential, proxies=proxies, session=session
        )
        self.assertEqual(result, ["southeastasia", "unknownregion"])
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, proxies)
        self.assertIn("policyAssignments", session.url)
        self.assertIn("atScope()", session.url)
        self.assertEqual(session.headers["Authorization"], "Bearer tok")

    def test_fetch_http_error_raises(self):
        class FakeResponse:
            status_code = 403

            def json(self):
                return {}

        class FakeSession:
            trust_env = True

            def get(self, url, headers=None, timeout=None):
                return FakeResponse()

        credential = SimpleNamespace(
            get_token=lambda scope: SimpleNamespace(token="tok")
        )
        with self.assertRaises(RuntimeError):
            function.fetch_allowed_locations(
                "sub-id", credential, session=FakeSession()
            )


class LocationAppTests(unittest.TestCase):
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
        return response

    def add_credential(self, allowed=None):
        credential = app_module.Credential(
            account="test@example.com",
            client_id=str(uuid.uuid4()),
            tenant_id=str(uuid.uuid4()),
            subscription_id=str(uuid.uuid4()),
        )
        credential.set_client_secret("plain-secret")
        credential.set_allowed_locations(allowed)
        app_module.db.session.add(credential)
        app_module.db.session.commit()
        return credential

    def account_form(self, **overrides):
        form = {
            "csrf_token": self.csrf_token(),
            "account": "azure@example.com",
            "client_id": str(uuid.uuid4()),
            "client_secret": "new-secret",
            "tenant_id": str(uuid.uuid4()),
            "subscription_id": str(uuid.uuid4()),
        }
        form.update(overrides)
        return form

    def test_default_location_order(self):
        self.assertEqual(app_module.default_location_for([]), "southeastasia")
        self.assertEqual(
            app_module.default_location_for(["eastasia", "southeastasia"]),
            "southeastasia",
        )
        self.assertEqual(
            app_module.default_location_for(["japaneast", "eastasia"]), "eastasia"
        )
        self.assertEqual(
            app_module.default_location_for(["koreacentral", "japaneast"]),
            "japaneast",
        )
        self.assertEqual(
            app_module.default_location_for(["norwayeast", "italynorth"]),
            "norwayeast",
        )

    def test_create_page_defaults_singapore_and_premium_disk_label(self):
        self.login()
        credential = self.add_credential()
        page = self.client.get("/account/{}/vm/create".format(credential.id))
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'value="southeastasia" selected', page.data)
        self.assertIn("64 GB 高级 SSD（P6）".encode(), page.data)

    def test_create_page_filters_locations_and_shows_unknown_code(self):
        self.login()
        credential = self.add_credential(
            allowed=["norwayeast", "unknownregion", "eastasia"]
        )
        page = self.client.get("/account/{}/vm/create".format(credential.id))
        self.assertIn(b'value="eastasia" selected', page.data)
        self.assertIn(b'value="norwayeast"', page.data)
        self.assertIn(b"unknownregion", page.data)
        self.assertNotIn(b'value="southeastasia"', page.data)
        self.assertNotIn(b'value="japaneast"', page.data)

    def test_server_rejects_location_outside_allowed_list(self):
        self.login()
        credential = self.add_credential(allowed=["norwayeast", "italynorth"])
        with patch.object(app_module, "queue_operation") as queue_operation:
            response = self.client.post(
                "/account/{}/vm/create".format(credential.id),
                data={
                    "csrf_token": self.csrf_token(),
                    "tag": "vm1",
                    "location": "southeastasia",
                    "size": "Standard_B2ats_v2",
                    "count": "1",
                    "os": "Debian_13_X64",
                    "custom": "",
                    "disk": "64",
                },
            )
        self.assertEqual(response.status_code, 400)
        self.assertIn("不在该账号可用地区名单内".encode(), response.data)
        queue_operation.assert_not_called()

    def test_add_account_stores_allowed_locations_and_lists_them(self):
        self.login()
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(
                    app_module.function, "fetch_allowed_locations",
                    return_value=["southeastasia", "eastasia", "unknownregion"],
                ) as fetch:
            response = self.client.post(
                "/account/add", data=self.account_form(), follow_redirects=True
            )
        self.assertEqual(response.status_code, 200)
        credential = app_module.Credential.query.one()
        self.assertEqual(
            credential.get_allowed_locations(),
            ["southeastasia", "eastasia", "unknownregion"],
        )
        self.assertIsNone(fetch.call_args.kwargs["proxies"])
        self.assertIn("新加坡（southeastasia）".encode(), response.data)
        self.assertIn(b"unknownregion", response.data)

    def test_add_account_query_failure_does_not_block(self):
        self.login()
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(
                    app_module.function, "fetch_allowed_locations",
                    side_effect=RuntimeError("HTTP 403"),
                ):
            response = self.client.post(
                "/account/add", data=self.account_form(), follow_redirects=True
            )
        self.assertEqual(response.status_code, 200)
        credential = app_module.Credential.query.one()
        self.assertEqual(credential.get_allowed_locations(), [])
        self.assertIn("可用地区查询失败".encode(), response.data)
        self.assertIn("未限制/未查到".encode(), response.data)

    def test_edit_account_requeries_locations(self):
        self.login()
        credential = self.add_credential(allowed=["eastus"])
        form = self.account_form(
            account=credential.account,
            client_id=credential.client_id,
            client_secret="rotated-secret",
            tenant_id=credential.tenant_id,
            subscription_id=credential.subscription_id,
        )
        with patch.object(app_module.function, "create_credential_object", return_value=object()), \
                patch.object(app_module.function, "validate_credential"), \
                patch.object(
                    app_module.function, "fetch_allowed_locations",
                    return_value=["japaneast"],
                ):
            response = self.client.post(
                "/account/{}/edit".format(credential.id), data=form
            )
        self.assertEqual(response.status_code, 302)
        app_module.db.session.refresh(credential)
        self.assertEqual(credential.get_allowed_locations(), ["japaneast"])

    def test_legacy_database_migration_adds_allowed_locations(self):
        credential_id = self.add_credential().id
        engine = app_module.db.engine
        with engine.begin() as connection:
            connection.execute(text(
                "CREATE TABLE credential_new AS SELECT id, proxy_id, account, "
                "client_id, client_secret, tenant_id, subscription_id, "
                "cost_api_status, updated_at FROM credential"
            ))
            connection.execute(text("DROP TABLE credential"))
            connection.execute(text("ALTER TABLE credential_new RENAME TO credential"))
        app_module.db.session.remove()
        app_module.ensure_database_schema()
        app_module.ensure_database_schema()  # idempotent
        columns = {c["name"] for c in inspect(engine).get_columns("credential")}
        self.assertIn("allowed_locations", columns)
        migrated = app_module.Credential.query.get(credential_id)
        self.assertEqual(migrated.get_allowed_locations(), [])


class PremiumDiskTests(unittest.TestCase):
    def test_os_disk_is_premium_lrs(self):
        with patch.object(function, "NetworkManagementClient") as network_class, \
                patch.object(function, "ComputeManagementClient") as compute_class:
            network_client = network_class.return_value
            compute_client = compute_class.return_value
            for operations in (
                network_client.virtual_networks,
                network_client.subnets,
                network_client.public_ip_addresses,
                network_client.network_security_groups,
                network_client.network_interfaces,
            ):
                operations.begin_create_or_update.return_value.result.return_value = (
                    SimpleNamespace(id="resource-id")
                )
            compute_client.virtual_machines.begin_create_or_update.return_value.result.return_value = (
                SimpleNamespace(id="vm-id")
            )
            function.create_or_update_vm(
                "subscription-id", object(), "vm-name", "southeastasia",
                "vm-user", "strong-password", "Standard_B2ats_v2",
                "Debian_13_X64", "", 64,
            )
        vm_parameters = (
            compute_client.virtual_machines.begin_create_or_update.call_args.args[2]
        )
        os_disk = vm_parameters["storage_profile"]["osDisk"]
        self.assertEqual(os_disk["diskSizeGB"], 64)
        self.assertEqual(
            os_disk["managedDisk"], {"storageAccountType": "Premium_LRS"}
        )


if __name__ == "__main__":
    unittest.main()
