import base64
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "azure"))
os.environ["AZURE_MANAGER_MASTER_KEY"] = "test-master-key-for-isolated-app-tests-only"
os.environ["AZURE_MANAGER_DATABASE_URI"] = "sqlite:///:memory:"
os.environ["AZURE_MANAGER_SECURE_COOKIE"] = "false"

import app as app_module  # noqa: E402


PASSWORD = "Aa1!generated-password"


def b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def decode(custom):
    return base64.b64decode(custom).decode("utf-8")


def root_credential_b64(password=PASSWORD):
    return base64.b64encode("root:{}".format(password).encode()).decode()


class RootLoginMergeTests(unittest.TestCase):
    def test_linux_without_custom_script_enables_root_login(self):
        merged = decode(app_module.merge_root_login_custom_data("", PASSWORD))
        self.assertTrue(merged.startswith("#!/bin/sh"))
        self.assertIn(root_credential_b64(), merged)
        self.assertIn("chpasswd", merged)
        self.assertIn("PermitRootLogin yes", merged)
        self.assertIn("PasswordAuthentication yes", merged)
        self.assertIn("00-azure-manager-root-login.conf", merged)

    def test_shell_custom_script_is_merged_after_root_setup(self):
        custom = b64("#!/bin/bash\necho user-script\n")
        merged = decode(app_module.merge_root_login_custom_data(custom, PASSWORD))
        self.assertIn("PermitRootLogin yes", merged)
        self.assertIn("echo user-script", merged)
        self.assertLess(merged.index("chpasswd"), merged.index("echo user-script"))

    def test_plain_shell_custom_script_is_merged(self):
        custom = b64("echo plain-script\n")
        merged = decode(app_module.merge_root_login_custom_data(custom, PASSWORD))
        self.assertIn("echo plain-script", merged)
        self.assertIn(root_credential_b64(), merged)

    def test_cloud_config_gets_runcmd_and_keeps_user_entries(self):
        custom = b64(
            "#cloud-config\npackages:\n  - curl\nruncmd:\n  - echo user-cmd\n"
        )
        merged = decode(app_module.merge_root_login_custom_data(custom, PASSWORD))
        self.assertTrue(merged.startswith("#cloud-config"))
        self.assertIn("- curl", merged)
        self.assertIn("- echo user-cmd", merged)
        # Our runcmd item carries the root script base64-encoded.
        match = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d \| sh", merged)
        self.assertIsNotNone(match)
        root_script = base64.b64decode(match.group(1)).decode("utf-8")
        self.assertIn("PermitRootLogin yes", root_script)
        self.assertIn(root_credential_b64(), root_script)
        # Exactly one top-level runcmd key (no duplicate-key clobbering).
        self.assertEqual(len(re.findall(r"(?m)^runcmd:", merged)), 1)

    def test_cloud_config_without_runcmd_gets_one(self):
        custom = b64("#cloud-config\npackages: [curl]\n")
        merged = decode(app_module.merge_root_login_custom_data(custom, PASSWORD))
        self.assertIn("packages: [curl]", merged)
        self.assertIn("\nruncmd:\n  - 'echo ", merged)

    def test_unsupported_formats_raise_instead_of_dropping_user_script(self):
        for payload in (
            "#!/usr/bin/python3\nprint(1)\n",
            "#cloud-boothook\necho hi\n",
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n",
        ):
            with self.assertRaises(ValueError):
                app_module.merge_root_login_custom_data(b64(payload), PASSWORD)
        with self.assertRaises(ValueError):
            app_module.merge_root_login_custom_data(
                base64.b64encode(b"\xff\xfe\x00").decode(), PASSWORD
            )

    def test_create_vm_operation_linux_log_mentions_root(self):
        with patch.object(app_module.function, "create_resource_group"), \
                patch.object(app_module.function, "create_or_update_vm") as create:
            detail = app_module.create_vm_operation(
                "sub", object(), "vm", "southeastasia", "azureuser",
                PASSWORD, "Standard_B2ats_v2", "Debian_13_X64", "", 64,
            )
        custom = create.call_args.args[8]
        self.assertIn("PermitRootLogin yes", decode(custom))
        self.assertEqual(
            detail,
            "VM 登录凭据：用户名 azureuser，密码 {}"
            "（root 密码相同，可直接 root 登录）".format(PASSWORD),
        )

    def test_create_vm_operation_windows_unchanged(self):
        for os_name in ("WinData_2025",):
            with self.subTest(os_name=os_name):
                self._assert_windows_unchanged(os_name)

    def _assert_windows_unchanged(self, os_name):
        custom = b64("echo windows-custom")
        with patch.object(app_module.function, "create_resource_group"), \
                patch.object(app_module.function, "create_or_update_vm") as create:
            detail = app_module.create_vm_operation(
                "sub", object(), "vm", "southeastasia", "azureuser",
                PASSWORD, "Standard_B2ats_v2", os_name, custom, 64,
            )
        self.assertEqual(create.call_args.args[8], custom)
        self.assertEqual(
            detail,
            "VM 登录凭据：用户名 azureuser，密码 {}".format(PASSWORD),
        )

    def test_unsupported_custom_fails_before_creating_resource_group(self):
        custom = b64("#!/usr/bin/python3\nprint(1)\n")
        with patch.object(app_module.function, "create_resource_group") as group, \
                patch.object(app_module.function, "create_or_update_vm"):
            with self.assertRaises(ValueError):
                app_module.create_vm_operation(
                    "sub", object(), "vm", "southeastasia", "azureuser",
                    PASSWORD, "Standard_B2ats_v2", "Debian_13_X64", custom, 64,
                )
        group.assert_not_called()



class WindowsNameLengthTests(unittest.TestCase):
    def test_windows_images_limit_vm_name_to_15_chars(self):
        for os_name in ("WinData_2025",):
            self.assertTrue(app_module.validate_vm_name("a" * 15, os_name))
            self.assertFalse(app_module.validate_vm_name("a" * 16, os_name))
        self.assertTrue(app_module.validate_vm_name("a" * 16, "Ubuntu_26_04_X64"))


if __name__ == "__main__":
    unittest.main()
