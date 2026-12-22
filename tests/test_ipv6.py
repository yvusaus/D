import unittest
from unittest.mock import MagicMock, patch
from azure import app as app_module
from azure import function


def resource(rid, ip=None):
    r = MagicMock(); r.id = rid; r.ip_address = ip; return r


class Ipv6Tests(unittest.TestCase):
    def test_create_vm_ipv6_dual_stack(self):
        network = MagicMock(); compute = MagicMock()
        network.virtual_networks.begin_create_or_update.return_value.result.return_value = resource("vnet")
        network.subnets.begin_create_or_update.return_value.result.return_value = resource("subnet")
        network.network_security_groups.begin_create_or_update.return_value.result.return_value = resource("nsg")
        network.network_interfaces.begin_create_or_update.return_value.result.return_value = resource("nic")
        network.public_ip_addresses.begin_create_or_update.return_value.result.side_effect = [
            resource("ip4", "203.0.113.10"), resource("ip6", "2001:db8::10")]
        with patch.object(function, "NetworkManagementClient", return_value=network), \
                patch.object(function, "ComputeManagementClient", return_value=compute):
            result = function.create_or_update_vm(
                "sub", object(), "vm-name", "japaneast", "azureuser", "Aa1!x",
                "Standard_B2ats_v2", "Debian_13_X64", "", 64, ipv6=True)
        self.assertEqual(result, {"ipv4": "203.0.113.10", "ipv6": "2001:db8::10"})
        vnet = network.virtual_networks.begin_create_or_update.call_args.args[2]
        self.assertIn("fd00:db8:deca::/48", vnet["address_space"]["address_prefixes"])
        subnet = network.subnets.begin_create_or_update.call_args.args[3]
        self.assertIn("fd00:db8:deca::/64", subnet["address_prefixes"])
        ip6_params = network.public_ip_addresses.begin_create_or_update.call_args_list[1].args[2]
        self.assertEqual(ip6_params["public_ip_address_version"], "IPV6")
        nic = network.network_interfaces.begin_create_or_update.call_args.args[2]
        versions = [c["private_ip_address_version"] for c in nic["ip_configurations"]]
        self.assertEqual(versions, ["IPv4", "IPv6"])
        nsg = network.network_security_groups.begin_create_or_update.call_args.args[2]
        rules = {(r["direction"], r["priority"]): r["source_address_prefixes"]
                 for r in nsg["security_rules"]}
        # 一条规则不能混 IPv4+IPv6：各一条，IPv4 优先级 100、IPv6 101
        self.assertEqual(rules, {("Inbound", 100): ["0.0.0.0/0"],
                                 ("Inbound", 101): ["::/0"],
                                 ("Outbound", 100): ["0.0.0.0/0"],
                                 ("Outbound", 101): ["::/0"]})

    def test_form_ipv6_parse(self):
        form = {"tag": "vm1", "location": "southeastasia", "size": "Standard_B2ats_v2",
                "count": "1", "os": "Debian_13_X64", "custom": "", "disk": "64", "ipv6": "yes"}
        values, errors = app_module.vm_form_data(form)
        self.assertEqual(errors, [])
        self.assertTrue(values["ipv6"])
        form["ipv6"] = "maybe"
        _, errors = app_module.vm_form_data(form)
        self.assertTrue(any("IPv6" in e for e in errors))

    def test_detail_shows_both_ips(self):
        with patch.object(app_module.function, "create_resource_group"), \
                patch.object(app_module.function, "create_or_update_vm",
                             return_value={"ipv4": "203.0.113.10", "ipv6": "2001:db8::10"}):
            detail = app_module.create_vm_operation(
                "sub", object(), "vm1", "japaneast", "azureuser", "Aa1!x",
                "Standard_B2ats_v2", "Debian_13_X64", "", 64, ipv6=True)
        self.assertIn("公网 IPv4：203.0.113.10", detail)
        self.assertIn("公网 IPv6：2001:db8::10", detail)


if __name__ == "__main__":
    unittest.main()
