import unittest
from unittest.mock import MagicMock, patch
from azure import function


def ref(rid):
    r = MagicMock(); r.id = rid; return r


def dual_stack():
    """一台双栈机器的 mock：主配置 IPv4 + 第二配置 IPv6。"""
    network = MagicMock(); compute = MagicMock()
    nic_ref = ref("/subscriptions/s/resourceGroups/rg/providers/"
                  "Microsoft.Network/networkInterfaces/nic-1")
    cfg4 = MagicMock(); cfg4.public_ip_address = ref(
        "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/ip-1")
    cfg6 = MagicMock(); cfg6.public_ip_address = ref(
        "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/ip6-1")
    nic = MagicMock(); nic.ip_configurations = [cfg4, cfg6]
    ip4 = MagicMock(location="japaneast", public_ip_allocation_method="Static",
                    public_ip_address_version="IPV4", zones=[], ip_address="203.0.113.10")
    ip6 = MagicMock(location="japaneast", public_ip_allocation_method="Static",
                    public_ip_address_version="IPV6", zones=[], ip_address="2001:db8::10")
    vm = MagicMock(); vm.network_profile.network_interfaces = [nic_ref]
    compute.virtual_machines.get.return_value = vm
    network.network_interfaces.get.return_value = nic
    network.public_ip_addresses.get.side_effect = lambda rg, name: ip6 if name == "ip6-1" else ip4
    network.public_ip_addresses.begin_create_or_update.return_value.result.return_value = ref("new-ip-id")
    return network, compute, nic, cfg4, cfg6


class IpOpsTests(unittest.TestCase):
    def run_op(self, network, compute, fn, *args):
        with patch.object(function, "NetworkManagementClient", return_value=network), \
                patch.object(function, "ComputeManagementClient", return_value=compute):
            fn("sub", object(), "rg", "vm1", *args)

    def test_change_ipv6_only_touches_ipv6(self):
        network, compute, nic, cfg4, cfg6 = dual_stack()
        self.run_op(network, compute, function.change_ip, "IPV6")
        params = network.public_ip_addresses.begin_create_or_update.call_args.args[2]
        self.assertEqual(params["public_ip_address_version"], "IPV6")
        self.assertEqual(cfg6.public_ip_address, {"id": "new-ip-id"})
        network.public_ip_addresses.begin_delete.assert_called_once_with("rg", "ip6-1")

    def test_change_ipv4_still_default(self):
        network, compute, nic, cfg4, cfg6 = dual_stack()
        self.run_op(network, compute, function.change_ip)
        params = network.public_ip_addresses.begin_create_or_update.call_args.args[2]
        self.assertEqual(params["public_ip_address_version"], "IPV4")
        network.public_ip_addresses.begin_delete.assert_called_once_with("rg", "ip-1")

    def test_delete_ipv6_removes_config_and_ip(self):
        network, compute, nic, cfg4, cfg6 = dual_stack()
        self.run_op(network, compute, function.delete_public_ip, "IPV6")
        self.assertEqual(nic.ip_configurations, [cfg4])
        network.public_ip_addresses.begin_delete.assert_called_once_with("rg", "ip6-1")

    def test_delete_ipv4_detaches_only(self):
        network, compute, nic, cfg4, cfg6 = dual_stack()
        self.run_op(network, compute, function.delete_public_ip, "IPV4")
        self.assertIsNone(cfg4.public_ip_address)
        self.assertEqual(nic.ip_configurations, [cfg4, cfg6])
        network.public_ip_addresses.begin_delete.assert_called_once_with("rg", "ip-1")

    def test_delete_missing_ipv6_errors(self):
        network, compute, nic, cfg4, cfg6 = dual_stack()
        nic.ip_configurations = [cfg4]
        with self.assertRaises(RuntimeError):
            self.run_op(network, compute, function.delete_public_ip, "IPV6")


if __name__ == "__main__":
    unittest.main()
