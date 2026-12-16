import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ipmi_scanner import bmc  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.scanner import HostResult  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402

BMC_IP = "10.10.10.57"
BMC_MAC = "00:25:90:fe:ab:fe"
LAN1 = "00:25:90:fc:bb:ac"
LAN2 = "00:25:90:fc:bb:ad"


def _hex(bs: bytes) -> str:
    return " ".join(f"{b:02x}" for b in bs)


def _rest_reply(macs):
    body = bytes([len(macs)]) + b"".join(bytes(int(x, 16) for x in m.split(":")) for m in macs)
    return _hex(body + bytes(73 - len(body))) + "\n"


class ParseSuperMicroMacTest(unittest.TestCase):
    def test_lan1(self):
        self.assertEqual(bmc.parse_supermicro_lan1("00 00 2b 35 00 25 90 fc bb ac\n"), LAN1)
        self.assertEqual(bmc.parse_supermicro_lan1("00 25 90 fc bb ac"), LAN1)
        self.assertIsNone(bmc.parse_supermicro_lan1("ff ff ff ff ff ff ff ff ff ff"))
        self.assertIsNone(bmc.parse_supermicro_lan1("zz zz"))
        self.assertIsNone(bmc.parse_supermicro_lan1(""))

    def test_lan2_plus(self):
        self.assertEqual(bmc.parse_supermicro_lan_macs(_rest_reply([LAN1, LAN2])), [LAN1, LAN2])
        self.assertEqual(bmc.parse_supermicro_lan_macs(_rest_reply([LAN2])), [LAN2])
        self.assertEqual(bmc.parse_supermicro_lan_macs(_hex(bytes([0]) + bytes(72))), [])
        self.assertEqual(bmc.parse_supermicro_lan_macs("ff ff ff ff ff ff ff"), [])
        self.assertEqual(bmc.parse_supermicro_lan_macs("01 00 01"), [])


class IpmiHostNicsTest(unittest.TestCase):
    def test_reads_lan1_and_lan2(self):
        calls = []

        def fake(host, user, pwd, args, timeout):
            calls.append(args)
            if args == ["raw", "0x30", "0x21"]:
                return 0, "00 00 2b 35 00 25 90 fc bb ac\n", ""
            if args == ["raw", "0x30", "0x9f"]:
                return 0, _rest_reply([LAN2]), ""
            return 0, "", ""

        with mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", side_effect=fake):
            nics = bmc.host_nics_ipmi(BMC_IP, "admin", "pw", 3)
        self.assertEqual([(n["mac"], n["name"]) for n in nics], [(LAN1, "LAN1"), (LAN2, "LAN2")])
        self.assertEqual(calls, [["raw", "0x30", "0x21"], ["raw", "0x30", "0x9f"]])

    def test_second_command_optional(self):
        def fake(host, user, pwd, args, timeout):
            if args == ["raw", "0x30", "0x21"]:
                return 0, "00 00 2b 35 00 25 90 fc bb ac\n", ""
            return 1, "", "Invalid command"

        with mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", side_effect=fake):
            nics = bmc.host_nics_ipmi(BMC_IP, "admin", "pw", 3)
        self.assertEqual([n["mac"] for n in nics], [LAN1])

    def test_not_supermicro_or_no_tool(self):
        with mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", return_value=(1, "", "Invalid command")) as ipmi:
            self.assertEqual(bmc.host_nics_ipmi(BMC_IP, "admin", "pw", 3), [])
            self.assertEqual(ipmi.call_count, 1)
        with mock.patch("shutil.which", return_value=None), \
                mock.patch.object(bmc, "_ipmitool") as ipmi:
            self.assertEqual(bmc.host_nics_ipmi(BMC_IP, "admin", "pw", 3), [])
            ipmi.assert_not_called()

    def test_auth_error(self):
        with mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", return_value=(1, "", "Error: RAKP 2 HMAC is invalid")):
            with self.assertRaises(bmc.AuthError):
                bmc.host_nics_ipmi(BMC_IP, "admin", "pw", 3)


class ServiceHostMacTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["10.10.10.0/24"])
        self.st.finish_scan(sid, ["10.10.10.0/24"], [HostResult(ip=BMC_IP, mac=BMC_MAC)])
        self.st.set_creds(BMC_IP, "admin", "pw")
        self.cfg = Config()
        self.svc = ScanService(self.cfg, self.st)

    def host_addrs(self):
        return self.st.hosts()[0]["addresses"]

    def test_collect_discovers_ipmi_system_lan_macs(self):
        info = {"source": "ipmitool", "system": {"power_state": "On"}, "sensors": []}
        nics = [{"mac": LAN1, "name": "LAN1"}, {"mac": LAN2, "name": "LAN2"},
                {"mac": BMC_MAC, "name": "LAN9"}]
        with mock.patch.object(bmc, "collect", return_value=info), \
                mock.patch.object(bmc, "host_nics", side_effect=bmc.Unavailable("нет Redfish")), \
                mock.patch.object(bmc, "host_nics_ipmi", return_value=nics):
            self.svc._collect_one(BMC_IP)
        host = self.st.hosts()[0]
        self.assertEqual(host["info"]["system"]["power_state"], "On")
        host_macs = [(a["mac"], a["source"]) for a in host["addresses"] if a["role"] == "host" and a["mac"]]
        self.assertEqual(host_macs, [(LAN1, "ipmi"), (LAN2, "ipmi")])  # MAC BMC не считается MAC хоста

    def test_bmc_mac_matches_switch_port_link(self):
        with mock.patch.object(bmc, "host_nics", return_value=[]), \
                mock.patch.object(bmc, "host_nics_ipmi", return_value=[{"mac": LAN1, "name": "LAN1"}]):
            self.svc._discover_host_macs(BMC_IP, ("admin", "pw"))
        ok, _, sid = self.st.add_switch({"ip": "10.0.0.2", "name": "sw1"})
        self.assertTrue(ok)
        self.st.save_switch_poll(sid, {
            "vendor": "Cisco", "model": "C2960", "ports": [{
                "if_index": 5, "name": "Gi0/5", "alias": "server", "speed_mbps": 1000,
                "admin_up": True, "oper_up": True, "mac_count": 1, "is_uplink": False,
                "fdb_vlans": [10], "in_octets": 100, "out_octets": 200, "in_errors": 0,
                "out_errors": 0, "in_discards": 0, "out_discards": 0, "continuity": 0}],
            "fdb": [{"if_index": 5, "vlan": 10, "mac": LAN1}]})
        links = self.st.hosts()[0]["links"]
        self.assertEqual([(l["port_name"], l["vlan"], l["addr_role"], l["addr_mac"]) for l in links],
                         [("Gi0/5", 10, "host", LAN1)])

    def test_resolve_works_without_host_ip(self):
        row = {"ip": BMC_IP, "mac": BMC_MAC, "host_ip": None, "host_hostname": "", "name": "SRV"}
        with mock.patch("ipmi_scanner.service._arp_mac") as arp, \
                mock.patch.object(bmc, "host_nics", return_value=[]), \
                mock.patch.object(bmc, "host_nics_ipmi", return_value=[{"mac": LAN1, "name": "LAN1"}]):
            self.svc._resolve_host_row(row)
        arp.assert_not_called()
        macs = [a["mac"] for a in self.host_addrs() if a["role"] == "host" and a["mac"]]
        self.assertIn(LAN1, macs)

    def test_explicit_resolve_api_async_without_host_ip(self):
        with mock.patch("ipmi_scanner.service._arp_mac") as arp, \
                mock.patch.object(bmc, "host_nics", return_value=[]), \
                mock.patch.object(bmc, "host_nics_ipmi", return_value=[{"mac": LAN2, "name": "LAN2"}]):
            ok, _ = self.svc.resolve_hosts_async([BMC_IP])
            self.assertTrue(ok)
            for _ in range(100):
                if not self.svc.resolving_hosts:
                    break
                time.sleep(0.02)
        arp.assert_not_called()
        macs = [a["mac"] for a in self.host_addrs() if a["role"] == "host" and a["mac"]]
        self.assertIn(LAN2, macs)

    def test_redfish_preferred_over_ipmi(self):
        with mock.patch.object(bmc, "host_nics", return_value=[{"mac": "00:25:90:fc:00:01", "hostname": "srv"}]), \
                mock.patch.object(bmc, "host_nics_ipmi") as ipmi:
            self.svc._discover_host_macs(BMC_IP, ("admin", "pw"))
        ipmi.assert_not_called()
        macs = [(a["mac"], a["source"]) for a in self.host_addrs() if a["role"] == "host" and a["mac"]]
        self.assertEqual(macs, [("00:25:90:fc:00:01", "redfish")])

    def test_saving_host_network_keeps_discovered_macs(self):
        with mock.patch.object(bmc, "host_nics", return_value=[]), \
                mock.patch.object(bmc, "host_nics_ipmi", return_value=[{"mac": LAN1, "name": "LAN1"},
                                                                        {"mac": LAN2, "name": "LAN2"}]):
            self.svc._discover_host_macs(BMC_IP, ("admin", "pw"))
        err = self.st.set_host_network(BMC_IP, {"host_ip": "10.10.10.57", "host_mask": "24",
                                                "host_gw": "10.10.10.1", "host_hostname": "srv"})
        self.assertIsNone(err)
        addrs = self.host_addrs()
        host_macs = sorted(a["mac"] for a in addrs if a["role"] == "host" and a["mac"])
        self.assertEqual(host_macs, [LAN1, LAN2])
        self.assertTrue(any(a["role"] == "host" and a["mac"] is None and a["ip"] == "10.10.10.57" for a in addrs))


if __name__ == "__main__":
    unittest.main()
