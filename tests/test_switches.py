import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import snmp, switches  # noqa: E402
from ipmi_scanner.storage import Storage, validate_host_network  # noqa: E402

IF = "1.3.6.1.2.1.31.1.1.1."


class FakeSnmpClient:
    def __init__(self, scalars, tables):
        self.scalars = scalars
        self.tables = tables

    def get(self, oid):
        return self.scalars.get(oid.lstrip("."))

    def walk(self, base):
        base = base.lstrip(".")
        out = []
        for pref, rows in self.tables.items():
            if base == pref or pref.startswith(base + ".") or base.startswith(pref + "."):
                for k, v in rows.items():
                    out.append((f"{pref}.{k}", v))
        return out


def _client(vendor_desc="Cisco IOS Software, C2960 Software, Version 15.0(2)SE11", objid="1.3.6.1.4.1.9.1.1208"):
    scalars = {
        snmp.OID_SYS_DESCR: vendor_desc.encode(),
        snmp.OID_SYS_OBJECT_ID: objid,
        snmp.OID_SYS_NAME: b"sw1",
    }
    tables = {
        IF + "1": {"1": b"Gi0/1", "2": b"Gi0/2", "3": b"Gi0/3"},
        IF + "18": {"1": b"uplink to core", "2": b"server port", "3": b""},
        IF + "15": {"1": b"1000", "2": b"1000", "3": b"100"},
        "1.3.6.1.2.1.2.2.1.7": {"1": 1, "2": 1, "3": 2},
        "1.3.6.1.2.1.2.2.1.8": {"1": 1, "2": 1, "3": 2},
        "1.3.6.1.2.1.2.2.1.6": {"1": bytes.fromhex("001122334455"), "2": bytes.fromhex("001122334466"),
                                "3": bytes.fromhex("001122334477")},
        IF + "6": {"1": 1000000, "2": 2000000, "3": 0},
        IF + "10": {"1": 500000, "2": 700000, "3": 0},
        "1.3.6.1.2.1.2.2.1.14": {"1": 0, "2": 2, "3": 0},
        "1.3.6.1.2.1.17.1.4.1.2": {"1": 1, "2": 2, "3": 3},
        # Q-BRIDGE: fdbid.vlan + 6 октетов MAC -> bridge port
        "1.3.6.1.2.1.17.7.1.2.2.1.2": {
            "10.0.17.34.51.68.1": 2,   # MAC 00:11:22:33:44:01 на Gi0/2 (vlan 10)
            "10.0.17.34.51.68.2": 1,   # ещё MAC на Gi0/1 (станет магистралью)
            "10.0.17.34.51.68.3": 1,
            "10.0.17.34.51.68.4": 1,
            "10.0.17.34.51.68.5": 1,
            "10.0.17.34.51.68.6": 1,
            "10.0.17.34.51.68.7": 1,
            "10.0.17.34.51.68.8": 1,
            "10.0.17.34.51.68.9": 1,   # 8 MAC на Gi0/1
            "10.255.255.255.255.255.255": 2,  # broadcast — должен отфильтроваться
        },
        "1.3.6.1.2.1.17.4.3.1.2": {},  # fallback пуст
    }
    return FakeSnmpClient(scalars, tables)


class PollTest(unittest.TestCase):
    def test_cisco_poll_and_uplink(self):
        d = switches.poll({"ip": "10.0.0.2"}, client=_client(), uplink_macs=8)
        self.assertEqual(d["vendor"], "Cisco")
        self.assertEqual(d["model"], "Cisco C2960")
        self.assertEqual(d["os_version"], "15.0(2)SE11")
        self.assertEqual(d["sys_name"], "sw1")
        self.assertEqual(len(d["ports"]), 3)
        p = {x["if_index"]: x for x in d["ports"]}
        self.assertEqual((p[1]["name"], p[2]["oper_up"], p[3]["admin_up"]), ("Gi0/1", True, False))
        self.assertEqual(p[2]["in_octets"], 2000000)
        self.assertEqual(p[2]["in_errors"], 2)
        self.assertTrue(p[1]["is_uplink"])
        self.assertFalse(p[2]["is_uplink"])
        self.assertEqual(p[2]["mac_count"], 1)
        self.assertEqual(p[2]["fdb_vlans"], [10])
        macs = {(r["if_index"], r["vlan"], r["mac"]) for r in d["fdb"]}
        self.assertIn((2, 10, "00:11:22:33:44:01"), macs)
        self.assertNotIn((2, 10, "ff:ff:ff:ff:ff:ff"), macs)
        self.assertEqual(len(d["fdb"]), 9)

    def test_vendors(self):
        d = switches.poll({"ip": "10.0.0.3"}, client=_client("RouterOS 7.14.1 (stable)", "1.3.6.1.4.1.14988.1"))
        self.assertEqual(d["vendor"], "MikroTik")
        self.assertEqual(d["os_version"], "7.14.1")
        self.assertEqual(switches.detect_vendor("SNR-S2980G Software Version 1.2"), "SNR")

    def test_fdb_values_are_decoded(self):
        self.assertEqual(switches.mac_str(b"\x00\x11\x22\x33\x44\x55"), "00:11:22:33:44:55")
        self.assertEqual(switches.mac_str("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")


class SnmpWireTest(unittest.TestCase):
    def test_get_and_walk_over_udp(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        data = {
            "1.3.6.1.2.1.1.1.0": b"Cisco IOS",
            "1.3.6.1.2.1.31.1.1.1.1.1": b"Gi0/1",
            "1.3.6.1.2.1.31.1.1.1.1.2": b"Gi0/2",
        }
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    pkt, addr = srv.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                tag, seq, _ = snmp._read_tlv(pkt, 0)
                _t, _ver, p = snmp._read_tlv(seq, 0)
                _t, _comm, p = snmp._read_tlv(seq, p)
                ptag, pdu, _ = snmp._read_tlv(seq, p)
                _t, rid_raw, p = snmp._read_tlv(pdu, 0)
                req_id = snmp._decode_int(rid_raw)
                def first_oid(vbs_raw):
                    _t, item, _ = snmp._read_tlv(vbs_raw, 0)
                    _t, oid_raw, _ = snmp._read_tlv(item, 0)
                    return snmp._decode_oid(oid_raw)

                if ptag in (snmp._PDU_GET,):
                    _t, _e, p = snmp._read_tlv(pdu, p)
                    _t, _i, p = snmp._read_tlv(pdu, p)
                    _t, vbs, _ = snmp._read_tlv(pdu, p)
                    oid = first_oid(vbs)
                    items = [(oid, data.get(oid))]
                else:
                    _t, _nr, p = snmp._read_tlv(pdu, p)
                    _t, _mr, p = snmp._read_tlv(pdu, p)
                    _t, vbs, _ = snmp._read_tlv(pdu, p)
                    base = first_oid(vbs)
                    keys = sorted(k for k in data if k.startswith(base + ".") or k == base)
                    items = [(k, data[k]) for k in keys][:25]
                vb = []
                for oid, val in items:
                    if val is None:
                        vtlv = snmp._tlv(snmp._TAG_END_OF_MIB, b"")
                    elif isinstance(val, bytes):
                        vtlv = snmp._tlv(snmp._TAG_OCTETS, val)
                    else:
                        vtlv = snmp._tlv(snmp._TAG_INT, snmp._enc_int(val))
                    vb.append(snmp._tlv(0x30, snmp.encode_oid(oid) + vtlv))
                resp_pdu = snmp._tlv(snmp._PDU_RESPONSE, snmp._tlv(snmp._TAG_INT, snmp._enc_int(req_id))
                                     + snmp._tlv(snmp._TAG_INT, b"\x00") + snmp._tlv(snmp._TAG_INT, b"\x00")
                                     + snmp._tlv(0x30, b"".join(vb)))
                resp = snmp._tlv(0x30, snmp._tlv(snmp._TAG_INT, snmp._enc_int(1))
                                 + snmp._tlv(snmp._TAG_OCTETS, b"public") + resp_pdu)
                srv.sendto(resp, addr)

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            c = snmp.SnmpClient("127.0.0.1", port=port, timeout=1.0)
            self.assertEqual(c.get("1.3.6.1.2.1.1.1.0"), b"Cisco IOS")
            got = dict(c.walk("1.3.6.1.2.1.31.1.1.1.1"))
            self.assertEqual(got, {"1.3.6.1.2.1.31.1.1.1.1.1": b"Gi0/1", "1.3.6.1.2.1.31.1.1.1.1.2": b"Gi0/2"})
        finally:
            stop.set()
            srv.close()
            th.join(2)


class SnmpV3Test(unittest.TestCase):
    def test_password_only_in_temp_config_and_missing_table_ok(self):
        from unittest import mock
        seen = {}

        def fake_run(cmd, capture_output=True, text=True, timeout=None, env=None):
            seen["cmd"] = cmd
            conf = os.path.join(env["HOME"], ".snmp", "snmp.conf")
            with open(conf, encoding="utf-8") as f:
                seen["conf"] = f.read()
            seen["mode"] = oct(os.stat(conf).st_mode & 0o777)
            if cmd[-1].endswith("99.99"):
                return subprocess.CompletedProcess(cmd, 1, "", "No Such Object available on this agent at this OID")
            return subprocess.CompletedProcess(cmd, 0, '.1.3.6.1.2.1.1.1.0 = STRING: "sw"\n', "")

        sw = {"snmp_version": "3", "snmp_user": "u", "snmp_auth_pass": "AUTH-SECRET",
              "snmp_priv_pass": "PRIV-SECRET", "snmp_auth_proto": "SHA", "snmp_priv_proto": "AES"}
        c = snmp.SnmpV3Client("127.0.0.1", sw, timeout=1, retries=0)
        with mock.patch("ipmi_scanner.snmp.subprocess.run", side_effect=fake_run), \
                mock.patch("ipmi_scanner.snmp.shutil.which", side_effect=lambda p: "/usr/bin/" + p):
            self.assertEqual(c.get("1.3.6.1.2.1.1.1.0"), b"sw")
            self.assertNotIn("AUTH-SECRET", " ".join(seen["cmd"]))
            self.assertNotIn("PRIV-SECRET", " ".join(seen["cmd"]))
            self.assertIn("AUTH-SECRET", seen["conf"])
            self.assertIn("PRIV-SECRET", seen["conf"])
            self.assertEqual(seen["mode"], "0o600")
            self.assertEqual(c.walk("1.3.6.1.2.1.99.99"), [])


class HostNetworkStorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["10.0.0.0/24"])
        from ipmi_scanner.scanner import HostResult
        self.st.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.10", mac="aa:bb:cc:dd:ee:01"),
                                                   HostResult(ip="10.0.0.11", mac="aa:bb:cc:dd:ee:02")])

    def tearDown(self):
        self.tmp.cleanup()

    def test_validate(self):
        c = validate_host_network({"host_ip": "192.168.1.10", "host_mask": "24", "host_gw": "192.168.1.1",
                                   "host_dns": "8.8.8.8 1.1.1.1", "host_hostname": "srv1.local"})
        self.assertEqual((c["host_mask"], c["host_dns"]), ("255.255.255.0", "8.8.8.8, 1.1.1.1"))
        for bad in ({"host_ip": "300.1.1.1"}, {"host_ip": "192.168.1.10", "host_gw": "10.0.0.1"},
                    {"host_ip": "192.168.1.10", "host_dns": "a.b"}, {"host_ip": "192.168.1.10", "host_hostname": "bad host"}):
            with self.assertRaises(ValueError):
                validate_host_network(bad)

    def test_set_network_conflicts_and_autoinstall_source(self):
        err = self.st.set_host_network("10.0.0.10", {"host_ip": "192.168.1.10", "host_mask": "24",
                                                     "host_gw": "192.168.1.1", "host_hostname": "srv1"})
        self.assertIsNone(err)
        err = self.st.set_host_network("10.0.0.11", {"host_ip": "192.168.1.10"})
        self.assertIn("уже назначен", err)
        err = self.st.set_host_network("10.0.0.11", {"host_ip": "10.0.0.10"})
        self.assertIn("BMC", err)
        self.assertIsNone(self.st.set_host_network("10.0.0.11", {
            "host_ip": "192.168.1.11", "host_mask": "24", "host_gw": "192.168.1.1",
            "host_dns": ["8.8.8.8"], "host_hostname": "srv2"}, source="autoinstall"))
        hosts = {h["ip"]: h for h in self.st.hosts()}
        self.assertEqual(hosts["10.0.0.11"]["host_ip"], "192.168.1.11")
        self.assertEqual(hosts["10.0.0.11"]["host_dns"], "8.8.8.8")
        rows = [a for a in hosts["10.0.0.11"]["addresses"] if a["role"] == "host"]
        self.assertEqual(rows[0]["source"], "autoinstall")

    def test_switch_proto_validation_and_hidden_community(self):
        ok, msg, _ = self.st.add_switch({"ip": "10.0.0.2", "snmp_auth_proto": "BAD"})
        self.assertFalse(ok)
        self.assertIn("auth-протокол", msg)
        ok, msg, _ = self.st.add_switch({"ip": "10.0.0.2", "snmp_priv_proto": "-X"})
        self.assertFalse(ok)
        ok, msg, sid = self.st.add_switch({"ip": "10.0.0.2", "community": "topsecret"})
        self.assertTrue(ok)
        self.assertNotIn("community", self.st.get_switch(sid, secrets=False))
        self.assertEqual(self.st.get_switch(sid, secrets=True)["community"], "topsecret")

    def test_update_switch_preserves_secrets_and_validates(self):
        ok, msg, sid = self.st.add_switch({
            "ip": "10.0.0.2", "name": "sw1", "location": "ЦОД-1", "community": "c1", "snmp_version": "3",
            "snmp_user": "u1", "snmp_auth_proto": "SHA", "snmp_auth_pass": "a1",
            "snmp_priv_proto": "AES", "snmp_priv_pass": "p1"})
        self.assertTrue(ok, msg)
        ok, msg = self.st.update_switch(sid, {
            "ip": "10.0.0.3", "name": "sw2", "snmp_version": "2c",
            "community": "", "snmp_auth_pass": "", "snmp_priv_pass": ""})
        self.assertTrue(ok, msg)
        sw = self.st.get_switch(sid, secrets=True)
        self.assertEqual((sw["ip"], sw["name"], sw["snmp_version"], sw["location"]),
                         ("10.0.0.3", "sw2", "2c", "ЦОД-1"))
        self.assertEqual((sw["community"], sw["snmp_auth_pass"], sw["snmp_priv_pass"]), ("c1", "a1", "p1"))
        ok, msg = self.st.update_switch(sid, {"community": "c2", "snmp_auth_pass": "a2",
                                              "snmp_priv_pass": "p2", "location": "ЦОД-2"})
        self.assertTrue(ok, msg)
        sw = self.st.get_switch(sid, secrets=True)
        self.assertEqual((sw["community"], sw["snmp_auth_pass"], sw["snmp_priv_pass"], sw["location"]),
                         ("c2", "a2", "p2", "ЦОД-2"))
        ok, msg = self.st.update_switch(sid, {"location": ""})
        self.assertTrue(ok, msg)
        self.assertEqual(self.st.get_switch(sid, secrets=True)["location"], "")
        ok, msg, sid2 = self.st.add_switch({"ip": "10.0.0.4"})
        self.assertTrue(ok, msg)
        ok, msg = self.st.update_switch(sid, {"ip": "10.0.0.4"})
        self.assertFalse(ok)
        self.assertIn("уже добавлен", msg)
        ok, msg = self.st.update_switch(sid, {"snmp_version": "9"})
        self.assertFalse(ok)
        self.assertIn("SNMP-версия", msg)
        ok, msg = self.st.update_switch(999999, {"name": "x"})
        self.assertFalse(ok)
        self.assertIn("не найден", msg)

    def test_redfish_macs_replaced_and_deduped(self):
        from unittest import mock
        from ipmi_scanner.config import Config
        from ipmi_scanner.service import ScanService
        st = self.st
        st.set_host_network("10.0.0.10", {"host_ip": "192.168.1.10", "host_mask": "24", "host_gw": "192.168.1.1"})
        st.set_creds("10.0.0.10", "user", "pass")
        svc = ScanService(Config(), st)
        row = {"ip": "10.0.0.10", "host_ip": "192.168.1.10", "host_hostname": "srv", "name": "srv", "mac": None}
        with mock.patch("ipmi_scanner.service._arp_mac", return_value=None):
            with mock.patch("ipmi_scanner.service.bmc.host_nics",
                            return_value=[{"mac": "00:11:22:33:44:01", "hostname": "srv"}]):
                svc._resolve_host_row(row)
            with mock.patch("ipmi_scanner.service.bmc.host_nics",
                            return_value=[{"mac": "00:11:22:33:44:02", "hostname": "srv"}]):
                svc._resolve_host_row(row)
        addrs = [a["mac"] for a in st.hosts()[0]["addresses"] if a["source"] == "redfish"]
        self.assertEqual(addrs, ["00:11:22:33:44:02"])  # старый MAC удалён
        # тот же MAC из ARP и Redfish показывается один раз
        with mock.patch("ipmi_scanner.service._arp_mac", return_value="00:11:22:33:44:02"), \
                mock.patch("ipmi_scanner.service.bmc.host_nics",
                           return_value=[{"mac": "00:11:22:33:44:02", "hostname": "srv"}]):
            svc._resolve_host_row(row)
        macs = [a["mac"] for a in st.hosts()[0]["addresses"] if a["role"] == "host"]
        self.assertEqual(macs.count("00:11:22:33:44:02"), 1)

    def test_links_host_mac_to_edge_port(self):
        self.st.set_host_network("10.0.0.10", {"host_ip": "192.168.1.10", "host_mask": "24", "host_gw": "192.168.1.1"})
        self.st.set_host_address("10.0.0.10", "host", "00:11:22:33:44:01", "arp", ip="192.168.1.10")
        ok, msg, sid = self.st.add_switch({"ip": "10.0.0.2", "name": "sw1"})
        self.assertTrue(ok)
        client = _client()
        d = switches.poll({"ip": "10.0.0.2"}, client=client, uplink_macs=8)
        self.st.save_switch_poll(sid, d)
        hosts = {h["ip"]: h for h in self.st.hosts()}
        links = hosts["10.0.0.10"]["links"]
        self.assertTrue(links)
        self.assertEqual(links[0]["port_name"], "Gi0/2")
        self.assertEqual(links[0]["vlan"], 10)
        self.assertEqual(links[0]["addr_role"], "host")
        self.assertTrue(self.st.switches()[0]["ports_total"])
        self.assertEqual(self.st.mac_lookup("00:11:22:33:44:01")[0]["port_name"], "Gi0/2")
        self.assertTrue(self.st.delete_switch(sid))
        self.assertEqual(self.st.switch_ports(sid), [])


class WebSwitchesTest(unittest.TestCase):
    def setUp(self):
        import http.client
        from http.server import ThreadingHTTPServer
        from ipmi_scanner import web
        from ipmi_scanner.config import Config
        from ipmi_scanner.service import ScanService
        from ipmi_scanner.scanner import HostResult
        self.http = http.client
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config()
        self.cfg.switches.timeout = 0.1
        self.cfg.switches.retries = 0
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["10.0.0.0/24"])
        self.st.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.10", mac="aa:bb:cc:dd:ee:01")])
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.cfg, self.st, ScanService(self.cfg, self.st)))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def call(self, method, path, body=None):
        c = self.http.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, (json.loads(data) if data else {})

    def test_static_assets_served(self):
        c = self.http.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        c.request("GET", "/")
        r = c.getresponse()
        html = r.read().decode()
        self.assertEqual(r.status, 200)
        self.assertIn("/static/app.css", html)
        self.assertIn("/static/app.js", html)
        for path, ctype in (("/static/app.css", "text/css"), ("/static/app.js", "text/javascript")):
            c.request("GET", path)
            r = c.getresponse()
            body = r.read()
            self.assertEqual(r.status, 200, path)
            self.assertTrue(r.getheader("Content-Type", "").startswith(ctype))
            self.assertTrue(body)
        c.request("GET", "/static/../web.py")
        self.assertEqual(c.getresponse().status, 404)
        c.close()

    def test_hostnet_and_switches_api(self):
        st, r = self.call("POST", "/api/hostnet", {"ip": "10.0.0.10", "host_ip": "192.168.1.10",
                                                    "host_mask": "24", "host_gw": "192.168.1.1",
                                                    "host_hostname": "srv1"})
        self.assertEqual((st, r["ok"]), (200, True))
        hosts = self.call("GET", "/api/hosts")[1]
        self.assertEqual(hosts[0]["host_ip"], "192.168.1.10")
        st, r = self.call("POST", "/api/hostnet", {"ip": "10.0.0.10", "host_ip": "bad"})
        self.assertEqual(st, 400)
        st, r = self.call("POST", "/api/switches", {"ip": "10.0.0.2", "name": "sw1",
                                                    "location": "Серверная", "community": "secret"})
        self.assertEqual((st, r["ok"]), (200, True))
        sid = r["id"]
        st, r = self.call("POST", "/api/switches", {"ip": "10.0.0.2"})
        self.assertEqual(st, 400)
        data = self.call("GET", "/api/switches")[1]
        sw = data["switches"][0]
        self.assertEqual((sw["ip"], sw["name"], sw["snmp_version"], sw["location"]),
                         ("10.0.0.2", "sw1", "2c", "Серверная"))
        self.assertNotIn("snmp_auth_pass", sw)  # пароли и community не отдаются
        self.assertNotIn("snmp_priv_pass", sw)
        self.assertNotIn("community", sw)
        st, r = self.call("GET", f"/api/switch_ports?id={sid}")
        self.assertEqual((st, r["switch"]["id"], r["ports"], r["fdb"]), (200, sid, [], []))
        self.assertNotIn("community", r["switch"])  # community не утекает и здесь
        st, r = self.call("POST", "/api/switches/poll", {"id": sid})
        # опрос уходит в фон и на недоступный IP скоро завершится ошибкой — API отвечает сразу
        self.assertEqual((st, r["ok"]), (200, True))
        st, r = self.call("POST", "/api/switches/update", {
            "id": sid, "ip": "10.0.0.22", "name": "sw1-new", "location": "ЦОД-2", "snmp_version": "3",
            "snmp_user": "u1", "snmp_auth_proto": "SHA", "snmp_priv_proto": "AES",
            "community": "", "snmp_auth_pass": "", "snmp_priv_pass": ""})
        self.assertEqual((st, r["ok"]), (200, True))
        sw = self.call("GET", "/api/switches")[1]["switches"][0]
        self.assertEqual((sw["ip"], sw["name"], sw["snmp_version"], sw["snmp_user"], sw["location"]),
                         ("10.0.0.22", "sw1-new", "3", "u1", "ЦОД-2"))
        self.assertNotIn("community", sw)
        self.assertNotIn("snmp_auth_pass", sw)
        self.assertEqual(self.st.get_switch(sid, secrets=True)["community"], "secret")
        st, r = self.call("POST", "/api/switches/update", {"id": sid, "ip": "bad"})
        self.assertEqual((st, r["ok"]), (400, False))
        st, r = self.call("POST", "/api/switches/update", {"name": "no-id"})
        self.assertEqual((st, r["ok"]), (400, False))
        st, r = self.call("POST", "/api/switches/update", {"id": sid, "name": "sw1-new2",
                                                            "community": "secret2"})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.st.get_switch(sid, secrets=True)["community"], "secret2")
        st, r = self.call("POST", "/api/switches/delete", {"id": sid})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.call("GET", "/api/switches")[1]["switches"], [])


class PollScheduleConfigTest(unittest.TestCase):
    def test_defaults_are_30_minutes_and_env_overrides(self):
        from unittest import mock
        from ipmi_scanner import config as config_mod
        cfg = config_mod.Config()
        self.assertEqual((cfg.scan.interval_minutes, cfg.bmc.interval_minutes,
                          cfg.switches.interval_minutes), (0, 30, 30))
        with mock.patch.dict(os.environ, {"IPMI_INTERVAL_MINUTES": "60", "IPMI_BMC_INTERVAL_MINUTES": "45",
                                          "IPMI_SWITCH_INTERVAL_MINUTES": "15"}, clear=False):
            cfg = config_mod.load(None)
        self.assertEqual((cfg.scan.interval_minutes, cfg.bmc.interval_minutes,
                          cfg.switches.interval_minutes), (60, 45, 15))


class SwitchLocationMigrationTest(unittest.TestCase):
    def test_existing_db_gets_location_column(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "old.db")
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE switches (id INTEGER PRIMARY KEY, ip TEXT)")
            db.commit()
            db.close()
            st = Storage(path)
            cols = {r[1] for r in st.db.execute("PRAGMA table_info(switches)")}
            self.assertIn("location", cols)


class ClickHouseTest(unittest.TestCase):
    def test_record_http(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from ipmi_scanner.metrics import ClickHouseMetrics
        got = []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                got.append((self.path, self.rfile.read(n)))
                self.send_response(200)
                self.end_headers()
            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            m = ClickHouseMetrics(f"http://127.0.0.1:{srv.server_port}", "ipmi", "port_counters")
            m.record(7, [{"if_index": 1, "in_octets": 100, "out_octets": 200, "oper_up": True, "speed_mbps": 1000}], 1700000000)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertIn("CREATE TABLE IF NOT EXISTS ipmi.port_counters", got[0][0].replace("%20", " "))
        self.assertIn("INSERT INTO ipmi.port_counters", got[1][0].replace("%20", " "))
        row = json.loads(got[1][1].decode().strip())
        self.assertEqual((row["switch_id"], row["if_index"], row["in_octets"], row["oper_up"]), (7, 1, 100, 1))


if __name__ == "__main__":
    unittest.main()
