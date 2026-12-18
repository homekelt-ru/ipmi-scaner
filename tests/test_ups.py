import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import snmp, ups, web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402


class FakeUpsClient:
    def __init__(self, scalars=None, tables=None):
        self.scalars = scalars or {}
        self.tables = tables or {}

    def get(self, oid):
        return self.scalars.get(oid.lstrip("."))

    def walk(self, base):
        base = base.lstrip(".")
        pref = base + "."
        return [(k, v) for k, v in self.tables.items() if k.startswith(pref)]


def _full_client():
    scalars = {
        ups.OID_IDENT_MANUFACTURER: b"EATON",
        ups.OID_IDENT_MODEL: b"Eaton 9SX 6000i",
        ups.OID_IDENT_FIRMWARE: b"01.12.8136",
        snmp.OID_SYS_NAME: b"UPS-9200",
        ups.OID_OUTPUT_LOAD_PERCENT: 45,
        ups.OID_CONFIG_OUTPUT_WATTS: 5400,
        ups.OID_OUTPUT_TOTAL_WATTS: 2430,
        ups.OID_OUTPUT_TOTAL_VA: 2600,
        ups.OID_OUTPUT_TOTAL_VOLTAGE: 230,
        ups.OID_INPUT_TOTAL_VOLTAGE: 231,
        ups.OID_OUTPUT_FREQUENCY: 500,
        ups.OID_BATTERY_CAPACITY: 100,
        ups.OID_BATTERY_RUNTIME: 3600,
        ups.OID_BATTERY_STATUS: 3,
        ups.OID_OUTPUT_SOURCE: 3,
    }
    return FakeUpsClient(scalars)


class UpsPollTest(unittest.TestCase):
    def test_full_poll(self):
        d = ups.poll({"ip": "10.0.0.60"}, client=_full_client())
        self.assertEqual((d["manufacturer"], d["model"], d["firmware"]), ("EATON", "Eaton 9SX 6000i", "01.12.8136"))
        self.assertEqual((d["load_watts"], d["load_percent"], d["load_va"]), (2430.0, 45.0, 2600.0))
        self.assertEqual((d["load_estimated"], d["nominal_watts"]), (0, 5400.0))
        self.assertEqual((d["input_voltage"], d["output_voltage"], d["output_frequency"]), (231.0, 230.0, 50.0))
        self.assertEqual((d["battery_capacity"], d["battery_runtime"]), (100.0, 3600.0))
        self.assertEqual((d["battery_status"], d["output_source"]), ("floating", "normal"))

    def test_table_walk_fallbacks(self):
        c = FakeUpsClient({
            ups.OID_IDENT_MODEL: b"Eaton 9SX 6000i",
            ups.OID_CONFIG_OUTPUT_WATTS: 5400,
        }, {
            ups.OID_OUTPUT_TABLE_WATTS + ".1": 1200,
            ups.OID_OUTPUT_TABLE_WATTS + ".2": 800,
            ups.OID_OUTPUT_TABLE_VA + ".1": 1500,
            ups.OID_OUTPUT_TABLE_VA + ".2": 900,
            ups.OID_OUTPUT_TABLE_PERCENT + ".1": 30,
            ups.OID_OUTPUT_TABLE_PERCENT + ".2": 40,
            ups.OID_INPUT_TABLE_VOLTAGE + ".1": 229,
            ups.OID_OUTPUT_TABLE_VOLTAGE + ".1": 228,
        })
        d = ups.poll({"ip": "10.0.0.60"}, client=c)
        self.assertEqual((d["load_watts"], d["load_va"], d["load_percent"]), (2000.0, 2400.0, 40.0))
        self.assertEqual((d["input_voltage"], d["output_voltage"]), (229.0, 228.0))
        self.assertEqual(d["load_estimated"], 0)

    def test_estimate_from_percent_and_nominal(self):
        c = FakeUpsClient({
            ups.OID_IDENT_MODEL: b"Eaton 9SX 6000i",
            ups.OID_OUTPUT_LOAD_PERCENT: 50,
            ups.OID_CONFIG_OUTPUT_WATTS: 5400,
        })
        d = ups.poll({"ip": "10.0.0.60"}, client=c)
        self.assertEqual((d["load_watts"], d["load_estimated"]), (2700.0, 1))
        self.assertIsNone(d["load_va"])

    def test_no_xups_data_is_error(self):
        with self.assertRaises(snmp.SnmpError):
            ups.poll({"ip": "10.0.0.60"}, client=FakeUpsClient({snmp.OID_SYS_DESCR: b"switch"}))


class UpsStorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_update_secrets_hidden_and_load_kw(self):
        ok, msg, uid = self.st.add_ups({
            "ip": "10.0.0.60", "name": "ИБП Северная", "location": "Северная",
            "community": "ups-secret", "snmp_version": "2c"})
        self.assertTrue(ok, msg)
        self.assertFalse(self.st.add_ups({"ip": "10.0.0.60"})[0])
        row = self.st.ups()[0]
        self.assertNotIn("community", row)
        self.assertEqual(self.st.get_ups(uid, secrets=False).get("community"), None)
        self.assertEqual(self.st.get_ups(uid, secrets=True)["community"], "ups-secret")
        ok, msg = self.st.update_ups(uid, {"name": "9SX 6000i", "community": ""})
        self.assertTrue(ok, msg)
        self.assertEqual(self.st.get_ups(uid, secrets=True)["community"], "ups-secret")
        self.assertEqual(self.st.get_ups(uid, secrets=True)["name"], "9SX 6000i")
        ok, msg = self.st.update_ups(uid, {"community": "new-secret", "snmp_version": "1"})
        self.assertTrue(ok, msg)
        self.assertEqual((self.st.get_ups(uid, secrets=True)["community"],
                          self.st.get_ups(uid, secrets=True)["snmp_version"]), ("new-secret", "1"))
        self.assertEqual(self.st.add_ups({"ip": "10.0.0.61", "snmp_version": "1"})[0], True)
        self.assertFalse(self.st.update_ups(uid, {"ip": "10.0.0.61"})[0])
        self.assertFalse(self.st.update_ups(uid, {"ip": "bad"})[0])
        self.assertFalse(self.st.update_ups(uid, {"snmp_version": "9"})[0])
        self.assertFalse(self.st.update_ups(999999, {"name": "x"})[0])
        self.st.save_ups_poll(uid, {"model": "Eaton 9SX 6000i", "load_watts": 2430.0, "load_percent": 45.0})
        row = self.st.ups()[0]
        self.assertEqual((row["load_watts"], row["load_kw"], row["model"]), (2430.0, 2.43, "Eaton 9SX 6000i"))
        self.assertIsNone(row["last_error"])
        self.st.set_ups_error(uid, "timed out")
        row = self.st.ups()[0]
        self.assertEqual((row["last_error"], row["load_watts"]), ("timed out", 2430.0))
        self.assertTrue(self.st.delete_ups(uid))
        self.assertEqual(len(self.st.ups()), 1)

    def test_service_poll_saves_values_and_error(self):
        from unittest import mock
        _, _, uid = self.st.add_ups({"ip": "10.0.0.60", "community": "secret"})
        svc = ScanService(Config(), self.st)
        with mock.patch("ipmi_scanner.service.ups.poll",
                        return_value={"manufacturer": "EATON", "model": "Eaton 9SX 6000i",
                                      "load_watts": 2500.0, "load_percent": 46.0}) as p:
            svc._poll_one_ups(uid)
        self.assertEqual(p.call_args[0][0]["community"], "secret")
        self.assertEqual(self.st.ups()[0]["load_watts"], 2500.0)
        with mock.patch("ipmi_scanner.service.ups.poll", side_effect=snmp.SnmpError("timed out")):
            svc._poll_one_ups(uid)
        row = self.st.ups()[0]
        self.assertEqual((row["last_error"], row["load_watts"]), ("timed out", 2500.0))


class UpsConfigAndApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config()
        self.cfg.ups.timeout = 0.1
        self.cfg.ups.retries = 0
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
            self.cfg, self.st, ScanService(self.cfg, self.st)))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, (json.loads(data) if data else {})

    def test_defaults(self):
        cfg = Config()
        self.assertEqual((cfg.ups.interval_minutes, cfg.ups.snmp_version), (1, "2c"))

    def test_ups_api(self):
        data = self.call("GET", "/api/ups")[1]
        self.assertEqual(data["ups"], [])
        st, r = self.call("POST", "/api/ups", {
            "ip": "10.0.0.60", "name": "ИБП Северная", "location": "Северная",
            "community": "ups-secret", "snmp_version": "2c"})
        self.assertEqual((st, r["ok"]), (200, True))
        uid = r["id"]
        self.assertEqual(self.call("POST", "/api/ups", {"ip": "10.0.0.60"})[0], 400)
        row = self.call("GET", "/api/ups")[1]["ups"][0]
        self.assertEqual((row["ip"], row["name"], row["location"], row["snmp_version"]),
                         ("10.0.0.60", "ИБП Северная", "Северная", "2c"))
        self.assertNotIn("community", row)
        self.assertEqual(self.st.get_ups(uid, secrets=True)["community"], "ups-secret")
        status = self.call("GET", "/api/status")[1]
        self.assertIn("polling_ups", status)
        self.assertEqual(status["ups_interval_minutes"], 1)
        st, r = self.call("POST", "/api/ups/update", {
            "id": uid, "name": "Eaton 9SX 6000i", "location": "Северная", "community": ""})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.st.get_ups(uid, secrets=True)["community"], "ups-secret")
        self.assertEqual(self.call("GET", "/api/ups")[1]["ups"][0]["name"], "Eaton 9SX 6000i")
        st, r = self.call("POST", "/api/ups/poll", {"id": uid})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.call("POST", "/api/ups/poll", {"id": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/api/ups/update", {"id": uid, "ip": "bad"})[0], 400)
        self.assertEqual(self.call("POST", "/api/ups/update", {"name": "no-id"})[0], 400)
        st, r = self.call("POST", "/api/ups/delete", {"id": uid})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.call("GET", "/api/ups")[1]["ups"], [])


if __name__ == "__main__":
    unittest.main()
