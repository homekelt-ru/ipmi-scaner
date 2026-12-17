import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.scanner import HostResult  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage, power_watts_value  # noqa: E402


class EnergyStorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["x"])
        self.st.finish_scan(sid, ["x"], [HostResult(ip="10.0.0.10"), HostResult(ip="10.0.0.11")])

    def tearDown(self):
        self.tmp.cleanup()

    def test_power_watts_value(self):
        self.assertEqual(power_watts_value({"power_watts": 120, "system": {"power_state": "On"}}), 120.0)
        self.assertEqual(power_watts_value({"power_watts": None, "system": {"power_state": "Off"}}), 0.0)
        self.assertIsNone(power_watts_value({"power_watts": None, "system": {"power_state": "On"}}))
        self.assertIsNone(power_watts_value({"system": {"power_state": "On"}}))
        self.assertIsNone(power_watts_value(None))
        self.assertEqual(power_watts_value({"power_watts": -5, "system": {"power_state": "On"}}), 0.0)

    def test_energy_periods_and_total(self):
        now = 1_000_000.0
        self.st.record_power_sample("10.0.0.10", 100, ts=now - 7200)
        self.st.record_power_sample("10.0.0.10", 200, ts=now - 5400)
        self.st.record_power_sample("10.0.0.10", 300, ts=now - 1800)
        self.st.record_power_sample("10.0.0.11", 100, ts=now - 3600)
        e = self.st.power_energy(now=now)
        h = e["by_host"]["10.0.0.10"]
        self.assertAlmostEqual(h["hour"], 0.25, places=4)
        self.assertAlmostEqual(h["day"], 0.40, places=4)
        self.assertAlmostEqual(h["week"], 0.40, places=4)
        self.assertAlmostEqual(h["month"], 0.40, places=4)
        self.assertAlmostEqual(h["all"], 0.40, places=4)
        self.assertEqual((h["samples"], h["last_watts"]), (3, 300.0))
        other = e["by_host"]["10.0.0.11"]
        self.assertAlmostEqual(other["hour"], 0.10, places=4)
        self.assertAlmostEqual(e["total"]["hour"], 0.35, places=4)
        self.assertAlmostEqual(e["total"]["all"], 0.50, places=4)
        self.assertEqual(e["now"], now)

    def test_set_info_records_valid_samples_and_delete_cleans(self):
        self.st.set_info("10.0.0.10", {"power_watts": 125, "system": {"power_state": "On"}}, None)
        self.st.set_info("10.0.0.10", {"power_watts": None, "system": {"power_state": "Off"}}, None)
        self.st.set_info("10.0.0.10", {"power_watts": None, "system": {"power_state": "On"}}, None)
        self.st.set_info("10.0.0.10", None, "ошибка")
        self.st.set_info("10.0.0.11", {"system": {"power_state": "On"}}, None)
        rows = self.st.db.execute(
            "SELECT ip, watts FROM power_samples ORDER BY ip, ts").fetchall()
        self.assertEqual([(r["ip"], r["watts"]) for r in rows], [("10.0.0.10", 125.0), ("10.0.0.10", 0.0)])
        # выключение через управление питанием тоже фиксируется как 0 Вт
        self.st.set_power_state("10.0.0.10", "Off")
        rows = self.st.db.execute(
            "SELECT watts FROM power_samples WHERE ip='10.0.0.10' ORDER BY ts").fetchall()
        self.assertEqual([r["watts"] for r in rows], [125.0, 0.0, 0.0])
        self.assertTrue(self.st.delete_host("10.0.0.10"))
        left = self.st.db.execute("SELECT COUNT(*) FROM power_samples WHERE ip='10.0.0.10'").fetchone()[0]
        self.assertEqual(left, 0)

    def test_energy_api(self):
        now = 2_000_000.0
        self.st.record_power_sample("10.0.0.10", 1000, ts=now - 3600)
        cfg = Config()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(cfg, self.st, ScanService(cfg, self.st)))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
            c.request("GET", "/api/energy")
            r = c.getresponse()
            data = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertIn("total", data)
            self.assertIn("hour", data["total"])
            self.assertIn("10.0.0.10", data["by_host"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
