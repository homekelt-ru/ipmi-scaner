import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ipmi_scanner import bmc, web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.scanner import HostResult  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402

USER, PWD = "admin", "secret"
AUTH = "Basic " + b64encode(f"{USER}:{PWD}".encode()).decode()


class State:
    power = "On"
    uid = False
    uid_style = "led"
    resets = []
    patches = []
    reject = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _authorized(self):
        if self.headers.get("Authorization") != AUTH:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _empty(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _tree(self):
        chassis = {"@odata.id": "/redfish/v1/Chassis/1", "Id": "1"}
        if State.uid_style == "led":
            chassis["IndicatorLED"] = "Lit" if State.uid else "Off"
        else:
            chassis["LocationIndicatorActive"] = State.uid
        return {
            "/redfish/v1/": {"RedfishVersion": "1.6.0", "@odata.id": "/redfish/v1/",
                             "Systems": {"@odata.id": "/redfish/v1/Systems"},
                             "Chassis": {"@odata.id": "/redfish/v1/Chassis"}},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "@odata.id": "/redfish/v1/Systems/1", "Id": "1", "PowerState": State.power,
                "Actions": {"#ComputerSystem.Reset": {
                    "target": "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"}}},
            "/redfish/v1/Chassis": {"Members": [{"@odata.id": "/redfish/v1/Chassis/1"}]},
            "/redfish/v1/Chassis/1": chassis,
        }

    def do_GET(self):
        if not self._authorized():
            return
        tree = self._tree()
        if self.path not in tree:
            self._empty(404)
            return
        self._json(200, tree[self.path])

    def do_POST(self):
        if not self._authorized():
            return
        body = self._body()
        if self.path == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset":
            rt = body.get("ResetType")
            if rt in State.reject:
                self._json(400, {"error": {"message": f"{rt} not supported"}})
                return
            State.resets.append(rt)
            if rt in ("On", "ForceRestart", "GracefulRestart", "PowerCycle"):
                State.power = "On"
            elif rt in ("GracefulShutdown", "ForceOff"):
                State.power = "Off"
            self._empty(204)
            return
        self._empty(404)

    def do_PATCH(self):
        if not self._authorized():
            return
        body = self._body()
        if self.path != "/redfish/v1/Chassis/1":
            self._empty(404)
            return
        State.patches.append(body)
        if "IndicatorLED" in body:
            State.uid = body["IndicatorLED"] in ("Lit", "Blinking")
        elif "LocationIndicatorActive" in body:
            State.uid = bool(body["LocationIndicatorActive"])
        self._empty(204)


class RedfishControlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.host = f"127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.prev_scheme = bmc.SCHEME
        bmc.SCHEME = "http"

    @classmethod
    def tearDownClass(cls):
        bmc.SCHEME = cls.prev_scheme
        cls.srv.shutdown()

    def setUp(self):
        State.power = "On"
        State.uid = False
        State.uid_style = "led"
        State.resets = []
        State.patches = []
        State.reject = set()

    def test_power_actions_redfish(self):
        for action, reset_type in (("on", "On"), ("off", "GracefulShutdown"),
                                   ("hard_off", "ForceOff"), ("reset", "ForceRestart")):
            State.resets = []
            State.power = "Off" if action == "on" else "On"
            res = bmc.power(self.host, USER, PWD, action, timeout=3)
            self.assertNotIn("error", res)
            self.assertEqual(State.resets, [reset_type])
            self.assertEqual(res["power_state"], "On" if action in ("on", "reset") else "Off")

    def test_soft_off_falls_back_to_force_off(self):
        State.reject = {"GracefulShutdown"}
        res = bmc.power(self.host, USER, PWD, "off", timeout=3)
        self.assertEqual(State.resets, ["ForceOff"])
        self.assertEqual(res["power_state"], "Off")
        self.assertIn("жёсткого", res["message"])

    def test_reset_falls_back_to_power_cycle(self):
        State.reject = {"ForceRestart"}
        res = bmc.power(self.host, USER, PWD, "reset", timeout=3)
        self.assertNotIn("error", res)
        self.assertEqual(State.resets, ["PowerCycle"])

    def test_power_wrong_password_no_change(self):
        res = bmc.power(self.host, USER, "wrong", "off", timeout=3)
        self.assertIn("Неверный логин", res["error"])
        self.assertEqual(State.resets, [])

    def test_power_bad_action(self):
        self.assertIn("action:", bmc.power(self.host, USER, PWD, "boom")["error"])

    def test_uid_led_redfish(self):
        res = bmc.uid(self.host, USER, PWD, "status", timeout=3)
        self.assertEqual((res["uid"], res["message"]), (False, "UID выключен"))
        res = bmc.uid(self.host, USER, PWD, "on", timeout=3)
        self.assertEqual(res["uid"], True)
        self.assertEqual(State.patches[-1], {"IndicatorLED": "Lit"})
        res = bmc.uid(self.host, USER, PWD, "off", timeout=3)
        self.assertEqual(res["uid"], False)
        self.assertEqual(State.patches[-1], {"IndicatorLED": "Off"})

    def test_uid_location_indicator_active_redfish(self):
        State.uid_style = "loc"
        self.assertEqual(bmc.uid(self.host, USER, PWD, "status", timeout=3)["uid"], False)
        res = bmc.uid(self.host, USER, PWD, "on", timeout=3)
        self.assertEqual(res["uid"], True)
        self.assertEqual(State.patches[-1], {"LocationIndicatorActive": True})

    def test_uid_wrong_password(self):
        self.assertIn("Неверный логин", bmc.uid(self.host, USER, "wrong", "status", timeout=3)["error"])


class IpmiControlTest(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(bmc, "_rf_call", side_effect=bmc.Unavailable("HTTP 404"))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch("shutil.which", return_value="/usr/bin/ipmitool")
        p.start()
        self.addCleanup(p.stop)

    def test_power_actions_ipmi(self):
        calls = []

        def fake(host, user, pwd, args, timeout):
            calls.append(args)
            if args == ["chassis", "power", "status"]:
                return 0, "Chassis Power is on\n", ""
            return 0, "", ""

        with mock.patch.object(bmc, "_ipmitool", side_effect=fake):
            for action, cmd in (("on", "on"), ("off", "soft"), ("hard_off", "off"), ("reset", "reset")):
                calls.clear()
                res = bmc.power("test", USER, PWD, action, timeout=3)
                self.assertNotIn("error", res)
                self.assertEqual(calls, [["chassis", "power", cmd], ["chassis", "power", "status"]])
                self.assertEqual(res["power_state"], "On")

    def test_power_ipmi_auth_error(self):
        with mock.patch.object(bmc, "_ipmitool", return_value=(1, "", "Error: RAKP 2 HMAC is invalid")):
            res = bmc.power("test", USER, PWD, "on", timeout=3)
            self.assertIn("Неверный логин или пароль (IPMI)", res["error"])

    def test_uid_status_raw_ipmi(self):
        for raw, expected in (("01 00 60\n", True), ("01 00 50\n", True),
                              ("01 00 40\n", False), ("01 00 00\n", None)):
            with mock.patch.object(bmc, "_ipmitool", return_value=(0, raw, "")):
                res = bmc.uid("test", USER, PWD, "status", timeout=3)
                self.assertEqual(res["uid"], expected, raw)
                if expected is None:
                    self.assertIn("не сообщает", res["message"])

    def test_uid_set_ipmi_force_and_temp_fallback(self):
        calls = []

        def fake(host, user, pwd, args, timeout):
            calls.append(args)
            if args == ["chassis", "identify", "force"]:
                return 1, "", "Set Chassis Identify failed: Invalid command"
            if args == ["raw", "0x00", "0x01"]:
                return 0, "01 00 60", ""
            return 0, "", ""

        with mock.patch.object(bmc, "_ipmitool", side_effect=fake):
            res = bmc.uid("test", USER, PWD, "on", timeout=3)
        self.assertEqual(res["uid"], True)
        self.assertIn("временно", res["message"])
        self.assertEqual(calls[:2], [["chassis", "identify", "force"], ["chassis", "identify", "255"]])

    def test_uid_off_ipmi(self):
        calls = []

        def fake(host, user, pwd, args, timeout):
            calls.append(args)
            if args == ["raw", "0x00", "0x01"]:
                return 0, "01 00 40", ""
            return 0, "", ""

        with mock.patch.object(bmc, "_ipmitool", side_effect=fake):
            res = bmc.uid("test", USER, PWD, "off", timeout=3)
        self.assertEqual(res["uid"], False)
        self.assertEqual(calls[0], ["chassis", "identify", "0"])


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cfg = Config()
        self.storage = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.storage.start_scan(["10.0.0.0/24"])
        self.storage.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.5")])
        self.storage.set_creds("10.0.0.5", USER, PWD)
        self.svc = ScanService(cfg, self.storage)
        self.cfg = cfg
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(cfg, self.storage, self.svc))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)

    def post(self, path, body):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        c.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        c.close()
        return r.status, data

    def get(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        c.request("GET", path)
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        c.close()
        return r.status, data

    def test_rack_note_and_hosts(self):
        st, r = self.post("/api/note", {"ip": "10.0.0.5", "rack": "  Стойка 1 "})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.get("/api/hosts")[1][0]["rack"], "Стойка 1")
        self.assertEqual(self.post("/api/note", {"ip": "10.9.9.9", "rack": "x"})[0], 404)

    def test_power_api(self):
        with mock.patch.object(self.svc, "power", return_value={"message": "ok", "power_state": "On"}) as call:
            st, r = self.post("/api/power", {"ip": "10.0.0.5", "action": "on"})
            self.assertEqual((st, r["ok"], r["power_state"]), (200, True, "On"))
            call.assert_called_once_with("10.0.0.5", "on")
        self.assertEqual(self.post("/api/power", {"ip": "10.0.0.5", "action": "boom"})[0], 400)
        self.assertEqual(self.post("/api/power", {"ip": "10.9.9.9", "action": "on"})[0], 404)
        with mock.patch.object(self.svc, "power", return_value={"error": "нет связи"}):
            st, r = self.post("/api/power", {"ip": "10.0.0.5", "action": "off"})
            self.assertEqual((st, r["ok"], r["message"]), (502, False, "нет связи"))

    def test_uid_api(self):
        with mock.patch.object(self.svc, "uid", return_value={"uid": True, "message": "UID включён"}) as call:
            st, r = self.post("/api/uid", {"ip": "10.0.0.5"})
            self.assertEqual((st, r["ok"], r["uid"]), (200, True, True))
            call.assert_called_once_with("10.0.0.5", "status")
        with mock.patch.object(self.svc, "uid", return_value={"uid": None, "message": "нет данных"}):
            self.assertEqual(self.post("/api/uid", {"ip": "10.0.0.5", "action": "status"})[1]["uid"], None)
        self.assertEqual(self.post("/api/uid", {"ip": "10.0.0.5", "action": "toggle"})[0], 400)
        self.assertEqual(self.post("/api/uid", {"ip": "10.9.9.9"})[0], 404)
        with mock.patch.object(self.svc, "uid", return_value={"error": "нет связи"}):
            st, r = self.post("/api/uid", {"ip": "10.0.0.5", "action": "on"})
            self.assertEqual((st, r["ok"], r["message"]), (502, False, "нет связи"))

    def test_service_power_saves_state(self):
        self.storage.set_info("10.0.0.5", {"system": {"power_state": "On"}}, None)
        with mock.patch.object(bmc, "power", return_value={"message": "ok", "power_state": "Off"}) as p:
            res = self.svc.power("10.0.0.5", "off")
        self.assertEqual(res["power_state"], "Off")
        p.assert_called_once_with("10.0.0.5", USER, PWD, "off", timeout=self.cfg.bmc.timeout)
        self.assertEqual(self.storage.hosts()[0]["info"]["system"]["power_state"], "Off")

    def test_service_without_creds(self):
        self.storage.delete_creds("10.0.0.5")
        self.assertIn("Не заданы", self.svc.power("10.0.0.5", "on")["error"])
        self.assertIn("Не заданы", self.svc.uid("10.0.0.5", "status")["error"])


if __name__ == "__main__":
    unittest.main()
