import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import supermicro, web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.scanner import HostResult  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage, hash_password, verify_password  # noqa: E402


class UserStorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["10.0.0.0/24"])
        self.st.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.1"), HostResult(ip="10.0.0.2")])

    def tearDown(self):
        self.tmp.cleanup()

    def test_password_hash_and_auth(self):
        h = hash_password("secret123")
        self.assertNotIn("secret123", h)
        self.assertTrue(verify_password("secret123", h))
        self.assertFalse(verify_password("wrong", h))
        self.assertFalse(verify_password("secret123", "broken"))

    def test_crud_assignments_and_validation(self):
        ok, msg, uid = self.st.create_user("operator", "operator123", "user", ["10.0.0.1"])
        self.assertTrue(ok, msg)
        self.assertEqual(self.st.user_hosts(uid), ["10.0.0.1"])
        self.assertIsNone(self.st.authenticate_user("operator", "badpass"))
        u = self.st.authenticate_user("OPERATOR", "operator123")
        self.assertEqual((u["username"], u["role"], u["admin"]), ("operator", "user", False))
        self.assertFalse(self.st.create_user("operator", "operator123")[0])
        self.assertFalse(self.st.create_user("x", "operator123")[0])
        self.assertFalse(self.st.create_user("user2", "short")[0])
        self.assertFalse(self.st.create_user("user2", "operator123", servers=["10.0.0.99"])[0])
        ok, msg = self.st.update_user(uid, password="newpass123", servers=["10.0.0.1", "10.0.0.2"])
        self.assertTrue(ok, msg)
        self.assertIsNone(self.st.authenticate_user("operator", "operator123"))
        self.assertIsNotNone(self.st.authenticate_user("operator", "newpass123"))
        self.assertEqual(self.st.user_hosts(uid), ["10.0.0.1", "10.0.0.2"])
        self.st.delete_host("10.0.0.2")
        self.assertEqual(self.st.user_hosts(uid), ["10.0.0.1"])
        ok, msg = self.st.delete_user(uid)
        self.assertTrue(ok, msg)
        self.assertIsNone(self.st.get_user(uid))

    def test_auth_cache_does_not_publish_after_user_change(self):
        ok, msg, uid = self.st.create_user("race", "racepass1", "admin")
        self.assertTrue(ok, msg)
        started = threading.Event()
        release = threading.Event()
        calls = []
        real_verify = verify_password

        def slow_verify(password, stored):
            calls.append(1)
            if len(calls) == 1:
                started.set()
                release.wait(2)
            return real_verify(password, stored)

        with mock.patch("ipmi_scanner.storage.verify_password", side_effect=slow_verify):
            result = {}
            t = threading.Thread(target=lambda: result.setdefault("u", self.st.authenticate_user("race", "racepass1")))
            t.start()
            self.assertTrue(started.wait(2))
            self.assertTrue(self.st.update_user(uid, password="newpass12")[0])
            release.set()
            t.join(3)
        self.assertIsNone(result["u"])
        self.assertIsNone(self.st.authenticate_user("race", "racepass1"))
        self.assertIsNotNone(self.st.authenticate_user("race", "newpass12"))

    def test_last_admin_protection(self):
        ok, msg, aid = self.st.create_user("admin1", "admin1234", "admin")
        self.assertTrue(ok, msg)
        self.assertFalse(self.st.delete_user(aid)[0])
        self.assertFalse(self.st.update_user(aid, role="user")[0])
        ok, msg, aid2 = self.st.create_user("admin2", "admin1234", "admin")
        self.assertTrue(ok, msg)
        self.assertTrue(self.st.update_user(aid, role="user")[0])
        self.assertFalse(self.st.delete_user(aid2)[0])
        ok, msg, aid3 = self.st.create_user("admin3", "admin1234", "admin")
        self.assertTrue(ok, msg)
        self.assertTrue(self.st.delete_user(aid2)[0])


class UserApiTest(unittest.TestCase):
    ADMIN, APASS = "admin", "admin-secret"
    USER, UPASS = "operator", "operator123"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Config()
        self.cfg.web.listen = "127.0.0.1"
        self.cfg.web.username = self.ADMIN
        self.cfg.web.password = self.APASS
        s1 = __import__("socket").socket(); s1.bind(("127.0.0.1", 0))
        p1 = s1.getsockname()[1]; s1.close()
        self.cfg.tunnel.listen = "127.0.0.1"
        self.cfg.tunnel.port_min = p1
        self.cfg.tunnel.port_max = p1 + 2
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["10.0.0.0/24"])
        self.st.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.1"), HostResult(ip="10.0.0.2")])
        now = time.time()
        for ip, watts in (("10.0.0.1", 100.0), ("10.0.0.2", 200.0)):
            self.st.db.execute("INSERT INTO power_samples (ts, ip, watts) VALUES (?, ?, ?)",
                               (now - 3600, ip, watts))
            self.st.db.execute("INSERT INTO power_samples (ts, ip, watts) VALUES (?, ?, ?)",
                               (now, ip, watts))
        self.st.db.commit()
        self.svc = ScanService(self.cfg, self.st)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.cfg, self.st, self.svc))
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.addCleanup(self.srv.server_close)

    def req(self, method, path, body=None, user=None, password=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        headers = {}
        if user is not None:
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            headers["Authorization"] = "Basic " + token
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body)
        c.request(method, path, data, headers)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            obj = json.loads(raw or b"{}")
        except ValueError:
            obj = raw.decode()
        return r.status, obj

    def admin(self, method, path, body=None):
        return self.req(method, path, body, self.ADMIN, self.APASS)

    def user(self, method, path, body=None):
        return self.req(method, path, body, self.USER, self.UPASS)

    def create_operator(self, servers=None):
        st, r = self.admin("POST", "/api/users", {
            "username": self.USER, "password": self.UPASS, "role": "user",
            "servers": ["10.0.0.1"] if servers is None else servers,
        })
        self.assertEqual(st, 200, r)
        return r["id"]

    def test_auth_and_roles(self):
        self.assertEqual(self.req("GET", "/api/hosts")[0], 401)
        self.assertEqual(self.req("GET", "/api/hosts", user=self.ADMIN, password="bad")[0], 401)
        uid = self.create_operator()
        st, me = self.user("GET", "/api/me")
        self.assertEqual((st, me["username"], me["admin"]), (200, self.USER, False))
        st, me = self.admin("GET", "/api/me")
        self.assertEqual((st, me["username"], me["admin"]), (200, self.ADMIN, True))
        # админ видит обоих, пользователь только назначенный
        self.assertEqual(sorted(h["ip"] for h in self.admin("GET", "/api/hosts")[1]),
                         ["10.0.0.1", "10.0.0.2"])
        self.assertEqual([h["ip"] for h in self.user("GET", "/api/hosts")[1]], ["10.0.0.1"])
        self.assertEqual(self.user("GET", "/api/users")[0], 403)
        self.assertEqual(self.admin("GET", "/api/users")[1]["users"][0]["servers"], ["10.0.0.1"])
        # логин BMC не виден обычному пользователю
        self.st.set_creds("10.0.0.1", "BMCUSER", "bmcpass")
        uh = self.user("GET", "/api/hosts")[1][0]
        self.assertNotIn("bmc_user", uh)
        self.assertTrue(uh["has_creds"])
        ah = [h for h in self.admin("GET", "/api/hosts")[1] if h["ip"] == "10.0.0.1"][0]
        self.assertEqual(ah["bmc_user"], "BMCUSER")
        # менять/очищать доступ к BMC пользователь не может
        for body in ({"ip": "10.0.0.1", "username": "hack", "password": "hackpass"},
                     {"ip": "10.0.0.1", "clear": True}):
            self.assertEqual(self.user("POST", "/api/creds", body)[0], 403)
        self.assertEqual(self.st.get_creds("10.0.0.1"), ("BMCUSER", "bmcpass"))
        idx = Path(__file__).resolve().parent.parent / "ipmi_scanner" / "static" / "index.html"
        self.assertIn('<fieldset class="admin-only" hidden><legend>Доступ к BMC</legend>',
                      idx.read_text(encoding="utf-8"))
        self.assertEqual(self.user("POST", "/api/users", {"username": "x", "password": "12345678"})[0], 403)
        self.assertEqual(self.admin("POST", "/api/users", {
            "username": self.ADMIN, "password": "12345678"})[0], 400)

    def test_user_can_control_only_assigned_hosts(self):
        self.create_operator()
        with mock.patch.object(self.svc, "power", return_value={"message": "ok", "power_state": "On"}) as power:
            self.assertEqual(self.user("POST", "/api/power", {"ip": "10.0.0.2", "action": "on"})[0], 403)
            power.assert_not_called()
            self.assertEqual(self.user("POST", "/api/power", {"ip": "10.0.0.1", "action": "on"})[0], 200)
            power.assert_called_once_with("10.0.0.1", "on")
        self.assertEqual(self.user("POST", "/api/note", {"ip": "10.0.0.2", "note": "x"})[0], 403)
        self.assertEqual(self.user("POST", "/api/note", {"ip": "10.0.0.1", "note": "ok"})[0], 200)
        self.assertEqual(self.user("POST", "/api/delete", {"ip": "10.0.0.1"})[0], 403)
        self.assertEqual(self.user("POST", "/api/scan", {"targets": ["10.0.0.0/24"]})[0], 403)
        self.assertEqual(self.user("POST", "/api/collect", {"all": True})[0], 403)
        self.assertEqual(self.user("GET", "/api/scans")[0], 403)
        self.assertEqual(self.user("GET", "/api/switches")[0], 403)
        self.assertEqual(self.user("GET", "/api/sensors")[0], 403)
        self.assertEqual(self.user("GET", "/api/ups")[0], 403)
        self.assertEqual(self.user("GET", "/api/mac_lookup?mac=00:11:22:33:44:55")[0], 403)

    def test_energy_filtered_and_assignment_updates(self):
        uid = self.create_operator()
        st, energy = self.user("GET", "/api/energy")
        self.assertEqual(st, 200)
        self.assertEqual(set(energy["by_host"]), {"10.0.0.1"})
        st, energy = self.admin("GET", "/api/energy")
        self.assertEqual(set(energy["by_host"]), {"10.0.0.1", "10.0.0.2"})
        st, r = self.admin("POST", "/api/users/update", {
            "id": uid, "username": self.USER, "password": "", "role": "user",
            "servers": ["10.0.0.1", "10.0.0.2"]})
        self.assertEqual(st, 200, r)
        self.assertEqual(sorted(h["ip"] for h in self.user("GET", "/api/hosts")[1]),
                         ["10.0.0.1", "10.0.0.2"])
        st, r = self.admin("POST", "/api/users/delete", {"id": uid})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.user("GET", "/api/me")[0], 401)



    def test_global_post_routes_are_admin_only(self):
        self.create_operator()
        # создаём по одному устройству админом, чтобы проверить, что пользователь их не изменит
        st, sw = self.admin("POST", "/api/switches", {"ip": "10.9.0.1", "name": "sw1", "community": "public"})
        self.assertEqual(st, 200, sw)
        st, sn = self.admin("POST", "/api/sensors", {"ip": "10.9.0.2", "name": "s1", "community": "public"})
        self.assertEqual(st, 200, sn)
        st, up = self.admin("POST", "/api/ups", {"ip": "10.9.0.3", "name": "u1", "community": "public"})
        self.assertEqual(st, 200, up)
        before = (self.st.switches(), self.st.sensors(), self.st.ups())
        routes = [
            ("/api/switches", {"ip": "10.9.0.9", "name": "x"}),
            ("/api/switches/update", {"id": sw["id"], "name": "hacked"}),
            ("/api/switches/delete", {"id": sw["id"]}),
            ("/api/switches/poll", {"all": True}),
            ("/api/sensors", {"ip": "10.9.0.8", "name": "x"}),
            ("/api/sensors/update", {"id": sn["id"], "name": "hacked"}),
            ("/api/sensors/delete", {"id": sn["id"]}),
            ("/api/sensors/poll", {"all": True}),
            ("/api/ups", {"ip": "10.9.0.7", "name": "x"}),
            ("/api/ups/update", {"id": up["id"], "name": "hacked"}),
            ("/api/ups/delete", {"id": up["id"]}),
            ("/api/ups/poll", {"all": True}),
        ]
        for path, body in routes:
            st, r = self.user("POST", path, body)
            self.assertEqual(st, 403, (path, r))
        self.assertEqual((self.st.switches(), self.st.sensors(), self.st.ups()), before)

    def test_console_and_tunnel_bound_to_owner_and_revoked(self):
        uid = self.create_operator()
        self.st.set_creds("10.0.0.1", "ADMIN", "pw")
        launch = supermicro.ConsoleLaunch(token="T", cookie="SID=x", scheme="http")
        with mock.patch.object(supermicro, "console_launch", return_value=launch):
            st, r = self.user("POST", "/api/console", {"ip": "10.0.0.1", "action": "open"})
            self.assertEqual(st, 200, r)
        console_id = r["id"]
        st, r = self.user("POST", "/api/tunnel", {"ip": "10.0.0.1", "action": "open"})
        self.assertEqual(st, 200, r)
        self.assertIsNotNone(self.svc.consoles.find("10.0.0.1", "127.0.0.1", owner_id=uid, owner_name=self.USER))
        self.assertIsNotNone(self.svc.tunnels.get("10.0.0.1", "127.0.0.1", owner_id=uid, owner_name=self.USER))
        # другой пользователь с тем же IP не видит и не закрывает чужой туннель/консоль
        uid2 = self.create_operator_for("second")
        self.assertIsNone(self.svc.consoles.get(console_id, owner_id=uid2, owner_name="second"))
        st, r = self.req("POST", "/api/tunnel", {"ip": "10.0.0.1", "action": "status"},
                         "second", "secondpass")
        self.assertEqual((st, r["open"]), (200, False))
        st, r = self.req("POST", "/api/console", {"ip": "10.0.0.1", "action": "status"},
                         "second", "secondpass")
        self.assertEqual((st, r["open"]), (200, False))
        self.assertIsNotNone(self.svc.tunnels.get("10.0.0.1", "127.0.0.1", owner_id=uid, owner_name=self.USER))
        # отзыв назначения закрывает консоль и туннель
        st, r = self.admin("POST", "/api/users/update", {"id": uid, "servers": []})
        self.assertEqual(st, 200, r)
        self.assertIsNone(self.svc.consoles.find("10.0.0.1", "127.0.0.1", owner_id=uid, owner_name=self.USER))
        self.assertIsNone(self.svc.tunnels.get("10.0.0.1", "127.0.0.1", owner_id=uid, owner_name=self.USER))
        self.assertEqual(self.user("POST", "/api/console", {"ip": "10.0.0.1", "action": "status"})[0], 403)

    def create_operator_for(self, username, password="secondpass"):
        st, r = self.admin("POST", "/api/users", {
            "username": username, "password": password, "role": "user",
            "servers": ["10.0.0.1"]})
        self.assertEqual(st, 200, r)
        return r["id"]

    def test_status_hides_scan_targets_and_host_links(self):
        self.create_operator()
        self.svc.running = {"targets": ["10.0.0.0/24"], "started": time.time(), "count": 10}
        st, data = self.user("GET", "/api/status")
        self.assertEqual(st, 200)
        self.assertNotIn("targets", data["running"])
        self.assertEqual(data["running"]["count"], 10)
        self.assertIn("targets", self.admin("GET", "/api/status")[1]["running"])
        fake = [{"ip": "10.0.0.1", "name": "h", "links": [{"switch_ip": "10.9.0.1", "port_name": "Gi0/1"}]}]
        with mock.patch.object(self.st, "hosts", return_value=fake):
            st, user_hosts = self.user("GET", "/api/hosts")
            self.assertEqual(st, 200)
            self.assertNotIn("links", user_hosts[0])
            st, admin_hosts = self.admin("GET", "/api/hosts")
            self.assertIn("links", admin_hosts[0])

    def test_unassigned_host_responses_unified_and_conflict_hidden(self):
        self.create_operator()
        st1, r1 = self.user("POST", "/api/power", {"ip": "10.0.0.2", "action": "on"})
        st2, r2 = self.user("POST", "/api/power", {"ip": "10.9.9.9", "action": "on"})
        self.assertEqual((st1, st2), (403, 403))
        self.assertEqual(r1["message"], r2["message"])
        self.st.set_host_network("10.0.0.2", {"host_ip": "192.168.77.5"}, source="manual")
        st, r = self.user("POST", "/api/hostnet", {"ip": "10.0.0.1", "host_ip": "192.168.77.5"})
        self.assertEqual(st, 403)
        self.assertNotIn("10.0.0.2", r.get("message", ""))

    def test_more_user_forbidden_routes(self):
        self.create_operator()
        self.st.set_creds("10.0.0.1", "ADMIN", "pw")
        for path, body in [
            ("/api/media", {"ip": "10.0.0.2", "action": "status"}),
            ("/api/uid", {"ip": "10.0.0.2", "action": "status"}),
            ("/api/collect", {"ip": "10.0.0.2"}),
            ("/api/resolve", {"ip": "10.0.0.2"}),
            ("/api/resolve", {"all": True}),
            ("/api/autoinstall", {"ip": "10.0.0.1", "confirm": True}),
        ]:
            self.assertEqual(self.user("POST", path, body)[0], 403, path)
        self.assertEqual(self.user("GET", "/api/iso")[0], 403)
        self.assertEqual(self.user("GET", "/api/iso?ip=10.0.0.2")[0], 403)
        self.assertEqual(self.user("GET", "/api/switch_ports?id=1")[0], 403)
        # файл ISO: upload/delete админу, пользователю 403
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        token = base64.b64encode(f"{self.USER}:{self.UPASS}".encode()).decode()
        c.request("POST", "/api/iso/upload?name=x.iso", b"x", {
            "Authorization": "Basic " + token, "Content-Type": "application/octet-stream"})
        r = c.getresponse(); r.read(); c.close()
        self.assertEqual(r.status, 403)
        st, r = self.user("POST", "/api/iso/delete", {"name": "x.iso"})
        self.assertEqual(st, 403)
        # чужая страница консоли недоступна
        launch = supermicro.ConsoleLaunch(token="T", cookie="SID=x", scheme="http")
        with mock.patch.object(supermicro, "console_launch", return_value=launch):
            st, r = self.user("POST", "/api/console", {"ip": "10.0.0.1", "action": "open"})
            self.assertEqual(st, 200, r)
        cid = r["id"]
        self.create_operator_for("second2")
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        tok2 = base64.b64encode(b"second2:secondpass").decode()
        c.request("GET", f"/console/{cid}", headers={"Authorization": "Basic " + tok2})
        r = c.getresponse(); r.read(); c.close()
        self.assertEqual(r.status, 404)
        # при удалении сервера консоли/туннели закрываются
        st, r = self.admin("POST", "/api/delete", {"ip": "10.0.0.1"})
        self.assertEqual(st, 200, r)
        self.assertIsNone(self.svc.consoles.get(cid))

    def test_auth_rate_limit_counts_parallel_attempts(self):
        calls = []

        def slow_auth(username, password):
            calls.append(username)
            time.sleep(0.15)
            return None

        with mock.patch.object(self.st, "authenticate_user", side_effect=slow_auth):
            def attempt(_):
                c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
                tok = base64.b64encode(b"unknown:badpassword").decode()
                c.request("GET", "/api/me", headers={"Authorization": "Basic " + tok})
                r = c.getresponse(); r.read(); c.close()
                return r.status
            with ThreadPoolExecutor(max_workers=15) as ex:
                statuses = list(ex.map(attempt, range(15)))
        self.assertTrue(all(st == 401 for st in statuses))
        self.assertLessEqual(len(calls), 10)
        self.assertGreaterEqual(len(calls), 1)

    def test_config_admin_with_empty_username(self):
        old_user = self.cfg.web.username
        try:
            self.cfg.web.username = ""
            st, me = self.req("GET", "/api/me", user="", password=self.APASS)
            self.assertEqual((st, me["admin"]), (200, True))
        finally:
            self.cfg.web.username = old_user

    def test_config_admin_allows_demote_delete_db_admin(self):
        st, r = self.admin("POST", "/api/users", {
            "username": "dbadmin", "password": "dbadmin123", "role": "admin", "servers": []})
        self.assertEqual(st, 200, r)
        uid = r["id"]
        st, r = self.admin("POST", "/api/users/update", {"id": uid, "role": "user"})
        self.assertEqual(st, 200, r)
        st, r = self.admin("POST", "/api/users/delete", {"id": uid})
        self.assertEqual(st, 200, r)

if __name__ == "__main__":
    unittest.main()
