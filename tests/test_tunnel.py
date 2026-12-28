import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner.tunnel import TunnelManager  # noqa: E402


def echo_server():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(5)

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            def h(c=c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(b"BMC:" + d)
                finally:
                    c.close()
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return srv


def free_range():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p, p + 3


class TunnelTest(unittest.TestCase):
    def setUp(self):
        self.bmc = echo_server()
        lo, hi = free_range()
        self.m = TunnelManager(lo, hi, "127.0.0.1", idle_seconds=60, target_port=self.bmc.getsockname()[1])

    def tearDown(self):
        self.m.close_all(); self.bmc.close()

    def talk(self, port, data=b"hi"):
        with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
            c.sendall(data)
            return c.recv(100)

    def test_forward_and_reuse_and_close(self):
        t, err = self.m.open("127.0.0.1", "127.0.0.1")
        self.assertTrue(t, err)
        self.assertEqual(self.talk(t.port), b"BMC:hi")
        self.assertIs(self.m.open("127.0.0.1", "127.0.0.1")[0], t)  # повторное открытие — тот же туннель
        self.assertEqual(self.m.close("127.0.0.1", "127.0.0.1"), 1)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", t.port), timeout=1)

    def test_other_client_rejected(self):
        t, _ = self.m.open("127.0.0.1", "10.9.9.9")  # разрешён другой IP, а мы с 127.0.0.1
        with socket.create_connection(("127.0.0.1", t.port), timeout=3) as c:
            try:
                c.sendall(b"hi")
                got = c.recv(100)
            except ConnectionResetError:
                got = b""
            self.assertEqual(got, b"")  # соединение закрыто без пересылки на BMC

    def test_idle_reaped_and_limits(self):
        m = TunnelManager(*free_range(), "127.0.0.1", idle_seconds=0.1, target_port=self.bmc.getsockname()[1], max_tunnels=2)
        try:
            t, _ = m.open("127.0.0.1", "127.0.0.1")
            self.assertTrue(m.open("127.0.0.2", "127.0.0.1")[0])
            self.assertIsNone(m.open("127.0.0.3", "127.0.0.1")[0])  # лимит
            time.sleep(0.3)
            now = time.time()
            with m._lock:
                dead = [k for k, x in m._tunnels.items() if x.active == 0 and now - x.last > m.idle]
            self.assertEqual(len(dead), 2)
        finally:
            m.close_all()

    def test_disabled(self):
        m = TunnelManager(0, 0)
        try:
            self.assertIsNone(m.open("1.1.1.1", "2.2.2.2")[0])
        finally:
            m.close_all()



class WebTunnelTest(unittest.TestCase):
    def test_api(self):
        import http.client, json, tempfile
        from http.server import ThreadingHTTPServer
        from ipmi_scanner import web
        from ipmi_scanner.config import Config
        from ipmi_scanner.scanner import HostResult
        from ipmi_scanner.service import ScanService
        from ipmi_scanner.storage import Storage
        bmc = echo_server()
        with tempfile.TemporaryDirectory() as t:
            cfg = Config(); cfg.tunnel.port_min, cfg.tunnel.port_max = free_range(); cfg.tunnel.listen = "127.0.0.1"
            st = Storage(os.path.join(t, "t.db")); sid = st.start_scan(["x"])
            st.finish_scan(sid, ["x"], [HostResult(ip="127.0.0.1")])
            svc = ScanService(cfg, st)
            svc.tunnels.target_port = bmc.getsockname()[1]
            srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(cfg, st, svc))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def post(body):
                    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
                    c.request("POST", "/api/tunnel", json.dumps(body), {"Content-Type": "application/json", "Host": "panel.example:8623"})
                    r = c.getresponse(); d = json.loads(r.read()); c.close(); return r.status, d
                self.assertEqual(post({"ip": "9.9.9.9", "action": "open"})[0], 404)
                self.assertEqual(post({"ip": "127.0.0.1", "action": "bad"})[0], 400)
                self.assertFalse(post({"ip": "127.0.0.1", "action": "status"})[1]["open"])
                st_, d = post({"ip": "127.0.0.1", "action": "open"})
                self.assertEqual(st_, 200)
                self.assertRegex(d["url"], r"^https://panel\.example:\d+/$")
                with socket.create_connection(("127.0.0.1", d["port"]), timeout=3) as c:
                    c.sendall(b"x"); self.assertEqual(c.recv(10), b"BMC:x")
                self.assertTrue(post({"ip": "127.0.0.1", "action": "status"})[1]["open"])
                self.assertTrue(post({"ip": "127.0.0.1", "action": "close"})[1]["ok"])
                self.assertFalse(post({"ip": "127.0.0.1", "action": "status"})[1]["open"])
            finally:
                srv.shutdown(); svc.tunnels.close_all(); bmc.close()



class TunnelOwnerTest(unittest.TestCase):
    def setUp(self):
        self.bmc = echo_server()
        lo, hi = free_range()
        self.m = TunnelManager(lo, hi, "127.0.0.1", idle_seconds=60,
                               target_port=self.bmc.getsockname()[1])

    def tearDown(self):
        self.m.close_all()
        self.bmc.close()

    def test_owner_isolated_and_close_owner(self):
        t1, err1 = self.m.open("127.0.0.1", "127.0.0.1", owner_id=1, owner_name="u1")
        t2, err2 = self.m.open("127.0.0.1", "127.0.0.1", owner_id=2, owner_name="u2")
        self.assertTrue(t1, err1)
        self.assertTrue(t2, err2)
        self.assertNotEqual(t1.port, t2.port)
        self.assertIs(self.m.get("127.0.0.1", "127.0.0.1", owner_id=1, owner_name="u1"), t1)
        self.assertIsNone(self.m.get("127.0.0.1", "127.0.0.1", owner_id=3, owner_name="u3"))
        self.assertEqual(self.m.close_owner(1), 1)
        self.assertIsNone(self.m.get("127.0.0.1", "127.0.0.1", owner_id=1, owner_name="u1"))
        self.assertIs(self.m.get("127.0.0.1", "127.0.0.1", owner_id=2, owner_name="u2"), t2)

if __name__ == "__main__":
    unittest.main()
