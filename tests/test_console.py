import base64
import http.client
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import console, supermicro, web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.scanner import HostResult  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402


def server_init(width=320, height=240, name=b"ATEN iKVM Server"):
    init = struct.pack("!HHBBBBHHHBBBxxx", width, height, 32, 24, 0, 1,
                       255, 255, 255, 16, 8, 0)
    init += struct.pack("!I", len(name)) + name + b"\x00" * 12
    return init


class FakeAtenBMC(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls = []
    auth = None
    ws_cookie = ""
    use_base64 = True
    client_type = True
    redfish = False
    fail_bootstrap = False
    fail_ikvm = False
    fail_page = False
    ikvm_uri = "/redfish/abc.IKVM"

    def log_message(self, *a):
        pass

    def _send(self, code=200, body=b"", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        FakeAtenBMC.calls.append(("GET", self.path, dict(self.headers), b""))
        path = self.path
        if path == "/" and self.headers.get("Upgrade", "").lower() == "websocket":
            return self._ws()
        if path == "/":
            if self.use_base64:
                return self._send(200, '<form><input name="name"><input name="pwd">'
                                       '<input name="check" value="00">'
                                       '<script>pwd.value = btoa (x)</script></form>')
            return self._send(200, '<form><input name="name"><input name="pwd"></form>')
        if path == "/novnc/include/rfb.js":
            return self._send(200, "var clientType = 0;" if self.client_type else "var x = 1;")
        if path.startswith("/cgi/url_redirect.cgi"):
            if "SID=sid9" not in self.headers.get("Cookie", ""):
                return self._send(200, "<html>SessionTimeout</html>")
            if self.redfish:
                return self._send(404, "not found")
            if self.fail_bootstrap:
                return self._send(500, "bootstrap error")
            return self._send(200, '<input type="hidden" id="entry_value" value="TOKEN123">')
        if path == "/cgi/logout.cgi":
            return self._send(200, "OK")
        if path == "/redfish/v1/Managers/1/Oem/Supermicro/IKVM":
            if not self.redfish:
                return self._send(404, "no")
            if self.headers.get("X-Auth-Token") != "rf-token":
                return self._send(401, "no")
            if self.fail_ikvm:
                return self._send(500, "ikvm error")
            return self._send(200, json.dumps({"URI": self.ikvm_uri}),
                              [("Content-Type", "application/json")])
        if path == "/redfish/v1/Managers/1/IKVM":
            return self._send(404, "no")
        if path.startswith("/redfish/abc.IKVM"):
            if not self.redfish:
                return self._send(404, "no")
            if self.headers.get("X-Auth-Token") != "rf-token":
                return self._send(401, "no")
            if self.fail_page:
                return self._send(500, "page error")
            return self._send(200, '<input type="hidden" id="entry_value" value="RFTOK">')
        return self._send(404, "not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        FakeAtenBMC.calls.append(("POST", self.path, dict(self.headers), raw))
        if self.path == "/cgi/login.cgi":
            if self.redfish:
                return self._send(404, "not found")
            form = dict(x.split("=", 1) for x in raw.decode().split("&") if "=" in x)
            import urllib.parse
            form = {k: urllib.parse.unquote_plus(v) for k, v in form.items()}
            name, pwd = form.get("name", ""), form.get("pwd", "")
            if self.use_base64:
                try:
                    name = base64.b64decode(name).decode()
                    pwd = base64.b64decode(pwd).decode()
                except Exception:
                    name = pwd = ""
                if form.get("check") != "00":
                    return self._send(200, "login_alert")
            if name == "ADMIN" and pwd == "pw":
                return self._send(200, "ok", [
                    ("Set-Cookie", "SID=; expires=Thursday,01-Jan-1970 00:00:00 GMT"),
                    ("Set-Cookie", "SID=sid9; path=/"),
                ])
            return self._send(200, "login_alert")
        if self.path == "/redfish/v1/SessionService/Sessions":
            if not self.redfish:
                return self._send(404, "not found")
            data = json.loads(raw or b"{}")
            if data.get("UserName") == "ADMIN" and data.get("Password") == "pw":
                return self._send(201, "{}", [
                    ("X-Auth-Token", "rf-token"),
                    ("Location", "/redfish/v1/SessionService/Sessions/1"),
                    ("Content-Type", "application/json"),
                ])
            return self._send(401, "no")
        return self._send(404, "not found")

    def do_DELETE(self):
        FakeAtenBMC.calls.append(("DELETE", self.path, dict(self.headers), b""))
        if self.path == "/redfish/v1/SessionService/Sessions/1":
            return self._send(200, "{}")
        return self._send(404, "not found")

    def _ws(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        FakeAtenBMC.ws_cookie = self.headers.get("Cookie", "")
        if "SID=sid9" not in FakeAtenBMC.ws_cookie:
            self._send(400, "no cookie")
            return
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", console.ws_accept(key))
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        ws = console.WebSocketConn(self.connection, outgoing_masked=False)
        stream = console.WsStream(ws)
        try:
            ws.send_binary(b"RFB 055.008\n")
            banner = stream.read_exact(12)
            if banner != b"RFB 055.008\n":
                return
            ws.send_binary(b"\x01\x10")
            if stream.read_exact(1) != b"\x10":
                return
            ws.send_binary(b"\x00" * 24)
            auth = stream.read_exact(48)
            if FakeAtenBMC.client_type:
                auth += stream.read_exact(1)
            FakeAtenBMC.auth = auth
            ws.send_binary(b"\x00\x00\x00\x00")
            if stream.read_exact(1) != b"\x01":
                return
            ws.send_binary(server_init())
            while True:
                op, data = ws.recv_message()
                if op == 0x8:
                    break
                if op == 0x2:
                    ws.send_binary(b"ACK:" + data)
        except (OSError, EOFError, console.WsError):
            pass
        finally:
            ws.close()


class SupermicroConsoleDiscoveryTest(unittest.TestCase):
    def setUp(self):
        FakeAtenBMC.calls = []
        FakeAtenBMC.auth = None
        FakeAtenBMC.fail_bootstrap = False
        FakeAtenBMC.fail_ikvm = False
        FakeAtenBMC.fail_page = False
        FakeAtenBMC.ikvm_uri = "/redfish/abc.IKVM"
        self._scheme = supermicro.SCHEME
        supermicro.SCHEME = "http"
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAtenBMC)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        supermicro.SCHEME = self._scheme

    def test_cgi_html5_launch_and_logout(self):
        FakeAtenBMC.redfish = False
        FakeAtenBMC.use_base64 = True
        FakeAtenBMC.client_type = True
        launch = supermicro.console_launch(self.host, "ADMIN", "pw", timeout=3)
        self.assertEqual((launch.token, launch.scheme, launch.client_type, launch.variant),
                         ("TOKEN123", "http", True, "cgi"))
        self.assertIn("SID=sid9", launch.cookie)
        bodies = [c[3] for c in FakeAtenBMC.calls
                  if c[0] == "POST" and c[1] == "/cgi/login.cgi"]
        self.assertTrue(any(b"check=00" in b for b in bodies))
        supermicro.console_logout(self.host, launch)
        self.assertTrue(any(c[0] == "GET" and c[1] == "/cgi/logout.cgi" for c in FakeAtenBMC.calls))

    def test_redfish_fallback_and_logout(self):
        FakeAtenBMC.redfish = True
        FakeAtenBMC.use_base64 = False
        FakeAtenBMC.client_type = False
        launch = supermicro.console_launch(self.host, "ADMIN", "pw", timeout=3)
        self.assertEqual((launch.token, launch.variant, launch.redfish_session),
                         ("RFTOK", "redfish", "/redfish/v1/SessionService/Sessions/1"))
        supermicro.console_logout(self.host, launch)
        deletes = [c for c in FakeAtenBMC.calls if c[0] == "DELETE"]
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0][2].get("X-Auth-Token"), "rf-token")

    def test_bad_password(self):
        with self.assertRaises(supermicro.AuthFailed):
            supermicro.console_launch(self.host, "ADMIN", "bad", timeout=3)


class ConsoleRelayTest(unittest.TestCase):
    def setUp(self):
        FakeAtenBMC.calls = []
        FakeAtenBMC.auth = None
        FakeAtenBMC.ws_cookie = ""
        FakeAtenBMC.fail_bootstrap = False
        FakeAtenBMC.fail_ikvm = False
        FakeAtenBMC.fail_page = False
        FakeAtenBMC.ikvm_uri = "/redfish/abc.IKVM"
        self._scheme = supermicro.SCHEME
        supermicro.SCHEME = "http"
        FakeAtenBMC.redfish = False
        FakeAtenBMC.use_base64 = True
        FakeAtenBMC.client_type = True
        self.tmp = tempfile.TemporaryDirectory()
        self.bmc = ThreadingHTTPServer(("127.0.0.1", 0), FakeAtenBMC)
        self.bmc.daemon_threads = True
        threading.Thread(target=self.bmc.serve_forever, daemon=True).start()
        self.bmc_host = f"127.0.0.1:{self.bmc.server_port}"
        self.cfg = Config()
        self.cfg.bmc.username = "ADMIN"
        self.cfg.bmc.password = "pw"
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        sid = self.st.start_scan(["x"])
        self.st.finish_scan(sid, ["x"], [HostResult(ip="127.0.0.1")])
        self.svc = ScanService(self.cfg, self.st)
        orig = supermicro.console_launch
        orig_connect = console.connect_upstream_ws

        def launch(host, user, password, timeout=20.0, **kw):
            return orig(f"127.0.0.1:{self.bmc.server_port}", user, password, timeout, **kw)

        def connect(host, scheme, cookie, timeout=15.0):
            return orig_connect(f"127.0.0.1:{self.bmc.server_port}", scheme, cookie, timeout)

        self.p_launch = mock.patch.object(supermicro, "console_launch", side_effect=launch)
        self.p_connect = mock.patch.object(console, "connect_upstream_ws", side_effect=connect)
        self.p_launch.start()
        self.p_connect.start()
        self.web = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.cfg, self.st, self.svc))
        self.web.daemon_threads = True
        threading.Thread(target=self.web.serve_forever, daemon=True).start()

    def tearDown(self):
        self.p_launch.stop()
        self.p_connect.stop()
        self.web.shutdown()
        self.web.server_close()
        self.svc.consoles.close_all()
        self.bmc.shutdown()
        self.bmc.server_close()
        self.tmp.cleanup()
        supermicro.SCHEME = self._scheme

    def post(self, body):
        c = http.client.HTTPConnection("127.0.0.1", self.web.server_port, timeout=10)
        c.request("POST", "/api/console", json.dumps(body),
                  {"Content-Type": "application/json", "Host": "panel.example:8623"})
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def test_api_console_and_ws_relay(self):
        self.assertEqual(self.post({"ip": "9.9.9.9", "action": "open"})[0], 404)
        self.assertEqual(self.post({"ip": "127.0.0.1", "action": "bad"})[0], 400)
        st, data = self.post({"ip": "127.0.0.1", "action": "open"})
        self.assertEqual(st, 200, data)
        self.assertTrue(data["open"])
        self.assertRegex(data["url"], r"^/console/")
        sess = self.svc.consoles.find("127.0.0.1", "127.0.0.1")
        self.assertIsNotNone(sess)
        # страница консоли отдаётся только владельцу сессии
        c = http.client.HTTPConnection("127.0.0.1", self.web.server_port, timeout=10)
        c.request("GET", data["url"], headers={"Host": "panel.example:8623"})
        r = c.getresponse()
        page = r.read().decode()
        set_cookie = r.getheader("Set-Cookie") or ""
        c.close()
        self.assertEqual(r.status, 200)
        self.assertIn("CONSOLE_CONFIG", page)
        self.assertNotIn("TOKEN123", page)
        self.assertNotIn("sid9", page)
        self.assertTrue(set_cookie.startswith("ipmi_console="))
        cookie = set_cookie.split(";", 1)[0]
        # WebSocket + рукопожатие ATEN + ретрансляция (ticket передаётся HttpOnly-cookie)
        sock = socket.create_connection(("127.0.0.1", self.web.server_port), timeout=5)
        key = base64.b64encode(os.urandom(16)).decode()
        ws_path = f"/api/console/ws/{sess.id}"
        req = (f"GET {ws_path} HTTP/1.1\r\nHost: panel.example\r\n"
               "Origin: http://panel.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Cookie: {cookie}\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
               "Sec-WebSocket-Protocol: binary\r\n\r\n")
        sock.sendall(req.encode())
        head, rest = console._read_http_headers(sock)
        self.assertIn(b" 101 ", head.split(b"\r\n", 1)[0])
        self.assertIn(b"Sec-WebSocket-Protocol: binary", head)
        ws = console.WebSocketConn(sock, outgoing_masked=True, initial=rest)
        stream = console.WsStream(ws)
        self.assertEqual(stream.read_exact(12), b"RFB 003.008\n")
        ws.send_binary(b"RFB 003.008\n")
        self.assertEqual(stream.read_exact(2), b"\x01\x10")
        ws.send_binary(b"\x10")
        self.assertEqual(stream.read_exact(20), b"\x00" * 20)
        ws.send_binary(b"A" * 24 + b"B" * 24)
        self.assertEqual(stream.read_exact(4), b"\x00\x00\x00\x00")
        ws.send_binary(b"\x01")
        init = stream.read_exact(len(server_init()))
        self.assertEqual(init, server_init())
        ws.send_binary(b"ping-frame")
        op, payload = ws.recv_message()
        self.assertEqual((op, payload), (0x2, b"ACK:ping-frame"))
        ws.close()
        self.assertEqual(
            FakeAtenBMC.auth,
            b"TOKEN123".ljust(24, b"\x00") + b"\x00" * 24 + b"\x00")
        self.assertIn("SID=sid9", FakeAtenBMC.ws_cookie)
        # после обрыва сессия закрыта
        import time
        for _ in range(50):
            if self.svc.consoles.get(sess.id) is None:
                break
            time.sleep(0.02)
        self.assertIsNone(self.svc.consoles.get(sess.id))

    def test_ws_rejects_wrong_ticket_and_origin(self):
        st, data = self.post({"ip": "127.0.0.1", "action": "open"})
        sess = self.svc.consoles.find("127.0.0.1", "127.0.0.1")
        cookie = f"ipmi_console={sess.ticket}"
        good_key = base64.b64encode(os.urandom(16)).decode()
        for path, origin, ck in [
            (f"/api/console/ws/{sess.id}", "http://panel.example", "ipmi_console=wrong"),
            (f"/api/console/ws/{sess.id}", "http://evil.example", cookie),
            (f"/api/console/ws/{sess.id}", "http://panel.example", ""),
        ]:
            c = http.client.HTTPConnection("127.0.0.1", self.web.server_port, timeout=5)
            hdrs = {
                "Host": "panel.example", "Origin": origin, "Upgrade": "websocket",
                "Connection": "Upgrade", "Sec-WebSocket-Key": good_key, "Sec-WebSocket-Version": "13"}
            if ck:
                hdrs["Cookie"] = ck
            c.request("GET", path, headers=hdrs)
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 403)
        # невалидный Sec-WebSocket-Key отклоняется до claim и не тратит ticket
        c = http.client.HTTPConnection("127.0.0.1", self.web.server_port, timeout=5)
        c.request("GET", f"/api/console/ws/{sess.id}", headers={
            "Host": "panel.example", "Origin": "http://panel.example", "Upgrade": "websocket",
            "Connection": "Upgrade", "Sec-WebSocket-Key": "x", "Sec-WebSocket-Version": "13",
            "Cookie": cookie})
        r = c.getresponse(); r.read(); c.close()
        self.assertEqual(r.status, 400)
        self.assertFalse(sess.claimed)


class ConsoleSecurityAndLimitsTest(unittest.TestCase):
    def setUp(self):
        self._scheme = supermicro.SCHEME
        supermicro.SCHEME = "http"
        FakeAtenBMC.calls = []
        FakeAtenBMC.fail_bootstrap = False
        FakeAtenBMC.fail_ikvm = False
        FakeAtenBMC.fail_page = False
        FakeAtenBMC.ikvm_uri = "/redfish/abc.IKVM"
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAtenBMC)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.srv.server_port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        supermicro.SCHEME = self._scheme
        self.tmp.cleanup()

    def _logout_calls(self):
        return [c for c in FakeAtenBMC.calls if c[0] == "GET" and c[1] == "/cgi/logout.cgi"]

    def test_cgi_session_cleaned_on_bootstrap_error(self):
        FakeAtenBMC.redfish = False
        FakeAtenBMC.use_base64 = True
        FakeAtenBMC.client_type = False
        FakeAtenBMC.fail_bootstrap = True
        with self.assertRaises(Exception):
            supermicro.console_launch(self.host, "ADMIN", "pw", timeout=3)
        self.assertEqual(len(self._logout_calls()), 1)

    def test_redfish_session_cleaned_on_ikvm_error(self):
        FakeAtenBMC.redfish = True
        FakeAtenBMC.use_base64 = False
        FakeAtenBMC.fail_ikvm = True
        with self.assertRaises(Exception) as cm:
            supermicro.console_launch(self.host, "ADMIN", "pw", timeout=3)
        deletes = [c for c in FakeAtenBMC.calls if c[0] == "DELETE"]
        self.assertEqual(len(deletes), 1)
        self.assertNotIn("rf-token", str(cm.exception))

    def test_redfish_uri_secret_not_leaked_on_page_error(self):
        FakeAtenBMC.redfish = True
        FakeAtenBMC.use_base64 = False
        FakeAtenBMC.ikvm_uri = "/redfish/abc.IKVM?token=SUPERSECRET"
        FakeAtenBMC.fail_page = True
        with self.assertRaises(Exception) as cm:
            supermicro.console_launch(self.host, "ADMIN", "pw", timeout=3)
        self.assertNotIn("SUPERSECRET", str(cm.exception))
        self.assertEqual(len([c for c in FakeAtenBMC.calls if c[0] == "DELETE"]), 1)

    def test_no_automatic_http_downgrade_without_setting(self):
        supermicro.SCHEME = "https"
        with mock.patch.object(supermicro, "_console_cgi_login",
                               side_effect=supermicro.LegacyError("down")) as cgi, \
                mock.patch.object(supermicro, "_console_redfish_launch",
                                  side_effect=supermicro.Unsupported("no")):
            with self.assertRaises(Exception):
                supermicro.console_launch("bmc.example", "u", "p", timeout=1)
            self.assertEqual([c.args[4] for c in cgi.call_args_list], ["https"])
            cgi.reset_mock()
            with self.assertRaises(Exception):
                supermicro.console_launch("bmc.example", "u", "p", timeout=1, allow_http=True)
            self.assertEqual([c.args[4] for c in cgi.call_args_list], ["https", "http"])

    def test_redirect_to_other_host_is_not_followed(self):
        hits = []

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append((self.path, dict(self.headers)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        class Source(BaseHTTPRequestHandler):
            target = ""

            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", self.target)
                self.send_header("Content-Length", "0")
                self.end_headers()

        target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        target.daemon_threads = True
        threading.Thread(target=target.serve_forever, daemon=True).start()
        Source.target = f"http://127.0.0.1:{target.server_port}/leak"
        source = ThreadingHTTPServer(("127.0.0.1", 0), Source)
        source.daemon_threads = True
        threading.Thread(target=source.serve_forever, daemon=True).start()
        try:
            code, _, _, _ = supermicro._request_full(
                f"127.0.0.1:{source.server_port}", "/x", scheme="http",
                cookie="SID=secret", headers={"X-Auth-Token": "secret-token"})
            self.assertEqual(code, 302)
            self.assertEqual(hits, [])
        finally:
            source.shutdown(); source.server_close()
            target.shutdown(); target.server_close()

    def test_upstream_handshake_has_timeout_after_101(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def hang():
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                key = [ln.split(":", 1)[1].strip() for ln in data.decode().split("\r\n")
                       if ln.lower().startswith("sec-websocket-key:")][0]
                c.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                           "Connection: Upgrade\r\n"
                           f"Sec-WebSocket-Accept: {console.ws_accept(key)}\r\n\r\n").encode())
                import time as _time
                _time.sleep(3)
            finally:
                c.close()

        threading.Thread(target=hang, daemon=True).start()
        launch = supermicro.ConsoleLaunch(token="T", cookie="SID=x", scheme="http")
        sess = console.ConsoleSession(id="s", ticket="t", ip="h", client="c",
                                      host=f"127.0.0.1:{port}", launch=launch)
        import time as _time
        t0 = _time.monotonic()
        try:
            with self.assertRaises(console.WsError):
                console.open_and_handshake(sess, timeout=0.3)
            self.assertLess(_time.monotonic() - t0, 2.0)
            self.assertEqual(sess.sockets, set())
        finally:
            srv.close()

    def test_user_input_detection(self):
        self.assertTrue(console.is_user_input(b"\x04key"))
        self.assertTrue(console.is_user_input(b"\x05mouse"))
        self.assertTrue(console.is_user_input(b"\x06clip"))
        self.assertFalse(console.is_user_input(b"\x03fbupdate"))
        self.assertFalse(console.is_user_input(b""))


class WebSocketProtocolTest(unittest.TestCase):
    def _frame(self, opcode, payload, *, fin=True, masked=True, rsv=0, force_len=None):
        b0 = (0x80 if fin else 0) | rsv | opcode
        n = len(payload) if force_len is None else force_len
        out = bytearray([b0])
        mbit = 0x80 if masked else 0
        if n < 126:
            out.append(mbit | n)
        elif n <= 0xFFFF:
            out.append(mbit | 126); out += struct.pack("!H", n)
        else:
            out.append(mbit | 127); out += struct.pack("!Q", n)
        if masked:
            key = b"abcd"
            out += key
            payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
        return bytes(out) + payload

    def test_rejects_unmasked_client_and_rsv(self):
        for frame in [
            self._frame(0x2, b"x", masked=False),
            self._frame(0x2, b"x", rsv=0x40),
        ]:
            a, b = socket.socketpair()
            try:
                ws = console.WebSocketConn(b, outgoing_masked=False)
                a.sendall(frame)
                with self.assertRaises(console.WsError):
                    ws.recv_message()
            finally:
                a.close(); b.close()

    def test_fragmented_message_total_limit(self):
        old = console.MAX_FRAME
        console.MAX_FRAME = 64
        try:
            a, b = socket.socketpair()
            try:
                ws = console.WebSocketConn(b, outgoing_masked=False)
                a.sendall(self._frame(0x2, b"a" * 40, fin=False))
                a.sendall(self._frame(0x0, b"b" * 40, fin=True))
                with self.assertRaises(console.WsError):
                    ws.recv_message()
            finally:
                a.close(); b.close()
        finally:
            console.MAX_FRAME = old

    def test_relay_ignores_automatic_traffic_for_idle(self):
        c_peer_s, c_proxy_s = socket.socketpair()
        u_proxy_s, u_peer_s = socket.socketpair()
        c_peer = console.WebSocketConn(c_peer_s, outgoing_masked=True)
        c_proxy = console.WebSocketConn(c_proxy_s, outgoing_masked=False)
        u_proxy = console.WebSocketConn(u_proxy_s, outgoing_masked=True)
        u_peer = console.WebSocketConn(u_peer_s, outgoing_masked=False)
        launch = supermicro.ConsoleLaunch(token="T", cookie="", scheme="https")
        sess = console.ConsoleSession(id="s", ticket="t", ip="h", client="c", host="h", launch=launch)
        sess.last = 1000.0
        t = threading.Thread(target=console.relay, args=(sess, c_proxy, u_proxy), daemon=True)
        t.start()
        try:
            # обновление экрана от BMC не продлевает idle
            u_peer.send_binary(b"\x00screen-update")
            # автоматический запрос кадра от noVNC тоже не продлевает
            c_peer.send_binary(b"\x03" + b"\x00" * 9)
            import time as _time
            _time.sleep(0.15)
            self.assertEqual(sess.last, 1000.0)
            # ввод пользователя продлевает
            c_peer.send_binary(b"\x04key-event")
            for _ in range(50):
                if sess.last > 1000.0:
                    break
                _time.sleep(0.02)
            self.assertGreater(sess.last, 1000.0)
        finally:
            c_peer.close(); u_peer.close()
            t.join(timeout=2)
            c_proxy.close(); u_proxy.close()

    def test_ping_and_binary_frames_serialized(self):
        a, b = socket.socketpair()
        try:
            ws_server = console.WebSocketConn(b, outgoing_masked=False)
            ws_client = console.WebSocketConn(a, outgoing_masked=True)
            def sender():
                for i in range(20):
                    ws_server.send_binary(b"x" * 1000)
                    ws_server.send_pong(b"p")
            t = threading.Thread(target=sender)
            t.start()
            got = 0
            while got < 20:
                op, data = ws_client.recv_message()
                if op == 0x2:
                    got += 1
            t.join()
        finally:
            a.close(); b.close()


class ConsoleSessionManagerTest(unittest.TestCase):
    def test_claim_is_one_time_and_reopen_does_not_break_active(self):
        launch = supermicro.ConsoleLaunch(token="T", cookie="SID=x", scheme="https")
        mgr = console.ConsoleManager(idle_seconds=60)
        try:
            with mock.patch.object(supermicro, "console_launch", return_value=launch):
                sess, err = mgr.open("10.0.0.1", "u", "p", "127.0.0.1")
                self.assertIsNotNone(sess, err)
                self.assertIs(mgr.claim(sess.id, "127.0.0.1", sess.ticket), sess)
                self.assertIsNone(mgr.claim(sess.id, "127.0.0.1", sess.ticket))
                self.assertIsNone(mgr.claim(sess.id, "127.0.0.1", "wrong"))
                sess2, err2 = mgr.open("10.0.0.1", "u", "p", "127.0.0.1")
                self.assertIsNone(sess2)
                self.assertIn("уже открыта", err2)
            self.assertIsNotNone(mgr.get(sess.id))
        finally:
            mgr.close_all()


if __name__ == "__main__":
    unittest.main()
