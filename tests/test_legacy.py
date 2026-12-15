import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import bmc, smbserver, supermicro  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402


# ---------------------------------------------------------------- SMB1 client helper

def _pack(cmd, words=b"", data=b"", tid=0, uid=0, flags2=0x8000):
    hdr = bytearray(32)
    hdr[0:4] = b"\xffSMB"
    hdr[4] = cmd
    hdr[9] = 0x08
    struct.pack_into("<H", hdr, 10, flags2)
    struct.pack_into("<H", hdr, 24, tid)
    struct.pack_into("<H", hdr, 28, uid)
    struct.pack_into("<H", hdr, 30, 1)
    body = bytes(hdr) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return bytes([0, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body


def _recv_exact(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c:
            raise EOFError
        out += c
    return out


def _recv_smb(s):
    hdr = _recv_exact(s, 4)
    n = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
    raw = _recv_exact(s, n) if n else b""
    if not raw:
        return None, {}, b""
    wc = raw[32]
    words = raw[33:33 + wc * 2]
    bc = struct.unpack_from("<H", raw, 33 + wc * 2)[0]
    data = raw[35 + wc * 2:35 + wc * 2 + bc]
    return raw[4], words, data, struct.unpack_from("<I", raw, 5)[0]


class SMBTest(unittest.TestCase):
    DATA = bytes(range(256)) * 400  # 102400 байт

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = os.path.join(cls.tmp.name, "iso")
        os.mkdir(root)
        with open(os.path.join(root, "os.iso"), "wb") as f:
            f.write(cls.DATA)
        with open(os.path.join(root, "notes.txt"), "wb") as f:
            f.write(b"x")
        with open(os.path.join(root, ".hidden.iso"), "wb") as f:
            f.write(b"x")
        cls.root = root
        cls.srv = smbserver.SMB1Server(root, "127.0.0.1", 0).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        self.s = socket.create_connection(("127.0.0.1", self.srv.port), timeout=5)

    def tearDown(self):
        self.s.close()

    def req(self, cmd, words=b"", data=b"", tid=1, uid=1, flags2=0x8000):
        self.s.sendall(_pack(cmd, words, data, tid, uid, flags2))
        return _recv_smb(self.s)

    def test_negotiate_session_tree(self):
        # NetBIOS session request (порт 139)
        self.s.sendall(b"\x81\x00\x00\x00")
        self.assertEqual(_recv_exact(self.s, 4), b"\x82\x00\x00\x00")
        # NEGOTIATE
        data = b"\x02NT LM 0.12\x00"
        cmd, words, rdata, status = self.req(0x72, data=data, tid=0, uid=0)
        self.assertEqual((cmd, status, len(words)), (0x72, 0, 34))
        self.assertEqual(struct.unpack_from("<H", words, 0)[0], 0)
        # Samba читает домен и имя сервера сразу за ключом, без байта выравнивания.
        self.assertEqual(rdata[words[33]:].decode("utf-16-le").split("\0")[-1], "")
        # SESSION_SETUP_ANDX
        cmd, words, rdata, status = self.req(0x73, words=b"\x00" * 26, data=b"\x00" * 24, tid=0, uid=0)
        self.assertEqual((cmd, status, len(words)), (0x73, 0, 6))
        self.assertIn("IPMI Scanner".encode("utf-16-le"), rdata)
        # TREE_CONNECT_ANDX
        cmd, words, rdata, status = self.req(0x75, words=b"\x00" * 8, data=b"\\\\host\\iso\x00")
        self.assertEqual((cmd, status), (0x75, 0))

    def test_ansi_client(self):
        # клиент без Unicode: ответ negotiate без флага Unicode, session setup в ANSI
        cmd, words, _, status = self.req(0x72, data=b"\x02NT LM 0.12\x00", tid=0, uid=0, flags2=0x4000)
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack_from("<H", words, 0)[0], 0)
        cmd, words, rdata, status = self.req(0x73, words=b"\x00" * 26, data=b"\x00" * 24, tid=0, uid=0, flags2=0x4000)
        self.assertEqual(status, 0)
        self.assertEqual(rdata, b"Unix\x00IPMI Scanner\x00WORKGROUP\x00")
        self.req(0x75, words=b"\x00" * 8, data=b"\\\\host\\iso\x00", flags2=0x4000)
        name = b"os.iso"
        w = bytearray(50)
        struct.pack_into("<H", w, 5, len(name))
        cmd, words, _, status = self.req(0xA2, words=bytes(w), data=name, flags2=0x4000)
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack_from("<Q", words, 47)[0], len(self.DATA))
        # READ с 64-битным offset в ANSI-режиме
        w = bytearray(24)
        struct.pack_into("<H", w, 4, 0x4000)
        struct.pack_into("<I", w, 6, 100)
        struct.pack_into("<H", w, 10, 8)
        self.s.sendall(_pack(0x2E, bytes(w), b"", tid=1, uid=1, flags2=0x4000))
        hdr = _recv_exact(self.s, 4)
        raw = _recv_exact(self.s, (hdr[1] << 16) | (hdr[2] << 8) | hdr[3])
        self.assertEqual(raw[60:68], self.DATA[100:108])

    def test_create_read_stat_and_close(self):
        self.req(0x72, data=b"\x02NT LM 0.12\x00", tid=0, uid=0)
        self.req(0x73, words=b"\x00" * 26, data=b"\x00" * 24, tid=0, uid=0)
        self.req(0x75, words=b"\x00" * 8, data=b"\x00\x00")
        # root directory
        w = bytearray(50)
        cmd, words, _, status = self.req(0xA2, words=bytes(w))
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack_from("<H", words, 5)[0], 0x4001)
        self.assertEqual(words[67], 1)
        # file (unicode, с выравнивающим нулём)
        name = "os.iso".encode("utf-16-le")
        w = bytearray(50)
        struct.pack_into("<H", w, 5, len(name))
        cmd, words, _, status = self.req(0xA2, words=bytes(w), data=b"\x00" + name)
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack_from("<H", words, 5)[0], 0x4000)
        self.assertEqual(struct.unpack_from("<Q", words, 47)[0], len(self.DATA))
        # read 10 байт с offset 5
        w = bytearray(24)
        struct.pack_into("<H", w, 4, 0x4000)
        struct.pack_into("<I", w, 6, 5)
        struct.pack_into("<H", w, 10, 10)
        self.s.sendall(_pack(0x2E, bytes(w), b"", tid=1, uid=1))
        hdr = _recv_exact(self.s, 4)
        raw = _recv_exact(self.s, (hdr[1] << 16) | (hdr[2] << 8) | hdr[3])
        self.assertEqual(raw[:4], b"\xffSMB")
        self.assertEqual(raw[4], 0x2E)
        self.assertEqual(raw[32], 12)
        words = raw[33:57]
        n = struct.unpack_from("<H", words, 10)[0]
        self.assertEqual(n, 10)
        self.assertEqual(raw[60:60 + n], self.DATA[5:15])
        # 64-битный offset (upper word) — читаем за 4 ГБ: данных нет, но запрос не ломается
        w = bytearray(24)
        struct.pack_into("<H", w, 4, 0x4000)
        struct.pack_into("<I", w, 6, 0)
        struct.pack_into("<H", w, 10, 10)
        struct.pack_into("<I", w, 20, 1)
        self.s.sendall(_pack(0x2E, bytes(w), b"", tid=1, uid=1))
        hdr = _recv_exact(self.s, 4)
        raw = _recv_exact(self.s, (hdr[1] << 16) | (hdr[2] << 8) | hdr[3])
        self.assertEqual(struct.unpack_from("<H", raw, 33 + 10)[0], 0)
        # TRANS2 QUERY_PATH_INFO
        params = struct.pack("<H", 0x0107) + b"\x00" * 4 + "os.iso".encode("utf-16-le") + b"\x00\x00"
        w = bytearray(30)
        w[26] = 1
        struct.pack_into("<H", w, 28, 0x0005)
        struct.pack_into("<H", w, 18, len(params))
        poff = 32 + 1 + len(w) + 2 + 1
        struct.pack_into("<H", w, 20, poff)
        cmd, words, rdata, status = self.req(0x32, words=bytes(w), data=b"\x00" + params)
        self.assertEqual((cmd, status), (0x32, 0))
        # данные лежат после pad(1)+params(+выравнивание)
        doff = struct.unpack_from("<H", words, 14)[0]
        # rdata начинается с offset 55 (после SMB header + words + bytecount); dataOffset от начала SMB
        payload = rdata[doff - 55:]
        self.assertEqual(struct.unpack_from("<Q", payload, 40)[0], len(self.DATA))
        # несуществующий/недопустимый файл
        name = "notes.txt".encode("utf-16-le")
        w = bytearray(50)
        struct.pack_into("<H", w, 5, len(name))
        _, _, _, status = self.req(0xA2, words=bytes(w), data=b"\x00" + name)
        self.assertEqual(status, smbserver.STATUS_OBJECT_NAME_NOT_FOUND)
        # CLOSE
        self.req(0x04, words=struct.pack("<H", 0x4000))
        cmd, words, _, status = self.req(0x74, words=b"\x00" * 4)
        self.assertEqual((cmd, status), (0x74, 0))


# ---------------------------------------------------------------- старый веб-API Supermicro

class LegacyHTTP(BaseHTTPRequestHandler):
    mode = "rpc"
    calls: list = []

    def log_message(self, *a):
        pass

    def _send(self, code=200, body="", headers=None):
        data = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        LegacyHTTP.calls.append((self.path, dict(self.headers), form))
        cookie = self.headers.get("Cookie", "")
        if self.mode == "rpc":
            if self.path == "/rpc/WEBSES/create.asp":
                if form.get("WEBVAR_USERNAME") == "ADMIN" and form.get("WEBVAR_PASSWORD") == "pw":
                    return self._send(200, "WEBVAR_JSONVAR_WEB_SESSION = { 'SESSION_COOKIE' : 'tok1' }, HAPI_STATUS:0")
                return self._send(200, "WEBVAR_JSONVAR_WEB_SESSION = [ {} ], HAPI_STATUS:2")
            if self.path == "/rpc/setvmdrive.asp":
                if "SessionCookie=tok1" not in cookie:
                    return self._send(200, "HAPI_STATUS:2")
                return self._send(200, "HAPI_STATUS:0")
            if self.path == "/rpc/unsetvmdrive.asp":
                return self._send(200, "HAPI_STATUS:0")
            if self.path == "/rpc/WEBSES/logout.asp":
                return self._send(200, "HAPI_STATUS:0")
        else:
            if self.path == "/cgi/login.cgi":
                if form.get("name") == "ADMIN" and form.get("pwd") == "pw":
                    return self._send(200, "ok", {"Set-Cookie": "SID=; Max-Age=0", "Set-Cookie2": "x"})
                # два Set-Cookie: сначала очистка, потом настоящий SID
                return self._send(200, "<html>login_alert</html>")
            if self.path == "/cgi/virtual_media_share_img.cgi":
                if "SID=sid9" not in cookie:
                    return self._send(200, "<html>login_alert</html>")
                return self._send(200, "<html>OK</html>")
            if self.path == "/cgi/uisopin.cgi":
                return self._send(200, "<html>OK</html>")
            if self.path == "/cgi/logout.cgi":
                return self._send(200, "<html>OK</html>")
        self._send(404, "not found")


class CGILegacyHTTP(LegacyHTTP):
    op_cgi = False

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        LegacyHTTP.calls.append((self.path, dict(self.headers), form))
        cookie = self.headers.get("Cookie", "")
        if self.path == "/rpc/WEBSES/create.asp":
            return self._send(404, "not found")
        if self.path == "/cgi/login.cgi":
            if form.get("name") == "ADMIN" and form.get("pwd") == "pw":
                data = b"ok"
                self.send_response(200)
                self.send_header("Set-Cookie", "SID=; Max-Age=0")
                self.send_header("Set-Cookie", "SID=sid9; path=/")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            return self._send(200, "<html>login_alert</html>")
        if self.path == "/cgi/virtual_media_share_img.cgi":
            if self.op_cgi:
                return self._send(404)
            if "SID=sid9" not in cookie:
                return self._send(200, "<html>login_alert</html>")
            return self._send(200, "<html>OK</html>")
        if self.path == "/cgi/op.cgi" and self.op_cgi:
            return self._send(200, "OK")
        if self.path in ("/cgi/uisopin.cgi", "/cgi/logout.cgi"):
            return self._send(200, "<html>OK</html>")
        self._send(404, "not found")


class LegacyAPITest(unittest.TestCase):
    def setUp(self):
        LegacyHTTP.calls = []
        supermicro.SCHEME = "http"

    def tearDown(self):
        supermicro.SCHEME = "https"

    def _serve(self, handler):
        srv = HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"127.0.0.1:{srv.server_port}"

    def test_rpc_mount_eject(self):
        host = self._serve(LegacyHTTP)
        smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso", "unc": "\\\\10.0.14.16\\iso\\os.iso"}
        self.assertTrue(supermicro.probe(host, "ADMIN", "pw", timeout=3))
        supermicro.mount(host, "ADMIN", "pw", smb, timeout=3)
        mount_calls = [c for c in LegacyHTTP.calls if c[0] == "/rpc/setvmdrive.asp"]
        self.assertEqual(len(mount_calls), 1)
        form = mount_calls[0][2]
        self.assertEqual((form["ShareHost"], form["ShareName"], form["PathToImage"]),
                         ("10.0.14.16", "iso", "/os.iso"))
        supermicro.eject(host, "ADMIN", "pw", timeout=3)
        self.assertTrue(any(c[0] == "/rpc/unsetvmdrive.asp" and c[2].get("Type") == "1"
                            for c in LegacyHTTP.calls))
        with self.assertRaises(supermicro.AuthFailed):
            supermicro.probe(host, "ADMIN", "bad", timeout=3)

    def test_cgi_mount_eject(self):
        host = self._serve(CGILegacyHTTP)
        smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso", "unc": "\\\\10.0.14.16\\iso\\os.iso"}
        supermicro.mount(host, "ADMIN", "pw", smb, timeout=3)
        calls = [c for c in LegacyHTTP.calls if c[0] == "/cgi/virtual_media_share_img.cgi"]
        self.assertEqual(calls[0][2]["host"], "10.0.14.16")
        self.assertEqual(calls[0][2]["path"], "\\iso\\os.iso")
        self.assertIn("SID=sid9", calls[0][1].get("Cookie", ""))
        self.assertIn("/cgi/uisopin.cgi", [c[0] for c in LegacyHTTP.calls])
        supermicro.eject(host, "ADMIN", "pw", timeout=3)
        self.assertEqual([c for c in LegacyHTTP.calls if c[0] == "/cgi/virtual_media_share_img.cgi"][-1][2]["host"], "")
        with self.assertRaises(supermicro.AuthFailed):
            supermicro.probe(host, "ADMIN", "bad", timeout=3)

    def test_x11_cdrom_requests(self):
        class X11(CGILegacyHTTP):
            op_cgi = True

        host = self._serve(X11)
        smb = {"host": "10.0.14.16", "share": "iso", "name": "AlmaLinux-10-latest-x86_64-boot.iso"}
        supermicro.mount(host, "ADMIN", "pw", smb, timeout=3)
        supermicro.eject(host, "ADMIN", "pw", timeout=3)
        calls = [(headers, form) for path, headers, form in LegacyHTTP.calls if path == "/cgi/op.cgi"]
        self.assertEqual(calls[0][1], {"op": "config_iso", "host": "10.0.14.16",
                                       "path": r"\iso\AlmaLinux-10-latest-x86_64-boot.iso",
                                       "user": "", "pwd": "", "_": ""})
        self.assertEqual(calls[0][0]["Content-Length"], "93")
        self.assertEqual(calls[1][1], {"op": "mount_iso", "_": ""})
        self.assertEqual(calls[-1][1], {"op": "umount_iso", "_": ""})
        self.assertEqual(calls[-1][0]["Content-Length"], "16")
        for headers, _ in calls:
            self.assertEqual(headers["Referer"], f"http://{host}/cgi/url_redirect.cgi?url_name=vm_cdrom")
            self.assertEqual(headers["Cookie"], "mainpage=vmedia; subpage=vm_cdrom; SID=sid9; langSetFlag=0; language=English")
            self.assertEqual(headers["X-Requested-With"], "XMLHttpRequest")
            self.assertEqual(headers["X-Prototype-Version"], "1.5.0")
            self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded; charset=UTF-8")
        self.assertNotIn("/cgi/virtual_media_share_img.cgi", [c[0] for c in LegacyHTTP.calls])

    def test_unsupported(self):
        # сервер отвечает 404 на все пути
        class NotFound(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
        host = self._serve(NotFound)
        with self.assertRaises(supermicro.Unsupported):
            supermicro.probe(host, "ADMIN", "pw", timeout=3)

    def test_cgi_error_after_login(self):
        smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso"}
        login = (200, ["SID=example; path=/"], 'self.location="../cgi/url_redirect.cgi?url_name=mainmenu";')
        ok = (200, [], "OK")
        missing = (404, [], "")
        for replies, expected in [
            ([missing, missing], "Save.*virtual_media_share_img.cgi.*404"),
            ([missing, ok, (200, [], "Mount failed")], "Mount.*uisopin.cgi"),
            ([missing, ok, (200, [], '<script>top.location="../";</script>')], "Mount.*uisopin.cgi"),
            ([missing, (200, [], '<form action="/cgi/login.cgi">')], "Save.*virtual_media_share_img.cgi"),
            ([(200, [], '<form action="/cgi/login.cgi">')], "Save.*config_iso"),
            ([ok, (200, [], "Mount failed")], "Mount.*mount_iso"),
            ([ok, missing], "Mount.*mount_iso.*404"),
        ]:
            with self.subTest(expected=expected), \
                    mock.patch.object(bmc, "_media", side_effect=bmc.Unavailable("нет CD")), \
                    mock.patch.object(supermicro, "_request", side_effect=[(404, [], ""), login, *replies, ok]) as req:
                r = bmc.media("test", "user", "pw", "insert", smb=smb)
                self.assertRegex(r.get("error", ""), expected)
                self.assertEqual(req.call_args.args[1], "/cgi/logout.cgi")
                self.assertNotIn("test", bmc._LEGACY_MEDIA)


class SupermicroRedfishTest(unittest.TestCase):
    vm = "/redfish/v1/Managers/1/VM1"
    cfg = vm + "/CfgCD"
    smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso", "ready": True}

    def setUp(self):
        self.tree = {
            "/redfish/v1/": {"RedfishVersion": "1.0.1"},
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {"VirtualMedia": {"@odata.id": self.vm}},
            self.vm: {"Members": [], "Oem": {"Supermicro": {"VirtualMediaConfig": {"@odata.id": self.cfg}}}},
            self.cfg: {"Host": "", "Path": "", "Actions": {
                "#IsoConfig.Mount": {"target": "/redfish/v1/mount"},
                "#IsoConfig.UnMount": {"target": "/redfish/v1/unmount"}}},
        }
        self.writes = []
        self.mount_response = {}
        self.attach = True
        for p in (mock.patch.object(bmc, "_rf_call", side_effect=self.call),
                  mock.patch.object(supermicro, "_request", side_effect=AssertionError("unexpected CGI")),
                  mock.patch.object(bmc.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def call(self, host, method, path, auth, timeout, body=None):
        if method == "GET":
            if path not in self.tree:
                raise bmc.Unavailable("HTTP 404")
            return self.tree[path]
        self.writes.append((method, path, body))
        if method == "PATCH" and path == self.cfg:
            self.tree[path].update(body)
        elif method == "POST" and path == "/redfish/v1/mount":
            if self.attach and not self.mount_response:
                self.tree[self.vm]["Members"] = [{"@odata.id": self.vm + "/CD1"}]
                cfg = self.tree[self.cfg]
                self.tree[self.vm + "/CD1"] = {"Id": "CD1", "Inserted": True, "Image": cfg["Host"] + cfg["Path"]}
            return self.mount_response
        elif method == "POST" and path == "/redfish/v1/unmount":
            self.tree[self.vm]["Members"] = []
        else:
            raise AssertionError(path)
        return {}

    def test_empty_collection_mount_replace_eject(self):
        def media(op, **kwargs):
            res = bmc.media("test", "user", "pw", op, **kwargs)
            self.assertNotIn("error", res)
            return res["media"][0]

        self.assertFalse(media("status")["inserted"])
        self.assertEqual(media("insert", smb=self.smb)["image"], "10.0.14.16/iso/os.iso")
        self.assertTrue(media("status")["inserted"])
        self.assertEqual(media("insert", smb={**self.smb, "name": "new.iso"})["image"], "10.0.14.16/iso/new.iso")
        self.assertFalse(media("eject")["inserted"])
        self.assertFalse(media("status")["inserted"])
        self.assertEqual(self.writes[0], ("PATCH", self.cfg, {"Host": "10.0.14.16", "Path": "/iso/os.iso"}))
        self.assertEqual([path.rsplit("/", 1)[-1] for _, path, _ in self.writes],
                         ["CfgCD", "mount", "unmount", "CfgCD", "mount", "unmount"])
        supermicro._request.assert_not_called()

    def test_missing_oem_link_and_mount_error(self):
        del self.tree[self.vm]["Oem"]
        self.mount_response = {"error": {"message": "Share unreachable"}}
        r = bmc.media("test", "user", "pw", "insert", smb=self.smb)
        self.assertIn("Mount", r["error"])
        self.assertIn("Share unreachable", r["error"])
        supermicro._request.assert_not_called()

    def test_missing_config_falls_back_to_web_api(self):
        del self.tree[self.cfg]
        with mock.patch.object(supermicro, "mount") as mount:
            r = bmc.media("test", "user", "pw", "insert", smb=self.smb)
        self.addCleanup(bmc._LEGACY_MEDIA.pop, "test", None)
        mount.assert_called_once()
        self.assertFalse(self.writes)
        self.assertFalse(r["media"][0]["verified"])

    def test_unlicensed_cfg_does_not_block_status(self):
        del self.tree[self.cfg]
        empty = bmc.media("test", "user", "pw", "status")
        self.assertFalse(empty["media"][0]["inserted"])
        self.tree[self.vm]["Members"] = [{"@odata.id": self.vm + "/CD1"}]
        self.tree[self.vm + "/CD1"] = {"Id": "CD1", "Inserted": True, "Image": "10.0.14.16/iso/os.iso"}
        mounted = bmc.media("test", "user", "pw", "status")
        self.assertTrue(mounted["media"][0]["inserted"])
        self.assertEqual(mounted["media"][0]["image"], "10.0.14.16/iso/os.iso")
        supermicro._request.assert_not_called()
        self.assertNotIn(self.cfg, [r.args[2] for r in bmc._rf_call.call_args_list])

    def no_license(self, host, method, path, *args):
        if path == self.cfg:
            raise bmc.Unavailable("HTTP 403: have no license to access the resource")
        return self.call(host, method, path, *args)

    def test_x11_web_mount_verified_by_vm1(self):
        bmc._rf_call.side_effect = self.no_license
        ops = []

        def request(host, path, data=None, **kwargs):
            if path == "/rpc/WEBSES/create.asp":
                return 404, [], ""
            if path == "/cgi/login.cgi":
                return 200, ["SID=example; path=/"], "mainmenu"
            if path == "/cgi/op.cgi":
                ops.append(data["op"])
                if data["op"] == "mount_iso" and self.attach:
                    self.tree[self.vm]["Members"] = [{"@odata.id": self.vm + "/CD1"}]
                    self.tree[self.vm + "/CD1"] = {"Id": "CD1", "Inserted": True, "Image": "10.0.14.16/iso/os.iso"}
                elif data["op"] == "umount_iso":
                    self.tree[self.vm]["Members"] = []
            return 200, [], ""

        supermicro._request.side_effect = request
        mounted = bmc.media("test", "user", "pw", "insert", smb=self.smb)
        self.assertEqual(mounted["media"][0]["id"], "CD1")
        self.assertTrue(mounted["media"][0]["inserted"])
        self.assertFalse(bmc.media("test", "user", "pw", "eject")["media"][0]["inserted"])
        self.assertEqual(ops, ["config_iso", "mount_iso", "umount_iso"])
        self.assertFalse(self.writes)
        self.assertNotIn("test", bmc._LEGACY_MEDIA)

    def test_web_mount_with_empty_vm1(self):
        bmc._rf_call.side_effect = self.no_license
        self.addCleanup(bmc._LEGACY_MEDIA.pop, "test", None)
        with mock.patch.object(supermicro, "mount") as mount, mock.patch.object(supermicro, "eject") as eject, \
                mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", return_value=(0, "", "")) as boot:
            result = bmc.media("test", "user", "pw", "insert", smb=self.smb, boot_once=True)
            self.assertNotIn("error", result)
            self.assertFalse(result["media"][0]["verified"])
            self.assertIn("os.iso", result["media"][0]["image"])
            self.assertIn("разовая загрузка", result["message"].lower())
            mount.assert_called_once()
            status = bmc.media("test", "user", "pw", "status")
            self.assertFalse(status["media"][0]["verified"])
            self.assertNotIn("error", bmc.media("test", "user", "pw", "eject"))
            eject.assert_called_once()
            boot.assert_called_once_with("test", "user", "pw", ["chassis", "bootdev", "cdrom"], 20.0)
            self.assertNotIn("test", bmc._LEGACY_MEDIA)

    def test_boot_cd_without_remount(self):
        with mock.patch("shutil.which", return_value="/usr/bin/ipmitool"), \
                mock.patch.object(bmc, "_ipmitool", return_value=(0, "", "")) as ipmi:
            result = bmc.media("test", "user", "pw", "boot_cd", timeout=5)
            self.assertIn("разовая загрузка", result["message"].lower())
            ipmi.assert_called_once_with("test", "user", "pw", ["chassis", "bootdev", "cdrom"], 5)
            ipmi.return_value = (1, "", "timeout")
            self.assertIn("timeout", bmc.media("test", "user", "pw", "boot_cd")["error"])
            bmc._rf_call.assert_not_called()
            supermicro._request.assert_not_called()

    def test_web_mount_error_skips_boot(self):
        bmc._rf_call.side_effect = self.no_license
        with mock.patch.object(supermicro, "mount", side_effect=supermicro.LegacyError("Mount failed")), \
                mock.patch.object(bmc, "_boot_cd_ipmi") as boot:
            result = bmc.media("test", "user", "pw", "insert", smb=self.smb, boot_once=True)
            self.assertIn("Mount failed", result["error"])
            boot.assert_not_called()

    def test_web_eject_always_sent_even_after_restart(self):
        bmc._rf_call.side_effect = self.no_license
        with mock.patch.object(supermicro, "eject") as eject:
            result = bmc.media("test", "user", "pw", "eject")
            self.assertNotIn("error", result)
            eject.assert_called_once()

    def test_web_mount_smb_read_when_vm1_empty(self):
        bmc._rf_call.side_effect = self.no_license
        self.addCleanup(bmc._LEGACY_MEDIA.pop, "127.0.0.1", None)
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "os.iso"), "wb") as f:
                f.write(b"test data")
            srv = smbserver.SMB1Server(root, "127.0.0.1", 0).start()
            self.addCleanup(srv.shutdown)
            with socket.create_connection(("127.0.0.1", srv.port), timeout=3) as sock:
                def mount(*args, **kwargs):
                    name = "os.iso".encode("utf-16-le")
                    w = bytearray(50)
                    struct.pack_into("<H", w, 5, len(name))
                    sock.sendall(_pack(0xA2, bytes(w), b"\0" + name))
                    _, opened, _, status = _recv_smb(sock)
                    self.assertEqual(status, 0)
                    self.assertFalse(smbserver.is_reading("127.0.0.1", "os.iso"))
                    read = bytearray(24)
                    read[4:6] = opened[5:7]
                    struct.pack_into("<H", read, 10, 4)
                    sock.sendall(_pack(0x2E, bytes(read)))
                    self.assertEqual(_recv_smb(sock)[2][-4:], b"test")
                    # Следующий ответ гарантирует, что сервер завершил обработку READ.
                    sock.sendall(_pack(0x2B, words=b"\1\0"))
                    _recv_smb(sock)
                    self.assertFalse(smbserver.is_reading("127.0.0.1", "other.iso"))
                    self.assertFalse(smbserver.is_reading("127.0.0.2", "os.iso"))
                    self.assertFalse(smbserver.is_reading("127.0.0.1", "os.iso", since=bmc.time.monotonic()))

                with mock.patch.object(smbserver, "_server", srv), mock.patch.object(supermicro, "mount", mount), \
                        mock.patch.object(bmc, "_boot_cd_ipmi", return_value=(True, "OK")) as boot:
                    result = bmc.media("127.0.0.1", "user", "pw", "insert", smb=self.smb, boot_once=True)
                    self.assertNotIn("error", result)
                    self.assertTrue(result["media"][0]["inserted"])
                    boot.assert_called_once()
                    status = bmc.media("127.0.0.1", "user", "pw", "status")
                    self.assertTrue(status["media"][0]["inserted"])
                    self.assertIn("os.iso", status["media"][0]["image"])
                    self.assertFalse(bmc.media("other", "user", "pw", "status")["media"][0]["inserted"])
                    sock.sendall(_pack(0x04, words=struct.pack("<H", 0x4000)))
                    _recv_smb(sock)
                    self.assertFalse(bmc.media("127.0.0.1", "user", "pw", "status")["media"][0]["verified"])

    def test_license_and_missing_save_give_manual_share(self):
        bmc._rf_call.side_effect = self.no_license
        supermicro._request.side_effect = [(404, [], ""), (200, ["SID=example; path=/"], "mainmenu"),
                                            (404, [], ""), (404, [], ""), (200, [], "")]
        r = bmc.media("test", "user", "pw", "insert", smb=self.smb, boot_once=True)
        self.assertIn("лицензи", r["error"])
        self.assertIn("Save /cgi/virtual_media_share_img.cgi: HTTP 404", r["error"])
        self.assertEqual(r["manual_smb"], {"host": "10.0.14.16", "path": r"\iso\os.iso"})
        self.assertFalse(self.writes)
        self.assertNotIn("test", bmc._LEGACY_MEDIA)

    def test_stale_image_is_not_a_mounted_cd(self):
        self.tree[self.vm]["Members"] = [{"@odata.id": self.vm + "/CD1"}]
        self.tree[self.vm + "/CD1"] = {"Id": "CD1", "Inserted": False, "Image": "10.0.14.16/iso/os.iso"}
        self.assertFalse(bmc.media("test", "user", "pw", "status")["media"][0]["inserted"])

    def test_no_cd_after_mount(self):
        self.attach = False
        r = bmc.media("test", "user", "pw", "insert", smb=self.smb, boot_once=True)
        self.assertIn("Mount", r["error"])
        self.assertEqual(len(self.writes), 2)
        supermicro._request.assert_not_called()

    def test_no_smb_no_writes(self):
        r = bmc.media("test", "user", "pw", "insert", url="http://test/os.iso")
        self.assertIn("библиотеки", r["error"])
        self.assertFalse(self.writes)
        supermicro._request.assert_not_called()


# ---------------------------------------------------------------- интеграция с bmc/service

class MediaFallbackTest(unittest.TestCase):
    def setUp(self):
        bmc._LEGACY_MEDIA.clear()

    def tearDown(self):
        bmc._LEGACY_MEDIA.clear()

    def test_redfish_no_cd_falls_back_to_supermicro(self):
        smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso",
               "unc": "\\\\10.0.14.16\\iso\\os.iso", "ready": True}
        with mock.patch.object(bmc, "_media", side_effect=bmc.Unavailable("у BMC нет виртуального CD/DVD")), \
                mock.patch.object(supermicro, "mount") as m_mount, \
                mock.patch.object(supermicro, "eject") as m_eject, \
                mock.patch("shutil.which", return_value=None):
            r = bmc.media("10.10.10.53", "ADMIN", "pw", "insert", url="http://10.0.14.16:8624/os.iso",
                          boot_once=False, timeout=3, smb=smb)
            self.assertNotIn("error", r)
            self.assertIn("SMB", r["message"])
            self.assertTrue(r["media"][0]["inserted"])
            self.assertEqual(r["media"][0]["types"], ["CD", "DVD"])
            m_mount.assert_called_once()
            # status после подключения показывает образ
            self.assertTrue(bmc.media("10.10.10.53", "ADMIN", "pw", "status", timeout=3)["media"][0]["inserted"])
            r = bmc.media("10.10.10.53", "ADMIN", "pw", "eject", timeout=3)
            self.assertNotIn("error", r)
            m_eject.assert_called_once()
            self.assertFalse(bmc._LEGACY_MEDIA.get("10.10.10.53"))

    def test_smb_not_ready(self):
        smb = {"host": "10.0.14.16", "share": "iso", "name": "os.iso", "unc": "x", "ready": False,
               "error": "Permission denied"}
        with mock.patch.object(bmc, "_media", side_effect=bmc.Unavailable("нет CD")):
            r = bmc.media("10.10.10.53", "ADMIN", "pw", "insert", url="http://10.0.14.16:8624/os.iso",
                          timeout=3, smb=smb)
        self.assertIn("SMB-сервер", r["error"])
        self.assertIn("Permission denied", r["error"])

    def test_service_smb_params_for_own_url(self):
        with tempfile.TemporaryDirectory() as t:
            iso = os.path.join(t, "iso"); os.mkdir(iso)
            with open(os.path.join(iso, "os.iso"), "wb") as f:
                f.write(b"x")
            cfg = Config()
            cfg.iso.dir = iso
            cfg.iso.host = "10.0.14.16"
            cfg.iso.port = 8624
            st = Storage(os.path.join(t, "t.db"))
            svc = ScanService(cfg, st)
            smb = svc._smb_for("10.10.10.53", "http://10.0.14.16:8624/os.iso")
            self.assertEqual((smb["host"], smb["share"], smb["name"]), ("10.0.14.16", "iso", "os.iso"))
            self.assertIsNone(svc._smb_for("10.10.10.53", "http://10.0.14.99:8624/os.iso"))
            self.assertIsNone(svc._smb_for("10.10.10.53", "http://10.0.14.16:8624/missing.iso"))
            smb2 = svc._smb_for("10.10.10.53", "http://x/a.iso", file="os.iso")
            self.assertEqual(smb2["name"], "os.iso")


class MediaDetectTest(unittest.TestCase):
    def test_media_types_variants(self):
        self.assertEqual(bmc._media_types({"MediaTypes": "CD/DVD"}), ["CD", "DVD"])
        self.assertTrue(bmc._is_optical({"MediaTypes": [], "Id": "CD", "Name": "Virtual CD"}))
        self.assertTrue(bmc._is_optical({"MediaTypes": None, "Id": "2", "Name": "Virtual CD/DVD"}))
        self.assertFalse(bmc._is_optical({"MediaTypes": ["Floppy"], "Name": "Virtual Floppy"}))
        cd = bmc._find_cd([{"Id": "1", "Name": "Virtual Floppy", "MediaTypes": ["Floppy"]},
                           {"Id": "2", "Name": "Virtual Media", "MediaTypes": []}])
        self.assertEqual(cd["Id"], "2")


if __name__ == "__main__":
    unittest.main()
