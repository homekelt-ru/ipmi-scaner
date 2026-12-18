"""Веб-панель и JSON API на стандартном http.server."""
from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import shutil
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import autoinstall, isoserver
from .config import Config
from .service import ScanService
from .storage import Storage

log = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "static"
INDEX_HTML = (STATIC_DIR / "index.html").read_bytes()
_STATIC_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
}


def make_handler(cfg: Config, storage: Storage, service: ScanService):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ipmi-scanner"

        def log_message(self, fmt, *args):
            log.debug("%s %s", self.address_string(), fmt % args)

        # --- helpers ---
        def _authorized(self) -> bool:
            if not cfg.web.password:
                return True
            h = self.headers.get("Authorization", "")
            if not h.startswith("Basic "):
                return False
            try:
                user, _, pwd = base64.b64decode(h[6:]).decode().partition(":")
            except Exception:
                return False
            ok_user = hmac.compare_digest(user.encode(), cfg.web.username.encode())
            ok_pwd = hmac.compare_digest(pwd.encode(), cfg.web.password.encode())
            return ok_user and ok_pwd

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, status: int = 200) -> None:
            self._send(status, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def _guard(self) -> bool:
            if self._authorized():
                return True
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", 'Basic realm="IPMI scanner", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def _body(self) -> dict | None:
            # требуем JSON — это заодно защищает от CSRF простыми формами
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return None
            n = int(self.headers.get("Content-Length") or 0)
            if n > 64 * 1024:
                return None
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return None
            return data if isinstance(data, dict) else None

        def _open_ok(self) -> bool:
            """Изменяющие операции без пароля панели разрешены только на loopback."""
            if not cfg.web.password and cfg.web.listen not in ("127.0.0.1", "localhost", "::1"):
                self._json({"error": "Операция отключена: задайте пароль панели (web.password)"}, 403)
                return False
            return True

        def _upload(self, query: dict) -> None:
            """Приём образа потоком: тело запроса — сам файл (application/octet-stream)."""
            if not self._open_ok():
                return
            if not cfg.iso.dir:
                self._json({"ok": False, "message": "Библиотека образов выключена (IPMI_ISO_DIR)"}, 400)
                return
            name = (query.get("name") or [""])[0]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", name) or not name.lower().endswith(isoserver.EXTS):
                self._json({"ok": False, "message": "Имя файла: латиница, цифры, . _ - и расширение .iso или .img"}, 400)
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                self._json({"ok": False, "message": "Пустой файл или нет Content-Length"}, 400)
                return
            if length > cfg.iso.max_gb * 1024 ** 3:
                self._json({"ok": False, "message": f"Файл больше лимита {cfg.iso.max_gb:g} ГБ"}, 413)
                self.close_connection = True
                return
            os.makedirs(cfg.iso.dir, exist_ok=True)
            if shutil.disk_usage(cfg.iso.dir).free < length + 200 * 1024 ** 2:
                self._json({"ok": False, "message": "Недостаточно места на диске"}, 507)
                self.close_connection = True
                return
            final = os.path.join(cfg.iso.dir, name)
            if os.path.exists(final):
                self._json({"ok": False, "message": "Файл с таким именем уже есть — сначала удалите его"}, 409)
                self.close_connection = True
                return
            tmp = os.path.join(cfg.iso.dir, f".{name}.part")
            got = 0
            t0 = time.monotonic()
            log.info("Загрузка образа %s начата: %d байт от %s", name, length, self.address_string())
            self.connection.settimeout(120)  # оборванная/зависшая загрузка не держит поток вечно
            try:
                with open(tmp, "wb") as f:
                    while got < length:
                        chunk = self.rfile.read(min(1024 * 1024, length - got))
                        if not chunk:
                            break
                        f.write(chunk)
                        got += len(chunk)
                if got != length:
                    raise OSError("загрузка прервана")
                os.replace(tmp, final)
            except OSError as e:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                self.close_connection = True
                log.warning("Загрузка образа %s не завершена (%d из %d байт): %s", name, got, length, e)
                self._json({"ok": False, "message": f"Не удалось сохранить: {e}"}, 500)
                return
            log.info("Загружен образ %s (%d байт) за %.1f с", name, length, time.monotonic() - t0)
            self._json({"ok": True, "file": {"name": name, "size": length}})

        def _creds(self, body: dict) -> None:
            ip = str(body.get("ip", ""))
            if body.get("clear"):
                storage.delete_creds(ip)
                self._json({"ok": True})
                return
            user, pwd = body.get("username"), body.get("password")
            if not isinstance(user, str) or not user.strip() or len(user) > 128 \
                    or (pwd is not None and (not isinstance(pwd, str) or len(pwd) > 256)):
                self._json({"ok": False, "message": "Некорректный логин или пароль"}, 400)
                return
            err = storage.set_creds(ip, user.strip(), pwd)
            self._json({"ok": err is None, "message": err or "Сохранено"}, 200 if err is None else 400)

        def _media(self, body: dict) -> None:
            ip, op = str(body.get("ip", "")), body.get("action")
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return
            if op not in ("status", "insert", "eject", "boot_cd"):
                self._json({"ok": False, "message": "action: status | insert | eject | boot_cd"}, 400)
                return
            url, name = None, None
            if op == "insert":
                name, raw = body.get("file"), body.get("url")
                if name:
                    known = {f["name"] for f in isoserver.list_files(cfg.iso.dir)} if cfg.iso.dir else set()
                    if name not in known:
                        self._json({"ok": False, "message": "Файл не найден в библиотеке образов"}, 400)
                        return
                    url = service.iso_url(ip, name)
                elif isinstance(raw, str) and re.fullmatch(r"https?://[^\s\x00-\x1f]{1,1000}", raw.strip()):
                    url = raw.strip()
                else:
                    self._json({"ok": False, "message": "Укажите файл из библиотеки или URL образа (http/https)"}, 400)
                    return
            res = service.media(ip, op, url, bool(body.get("boot_once")), file=name)
            if op == "eject" and "error" not in res and cfg.iso.dir:
                autoinstall.cleanup(cfg.iso.dir, ip=ip)  # собранный образ с хешем пароля больше не нужен
            ok = "error" not in res
            self._json({"ok": ok, "message": res.get("error") or res.get("message", ""),
                        "media": res.get("media", []), "url": url, "manual_smb": res.get("manual_smb")}, 200 if ok else 502)

        def _power(self, body: dict) -> None:
            ip, action = str(body.get("ip", "")), body.get("action")
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return
            if action not in ("on", "off", "hard_off", "reset"):
                self._json({"ok": False, "message": "action: on | off | hard_off | reset"}, 400)
                return
            res = service.power(ip, action)
            ok = "error" not in res
            self._json({"ok": ok, "message": res.get("error") or res.get("message", ""),
                        "power_state": res.get("power_state")}, 200 if ok else 502)

        def _uid(self, body: dict) -> None:
            ip, action = str(body.get("ip", "")), body.get("action") or "status"
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return
            if action not in ("status", "on", "off"):
                self._json({"ok": False, "message": "action: status | on | off"}, 400)
                return
            res = service.uid(ip, action)
            ok = "error" not in res
            self._json({"ok": ok, "message": res.get("error") or res.get("message", ""),
                        "uid": res.get("uid")}, 200 if ok else 502)

        def _autoinstall(self, body: dict) -> None:
            ip = str(body.get("ip", ""))
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return
            if not cfg.iso.dir:
                self._json({"ok": False, "message": "Библиотека образов выключена (IPMI_ISO_DIR)"}, 400)
                return
            if body.get("confirm") is not True:
                self._json({"ok": False, "message": "Подтвердите, что диск будет стёрт"}, 400)
                return
            known = {f["name"] for f in isoserver.list_files(cfg.iso.dir)}
            image = body.get("image")
            if not isinstance(image, str) or image not in known or image.startswith(autoinstall.PREFIX):
                self._json({"ok": False, "message": "Выберите boot.iso AlmaLinux 10 из библиотеки"}, 400)
                return
            try:
                clean = autoinstall.validate(body)
            except ValueError as e:
                self._json({"ok": False, "message": str(e)}, 400)
                return
            res = service.autoinstall(ip, image, clean)
            ok = "error" not in res
            self._json({"ok": ok, "message": res.get("error") or res.get("message", ""),
                        "media": res.get("media", [])}, 200 if ok else 502)

        def _tunnel(self, body: dict) -> None:
            """Временный туннель до веб-интерфейса BMC: ссылка https://<адрес панели>:<порт>/ только для этого клиента."""
            ip, op = str(body.get("ip", "")), body.get("action")
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return
            if op not in ("open", "close", "status"):
                self._json({"ok": False, "message": "action: open | close | status"}, 400)
                return
            client = self.client_address[0]
            if op == "close":
                n = service.tunnels.close(ip, client)
                self._json({"ok": True, "message": "Туннель закрыт" if n else "Туннель не был открыт"})
                return
            if op == "status":
                t = service.tunnels.get(ip, client)
            else:
                t, err = service.tunnels.open(ip, client)
                if not t:
                    self._json({"ok": False, "message": err}, 409)
                    return
            if not t:
                self._json({"ok": True, "open": False})
                return
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                host = cfg.iso.host or "127.0.0.1"
            info = t.info(service.tunnels.idle)
            self._json({"ok": True, "open": True, "url": f"https://{host}:{t.port}/", "port": t.port,
                        "expires": info["expires"], "idle_minutes": service.tunnels.idle / 60,
                        "message": f"Туннель открыт на порту {t.port} (закроется после {service.tunnels.idle / 60:g} мин простоя)"})

        def _collect(self, body: dict) -> None:
            if body.get("all"):
                ips = [h["ip"] for h in storage.hosts()
                       if h["online"] and (h["has_creds"] or service.has_default_creds())]
                if not ips:
                    self._json({"ok": False, "message": "Нет BMC с заданными логином и паролем"}, 409)
                    return
            else:
                ip = str(body.get("ip", ""))
                if not storage.host_exists(ip):
                    self._json({"ok": False, "message": "Хост не найден"}, 404)
                    return
                ips = [ip]
            ok, msg = service.collect_async(ips)
            self._json({"ok": ok, "message": msg}, 200 if ok else 409)

        # --- routes ---
        def do_GET(self):
            if not self._guard():
                return
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send(200, INDEX_HTML, "text/html; charset=utf-8")
            elif path.startswith("/static/"):
                name = path[len("/static/"):]
                try:
                    f = (STATIC_DIR / name).resolve()
                except (OSError, ValueError):
                    f = None
                if not name or not f or not f.is_relative_to(STATIC_DIR.resolve()) or not f.is_file():
                    self._json({"error": "not found"}, 404)
                else:
                    ctype = _STATIC_MIME.get(f.suffix.lower())
                    if not ctype:
                        self._json({"error": "not found"}, 404)
                    else:
                        self._send(200, f.read_bytes(), ctype)
            elif path == "/api/hosts":
                self._json(storage.hosts())
            elif path == "/api/scans":
                self._json(storage.scans())
            elif path == "/api/energy":
                self._json(storage.power_energy())
            elif path == "/api/iso":
                ip = parse_qs(urlparse(self.path).query).get("ip", [None])[0]
                files = isoserver.list_files(cfg.iso.dir) if cfg.iso.dir else []
                files = [f for f in files if not f["name"].startswith(autoinstall.PREFIX)]  # собранные образы скрыты
                for f in files:
                    f["url"] = service.iso_url(ip, f["name"])
                self._json({"enabled": bool(cfg.iso.dir), "port": cfg.iso.port,
                            "max_gb": cfg.iso.max_gb, "files": files})
            elif path == "/api/status":
                self._json({
                    "running": service.running,
                    "next_run": service.next_run,
                    "networks": cfg.scan.networks,
                    "interval_minutes": cfg.scan.interval_minutes,
                    "now": time.time(),
                    "collecting": service.collecting,
                    "default_creds": service.has_default_creds(),
                    "polling_switches": service.polling_switches,
                    "resolving_hosts": service.resolving_hosts,
                    "next_collect": service.next_collect,
                    "collect_interval_minutes": cfg.bmc.interval_minutes,
                    "next_switch_poll": service.next_switch_poll,
                    "switch_interval_minutes": cfg.switches.interval_minutes,
                    "polling_sensors": service.polling_sensors,
                    "next_sensor_poll": service.next_sensor_poll,
                    "sensor_interval_minutes": cfg.sensors.interval_minutes,
                    "polling_ups": service.polling_ups,
                    "next_ups_poll": service.next_ups_poll,
                    "ups_interval_minutes": cfg.ups.interval_minutes,
                    "clickhouse": bool(cfg.clickhouse.url),
                })
            elif path == "/api/switches":
                self._json({
                    "switches": storage.switches(),
                    "defaults": {
                        "snmp_version": cfg.switches.snmp_version,
                        "community": "задан по умолчанию" if cfg.switches.community else "",
                        "snmp_user": cfg.switches.username,
                        "snmp_auth_proto": cfg.switches.auth_proto,
                        "snmp_priv_proto": cfg.switches.priv_proto,
                        "interval_minutes": cfg.switches.interval_minutes,
                    },
                })
            elif path == "/api/sensors":
                self._json({
                    "sensors": storage.sensors(),
                    "defaults": {
                        "snmp_version": cfg.sensors.snmp_version,
                        "community": "задан по умолчанию" if cfg.sensors.community else "",
                        "interval_minutes": cfg.sensors.interval_minutes,
                    },
                })
            elif path == "/api/ups":
                self._json({
                    "ups": storage.ups(),
                    "defaults": {
                        "snmp_version": cfg.ups.snmp_version,
                        "community": "задан по умолчанию" if cfg.ups.community else "",
                        "interval_minutes": cfg.ups.interval_minutes,
                    },
                })
            elif path == "/api/switch_ports":
                q = parse_qs(urlparse(self.path).query)
                try:
                    sid = int((q.get("id") or ["0"])[0])
                except ValueError:
                    sid = 0
                sw = storage.get_switch(sid, secrets=False)
                if not sw:
                    self._json({"error": "not found"}, 404)
                    return
                self._json({
                    "switch": sw,
                    "ports": storage.switch_ports(sid),
                    "fdb": storage.switch_fdb(sid, limit=500),
                })
            elif path == "/api/mac_lookup":
                mac = parse_qs(urlparse(self.path).query).get("mac", [""])[0]
                self._json({"mac": mac, "matches": storage.mac_lookup(mac)})
            else:
                self._json({"error": "not found"}, 404)

        def do_POST(self):
            if not self._guard():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/api/iso/upload":
                self._upload(parse_qs(parsed.query))
                return
            body = self._body()
            if body is None:
                self._json({"error": "ожидается JSON"}, 400)
                return
            if path == "/api/scan":
                targets = body.get("targets")
                if isinstance(targets, str):
                    targets = [t for t in targets.replace(",", " ").split() if t]
                if targets is not None and not (isinstance(targets, list) and all(isinstance(t, str) for t in targets)):
                    self._json({"error": "targets: список строк"}, 400)
                    return
                ok, msg = service.start_async(targets or None)
                self._json({"ok": ok, "message": msg}, 200 if ok else 409)
            elif path == "/api/note":
                name, note, rack = body.get("name"), body.get("note"), body.get("rack")
                ok = storage.set_meta(str(body.get("ip", "")), name if isinstance(name, str) else None,
                                      note if isinstance(note, str) else None,
                                      rack if isinstance(rack, str) else None)
                self._json({"ok": ok}, 200 if ok else 404)
            elif path in ("/api/creds", "/api/collect", "/api/media", "/api/autoinstall", "/api/tunnel",
                          "/api/power", "/api/uid",
                          "/api/switches", "/api/switches/update", "/api/switches/delete", "/api/switches/poll",
                          "/api/sensors", "/api/sensors/update", "/api/sensors/delete", "/api/sensors/poll",
                          "/api/ups", "/api/ups/update", "/api/ups/delete", "/api/ups/poll",
                          "/api/hostnet", "/api/resolve"):
                # без пароля панели принимать пароли BMC и SNMP можно только на loopback
                if not cfg.web.password and cfg.web.listen not in ("127.0.0.1", "localhost", "::1"):
                    self._json({"error": "Операция отключена: задайте пароль панели (web.password)"}, 403)
                    return
                if path == "/api/creds":
                    self._creds(body)
                elif path == "/api/media":
                    self._media(body)
                elif path == "/api/autoinstall":
                    self._autoinstall(body)
                elif path == "/api/power":
                    self._power(body)
                elif path == "/api/uid":
                    self._uid(body)
                elif path == "/api/tunnel":
                    self._tunnel(body)
                elif path == "/api/switches":
                    data = dict(body)
                    data.setdefault("snmp_version", cfg.switches.snmp_version)
                    data.setdefault("community", cfg.switches.community)
                    data.setdefault("snmp_user", cfg.switches.username)
                    data.setdefault("snmp_auth_proto", cfg.switches.auth_proto)
                    data.setdefault("snmp_priv_proto", cfg.switches.priv_proto)
                    ok, msg, sid = storage.add_switch(data)
                    self._json({"ok": ok, "message": msg, "id": sid}, 200 if ok else 400)
                elif path == "/api/switches/update":
                    try:
                        sid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok, msg = storage.update_switch(sid, body)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 400)
                elif path == "/api/switches/delete":
                    try:
                        sid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok = storage.delete_switch(sid)
                    self._json({"ok": ok, "message": "Коммутатор удалён" if ok else "Не найден"}, 200 if ok else 404)
                elif path == "/api/switches/poll":
                    ids = None
                    if not body.get("all"):
                        raw_ids = body.get("ids")
                        if raw_ids is None and body.get("id") is not None:
                            raw_ids = [body.get("id")]
                        if not isinstance(raw_ids, list) or not raw_ids:
                            self._json({"ok": False, "message": "Укажите id коммутатора или all: true"}, 400)
                            return
                        try:
                            ids = [int(x) for x in raw_ids]
                        except (TypeError, ValueError):
                            self._json({"ok": False, "message": "Некорректный id"}, 400)
                            return
                    ok, msg = service.poll_switches_async(ids)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 409)
                elif path == "/api/sensors":
                    data = dict(body)
                    data.setdefault("snmp_version", cfg.sensors.snmp_version)
                    data.setdefault("community", cfg.sensors.community)
                    ok, msg, sid = storage.add_sensor(data)
                    self._json({"ok": ok, "message": msg, "id": sid}, 200 if ok else 400)
                elif path == "/api/sensors/update":
                    try:
                        sid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok, msg = storage.update_sensor(sid, body)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 400)
                elif path == "/api/sensors/delete":
                    try:
                        sid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok = storage.delete_sensor(sid)
                    self._json({"ok": ok, "message": "Датчик удалён" if ok else "Не найден"}, 200 if ok else 404)
                elif path == "/api/sensors/poll":
                    ids = None
                    if not body.get("all"):
                        raw_ids = body.get("ids")
                        if raw_ids is None and body.get("id") is not None:
                            raw_ids = [body.get("id")]
                        if not isinstance(raw_ids, list) or not raw_ids:
                            self._json({"ok": False, "message": "Укажите id датчика или all: true"}, 400)
                            return
                        try:
                            ids = [int(x) for x in raw_ids]
                        except (TypeError, ValueError):
                            self._json({"ok": False, "message": "Некорректный id"}, 400)
                            return
                    ok, msg = service.poll_sensors_async(ids)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 409)
                elif path == "/api/ups":
                    data = dict(body)
                    data.setdefault("snmp_version", cfg.ups.snmp_version)
                    data.setdefault("community", cfg.ups.community)
                    ok, msg, uid = storage.add_ups(data)
                    self._json({"ok": ok, "message": msg, "id": uid}, 200 if ok else 400)
                elif path == "/api/ups/update":
                    try:
                        uid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok, msg = storage.update_ups(uid, body)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 400)
                elif path == "/api/ups/delete":
                    try:
                        uid = int(body.get("id"))
                    except (TypeError, ValueError):
                        self._json({"ok": False, "message": "Некорректный id"}, 400)
                        return
                    ok = storage.delete_ups(uid)
                    self._json({"ok": ok, "message": "ИБП удалён" if ok else "Не найден"}, 200 if ok else 404)
                elif path == "/api/ups/poll":
                    ids = None
                    if not body.get("all"):
                        raw_ids = body.get("ids")
                        if raw_ids is None and body.get("id") is not None:
                            raw_ids = [body.get("id")]
                        if not isinstance(raw_ids, list) or not raw_ids:
                            self._json({"ok": False, "message": "Укажите id ИБП или all: true"}, 400)
                            return
                        try:
                            ids = [int(x) for x in raw_ids]
                        except (TypeError, ValueError):
                            self._json({"ok": False, "message": "Некорректный id"}, 400)
                            return
                    ok, msg = service.poll_ups_async(ids)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 409)
                elif path == "/api/hostnet":
                    ip = str(body.get("ip", ""))
                    if not storage.host_exists(ip):
                        self._json({"ok": False, "message": "Хост не найден"}, 404)
                        return
                    err = storage.set_host_network(ip, body, source="manual")
                    if err:
                        self._json({"ok": False, "message": err}, 400)
                        return
                    if storage.get_host_network(ip).get("host_ip"):
                        service.resolve_hosts_async([ip])
                    self._json({"ok": True, "message": "Сеть сервера сохранена"})
                elif path == "/api/resolve":
                    ips = None
                    if not body.get("all"):
                        ip = str(body.get("ip", ""))
                        if not storage.host_exists(ip):
                            self._json({"ok": False, "message": "Хост не найден"}, 404)
                            return
                        ips = [ip]
                    ok, msg = service.resolve_hosts_async(ips)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 409)
                else:
                    self._collect(body)
            elif path == "/api/iso/delete":
                if not self._open_ok():
                    return
                name = str(body.get("name", ""))
                known = {f["name"] for f in isoserver.list_files(cfg.iso.dir)} if cfg.iso.dir else set()
                if name not in known:
                    self._json({"ok": False, "message": "Файл не найден"}, 404)
                    return
                os.remove(os.path.join(cfg.iso.dir, name))
                self._json({"ok": True})
            elif path == "/api/delete":
                ok = storage.delete_host(str(body.get("ip", "")))
                self._json({"ok": ok}, 200 if ok else 404)
            else:
                self._json({"error": "not found"}, 404)

    return Handler


def serve(cfg: Config, storage: Storage, service: ScanService) -> None:
    httpd = ThreadingHTTPServer((cfg.web.listen, cfg.web.port), make_handler(cfg, storage, service))
    httpd.daemon_threads = True
    if not cfg.web.password and cfg.web.listen not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Веб-панель слушает %s без пароля! Задайте web.password в конфиге.", cfg.web.listen)
    log.info("Веб-панель: http://%s:%d/", cfg.web.listen, cfg.web.port)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
