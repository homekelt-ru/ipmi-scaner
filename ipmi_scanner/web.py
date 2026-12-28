"""Веб-панель и JSON API на стандартном http.server."""
from __future__ import annotations

import base64
import hmac
import html as html_lib
import json
import logging
import os
import re
import shutil
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import autoinstall, console, isoserver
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
    ".ttf": "font/ttf",
    ".woff": "font/woff",
}


def make_handler(cfg: Config, storage: Storage, service: ScanService):
    auth_lock = threading.Lock()
    auth_failures: dict[tuple, list[float]] = {}
    auth_inflight: dict[tuple, int] = {}
    AUTH_WINDOW = 60.0

    def _prune_auth_locked(now: float) -> None:
        stale = [k for k, v in auth_failures.items()
                 if not any(now - t < AUTH_WINDOW for t in v) and not auth_inflight.get(k)]
        for k in stale:
            auth_failures.pop(k, None)
        for k in list(auth_inflight):
            if auth_inflight[k] <= 0:
                auth_inflight.pop(k, None)
        if len(auth_failures) > 2000:
            extra = len(auth_failures) - 2000
            for k in sorted(auth_failures, key=lambda key: max(auth_failures[key]))[:extra]:
                if not auth_inflight.get(k):
                    auth_failures.pop(k, None)

    def _auth_keys(client: str, username: str):
        return [(("ip", client), 30), (("login", client, username.lower()), 10)]

    def _reserve_auth_locked(keys, now: float) -> bool:
        _prune_auth_locked(now)
        for key, limit in keys:
            recent = [t for t in auth_failures.get(key, []) if now - t < AUTH_WINDOW]
            if recent:
                auth_failures[key] = recent
            if len(recent) + auth_inflight.get(key, 0) >= limit:
                return False
        for key, _ in keys:
            auth_inflight[key] = auth_inflight.get(key, 0) + 1
        return True

    def _finish_auth_locked(keys, success: bool, now: float) -> None:
        for key, limit in keys:
            n = auth_inflight.get(key, 0)
            if n <= 1:
                auth_inflight.pop(key, None)
            else:
                auth_inflight[key] = n - 1
            if not success:
                recent = [t for t in auth_failures.get(key, []) if now - t < AUTH_WINDOW]
                recent.append(now)
                auth_failures[key] = recent[-max(limit + 5, 20):]
        if success:
            # Не сбрасываем общий IP-счётчик, только ошибки конкретного логина.
            auth_failures.pop(keys[1][0], None)

    class Handler(BaseHTTPRequestHandler):
        server_version = "ipmi-scanner"

        def log_message(self, fmt, *args):
            log.debug("%s %s", self.address_string(), fmt % args)

        # --- helpers ---
        def _client_ip(self) -> str:
            if cfg.web.trust_proxy:
                xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                if xff:
                    return xff
            return self.client_address[0]

        def _resolve_user(self) -> dict | None:
            if not cfg.web.password:
                # Прежний режим без пароля: локальный администратор (изменения вне
                # loopback блокирует _open_ok), чтобы не сломать существующие установки.
                return {"id": None, "username": cfg.web.username, "role": "admin", "admin": True}
            h = self.headers.get("Authorization", "")
            if not h.startswith("Basic "):
                return None
            try:
                user, _, pwd = base64.b64decode(h[6:]).decode().partition(":")
            except Exception:
                return None
            client = self._client_ip()
            keys = _auth_keys(client, user)
            now = time.time()
            with auth_lock:
                if not _reserve_auth_locked(keys, now):
                    return None
            result = None
            try:
                if hmac.compare_digest(user.encode(), cfg.web.username.encode()) \
                        and hmac.compare_digest(pwd.encode(), cfg.web.password.encode()):
                    result = {"id": None, "username": cfg.web.username, "role": "admin", "admin": True}
                else:
                    result = storage.authenticate_user(user, pwd)
            finally:
                with auth_lock:
                    _finish_auth_locked(keys, result is not None, time.time())
            return result

        def _authorized(self) -> bool:
            self.user = self._resolve_user()
            return self.user is not None

        def _is_admin(self) -> bool:
            return bool(getattr(self, "user", None) and self.user.get("admin"))

        def _require_admin(self) -> bool:
            if self._is_admin():
                return True
            self._json({"ok": False, "error": "Недостаточно прав: требуется администратор"}, 403)
            return False

        def _allowed_ips(self) -> set[str] | None:
            if self._is_admin():
                return None
            uid = (self.user or {}).get("id")
            return set(storage.user_hosts(uid)) if uid is not None else set()

        def _host_access(self, ip: str) -> bool:
            if not self._is_admin():
                allowed = self._allowed_ips()
                if allowed is None or ip not in allowed or not storage.host_exists(ip):
                    self._json({"ok": False, "message": "Сервер не найден или не назначен"}, 403)
                    return False
                return True
            if not storage.host_exists(ip):
                self._json({"ok": False, "message": "Хост не найден"}, 404)
                return False
            return True

        def _has_config_admin(self) -> bool:
            return bool(cfg.web.password)

        def _owner_key(self) -> tuple[int | None, str]:
            u = self.user or {}
            return u.get("id"), u.get("username", "")

        def _console_access_ok(self, sess) -> bool:
            if sess.owner_id is None:
                return True
            u = storage.get_user(sess.owner_id)
            if not u:
                return False
            if u["role"] == "admin":
                return True
            return sess.ip in set(storage.user_hosts(sess.owner_id))

        def _send(self, status: int, body: bytes, ctype: str, headers: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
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
            if not self._require_admin():
                return
            ip = str(body.get("ip", ""))
            if not self._host_access(ip):
                return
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
            if not self._host_access(ip):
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
            if not self._host_access(ip):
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
            if not self._host_access(ip):
                return
            if action not in ("status", "on", "off"):
                self._json({"ok": False, "message": "action: status | on | off"}, 400)
                return
            res = service.uid(ip, action)
            ok = "error" not in res
            self._json({"ok": ok, "message": res.get("error") or res.get("message", ""),
                        "uid": res.get("uid")}, 200 if ok else 502)

        def _autoinstall(self, body: dict) -> None:
            if not self._require_admin():
                return
            ip = str(body.get("ip", ""))
            if not self._host_access(ip):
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
            if not self._host_access(ip):
                return
            if op not in ("open", "close", "status"):
                self._json({"ok": False, "message": "action: open | close | status"}, 400)
                return
            client = self._client_ip()
            owner_id, owner_name = self._owner_key()
            if op == "close":
                n = service.tunnels.close(ip, client, owner_id=owner_id, owner_name=owner_name)
                self._json({"ok": True, "message": "Туннель закрыт" if n else "Туннель не был открыт"})
                return
            if op == "status":
                t = service.tunnels.get(ip, client, owner_id, owner_name)
            else:
                t, err = service.tunnels.open(ip, client, owner_id=owner_id, owner_name=owner_name)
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

        def _users_list(self) -> None:
            if not self._require_admin():
                return
            self._json({"ok": True, "users": storage.users(),
                        "config_admin": cfg.web.username if cfg.web.password else ""})

        def _reserved_login(self, username: str) -> bool:
            u = username.strip().lower()
            return bool(cfg.web.username and u == cfg.web.username.lower())

        def _users_create(self, body: dict) -> None:
            if not self._require_admin():
                return
            username = body.get("username", "")
            password = body.get("password", "")
            role = body.get("role", "user")
            if not isinstance(username, str) or not isinstance(password, str) or not isinstance(role, str):
                self._json({"ok": False, "message": "Некорректные поля пользователя"}, 400)
                return
            if self._reserved_login(username):
                self._json({"ok": False, "message": "Логин занят администратором панели"}, 400)
                return
            servers = body.get("servers", [])
            ok, msg, uid = storage.create_user(username, password, role, servers)
            self._json({"ok": ok, "message": msg, "id": uid}, 200 if ok else 400)

        def _users_update(self, body: dict) -> None:
            if not self._require_admin():
                return
            try:
                uid = int(body.get("id"))
            except (TypeError, ValueError):
                self._json({"ok": False, "message": "Некорректный id"}, 400)
                return
            row = storage.get_user(uid)
            if not row:
                self._json({"ok": False, "message": "Пользователь не найден"}, 404)
                return
            username = body.get("username") if isinstance(body.get("username"), str) else None
            password = body.get("password") if isinstance(body.get("password"), str) else None
            role = body.get("role") if isinstance(body.get("role"), str) else None
            if username is not None and username.strip().lower() != row["username"].lower() \
                    and self._reserved_login(username):
                self._json({"ok": False, "message": "Логин занят администратором панели"}, 400)
                return
            kwargs = {}
            if "servers" in body:
                kwargs["servers"] = body.get("servers")
            ok, msg = storage.update_user(uid, username=username, password=password, role=role,
                                          config_admin=self._has_config_admin(), **kwargs)
            if ok:
                service.consoles.close_owner(uid)
                service.tunnels.close_owner(uid)
            self._json({"ok": ok, "message": msg}, 200 if ok else 400)

        def _users_delete(self, body: dict) -> None:
            if not self._require_admin():
                return
            try:
                uid = int(body.get("id"))
            except (TypeError, ValueError):
                self._json({"ok": False, "message": "Некорректный id"}, 400)
                return
            ok, msg = storage.delete_user(uid, config_admin=self._has_config_admin())
            if ok:
                service.consoles.close_owner(uid)
                service.tunnels.close_owner(uid)
            self._json({"ok": ok, "message": msg}, 200 if ok else 400)

        def _console(self, body: dict) -> None:
            """HTML5-консоль Supermicro: сессия + ссылка на страницу панели, без портов и туннеля."""
            ip, op = str(body.get("ip", "")), body.get("action") or "open"
            if not self._host_access(ip):
                return
            if op not in ("open", "close", "status"):
                self._json({"ok": False, "message": "action: open | close | status"}, 400)
                return
            client = self._client_ip()
            owner_id, owner_name = self._owner_key()
            if op == "close":
                n = service.consoles.close(ip=ip, client=client, owner_id=owner_id, owner_name=owner_name)
                self._json({"ok": True, "message": "Консоль закрыта" if n else "Консоль не была открыта"})
                return
            if op == "status":
                sess = service.consoles.find(ip, client, owner_id=owner_id, owner_name=owner_name)
                if not sess:
                    self._json({"ok": True, "open": False})
                    return
            else:
                creds = service.creds_for(ip)
                if not creds or not creds[0]:
                    self._json({"ok": False, "message": "Укажите логин и пароль BMC на вкладке «Доступ»"}, 409)
                    return
                sess, err = service.consoles.open(ip, creds[0], creds[1] or "", client,
                                                  owner_id=owner_id, owner_name=owner_name)
                if not sess:
                    self._json({"ok": False, "message": err}, 502)
                    return
            info = sess.info(service.consoles.idle)
            self._json({"ok": True, "open": True, "url": f"/console/{sess.id}", "id": sess.id,
                        "expires": info["expires"], "idle_minutes": service.consoles.idle / 60,
                        "message": f"Консоль готова (закроется после {service.consoles.idle / 60:g} мин простоя)"})

        def _console_page(self, sid: str) -> None:
            owner_id, owner_name = self._owner_key()
            sess = service.consoles.get(sid, client=self._client_ip(),
                                         owner_id=owner_id, owner_name=owner_name)
            if not sess:
                self._json({"error": "not found"}, 404)
                return
            if not self._console_access_ok(sess):
                service.consoles.finish(sess)
                self._json({"error": "not found"}, 404)
                return
            page = (STATIC_DIR / "console" / "console.html").read_text(encoding="utf-8")
            page = page.replace("__TITLE__", html_lib.escape(f"Консоль {sess.ip}"))
            ws_path = f"api/console/ws/{quote(sid, safe='')}"
            cfg = json.dumps({"ws": ws_path, "ip": sess.ip}, ensure_ascii=False)
            cfg = cfg.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            page = page.replace('<script src="/static/console/console.js"></script>',
                                f'<script>window.CONSOLE_CONFIG = {cfg};</script>\n'
                                '<script src="/static/console/console.js"></script>')
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https" else ""
            cookie = (f"ipmi_console={quote(sess.ticket, safe='')}; "
                      f"Path=/api/console/ws/{quote(sid, safe='')}; HttpOnly; SameSite=Strict{secure}")
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8",
                       {"Set-Cookie": cookie})

        def _console_ws(self, sid: str) -> None:
            m = re.search(r"(?:^|;\s*)ipmi_console=([^;\s]+)", self.headers.get("Cookie", ""))
            ticket = unquote(m.group(1)) if m else ""
            origin, host = (self.headers.get("Origin") or "").rstrip("/").lower(), (self.headers.get("Host") or "").lower()
            raw_proto = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
            if not origin or not host:
                self._json({"error": "bad origin"}, 403)
                return
            if raw_proto and raw_proto not in ("http", "https"):
                self._json({"error": "bad origin"}, 403)
                return
            origins = {f"{raw_proto}://{host}"} if raw_proto else {f"http://{host}", f"https://{host}"}
            if origin not in origins:
                self._json({"error": "bad origin"}, 403)
                return
            conn_tokens = [t.strip().lower() for t in (self.headers.get("Connection") or "").split(",")]
            if self.headers.get("Upgrade", "").strip().lower() != "websocket" \
                    or "upgrade" not in conn_tokens \
                    or (self.headers.get("Sec-WebSocket-Version") or "").strip() != "13":
                self._json({"error": "websocket upgrade required"}, 400)
                return
            key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
            try:
                key_bytes = base64.b64decode(key.encode("ascii"), validate=True)
            except Exception:
                key_bytes = b""
            if len(key_bytes) != 16:
                self._json({"error": "invalid Sec-WebSocket-Key"}, 400)
                return
            sess = service.consoles.claim(sid, self._client_ip(), ticket)
            if not sess:
                self._json({"error": "console session not found or already open"}, 403)
                return
            if not self._console_access_ok(sess):
                service.consoles.finish(sess)
                self._json({"error": "console session not found or already open"}, 403)
                return
            try:
                upstream, server_init, upstream_left = console.open_and_handshake(sess)
            except console.WsError as e:
                log.warning("Консоль %s: не удалось подключиться к BMC: %s", sess.ip, e)
                service.consoles.finish(sess)
                self._json({"error": str(e)}, 502)
                return
            except Exception:
                log.exception("Консоль %s: ошибка подключения к BMC", sess.ip)
                service.consoles.finish(sess)
                self._json({"error": "Не удалось подключиться к консоли BMC"}, 502)
                return
            protos = [p.strip().lower() for p in self.headers.get("Sec-WebSocket-Protocol", "").split(",")]
            proto = "Sec-WebSocket-Protocol: binary\r\n" if "binary" in protos else ""
            response = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {console.ws_accept(key)}\r\n{proto}\r\n")
            try:
                self.wfile.write(response.encode("ascii"))
                self.wfile.flush()
            except OSError:
                upstream.close()
                service.consoles.finish(sess)
                return
            self.close_connection = True
            client_ws = console.WebSocketConn(self.connection, outgoing_masked=False)
            service.consoles.attach(sess, self.connection, upstream.sock)
            try:
                client_left = console.downstream_rfb_handshake(client_ws, server_init, upstream_left)
                console.relay(sess, client_ws, upstream, client_left)
            except (console.WsError, OSError, EOFError) as e:
                log.debug("Консоль %s: %s", sess.ip, e)
            finally:
                service.consoles.detach(sess, self.connection, upstream.sock)
                client_ws.close()
                upstream.close()
                service.consoles.finish(sess)

        def _collect(self, body: dict) -> None:
            if body.get("all"):
                if not self._require_admin():
                    return
                ips = [h["ip"] for h in storage.hosts()
                       if h["online"] and (h["has_creds"] or service.has_default_creds())]
                if not ips:
                    self._json({"ok": False, "message": "Нет BMC с заданными логином и паролем"}, 409)
                    return
            else:
                ip = str(body.get("ip", ""))
                if not self._host_access(ip):
                    return
                ips = [ip]
            ok, msg = service.collect_async(ips)
            self._json({"ok": ok, "message": msg}, 200 if ok else 409)

        # --- routes ---
        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/console/ws/"):
                # Аутентификация по одноразовому ticket'у сессии, привязанному к IP;
                # браузер не обязан повторять Basic Auth в WebSocket-рукопожатии.
                self._console_ws(path[len("/api/console/ws/"):])
                return
            if not self._guard():
                return
            if path.startswith("/console/"):
                self._console_page(path[len("/console/"):])
            elif path in ("/", "/index.html"):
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
            elif path == "/api/me":
                u = self.user or {}
                self._json({"username": u.get("username", ""), "role": u.get("role", ""),
                            "admin": bool(u.get("admin"))})
            elif path == "/api/users":
                self._users_list()
            elif path == "/api/hosts":
                hosts = [dict(h) for h in storage.hosts()]
                allowed = self._allowed_ips()
                if allowed is not None:
                    for h in hosts:
                        h.pop("links", None)
                        h.pop("bmc_user", None)
                    hosts = [h for h in hosts if h["ip"] in allowed]
                self._json(hosts)
            elif path == "/api/scans":
                if not self._require_admin():
                    return
                self._json(storage.scans())
            elif path == "/api/energy":
                allowed = self._allowed_ips()
                self._json(storage.power_energy(ips=None if allowed is None else sorted(allowed)))
            elif path == "/api/iso":
                ip = parse_qs(urlparse(self.path).query).get("ip", [None])[0]
                if not self._is_admin():
                    if not ip:
                        self._json({"ok": False, "error": "Недостаточно прав"}, 403)
                        return
                    allowed = self._allowed_ips()
                    if allowed is not None and ip not in allowed:
                        self._json({"ok": False, "error": "Сервер не назначен пользователю"}, 403)
                        return
                files = isoserver.list_files(cfg.iso.dir) if cfg.iso.dir else []
                files = [f for f in files if not f["name"].startswith(autoinstall.PREFIX)]  # собранные образы скрыты
                for f in files:
                    f["url"] = service.iso_url(ip, f["name"])
                self._json({"enabled": bool(cfg.iso.dir), "port": cfg.iso.port,
                            "max_gb": cfg.iso.max_gb, "files": files})
            elif path == "/api/status":
                data = {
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
                }
                allowed = self._allowed_ips()
                if allowed is not None:
                    data["networks"] = []
                    data["collecting"] = [ip for ip in data["collecting"] if ip in allowed]
                    data["resolving_hosts"] = [ip for ip in data["resolving_hosts"] if ip in allowed]
                    data["polling_switches"] = []
                    data["polling_sensors"] = []
                    data["polling_ups"] = []
                    data["next_switch_poll"] = None
                    data["next_sensor_poll"] = None
                    data["next_ups_poll"] = None
                    r = data.get("running")
                    if isinstance(r, dict):
                        data["running"] = {"started": r.get("started"), "count": r.get("count")}
                self._json(data)
            elif path == "/api/switches":
                if not self._require_admin():
                    return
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
                if not self._require_admin():
                    return
                self._json({
                    "sensors": storage.sensors(),
                    "defaults": {
                        "snmp_version": cfg.sensors.snmp_version,
                        "community": "задан по умолчанию" if cfg.sensors.community else "",
                        "interval_minutes": cfg.sensors.interval_minutes,
                    },
                })
            elif path == "/api/ups":
                if not self._require_admin():
                    return
                self._json({
                    "ups": storage.ups(),
                    "defaults": {
                        "snmp_version": cfg.ups.snmp_version,
                        "community": "задан по умолчанию" if cfg.ups.community else "",
                        "interval_minutes": cfg.ups.interval_minutes,
                    },
                })
            elif path == "/api/switch_ports":
                if not self._require_admin():
                    return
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
                if not self._require_admin():
                    return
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
                if not self._require_admin():
                    return
                self._upload(parse_qs(parsed.query))
                return
            body = self._body()
            if body is None:
                self._json({"error": "ожидается JSON"}, 400)
                return
            if path == "/api/scan":
                if not self._require_admin():
                    return
                targets = body.get("targets")
                if isinstance(targets, str):
                    targets = [t for t in targets.replace(",", " ").split() if t]
                if targets is not None and not (isinstance(targets, list) and all(isinstance(t, str) for t in targets)):
                    self._json({"error": "targets: список строк"}, 400)
                    return
                ok, msg = service.start_async(targets or None)
                self._json({"ok": ok, "message": msg}, 200 if ok else 409)
            elif path == "/api/note":
                ip = str(body.get("ip", ""))
                if not self._host_access(ip):
                    return
                name, note, rack = body.get("name"), body.get("note"), body.get("rack")
                ok = storage.set_meta(ip, name if isinstance(name, str) else None,
                                      note if isinstance(note, str) else None,
                                      rack if isinstance(rack, str) else None)
                self._json({"ok": ok}, 200 if ok else 404)
            elif path in ("/api/creds", "/api/collect", "/api/media", "/api/autoinstall", "/api/tunnel", "/api/console",
                          "/api/power", "/api/uid", "/api/users", "/api/users/update", "/api/users/delete",
                          "/api/switches", "/api/switches/update", "/api/switches/delete", "/api/switches/poll",
                          "/api/sensors", "/api/sensors/update", "/api/sensors/delete", "/api/sensors/poll",
                          "/api/ups", "/api/ups/update", "/api/ups/delete", "/api/ups/poll",
                          "/api/hostnet", "/api/resolve"):
                # без пароля панели принимать пароли BMC и SNMP можно только на loopback
                if not cfg.web.password and cfg.web.listen not in ("127.0.0.1", "localhost", "::1"):
                    self._json({"error": "Операция отключена: задайте пароль панели (web.password)"}, 403)
                    return
                if path in ("/api/switches", "/api/switches/update", "/api/switches/delete", "/api/switches/poll",
                            "/api/sensors", "/api/sensors/update", "/api/sensors/delete", "/api/sensors/poll",
                            "/api/ups", "/api/ups/update", "/api/ups/delete", "/api/ups/poll",
                            "/api/hostnet", "/api/resolve"):
                    if not self._require_admin():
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
                elif path == "/api/console":
                    self._console(body)
                elif path == "/api/users":
                    self._users_create(body)
                elif path == "/api/users/update":
                    self._users_update(body)
                elif path == "/api/users/delete":
                    self._users_delete(body)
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
                    if not self._host_access(ip):
                        return
                    err = storage.set_host_network(ip, body, source="manual")
                    if err:
                        if not self._is_admin() and ("уже назначен" in err or "адрес BMC" in err):
                            err = "IP-адрес уже занят другим сервером"
                        self._json({"ok": False, "message": err}, 400)
                        return
                    if storage.get_host_network(ip).get("host_ip"):
                        service.resolve_hosts_async([ip])
                    self._json({"ok": True, "message": "Сеть сервера сохранена"})
                elif path == "/api/resolve":
                    ips = None
                    if not body.get("all"):
                        ip = str(body.get("ip", ""))
                        if not self._host_access(ip):
                            return
                        ips = [ip]
                    else:
                        if not self._require_admin():
                            return
                    ok, msg = service.resolve_hosts_async(ips)
                    self._json({"ok": ok, "message": msg}, 200 if ok else 409)
                else:
                    self._collect(body)
            elif path == "/api/iso/delete":
                if not self._require_admin():
                    return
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
                if not self._require_admin():
                    return
                ip = str(body.get("ip", ""))
                ok = storage.delete_host(ip)
                if ok:
                    service.consoles.close(ip=ip)
                    service.tunnels.close(ip=ip)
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
