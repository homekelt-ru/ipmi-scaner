"""HTML5-консоль Supermicro через панель: прокси только WebSocket до BMC.

Бэкенд сам входит в веб-интерфейс BMC, получает одноразовый токен HTML5-консоли
(ATEN CGI или Redfish IKVM) и поднимает WebSocket-прокси. Браузер получает
страницу с открытым noVNC (ATEN AST2100) и подключается к прокси на порту панели;
пароль BMC, cookie и токен консоли в браузер не передаются.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass, field

from . import supermicro

log = logging.getLogger(__name__)

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BUF = 64 * 1024
MAX_FRAME = 32 * 1024 * 1024
MAX_LIFETIME = 8 * 3600
_ANY = object()


class WsError(Exception):
    """Ошибка WebSocket или протокола консоли."""


class WsClosed(WsError):
    """Соединение закрыто другой стороной."""


# ---------------------------------------------------------------- WebSocket кадры

def _recv_exact(sock: socket.socket, initial: bytearray | None, n: int) -> bytes:
    out = bytearray()
    if initial:
        take = min(n, len(initial))
        out += initial[:take]
        del initial[:take]
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("connection closed")
        out += chunk
    return bytes(out)


def ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


class WebSocketConn:
    """Минимальный WebSocket-клиент/сервер поверх сокета (без сжатия)."""

    def __init__(self, sock: socket.socket, outgoing_masked: bool, initial: bytes = b""):
        self.sock = sock
        self.outgoing_masked = outgoing_masked
        self._buf = bytearray(initial or b"")
        self._send_lock = threading.Lock()
        self.closed = False

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed:
            raise WsError("соединение закрыто")
        head = bytearray([0x80 | (opcode & 0x0F)])
        n = len(payload)
        masked = 0x80 if self.outgoing_masked else 0
        if n < 126:
            head.append(masked | n)
        elif n <= 0xFFFF:
            head.append(masked | 126)
            head += struct.pack("!H", n)
        else:
            head.append(masked | 127)
            head += struct.pack("!Q", n)
        if self.outgoing_masked:
            key = os.urandom(4)
            head += key
            payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
        data = bytes(head) + payload
        with self._send_lock:
            if self.closed:
                raise WsError("соединение закрыто")
            self.sock.sendall(data)

    def send_binary(self, data: bytes) -> None:
        self._send_frame(0x2, bytes(data))

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def send_pong(self, payload: bytes = b"") -> None:
        try:
            self._send_frame(0xA, payload[:125])
        except (OSError, WsError):
            pass

    def send_close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        try:
            self._send_frame(0x8, struct.pack("!H", code) + reason.encode("utf-8")[:120])
        except (OSError, WsError):
            pass

    def _proto_fail(self, code: int, msg: str):
        self.send_close(code, msg)
        raise WsError(msg)

    def recv_message(self) -> tuple[int, bytes]:
        """Возвращает (opcode, payload) для бинарного/текстового/close сообщения."""
        frag_opcode = None
        frag_data = bytearray()
        while True:
            b = _recv_exact(self.sock, self._buf, 2)
            b0, b1 = b[0], b[1]
            fin = bool(b0 & 0x80)
            if b0 & 0x70:
                self._proto_fail(1002, "ненулевые RSV-биты WebSocket-кадра")
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            if masked == self.outgoing_masked:
                self._proto_fail(1002, "неверная маскировка WebSocket-кадра")
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", _recv_exact(self.sock, self._buf, 2))[0]
            elif length == 127:
                length = struct.unpack("!Q", _recv_exact(self.sock, self._buf, 8))[0]
            if opcode & 0x8 and (not fin or length > 125):
                self._proto_fail(1002, "некорректный управляющий WebSocket-кадр")
            if length > MAX_FRAME:
                self._proto_fail(1009, "слишком большой WebSocket-кадр")
            if opcode == 0x0 and frag_opcode is not None and len(frag_data) + length > MAX_FRAME:
                self._proto_fail(1009, "слишком большое фрагментированное сообщение")
            mask = _recv_exact(self.sock, self._buf, 4) if masked else None
            payload = _recv_exact(self.sock, self._buf, length)
            if mask:
                payload = bytes(x ^ mask[i & 3] for i, x in enumerate(payload))
            if opcode == 0x8:
                return 0x8, payload
            if opcode == 0x9:
                self.send_pong(payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2):
                if frag_opcode is not None:
                    self._proto_fail(1002, "новый фрагмент до завершения предыдущего")
                if fin:
                    return opcode, payload
                frag_opcode = opcode
                frag_data = bytearray(payload)
                continue
            if opcode == 0x0:
                if frag_opcode is None:
                    self._proto_fail(1002, "неожиданный continuation-кадр")
                if len(frag_data) + len(payload) > MAX_FRAME:
                    self._proto_fail(1009, "слишком большое фрагментированное сообщение")
                frag_data += payload
                if fin:
                    return frag_opcode, bytes(frag_data)
                continue
            self._proto_fail(1002, f"неизвестный WebSocket-opcode {opcode}")

    def close(self) -> None:
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class WsStream:
    """Чтение RFB-потока поверх WebSocket-сообщений."""

    def __init__(self, ws: WebSocketConn):
        self.ws = ws
        self.buf = bytearray()

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            op, data = self.ws.recv_message()
            if op == 0x8:
                raise WsClosed("BMC закрыл консоль")
            self.buf += data
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def take(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


# ---------------------------------------------------------------- подключение к BMC

def _split_host(host: str, scheme: str) -> tuple[str, int, str]:
    if host.startswith("["):
        # IPv6 не заявлен в проекте, но не ломаем разбор адреса в скобках.
        end = host.find("]")
        name = host[1:end] if end > 0 else host
        rest = host[end + 1:] if end > 0 else ""
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else (443 if scheme == "https" else 80)
        return name, port, host
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        name, p = host.rsplit(":", 1)
        return name, int(p), host
    return host, 443 if scheme == "https" else 80, host


def _read_http_headers(sock: socket.socket) -> tuple[bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(BUF)
        if not chunk:
            raise WsError("BMC закрыл соединение при WebSocket-рукопожатии")
        data += chunk
        if len(data) > 64 * 1024:
            raise WsError("слишком большой ответ WebSocket-рукопожатия")
    head, rest = bytes(data).split(b"\r\n\r\n", 1)
    return head, rest


def _connect_upstream(host: str, scheme: str, timeout: float) -> tuple[socket.socket, str, int, str]:
    hostname, port, host_header = _split_host(host, scheme)
    try:
        raw = socket.create_connection((hostname, port), timeout=timeout)
    except OSError as e:
        raise WsError(f"нет соединения с BMC {hostname}:{port}: {e}") from None
    if scheme == "https":
        try:
            sock = supermicro._CONSOLE_CTX.wrap_socket(raw, server_hostname=hostname)
        except (OSError, ssl.SSLError) as e:
            raw.close()
            raise WsError(f"TLS-соединение с BMC не установлено: {e}") from None
    else:
        sock = raw
    sock.settimeout(timeout)
    return sock, hostname, port, host_header


def connect_upstream_ws(host: str, scheme: str, cookie: str, timeout: float = 15.0) -> WebSocketConn:
    sock, hostname, port, host_header = _connect_upstream(host, scheme, timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        origin = f"{scheme}://{host_header}"
        lines = [
            "GET / HTTP/1.1",
            f"Host: {host_header}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Origin: {origin}",
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if cookie:
            lines.append(f"Cookie: {cookie}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        head, rest = _read_http_headers(sock)
        head_lines = head.decode("latin-1", "replace").split("\r\n")
        status = head_lines[0].split(" ", 2)
        if len(status) < 2 or status[1] != "101":
            code = status[1] if len(status) > 1 else "?"
            raise WsError(f"BMC отклонил WebSocket-консоль (HTTP {code})")
        headers = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("upgrade", "").lower() != "websocket" \
                or "upgrade" not in headers.get("connection", "").lower():
            raise WsError("BMC вернул некорректный ответ Upgrade WebSocket")
        if headers.get("sec-websocket-accept", "") != ws_accept(key):
            raise WsError("BMC вернул неверный Sec-WebSocket-Accept")
        # Таймаут остаётся до конца RFB-рукопожатия; relay сбросит его сам.
        return WebSocketConn(sock, outgoing_masked=True, initial=rest)
    except WsError:
        try:
            sock.close()
        except OSError:
            pass
        raise
    except (OSError, EOFError, ssl.SSLError) as e:
        try:
            sock.close()
        except OSError:
            pass
        raise WsError(f"WebSocket-рукопожатие с BMC не удалось: {e}") from None


def upstream_rfb_handshake(ws: WebSocketConn, launch: supermicro.ConsoleLaunch) -> tuple[bytes, bytes]:
    """Логинится в ATEN iKVM по WebSocket и возвращает ServerInit BMC."""
    stream = WsStream(ws)
    try:
        banner = stream.read_exact(12)
        if not banner.startswith(b"RFB "):
            raise WsError("BMC не прислал приветствие RFB")
        ws.send_binary(banner)
        count = stream.read_exact(1)[0]
        if count == 0 or count > 32:
            raise WsError("BMC отказал в сессии консоли")
        offered = stream.read_exact(count)
        if 0x10 not in offered:
            raise WsError("BMC не предлагает ATEN-аутентификацию консоли")
        ws.send_binary(bytes([0x10]))
        stream.read_exact(24)  # challenge ATEN
        token = launch.token.encode("ascii", "strict")
        if not token or len(token) > 24:
            raise WsError("некорректный токен консоли BMC")
        block = token.ljust(24, b"\x00") + b"\x00" * 24
        if launch.client_type:
            block += b"\x00"
        ws.send_binary(block)
        result = stream.read_exact(4)
        if result != b"\x00\x00\x00\x00":
            raise WsError("BMC отклонил токен консоли (сессия истекла или уже используется)")
        ws.send_binary(b"\x01")  # ClientInit, shared
        init = stream.read_exact(24)
        name_len = int.from_bytes(init[20:24], "big")
        if name_len > 65536:
            raise WsError("BMC вернул слишком длинное имя консоли")
        tail = stream.read_exact(name_len + 12)
        return init + tail, stream.take()
    except WsError:
        raise
    except (OSError, EOFError) as e:
        raise WsError(f"обрыв консольного WebSocket BMC: {e}") from None


def downstream_rfb_handshake(ws: WebSocketConn, server_init: bytes, upstream_left: bytes) -> bytes:
    """Отдаёт браузеру noVNC совместимое RFB-рукопожатие ATEN, не раскрывая токен."""
    stream = WsStream(ws)
    ws.send_binary(b"RFB 003.008\n")
    stream.read_exact(12)             # версия клиента
    ws.send_binary(b"\x01\x10")       # 1 тип безопасности: ATEN/Tight (0x10)
    chosen = stream.read_exact(1)
    if chosen != b"\x10":
        raise WsError("клиент консоли выбрал неподдерживаемый тип безопасности")
    # 4 байта Tight + 16 байт ATEN: noVNC разбирает их как единый ATEN-хендшейк.
    ws.send_binary(b"\x00" * 20)
    stream.read_exact(48)             # фиктивные учётные данные noVNC; заменяются на сервере
    ws.send_binary(b"\x00\x00\x00\x00")
    stream.read_exact(1)              # ClientInit
    ws.send_binary(server_init)
    if upstream_left:
        ws.send_binary(upstream_left)
    return stream.take()


# ---------------------------------------------------------------- сессии консоли

def is_user_input(payload: bytes) -> bool:
    """Есть ли в потоке RFB-сообщений ввод пользователя (клавиша, мышь, буфер)."""
    i, n = 0, len(payload)
    while i < n:
        t = payload[i]
        if t in (4, 5, 6):
            return True
        if t == 0:
            i += 20
        elif t == 3:
            i += 10
        elif t == 2:
            if i + 4 > n:
                return False
            count = int.from_bytes(payload[i + 2:i + 4], "big")
            i += 4 + 4 * count
        else:
            return True
    return False

@dataclass
class ConsoleSession:
    id: str
    ticket: str
    ip: str
    client: str
    host: str
    launch: supermicro.ConsoleLaunch
    owner_id: int | None = None
    owner_name: str = ""
    created: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    claimed: bool = False
    closed: bool = False
    sockets: set = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def info(self, idle: float) -> dict:
        return {"ip": self.ip, "client": self.client, "opened": self.created,
                "active": bool(self.sockets), "expires": self.last + idle}


class ConsoleManager:
    def __init__(self, idle_seconds: float = 900, max_sessions: int = 20,
                 max_lifetime: float = MAX_LIFETIME, allow_http: bool = False,
                 max_per_owner: int = 5):
        self.idle = idle_seconds
        self.max_sessions = max_sessions
        self.max_lifetime = max_lifetime
        self.allow_http = allow_http
        self.max_per_owner = max_per_owner
        self._lock = threading.Lock()
        self._sessions: dict[str, ConsoleSession] = {}
        self._stop = threading.Event()
        threading.Thread(target=self._reaper, daemon=True).start()

    def open(self, host: str, user: str, password: str, client: str,
             timeout: float = 20.0, owner_id: int | None = None,
             owner_name: str = "") -> tuple[ConsoleSession | None, str]:
        with self._lock:
            for s in self._sessions.values():
                if (not s.closed and s.host == host and s.client == client
                        and s.owner_id == owner_id and s.owner_name == owner_name):
                    if s.claimed:
                        return None, "Консоль уже открыта в другой вкладке — закройте её"
                    s.last = time.time()
                    return s, ""
            if len(self._sessions) >= self.max_sessions:
                return None, f"Открыто максимум консолей ({self.max_sessions}) — закройте ненужные"
            own = sum(1 for s in self._sessions.values()
                      if not s.closed and s.owner_id == owner_id and s.owner_name == owner_name)
            if own >= self.max_per_owner:
                return None, f"Открыто максимум консолей для пользователя ({self.max_per_owner})"
        try:
            launch = supermicro.console_launch(host, user, password, timeout=timeout,
                                               allow_http=self.allow_http)
        except supermicro.AuthFailed:
            return None, "Неверный логин или пароль веб-интерфейса BMC"
        except supermicro.Unsupported as e:
            return None, f"HTML5-консоль Supermicro недоступна: {e}"
        except supermicro.LegacyError as e:
            log.warning("Консоль %s: ошибка discovery: %s", host, e)
            return None, "Не удалось открыть HTML5-консоль BMC (проверьте доступность BMC, учётные данные и права Remote Console)"
        except Exception:
            log.exception("Консоль %s: неожиданная ошибка discovery", host)
            return None, "Не удалось открыть HTML5-консоль BMC"
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                threading.Thread(target=supermicro.console_logout, args=(host, launch),
                                 daemon=True).start()
                return None, f"Открыто максимум консолей ({self.max_sessions}) — закройте ненужные"
            own = sum(1 for s in self._sessions.values()
                      if not s.closed and s.owner_id == owner_id and s.owner_name == owner_name)
            if own >= self.max_per_owner:
                threading.Thread(target=supermicro.console_logout, args=(host, launch),
                                 daemon=True).start()
                return None, f"Открыто максимум консолей для пользователя ({self.max_per_owner})"
            for s in self._sessions.values():
                if (not s.closed and s.host == host and s.client == client
                        and s.owner_id == owner_id and s.owner_name == owner_name):
                    if s.claimed:
                        threading.Thread(target=supermicro.console_logout, args=(host, launch),
                                         daemon=True).start()
                        return None, "Консоль уже открыта в другой вкладке — закройте её"
                    threading.Thread(target=supermicro.console_logout, args=(host, launch),
                                     daemon=True).start()
                    s.last = time.time()
                    return s, ""
            sid = secrets.token_urlsafe(18)
            while sid in self._sessions:
                sid = secrets.token_urlsafe(18)
            sess = ConsoleSession(id=sid, ticket=secrets.token_urlsafe(24), ip=host, client=client,
                                  host=host, launch=launch, owner_id=owner_id,
                                  owner_name=owner_name)
            self._sessions[sid] = sess
            log.info("Консоль %s открыта для %s (сессия %s…)", host, client, sid[:6])
            return sess, ""

    def get(self, sid: str, client: str | None = None, ticket: str | None = None,
            owner_id=_ANY, owner_name=_ANY) -> ConsoleSession | None:
        with self._lock:
            s = self._sessions.get(sid)
        if not s or s.closed:
            return None
        if client is not None and s.client != client:
            return None
        if ticket is not None and not secrets.compare_digest(s.ticket, ticket):
            return None
        if owner_id is not _ANY and s.owner_id != owner_id:
            return None
        if owner_name is not _ANY and s.owner_name != owner_name:
            return None
        return s

    def claim(self, sid: str, client: str, ticket: str,
              owner_id=_ANY, owner_name=_ANY) -> ConsoleSession | None:
        """Атомарно резервирует сессию под одно WebSocket-подключение (ticket одноразовый)."""
        with self._lock:
            s = self._sessions.get(sid)
            if not s or s.closed or s.claimed:
                return None
            if s.client != client or not ticket:
                return None
            if owner_id is not _ANY and s.owner_id != owner_id:
                return None
            if owner_name is not _ANY and s.owner_name != owner_name:
                return None
            if not secrets.compare_digest(s.ticket, ticket):
                return None
            s.claimed = True
            s.last = time.time()
            return s

    def find(self, host: str, client: str, owner_id=_ANY, owner_name=_ANY) -> ConsoleSession | None:
        with self._lock:
            for s in self._sessions.values():
                if (not s.closed and s.host == host and s.client == client
                        and (owner_id is _ANY or s.owner_id == owner_id)
                        and (owner_name is _ANY or s.owner_name == owner_name)):
                    return s
        return None

    def attach(self, session: ConsoleSession, *sockets: socket.socket) -> None:
        with session.lock:
            if session.closed:
                for so in sockets:
                    try:
                        so.close()
                    except OSError:
                        pass
                return
            session.sockets.update(sockets)
            session.last = time.time()

    def detach(self, session: ConsoleSession, *sockets: socket.socket) -> None:
        with session.lock:
            for so in sockets:
                session.sockets.discard(so)

    def touch(self, session: ConsoleSession) -> None:
        session.last = time.time()

    def close(self, sid: str | None = None, client: str | None = None,
              ip: str | None = None, owner_id=_ANY, owner_name=_ANY) -> int:
        with self._lock:
            keys = [k for k, s in self._sessions.items()
                    if (sid is None or k == sid) and (ip is None or s.ip == ip)
                    and (client is None or s.client == client)
                    and (owner_id is _ANY or s.owner_id == owner_id)
                    and (owner_name is _ANY or s.owner_name == owner_name)]
            sessions = [self._sessions.pop(k) for k in keys]
        for s in sessions:
            self._shutdown(s)
        return len(sessions)

    def close_owner(self, owner_id: int | None) -> int:
        if owner_id is None:
            return 0
        return self.close(owner_id=owner_id)

    def finish(self, session: ConsoleSession) -> None:
        with self._lock:
            if self._sessions.get(session.id) is session:
                del self._sessions[session.id]
        self._shutdown(session)

    def close_all(self) -> None:
        self._stop.set()
        with self._lock:
            sessions, self._sessions = list(self._sessions.values()), {}
        for s in sessions:
            self._shutdown(s)

    def _shutdown(self, s: ConsoleSession) -> None:
        with s.lock:
            if s.closed:
                return
            s.closed = True
            socks = list(s.sockets)
            s.sockets.clear()
        for so in socks:
            try:
                so.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                so.close()
            except OSError:
                pass
        log.info("Консоль %s (сессия %s…) закрыта", s.ip, s.id[:6])
        if s.launch.sid or s.launch.redfish_session:
            threading.Thread(target=supermicro.console_logout,
                             args=(s.host, s.launch), daemon=True).start()

    def _reaper(self) -> None:
        while not self._stop.wait(5):
            now = time.time()
            with self._lock:
                dead = [k for k, s in self._sessions.items()
                        if now - s.last > self.idle or now - s.created > self.max_lifetime]
                sessions = [self._sessions.pop(k) for k in dead]
            for s in sessions:
                self._shutdown(s)


# ---------------------------------------------------------------- ретрансляция

def relay(session: ConsoleSession, client_ws: WebSocketConn, upstream_ws: WebSocketConn,
          client_left: bytes = b"") -> None:
    stop = threading.Event()

    def close_both() -> None:
        client_ws.close()
        upstream_ws.close()

    def pump(src: WebSocketConn, dst: WebSocketConn, from_client: bool) -> None:
        try:
            while not stop.is_set():
                op, payload = src.recv_message()
                if op == 0x8:
                    dst.send_close(1000)
                    break
                # Только ввод пользователя (клавиатура/мышь/буфер) продлевает idle;
                # автоматические запросы кадров и обновления экрана — нет.
                if from_client and is_user_input(payload):
                    session.last = time.time()
                if op == 0x2:
                    dst.send_binary(payload)
                elif op == 0x1:
                    dst._send_frame(0x1, payload)
        except (OSError, EOFError, WsError):
            pass
        finally:
            stop.set()
            close_both()

    if client_left:
        try:
            upstream_ws.send_binary(client_left)
        except (OSError, WsError):
            close_both()
            return
    t = threading.Thread(target=pump, args=(upstream_ws, client_ws, False), daemon=True)
    t.start()
    pump(client_ws, upstream_ws, True)
    t.join()
    close_both()


def open_and_handshake(session: ConsoleSession, timeout: float = 15.0) -> tuple[WebSocketConn, bytes, bytes]:
    """Открывает WebSocket и делает RFB-рукопожатие с BMC до ответа браузеру."""
    upstream = None
    try:
        upstream = connect_upstream_ws(session.host, session.launch.scheme,
                                       session.launch.cookie, timeout=timeout)
        with session.lock:
            if session.closed:
                upstream.close()
                raise WsError("сессия консоли уже закрыта")
            session.sockets.add(upstream.sock)
        server_init, leftover = upstream_rfb_handshake(upstream, session.launch)
        upstream.sock.settimeout(None)
        return upstream, server_init, leftover
    except Exception as e:
        if upstream is not None:
            try:
                with session.lock:
                    session.sockets.discard(upstream.sock)
            except Exception:
                pass
            upstream.close()
        if isinstance(e, WsError):
            raise
        if isinstance(e, (OSError, EOFError, ssl.SSLError, TimeoutError)):
            raise WsError(f"подключение к консоли BMC не удалось: {e}") from None
        raise WsError("подключение к консоли BMC не удалось") from None
