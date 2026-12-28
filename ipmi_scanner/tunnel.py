"""Временные TCP-туннели до веб-интерфейса BMC (HTTPS/443): открыть iLO/iDRAC/… из панели.

Туннель — это обычная пересылка байтов (TLS проходит насквозь), поэтому работают и страницы BMC,
и WebSocket HTML5-консоли. Для каждого BMC открывается отдельный порт из диапазона; соединения
принимаются только с IP того, кто открыл туннель, а сам туннель закрывается по простою.
"""
from __future__ import annotations

import logging
import socket
import threading
import time

log = logging.getLogger(__name__)
BUF = 64 * 1024
MAX_LIFETIME = 8 * 3600  # даже при активности — не дольше 8 часов
_ANY = object()


class Tunnel:
    def __init__(self, ip: str, client: str, port: int, sock: socket.socket,
                 owner_id: int | None = None, owner_name: str = ""):
        self.ip, self.client, self.port, self.sock = ip, client, port, sock
        self.owner_id, self.owner_name = owner_id, owner_name
        self.opened = self.last = time.time()
        self.active = 0
        self.closed = False
        self.conns: set[socket.socket] = set()
        self.lock = threading.Lock()

    def info(self, idle: float) -> dict:
        return {"ip": self.ip, "port": self.port, "client": self.client, "opened": self.opened,
                "active": self.active, "expires": self.last + idle}


class TunnelManager:
    def __init__(self, port_min: int, port_max: int, listen: str = "0.0.0.0", idle_seconds: float = 900,
                 target_port: int = 443, max_tunnels: int = 20, connect_timeout: float = 5.0):
        self.port_min, self.port_max, self.listen = port_min, port_max, listen
        self.idle, self.target_port, self.max_tunnels = idle_seconds, target_port, max_tunnels
        self.connect_timeout = connect_timeout
        self._lock = threading.Lock()
        self._tunnels: dict[tuple[str, str], Tunnel] = {}
        self._stop = threading.Event()
        threading.Thread(target=self._reaper, daemon=True).start()

    @property
    def enabled(self) -> bool:
        return 0 < self.port_min <= self.port_max <= 65535

    # --- управление ---
    def open(self, ip: str, client: str, owner_id: int | None = None,
             owner_name: str = "") -> tuple[Tunnel | None, str]:
        if not self.enabled:
            return None, "Туннели выключены (IPMI_TUNNEL_PORT_MIN / IPMI_TUNNEL_PORT_MAX)"
        with self._lock:
            for t in self._tunnels.values():
                if (not t.closed and t.ip == ip and t.client == client
                        and t.owner_id == owner_id and t.owner_name == owner_name):
                    t.last = time.time()
                    return t, ""
            if len(self._tunnels) >= self.max_tunnels:
                return None, f"Открыто максимум туннелей ({self.max_tunnels}) — закройте ненужные"
            used = {x.port for x in self._tunnels.values()}
            for port in range(self.port_min, self.port_max + 1):
                if port in used:
                    continue
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind((self.listen, port))
                    sock.listen(16)
                except OSError:
                    sock.close()
                    continue
                t = Tunnel(ip, client, port, sock, owner_id=owner_id, owner_name=owner_name)
                self._tunnels[(ip, client, owner_id, owner_name)] = t
                threading.Thread(target=self._accept_loop, args=(t,), daemon=True).start()
                log.info("Туннель %s: порт %d для %s", ip, port, client)
                return t, ""
        return None, "Нет свободных портов в диапазоне туннелей"

    def get(self, ip: str, client: str, owner_id=_ANY, owner_name=_ANY) -> Tunnel | None:
        with self._lock:
            for t in self._tunnels.values():
                if (not t.closed and t.ip == ip and t.client == client
                        and (owner_id is _ANY or t.owner_id == owner_id)
                        and (owner_name is _ANY or t.owner_name == owner_name)):
                    return t
            return None

    def close(self, ip: str, client: str | None = None, owner_id=_ANY, owner_name=_ANY) -> int:
        with self._lock:
            keys = [k for k, t in self._tunnels.items()
                    if t.ip == ip and (client is None or t.client == client)
                    and (owner_id is _ANY or t.owner_id == owner_id)
                    and (owner_name is _ANY or t.owner_name == owner_name)]
            tunnels = [self._tunnels.pop(k) for k in keys]
        for t in tunnels:
            self._shutdown(t)
        return len(tunnels)

    def close_owner(self, owner_id: int | None) -> int:
        if owner_id is None:
            return 0
        with self._lock:
            keys = [k for k, t in self._tunnels.items() if t.owner_id == owner_id]
            tunnels = [self._tunnels.pop(k) for k in keys]
        for t in tunnels:
            self._shutdown(t)
        return len(tunnels)

    def close_all(self) -> None:
        self._stop.set()
        with self._lock:
            tunnels, self._tunnels = list(self._tunnels.values()), {}
        for t in tunnels:
            self._shutdown(t)

    def _shutdown(self, t: Tunnel) -> None:
        t.closed = True
        for s in [t.sock, *list(t.conns)]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        log.info("Туннель %s (порт %d) закрыт", t.ip, t.port)

    def _reaper(self) -> None:
        while not self._stop.wait(5):
            now = time.time()
            with self._lock:
                dead = [k for k, t in self._tunnels.items()
                        if (t.active == 0 and now - t.last > self.idle) or now - t.opened > MAX_LIFETIME]
                tunnels = [self._tunnels.pop(k) for k in dead]
            for t in tunnels:
                self._shutdown(t)

    # --- пересылка ---
    def _accept_loop(self, t: Tunnel) -> None:
        while not t.closed:
            try:
                conn, addr = t.sock.accept()
            except OSError:
                return
            if addr[0] != t.client:
                log.warning("Туннель %s: отклонено соединение с %s (разрешён %s)", t.ip, addr[0], t.client)
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(t, conn), daemon=True).start()

    def _handle(self, t: Tunnel, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection((t.ip, self.target_port), timeout=self.connect_timeout)
        except OSError as e:
            log.warning("Туннель %s: нет соединения с BMC: %s", t.ip, e)
            client.close()
            return
        upstream.settimeout(None)
        client.settimeout(None)
        with t.lock:
            t.active += 1
            t.conns.update((client, upstream))
        done = threading.Event()

        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(BUF)
                    if not data:
                        break
                    t.last = time.time()
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                done.set()
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        a = threading.Thread(target=pump, args=(client, upstream), daemon=True)
        b = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        a.start(); b.start()
        a.join(); b.join()
        for s in (client, upstream):
            try:
                s.close()
            except OSError:
                pass
        with t.lock:
            t.active -= 1
            t.conns.discard(client); t.conns.discard(upstream)
        t.last = time.time()
