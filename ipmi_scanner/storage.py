"""Хранилище результатов в SQLite."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time

from .scanner import HostResult, target_contains

_HOSTNAME_RE = re.compile(
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


SNMP_AUTH_PROTOS = ("MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512")
SNMP_PRIV_PROTOS = ("DES", "AES", "AES-192", "AES-256")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{1,63}$")
_PBKDF2_ITERATIONS = 200_000
_UNSET = object()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        _PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(dk, expected)
    except (ValueError, TypeError):
        return False


_AUTH_CACHE_TTL = 120.0
_DUMMY_HASH = hash_password("dummy-password-for-timing")


def norm_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    s = str(mac).strip().lower().replace("-", ":")
    if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", s):
        return s
    if re.fullmatch(r"[0-9a-f]{12}", s):
        return ":".join(s[i:i + 2] for i in range(0, 12, 2))
    return None


def power_watts_value(info: dict | None) -> float | None:
    """Мощность для замера: число из BMC или 0 для выключенного сервера."""
    if not isinstance(info, dict):
        return None
    watts = info.get("power_watts")
    state = (info.get("system") or {}).get("power_state")
    if isinstance(watts, (int, float)) and not isinstance(watts, bool):
        return max(0.0, float(watts))
    if state == "Off":
        return 0.0
    return None


def validate_host_network(p: dict) -> dict:
    """Проверяет и нормализует ручные сетевые параметры сервера (host IPv4)."""
    def ipv4(v, what="IP-адрес"):
        s = str(v or "").strip()
        if not s:
            return ""
        try:
            return str(ipaddress.IPv4Address(s))
        except ValueError:
            raise ValueError(f"{what}: нужен IPv4-адрес") from None

    addr = ipv4(p.get("host_ip"))
    mask = str(p.get("host_mask") or "").strip() or "255.255.255.0"
    try:
        if mask.isdigit():
            mask = str(ipaddress.IPv4Network(f"0.0.0.0/{int(mask)}").netmask)
        else:
            mask = str(ipaddress.IPv4Network(f"0.0.0.0/{mask}").netmask)
    except ValueError:
        raise ValueError("Маска: например 255.255.255.0 или 24") from None
    gw = ipv4(p.get("host_gw"), "Шлюз")
    if not addr:
        return {"host_ip": "", "host_mask": "", "host_gw": "", "host_dns": "", "host_hostname": ""}
    iface = ipaddress.IPv4Interface(f"{addr}/{mask}")
    if iface.ip == iface.network.network_address or iface.ip == iface.network.broadcast_address:
        raise ValueError("IP-адрес не может быть адресом сети или широковещательным")
    if gw:
        if ipaddress.IPv4Address(gw) == iface.ip:
            raise ValueError("Шлюз совпадает с IP-адресом сервера")
        if ipaddress.IPv4Address(gw) not in iface.network:
            raise ValueError("Шлюз не входит в сеть адреса")
    raw_dns = p.get("host_dns")
    if isinstance(raw_dns, (list, tuple)):
        dns_list = [str(x) for x in raw_dns]
    else:
        dns_list = str(raw_dns or "").replace(",", " ").split()
    if len(dns_list) > 3:
        raise ValueError("DNS: не более трёх адресов")
    dns = [ipv4(x, "DNS") for x in dns_list]
    hostname = str(p.get("host_hostname") or "").strip()
    if hostname and (len(hostname) > 253 or not _HOSTNAME_RE.fullmatch(hostname)):
        raise ValueError("Имя хоста: латиница, цифры, - и точки")
    return {"host_ip": addr, "host_mask": mask, "host_gw": gw,
            "host_dns": ", ".join(dns), "host_hostname": hostname}

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    ip          TEXT PRIMARY KEY,
    mac         TEXT,
    vendor      TEXT,
    product     TEXT,
    data        TEXT NOT NULL,
    warnings    TEXT NOT NULL DEFAULT '[]',
    online      INTEGER NOT NULL DEFAULT 1,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scans (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    started   REAL NOT NULL,
    finished  REAL,
    targets   TEXT NOT NULL,
    found     INTEGER,
    new       INTEGER,
    error     TEXT
);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user',
    created       REAL NOT NULL,
    updated       REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_hosts (
    user_id INTEGER NOT NULL,
    ip      TEXT NOT NULL,
    PRIMARY KEY (user_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_user_hosts_ip ON user_hosts(ip);
CREATE TABLE IF NOT EXISTS creds (
    ip        TEXT PRIMARY KEY,
    username  TEXT NOT NULL,
    password  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_addresses (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    bmc_ip    TEXT NOT NULL,
    role      TEXT NOT NULL DEFAULT 'host',
    ip        TEXT,
    hostname  TEXT NOT NULL DEFAULT '',
    mac       TEXT,
    source    TEXT NOT NULL DEFAULT 'manual',
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS switches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ip             TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL DEFAULT '',
    vendor         TEXT NOT NULL DEFAULT '',
    model          TEXT NOT NULL DEFAULT '',
    serial         TEXT NOT NULL DEFAULT '',
    os_version     TEXT NOT NULL DEFAULT '',
    sys_name       TEXT NOT NULL DEFAULT '',
    location       TEXT NOT NULL DEFAULT '',
    community      TEXT NOT NULL DEFAULT '',
    snmp_version   TEXT NOT NULL DEFAULT '2c',
    snmp_user      TEXT NOT NULL DEFAULT '',
    snmp_auth_proto TEXT NOT NULL DEFAULT 'SHA',
    snmp_auth_pass TEXT NOT NULL DEFAULT '',
    snmp_priv_proto TEXT NOT NULL DEFAULT 'AES',
    snmp_priv_pass TEXT NOT NULL DEFAULT '',
    enabled        INTEGER NOT NULL DEFAULT 1,
    last_seen      REAL,
    last_error     TEXT,
    created        REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sensors (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ip             TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL DEFAULT '',
    location       TEXT NOT NULL DEFAULT '',
    community      TEXT NOT NULL DEFAULT '',
    snmp_version   TEXT NOT NULL DEFAULT '2c',
    enabled        INTEGER NOT NULL DEFAULT 1,
    model          TEXT NOT NULL DEFAULT '',
    sys_name       TEXT NOT NULL DEFAULT '',
    temperature    REAL,
    humidity       REAL,
    voltage        REAL,
    last_seen      REAL,
    last_error     TEXT,
    created        REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ip                TEXT NOT NULL UNIQUE,
    name              TEXT NOT NULL DEFAULT '',
    location          TEXT NOT NULL DEFAULT '',
    community         TEXT NOT NULL DEFAULT '',
    snmp_version      TEXT NOT NULL DEFAULT '2c',
    enabled           INTEGER NOT NULL DEFAULT 1,
    manufacturer      TEXT NOT NULL DEFAULT '',
    model             TEXT NOT NULL DEFAULT '',
    firmware          TEXT NOT NULL DEFAULT '',
    sys_name          TEXT NOT NULL DEFAULT '',
    load_watts        REAL,
    load_percent      REAL,
    load_va           REAL,
    load_estimated    INTEGER NOT NULL DEFAULT 0,
    nominal_watts     REAL,
    input_voltage     REAL,
    output_voltage    REAL,
    output_frequency  REAL,
    battery_capacity  REAL,
    battery_runtime   REAL,
    battery_status    TEXT NOT NULL DEFAULT '',
    output_source     TEXT NOT NULL DEFAULT '',
    last_seen         REAL,
    last_error        TEXT,
    created           REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS switch_ports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    switch_id   INTEGER NOT NULL,
    if_index    INTEGER NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    alias       TEXT NOT NULL DEFAULT '',
    speed_mbps  INTEGER NOT NULL DEFAULT 0,
    admin_up    INTEGER NOT NULL DEFAULT 1,
    oper_up     INTEGER NOT NULL DEFAULT 0,
    mac         TEXT,
    is_uplink   INTEGER NOT NULL DEFAULT 0,
    mac_count   INTEGER NOT NULL DEFAULT 0,
    fdb_vlans   TEXT NOT NULL DEFAULT '[]',
    in_octets   INTEGER NOT NULL DEFAULT 0,
    out_octets  INTEGER NOT NULL DEFAULT 0,
    in_errors   INTEGER NOT NULL DEFAULT 0,
    out_errors  INTEGER NOT NULL DEFAULT 0,
    in_discards INTEGER NOT NULL DEFAULT 0,
    out_discards INTEGER NOT NULL DEFAULT 0,
    continuity  INTEGER NOT NULL DEFAULT 0,
    updated_at  REAL,
    UNIQUE(switch_id, if_index)
);
CREATE TABLE IF NOT EXISTS mac_table (
    switch_id INTEGER NOT NULL,
    if_index  INTEGER NOT NULL,
    vlan      INTEGER NOT NULL DEFAULT 0,
    mac       TEXT NOT NULL,
    seen_at   REAL NOT NULL,
    PRIMARY KEY (switch_id, if_index, vlan, mac)
);
CREATE TABLE IF NOT EXISTS port_counters (
    ts          REAL NOT NULL,
    switch_id   INTEGER NOT NULL,
    if_index    INTEGER NOT NULL,
    in_octets   INTEGER NOT NULL,
    out_octets  INTEGER NOT NULL,
    in_errors   INTEGER NOT NULL,
    out_errors  INTEGER NOT NULL,
    in_discards INTEGER NOT NULL,
    out_discards INTEGER NOT NULL,
    oper_up     INTEGER NOT NULL,
    speed_mbps  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_port_counters_ts ON port_counters(ts);
CREATE TABLE IF NOT EXISTS power_samples (
    ts     REAL NOT NULL,
    ip     TEXT NOT NULL,
    watts  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_power_samples_ip_ts ON power_samples(ip, ts);
CREATE INDEX IF NOT EXISTS idx_power_samples_ts ON power_samples(ts);
"""


def _ip_key(ip: str) -> tuple:
    try:
        return (0, tuple(int(x) for x in ip.split(".")))
    except ValueError:
        return (1, (ip,))


class Storage:
    def __init__(self, path: str):
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self._lock = threading.Lock()
        self._auth_cache: dict[bytes, tuple[float, dict | None, int]] = {}
        self._auth_salt = secrets.token_bytes(32)
        self._users_gen = 0
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(hosts)")}
        for name, ddl in (("info", "TEXT"), ("info_at", "REAL"), ("info_error", "TEXT"),
                          ("name", "TEXT NOT NULL DEFAULT ''"),
                          ("host_ip", "TEXT"), ("host_mask", "TEXT"), ("host_gw", "TEXT"),
                          ("host_dns", "TEXT"), ("host_hostname", "TEXT"),
                          ("rack", "TEXT NOT NULL DEFAULT ''")):
            if name not in cols:
                self.db.execute(f"ALTER TABLE hosts ADD COLUMN {name} {ddl}")
        scols = {r[1] for r in self.db.execute("PRAGMA table_info(switches)")}
        if "location" not in scols:
            self.db.execute("ALTER TABLE switches ADD COLUMN location TEXT NOT NULL DEFAULT ''")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_mac_table_mac ON mac_table(mac)")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_host_addresses_bmc ON host_addresses(bmc_ip)")
        self.db.commit()
        self._last_prune = 0.0
        try:  # в базе лежат пароли BMC
            os.chmod(path, 0o600)
        except OSError:
            pass

    def start_scan(self, targets: list[str]) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO scans (started, targets) VALUES (?, ?)", (time.time(), json.dumps(targets))
            )
            self.db.commit()
            return cur.lastrowid

    def finish_scan(self, scan_id: int, targets: list[str], results: list[HostResult] | None, error: str | None = None) -> None:
        now = time.time()
        new = 0
        with self._lock:
            if results is not None:
                found_ips = set()
                for h in results:
                    found_ips.add(h.ip)
                    d = h.to_dict()
                    exists = self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (h.ip,)).fetchone()
                    if not exists:
                        new += 1
                    self.db.execute(
                        """INSERT INTO hosts (ip, mac, vendor, product, data, online, first_seen, last_seen)
                           VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                           ON CONFLICT(ip) DO UPDATE SET
                             mac=COALESCE(excluded.mac, hosts.mac), vendor=COALESCE(excluded.vendor, hosts.vendor),
                             product=COALESCE(excluded.product, hosts.product), data=excluded.data,
                             online=1, last_seen=excluded.last_seen""",
                        (h.ip, h.mac, h.vendor, h.product, json.dumps(d, ensure_ascii=False),
                         now, now),
                    )
                # хосты из просканированных сетей, которые не ответили, — offline
                for row in self.db.execute("SELECT ip FROM hosts WHERE online=1").fetchall():
                    if row["ip"] not in found_ips and target_contains(targets, row["ip"]):
                        self.db.execute("UPDATE hosts SET online=0 WHERE ip=?", (row["ip"],))
            self.db.execute(
                "UPDATE scans SET finished=?, found=?, new=?, error=? WHERE id=?",
                (now, len(results) if results is not None else None, new, error, scan_id),
            )
            self.db.commit()

    def hosts(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT h.*, c.username AS bmc_user, (c.ip IS NOT NULL) AS has_creds
                   FROM hosts h LEFT JOIN creds c ON c.ip = h.ip"""
            ).fetchall()
            addr_rows = self._all_addresses_locked()
            links = self._all_links_locked()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"])
            d.pop("warnings", None)
            d["info"] = json.loads(d["info"]) if d["info"] else None
            d["has_creds"] = bool(d["has_creds"])
            d["addresses"] = addr_rows.get(d["ip"], [])
            d["links"] = links.get(d["ip"], [])
            out.append(d)
        out.sort(key=lambda h: _ip_key(h["ip"]))
        return out

    def _all_addresses_locked(self) -> dict[str, list[dict]]:
        res: dict[str, list[dict]] = {}
        seen: set[tuple] = set()
        for r in self.db.execute("SELECT bmc_ip, role, ip, hostname, mac, source, first_seen, last_seen "
                                 "FROM host_addresses ORDER BY role, source, id").fetchall():
            d = dict(r)
            bmc = d.pop("bmc_ip")
            key = (bmc, d["role"], d["mac"]) if d.get("mac") else (bmc, d["role"], d["source"], d["ip"])
            if key in seen:  # один и тот же MAC из ARP и Redfish показываем один раз
                continue
            seen.add(key)
            res.setdefault(bmc, []).append(d)
        return res

    def _all_links_locked(self) -> dict[str, list[dict]]:
        rows = self.db.execute(
            """SELECT a.bmc_ip, a.role AS addr_role, a.mac AS addr_mac, a.source, a.ip AS addr_ip,
                      s.id AS switch_id, s.name AS switch_name, s.ip AS switch_ip, s.vendor AS switch_vendor,
                      p.if_index, p.name AS port_name, p.alias AS port_alias, p.is_uplink, p.mac_count,
                      p.oper_up, p.speed_mbps, m.vlan, MAX(m.seen_at) AS seen_at
               FROM host_addresses a
               JOIN mac_table m ON m.mac = a.mac
               JOIN switch_ports p ON p.switch_id = m.switch_id AND p.if_index = m.if_index
               JOIN switches s ON s.id = m.switch_id
               WHERE a.mac IS NOT NULL AND a.mac != ''
               GROUP BY a.bmc_ip, a.role, a.mac, s.id, p.if_index, m.vlan
               ORDER BY p.is_uplink ASC, p.mac_count ASC, MAX(m.seen_at) DESC"""
        ).fetchall()
        res: dict[str, list[dict]] = {}
        for r in rows:
            d = dict(r)
            bmc = d.pop("bmc_ip")
            res.setdefault(bmc, []).append(d)
        return res

    def set_meta(self, ip: str, name: str | None = None, note: str | None = None,
                 rack: str | None = None) -> bool:
        """Название, комментарий и стойка сервера; None — поле не менять."""
        sets, args = [], []
        if name is not None:
            sets.append("name=?"); args.append(name.strip()[:100])
        if note is not None:
            sets.append("note=?"); args.append(note.strip()[:500])
        if rack is not None:
            sets.append("rack=?"); args.append(rack.strip()[:60])
        with self._lock:
            if not sets:
                return self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone() is not None
            cur = self.db.execute(f"UPDATE hosts SET {', '.join(sets)} WHERE ip=?", (*args, ip))
            self.db.commit()
            return cur.rowcount > 0

    def delete_host(self, ip: str) -> bool:
        with self._lock:
            self.db.execute("DELETE FROM creds WHERE ip=?", (ip,))
            self.db.execute("DELETE FROM user_hosts WHERE ip=?", (ip,))
            self.db.execute("DELETE FROM host_addresses WHERE bmc_ip=?", (ip,))
            self.db.execute("DELETE FROM power_samples WHERE ip=?", (ip,))
            cur = self.db.execute("DELETE FROM hosts WHERE ip=?", (ip,))
            self.db.commit()
            return cur.rowcount > 0

    # --- пользователи панели и назначение серверов ---

    def _user_hosts_locked(self, user_id: int) -> list[str]:
        rows = self.db.execute("SELECT ip FROM user_hosts WHERE user_id=?", (user_id,)).fetchall()
        return sorted((r["ip"] for r in rows), key=_ip_key)

    def users(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT id, username, role, created, updated FROM users ORDER BY username COLLATE NOCASE"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["servers"] = self._user_hosts_locked(d["id"])
                out.append(d)
            return out

    def user_count(self) -> int:
        with self._lock:
            return int(self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def get_user(self, user_id: int | None = None, username: str | None = None) -> dict | None:
        with self._lock:
            if user_id is not None:
                r = self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            elif username is not None:
                r = self.db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
            else:
                return None
            return dict(r) if r else None

    def authenticate_user(self, username: str, password: str) -> dict | None:
        uname = (username or "").strip()
        key = hmac.new(self._auth_salt, f"{uname.lower()}\0{password}".encode("utf-8"),
                       hashlib.sha256).digest()
        for _ in range(2):
            now = time.time()
            with self._lock:
                cached = self._auth_cache.get(key)
                if cached and cached[0] > now and cached[2] == self._users_gen:
                    hit = cached[1]
                    return dict(hit) if hit else None
                gen = self._users_gen
                row = self.db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE",
                                      (uname,)).fetchone()
                if row:
                    row = dict(row)
            if row:
                verified = verify_password(password, row["password_hash"])
            else:
                # Выравниваем время ответа для несуществующего логина.
                verify_password(password, _DUMMY_HASH)
                verified = False
            hit = ({"id": row["id"], "username": row["username"], "role": row["role"],
                    "admin": row["role"] == "admin"} if verified else None)
            with self._lock:
                if self._users_gen != gen:
                    continue  # пользователя изменили во время проверки — повторяем
                if len(self._auth_cache) > 1000:
                    self._auth_cache = {k: v for k, v in self._auth_cache.items()
                                        if v[0] > now and v[2] == self._users_gen}
                    if len(self._auth_cache) > 1000:
                        self._auth_cache.clear()
                self._auth_cache[key] = (now + _AUTH_CACHE_TTL, hit, gen)
                return dict(hit) if hit else None
        return None

    def _valid_username(self, username: str) -> str | None:
        u = (username or "").strip()
        if not _USERNAME_RE.fullmatch(u):
            return None
        return u

    def _valid_password(self, password: str | None) -> bool:
        return isinstance(password, str) and 8 <= len(password) <= 256

    def _normalize_servers_locked(self, ips) -> list[str]:
        if ips is None:
            return []
        if not isinstance(ips, (list, tuple)):
            raise ValueError("servers: нужен список IP")
        clean: list[str] = []
        for x in ips:
            if not isinstance(x, str):
                raise ValueError("servers: нужен список IP")
            ip = x.strip()
            if ip and ip not in clean:
                clean.append(ip)
        if clean:
            marks = ",".join("?" for _ in clean)
            known = {r["ip"] for r in self.db.execute(f"SELECT ip FROM hosts WHERE ip IN ({marks})", clean)}
            missing = [ip for ip in clean if ip not in known]
            if missing:
                raise ValueError(f"Сервер не найден: {', '.join(missing[:5])}")
        return sorted(clean, key=_ip_key)

    def create_user(self, username: str, password: str, role: str = "user",
                    servers=None) -> tuple[bool, str, int | None]:
        u = self._valid_username(username)
        if not u:
            return False, "Логин: 2–64 символа, латиница, цифры, . _ @ -", None
        if not self._valid_password(password):
            return False, "Пароль: от 8 до 256 символов", None
        if role not in ("admin", "user"):
            return False, "Роль: admin или user", None
        try:
            pw_hash = hash_password(password)
        except Exception:
            return False, "Не удалось сохранить пароль", None
        now = time.time()
        with self._lock:
            if self.db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (u,)).fetchone():
                return False, "Пользователь с таким логином уже есть", None
            try:
                targets = self._normalize_servers_locked(servers)
            except ValueError as e:
                return False, str(e), None
            cur = self.db.execute(
                "INSERT INTO users (username, password_hash, role, created, updated) VALUES (?, ?, ?, ?, ?)",
                (u, pw_hash, role, now, now),
            )
            uid = cur.lastrowid
            self.db.executemany("INSERT INTO user_hosts (user_id, ip) VALUES (?, ?)",
                                [(uid, ip) for ip in targets])
            self.db.commit()
            self._users_gen += 1
            self._auth_cache.clear()
        return True, "Пользователь создан", uid

    def update_user(self, user_id: int, username: str | None = None, password: str | None = None,
                    role: str | None = None, servers=_UNSET,
                    config_admin: bool = False) -> tuple[bool, str]:
        new_pw_hash = None
        if password is not None and password != "":
            if not self._valid_password(password):
                return False, "Пароль: от 8 до 256 символов"
            new_pw_hash = hash_password(password)
        with self._lock:
            row = self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                return False, "Пользователь не найден"
            sets, args = [], []
            if username is not None:
                u = self._valid_username(username)
                if not u:
                    return False, "Логин: 2–64 символа, латиница, цифры, . _ @ -"
                dup = self.db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE AND id != ?",
                                      (u, user_id)).fetchone()
                if dup:
                    return False, "Пользователь с таким логином уже есть"
                sets.append("username=?"); args.append(u)
            if new_pw_hash is not None:
                sets.append("password_hash=?"); args.append(new_pw_hash)
            if role is not None:
                if role not in ("admin", "user"):
                    return False, "Роль: admin или user"
                if row["role"] == "admin" and role != "admin" and not config_admin:
                    cnt = int(self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0])
                    if cnt <= 1:
                        return False, "Нельзя снять права администратора с последнего администратора"
                sets.append("role=?"); args.append(role)
            if servers is not _UNSET:
                try:
                    targets = self._normalize_servers_locked(servers)
                except ValueError as e:
                    return False, str(e)
            if sets:
                sets.append("updated=?"); args.append(time.time())
                self.db.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", (*args, user_id))
            if servers is not _UNSET:
                self.db.execute("DELETE FROM user_hosts WHERE user_id=?", (user_id,))
                self.db.executemany("INSERT INTO user_hosts (user_id, ip) VALUES (?, ?)",
                                    [(user_id, ip) for ip in targets])
            self.db.commit()
            self._users_gen += 1
            self._auth_cache.clear()
        return True, "Сохранено"

    def delete_user(self, user_id: int, config_admin: bool = False) -> tuple[bool, str]:
        with self._lock:
            row = self.db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                return False, "Пользователь не найден"
            if row["role"] == "admin" and not config_admin:
                cnt = int(self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0])
                if cnt <= 1:
                    return False, "Нельзя удалить последнего администратора"
            self.db.execute("DELETE FROM user_hosts WHERE user_id=?", (user_id,))
            self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
            self.db.commit()
            self._users_gen += 1
            self._auth_cache.clear()
        return True, "Пользователь удалён"

    def user_hosts(self, user_id: int) -> list[str]:
        with self._lock:
            return self._user_hosts_locked(user_id)

    def set_user_hosts(self, user_id: int, ips) -> tuple[bool, str]:
        return self.update_user(user_id, servers=ips)

    # --- сетевая адресация серверов (host IPv4) и MAC ---

    def set_host_network(self, bmc_ip: str, fields: dict, source: str = "manual") -> str | None:
        """Задаёт вручную сеть сервера (IP/маску/шлюз/DNS/hostname). Возвращает текст ошибки или None."""
        try:
            clean = validate_host_network(fields)
        except ValueError as e:
            return str(e)
        now = time.time()
        with self._lock:
            if not self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (bmc_ip,)).fetchone():
                return "Хост не найден"
            if clean["host_ip"]:
                conflict = self.db.execute(
                    "SELECT ip FROM hosts WHERE host_ip=? AND ip != ?", (clean["host_ip"], bmc_ip)
                ).fetchone()
                if conflict:
                    return f"IP {clean['host_ip']} уже назначен серверу {conflict['ip']}"
                bmc_conflict = self.db.execute(
                    "SELECT ip FROM hosts WHERE ip=? AND ip != ?", (clean["host_ip"], bmc_ip)
                ).fetchone()
                if bmc_conflict:
                    return f"IP {clean['host_ip']} — это адрес BMC {bmc_conflict['ip']}"
            self.db.execute(
                "UPDATE hosts SET host_ip=?, host_mask=?, host_gw=?, host_dns=?, host_hostname=? WHERE ip=?",
                (clean["host_ip"] or None, clean["host_mask"] or None, clean["host_gw"] or None,
                 clean["host_dns"] or None, clean["host_hostname"] or None, bmc_ip),
            )
            # Строку с IPv4 хоста заменяем; найденные MAC сетевых карт сохраняем.
            self.db.execute("DELETE FROM host_addresses WHERE bmc_ip=? AND role='host' AND mac IS NULL", (bmc_ip,))
            self.db.execute(
                "UPDATE host_addresses SET ip=? WHERE bmc_ip=? AND role='host' AND mac IS NOT NULL",
                (clean["host_ip"] or None, bmc_ip),
            )
            if clean["host_ip"]:
                self.db.execute(
                    "INSERT INTO host_addresses (bmc_ip, role, ip, hostname, mac, source, first_seen, last_seen) "
                    "VALUES (?, 'host', ?, ?, NULL, ?, ?, ?)",
                    (bmc_ip, clean["host_ip"], clean["host_hostname"], source, now, now),
                )
            self.db.commit()
        return None

    def get_host_network(self, bmc_ip: str) -> dict:
        with self._lock:
            row = self.db.execute(
                "SELECT host_ip, host_mask, host_gw, host_dns, host_hostname FROM hosts WHERE ip=?", (bmc_ip,)
            ).fetchone()
        if not row:
            return {}
        return {k: (row[k] or "") for k in ("host_ip", "host_mask", "host_gw", "host_dns", "host_hostname")}

    def set_host_address(self, bmc_ip: str, role: str, mac: str, source: str,
                         ip: str | None = None, hostname: str = "", replace: bool = True) -> None:
        """Сохраняет найденный MAC (хостового NIC или BMC) для сервера."""
        mac = norm_mac(mac)
        if not mac:
            return
        now = time.time()
        with self._lock:
            if role != "host" or replace:
                self.db.execute(
                    "DELETE FROM host_addresses WHERE bmc_ip=? AND role=? AND source=? AND mac IS NOT NULL "
                    "AND mac != ?", (bmc_ip, role, source, mac))
            row = self.db.execute(
                "SELECT id FROM host_addresses WHERE bmc_ip=? AND role=? AND source=? AND mac IS ?",
                (bmc_ip, role, source, mac),
            ).fetchone()
            if row:
                self.db.execute(
                    "UPDATE host_addresses SET ip=COALESCE(?, ip), hostname=CASE WHEN ?!='' THEN ? ELSE hostname END, "
                    "last_seen=? WHERE id=?",
                    (ip, hostname, hostname, now, row["id"]),
                )
            else:
                self.db.execute(
                    "INSERT INTO host_addresses (bmc_ip, role, ip, hostname, mac, source, first_seen, last_seen) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (bmc_ip, role, ip, hostname, mac, source, now, now),
                )
            self.db.commit()

    def clear_host_addresses(self, bmc_ip: str, role: str, source: str) -> None:
        with self._lock:
            self.db.execute(
                "DELETE FROM host_addresses WHERE bmc_ip=? AND role=? AND source=?", (bmc_ip, role, source))
            self.db.commit()

    def hosts_with_host_ip(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT ip, mac, host_ip, host_hostname, name FROM hosts WHERE host_ip IS NOT NULL AND host_ip != ''"
            ).fetchall()
        return [dict(r) for r in rows]

    def hosts_for_resolve(self, ips: list[str] | None = None, only_with_ip: bool = False) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT ip, mac, host_ip, host_hostname, name FROM hosts").fetchall()
        out = [dict(r) for r in rows]
        if only_with_ip:
            out = [r for r in out if r.get("host_ip")]
        if ips is not None:
            wanted = set(ips)
            out = [r for r in out if r["ip"] in wanted]
        return out

    def host_brief(self, ip: str) -> dict:
        with self._lock:
            row = self.db.execute(
                "SELECT ip, mac, host_ip, host_hostname, name FROM hosts WHERE ip=?", (ip,)
            ).fetchone()
        return dict(row) if row else {}

    # --- коммутаторы ---

    @staticmethod
    def _clean_switch(data: dict) -> tuple[bool, str, dict | None]:
        ip = str(data.get("ip") or "").strip()
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return False, "Нужен IPv4-адрес коммутатора", None
        name = str(data.get("name") or "").strip()[:100]
        location = str(data.get("location") or "").strip()[:100]
        version = str(data.get("snmp_version") or "2c").lower().replace("v", "")
        if version not in ("2c", "1", "3"):
            return False, "SNMP-версия: 2c или 3", None
        version = "2c" if version == "1" else version
        auth_proto = str(data.get("snmp_auth_proto") or "SHA").upper()
        priv_proto = str(data.get("snmp_priv_proto") or "AES").upper()
        if auth_proto not in SNMP_AUTH_PROTOS:
            return False, "SNMPv3 auth-протокол: " + ", ".join(SNMP_AUTH_PROTOS), None
        if priv_proto not in SNMP_PRIV_PROTOS:
            return False, "SNMPv3 priv-протокол: " + ", ".join(SNMP_PRIV_PROTOS), None
        for field in ("snmp_user", "snmp_auth_pass", "snmp_priv_pass", "community"):
            if any(ch in str(data.get(field) or "") for ch in ("\n", "\r", "\x00")):
                return False, "Недопустимые символы в учётных данных SNMP", None
        return True, "", {
            "ip": ip,
            "name": name,
            "location": location,
            "community": str(data.get("community") or "")[:128],
            "snmp_version": version,
            "snmp_user": str(data.get("snmp_user") or "")[:128],
            "snmp_auth_proto": auth_proto,
            "snmp_auth_pass": str(data.get("snmp_auth_pass") or "")[:256],
            "snmp_priv_proto": priv_proto,
            "snmp_priv_pass": str(data.get("snmp_priv_pass") or "")[:256],
        }

    def add_switch(self, data: dict) -> tuple[bool, str, int | None]:
        ok, err, clean = self._clean_switch(data)
        if not ok or clean is None:
            return False, err, None
        with self._lock:
            if self.db.execute("SELECT 1 FROM switches WHERE ip=?", (clean["ip"],)).fetchone():
                return False, "Коммутатор с таким IP уже добавлен", None
            cur = self.db.execute(
                """INSERT INTO switches (ip, name, location, community, snmp_version, snmp_user,
                       snmp_auth_proto, snmp_auth_pass, snmp_priv_proto, snmp_priv_pass, created)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (clean["ip"], clean["name"], clean["location"], clean["community"], clean["snmp_version"],
                 clean["snmp_user"], clean["snmp_auth_proto"], clean["snmp_auth_pass"],
                 clean["snmp_priv_proto"], clean["snmp_priv_pass"], time.time()),
            )
            self.db.commit()
            return True, "Коммутатор добавлен", cur.lastrowid

    def update_switch(self, switch_id: int, data: dict) -> tuple[bool, str]:
        """Обновляет коммутатор. Пустые SNMP-пароли и community оставляют прежние значения."""
        with self._lock:
            row = self.db.execute("SELECT * FROM switches WHERE id=?", (switch_id,)).fetchone()
        if not row:
            return False, "Коммутатор не найден"
        cur = dict(row)
        merged = {k: cur.get(k) or "" for k in (
            "ip", "name", "location", "snmp_version", "snmp_auth_proto", "snmp_priv_proto",
            "snmp_user", "snmp_auth_pass", "community", "snmp_priv_pass")}
        for key in ("ip", "name", "location", "snmp_version", "snmp_user", "snmp_auth_proto", "snmp_priv_proto"):
            if key in data and data[key] is not None:
                merged[key] = data[key]
        for key in ("community", "snmp_auth_pass", "snmp_priv_pass"):
            if key in data and data[key] is not None and str(data[key]) != "":
                merged[key] = data[key]
        ok, err, clean = self._clean_switch(merged)
        if not ok or clean is None:
            return False, err
        with self._lock:
            if self.db.execute("SELECT 1 FROM switches WHERE ip=? AND id!=?", (clean["ip"], switch_id)).fetchone():
                return False, "Коммутатор с таким IP уже добавлен"
            self.db.execute(
                """UPDATE switches SET ip=?, name=?, location=?, community=?, snmp_version=?, snmp_user=?,
                          snmp_auth_proto=?, snmp_auth_pass=?, snmp_priv_proto=?, snmp_priv_pass=?
                   WHERE id=?""",
                (clean["ip"], clean["name"], clean["location"], clean["community"], clean["snmp_version"],
                 clean["snmp_user"], clean["snmp_auth_proto"], clean["snmp_auth_pass"],
                 clean["snmp_priv_proto"], clean["snmp_priv_pass"], switch_id),
            )
            self.db.commit()
        return True, "Коммутатор сохранён"

    def delete_switch(self, switch_id: int) -> bool:
        with self._lock:
            for table in ("mac_table", "switch_ports", "port_counters"):
                self.db.execute(f"DELETE FROM {table} WHERE switch_id=?", (switch_id,))
            cur = self.db.execute("DELETE FROM switches WHERE id=?", (switch_id,))
            self.db.commit()
            return cur.rowcount > 0

    def get_switch(self, switch_id: int, secrets: bool = True) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM switches WHERE id=?", (switch_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        if not secrets:
            d.pop("community", None)
            d.pop("snmp_auth_pass", None)
            d.pop("snmp_priv_pass", None)
        return d

    def switches(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT s.id, s.ip, s.name, s.location, s.vendor, s.model, s.serial, s.os_version, s.sys_name,
                          s.snmp_version, s.snmp_user, s.snmp_auth_proto, s.snmp_priv_proto,
                          s.enabled, s.last_seen, s.last_error, s.created,
                          (SELECT COUNT(*) FROM switch_ports p WHERE p.switch_id=s.id) AS ports_total,
                          (SELECT COUNT(*) FROM switch_ports p WHERE p.switch_id=s.id AND p.oper_up=1) AS ports_up,
                          (SELECT COUNT(*) FROM switch_ports p WHERE p.switch_id=s.id AND p.is_uplink=1) AS uplinks,
                          (SELECT COUNT(*) FROM mac_table m WHERE m.switch_id=s.id) AS mac_count
                   FROM switches s ORDER BY s.id"""
            ).fetchall()
        return [dict(r) for r in rows]

    def save_switch_poll(self, switch_id: int, data: dict) -> None:
        now = time.time()
        ports = data.get("ports") or []
        fdb = data.get("fdb") or []
        with self._lock:
            try:
                self.db.execute(
                    """UPDATE switches SET vendor=?, model=?, serial=?, os_version=?, sys_name=?,
                              last_seen=?, last_error=NULL WHERE id=?""",
                    (data.get("vendor", ""), data.get("model", ""), data.get("serial", ""),
                     data.get("os_version", ""), data.get("sys_name", ""), now, switch_id),
                )
                seen_idx = set()
                for p in ports:
                    seen_idx.add(p["if_index"])
                    self.db.execute(
                        """INSERT INTO switch_ports (switch_id, if_index, name, alias, speed_mbps, admin_up, oper_up,
                               mac, is_uplink, mac_count, fdb_vlans, in_octets, out_octets, in_errors, out_errors,
                               in_discards, out_discards, continuity, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(switch_id, if_index) DO UPDATE SET
                             name=excluded.name, alias=excluded.alias, speed_mbps=excluded.speed_mbps,
                             admin_up=excluded.admin_up, oper_up=excluded.oper_up, mac=excluded.mac,
                             is_uplink=excluded.is_uplink, mac_count=excluded.mac_count,
                             fdb_vlans=excluded.fdb_vlans, in_octets=excluded.in_octets,
                             out_octets=excluded.out_octets, in_errors=excluded.in_errors,
                             out_errors=excluded.out_errors, in_discards=excluded.in_discards,
                             out_discards=excluded.out_discards, continuity=excluded.continuity,
                             updated_at=excluded.updated_at""",
                        (switch_id, p["if_index"], p.get("name", ""), p.get("alias", ""),
                         p.get("speed_mbps", 0), int(bool(p.get("admin_up", True))), int(bool(p.get("oper_up"))),
                         p.get("mac"), int(bool(p.get("is_uplink"))), p.get("mac_count", 0),
                         json.dumps(p.get("fdb_vlans") or []), p.get("in_octets", 0), p.get("out_octets", 0),
                         p.get("in_errors", 0), p.get("out_errors", 0), p.get("in_discards", 0),
                         p.get("out_discards", 0), p.get("continuity", 0), now),
                    )
                    self.db.execute(
                        """INSERT INTO port_counters (ts, switch_id, if_index, in_octets, out_octets,
                               in_errors, out_errors, in_discards, out_discards, oper_up, speed_mbps)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (now, switch_id, p["if_index"], p.get("in_octets", 0), p.get("out_octets", 0),
                         p.get("in_errors", 0), p.get("out_errors", 0), p.get("in_discards", 0),
                         p.get("out_discards", 0), int(bool(p.get("oper_up"))), p.get("speed_mbps", 0)),
                    )
                if seen_idx:
                    marks = ",".join("?" * len(seen_idx))
                    self.db.execute(
                        f"DELETE FROM switch_ports WHERE switch_id=? AND if_index NOT IN ({marks})",
                        (switch_id, *sorted(seen_idx)),
                    )
                else:
                    self.db.execute("DELETE FROM switch_ports WHERE switch_id=?", (switch_id,))
                self.db.execute("DELETE FROM mac_table WHERE switch_id=?", (switch_id,))
                self.db.executemany(
                    "INSERT OR REPLACE INTO mac_table (switch_id, if_index, vlan, mac, seen_at) VALUES (?, ?, ?, ?, ?)",
                    [(switch_id, r["if_index"], r.get("vlan", 0), r["mac"], now) for r in fdb if r.get("mac")],
                )
                if now - self._last_prune > 3600:
                    self.db.execute("DELETE FROM port_counters WHERE ts < ?", (now - 30 * 86400,))
                    self._last_prune = now
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise

    def set_switch_error(self, switch_id: int, error: str) -> None:
        with self._lock:
            self.db.execute("UPDATE switches SET last_error=? WHERE id=?", (error[:500], switch_id))
            self.db.commit()

    # --- датчики температуры и влажности ---

    @staticmethod
    def _clean_sensor(data: dict) -> tuple[bool, str, dict | None]:
        ip = str(data.get("ip") or "").strip()
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return False, "Нужен IPv4-адрес датчика", None
        name = str(data.get("name") or "").strip()[:100]
        location = str(data.get("location") or "").strip()[:100]
        version = str(data.get("snmp_version") or "1").lower().replace("v", "")
        if version not in ("1", "2c", "3"):
            return False, "SNMP-версия: 1, 2c или 3", None
        if any(ch in str(data.get("community") or "") for ch in ("\n", "\r", "\x00")):
            return False, "Недопустимые символы в community", None
        return True, "", {
            "ip": ip,
            "name": name,
            "location": location,
            "community": str(data.get("community") or "")[:128],
            "snmp_version": version,
        }

    def add_sensor(self, data: dict) -> tuple[bool, str, int | None]:
        ok, err, clean = self._clean_sensor(data)
        if not ok or clean is None:
            return False, err, None
        with self._lock:
            if self.db.execute("SELECT 1 FROM sensors WHERE ip=?", (clean["ip"],)).fetchone():
                return False, "Датчик с таким IP уже добавлен", None
            cur = self.db.execute(
                """INSERT INTO sensors (ip, name, location, community, snmp_version, created)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (clean["ip"], clean["name"], clean["location"], clean["community"],
                 clean["snmp_version"], time.time()),
            )
            self.db.commit()
            return True, "Датчик добавлен", cur.lastrowid

    def update_sensor(self, sensor_id: int, data: dict) -> tuple[bool, str]:
        """Обновляет датчик. Пустое community оставляет прежнее значение."""
        with self._lock:
            row = self.db.execute("SELECT * FROM sensors WHERE id=?", (sensor_id,)).fetchone()
        if not row:
            return False, "Датчик не найден"
        cur = dict(row)
        merged = {k: cur.get(k) or "" for k in ("ip", "name", "location", "snmp_version", "community")}
        for key in ("ip", "name", "location", "snmp_version"):
            if key in data and data[key] is not None:
                merged[key] = data[key]
        if data.get("community") is not None and str(data["community"]) != "":
            merged["community"] = data["community"]
        ok, err, clean = self._clean_sensor(merged)
        if not ok or clean is None:
            return False, err
        with self._lock:
            if self.db.execute("SELECT 1 FROM sensors WHERE ip=? AND id!=?", (clean["ip"], sensor_id)).fetchone():
                return False, "Датчик с таким IP уже добавлен"
            self.db.execute(
                """UPDATE sensors SET ip=?, name=?, location=?, community=?, snmp_version=?
                   WHERE id=?""",
                (clean["ip"], clean["name"], clean["location"], clean["community"],
                 clean["snmp_version"], sensor_id),
            )
            self.db.commit()
        return True, "Датчик сохранён"

    def delete_sensor(self, sensor_id: int) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM sensors WHERE id=?", (sensor_id,))
            self.db.commit()
            return cur.rowcount > 0

    def get_sensor(self, sensor_id: int, secrets: bool = True) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM sensors WHERE id=?", (sensor_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        if not secrets:
            d.pop("community", None)
        return d

    def sensors(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT id, ip, name, location, snmp_version, enabled, model, sys_name,
                          temperature, humidity, voltage, last_seen, last_error, created
                   FROM sensors ORDER BY id"""
            ).fetchall()
        return [dict(r) for r in rows]

    def save_sensor_poll(self, sensor_id: int, data: dict) -> None:
        now = time.time()
        with self._lock:
            self.db.execute(
                """UPDATE sensors SET model=?, sys_name=?, temperature=?, humidity=?, voltage=?,
                          last_seen=?, last_error=NULL WHERE id=?""",
                (data.get("model", ""), data.get("sys_name", ""),
                 data.get("temperature"), data.get("humidity"), data.get("voltage"),
                 now, sensor_id),
            )
            self.db.commit()

    def set_sensor_error(self, sensor_id: int, error: str) -> None:
        with self._lock:
            self.db.execute("UPDATE sensors SET last_error=? WHERE id=?", (error[:500], sensor_id))
            self.db.commit()

    # --- ИБП (Eaton XUPS-MIB) ---

    @staticmethod
    def _clean_ups(data: dict) -> tuple[bool, str, dict | None]:
        ip = str(data.get("ip") or "").strip()
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return False, "Нужен IPv4-адрес ИБП", None
        name = str(data.get("name") or "").strip()[:100]
        location = str(data.get("location") or "").strip()[:100]
        version = str(data.get("snmp_version") or "2c").lower().replace("v", "")
        if version not in ("1", "2c", "3"):
            return False, "SNMP-версия: 1, 2c или 3", None
        if any(ch in str(data.get("community") or "") for ch in ("\n", "\r", "\x00")):
            return False, "Недопустимые символы в community", None
        return True, "", {
            "ip": ip,
            "name": name,
            "location": location,
            "community": str(data.get("community") or "")[:128],
            "snmp_version": version,
        }

    def add_ups(self, data: dict) -> tuple[bool, str, int | None]:
        ok, err, clean = self._clean_ups(data)
        if not ok or clean is None:
            return False, err, None
        with self._lock:
            if self.db.execute("SELECT 1 FROM ups WHERE ip=?", (clean["ip"],)).fetchone():
                return False, "ИБП с таким IP уже добавлен", None
            cur = self.db.execute(
                """INSERT INTO ups (ip, name, location, community, snmp_version, created)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (clean["ip"], clean["name"], clean["location"], clean["community"],
                 clean["snmp_version"], time.time()),
            )
            self.db.commit()
            return True, "ИБП добавлен", cur.lastrowid

    def update_ups(self, ups_id: int, data: dict) -> tuple[bool, str]:
        """Обновляет ИБП. Пустое community оставляет прежнее значение."""
        with self._lock:
            row = self.db.execute("SELECT * FROM ups WHERE id=?", (ups_id,)).fetchone()
        if not row:
            return False, "ИБП не найден"
        cur = dict(row)
        merged = {k: cur.get(k) or "" for k in ("ip", "name", "location", "snmp_version", "community")}
        for key in ("ip", "name", "location", "snmp_version"):
            if key in data and data[key] is not None:
                merged[key] = data[key]
        if data.get("community") is not None and str(data["community"]) != "":
            merged["community"] = data["community"]
        ok, err, clean = self._clean_ups(merged)
        if not ok or clean is None:
            return False, err
        with self._lock:
            if self.db.execute("SELECT 1 FROM ups WHERE ip=? AND id!=?", (clean["ip"], ups_id)).fetchone():
                return False, "ИБП с таким IP уже добавлен"
            self.db.execute(
                """UPDATE ups SET ip=?, name=?, location=?, community=?, snmp_version=?
                   WHERE id=?""",
                (clean["ip"], clean["name"], clean["location"], clean["community"],
                 clean["snmp_version"], ups_id),
            )
            self.db.commit()
        return True, "ИБП сохранён"

    def delete_ups(self, ups_id: int) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM ups WHERE id=?", (ups_id,))
            self.db.commit()
            return cur.rowcount > 0

    def get_ups(self, ups_id: int, secrets: bool = True) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM ups WHERE id=?", (ups_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        if not secrets:
            d.pop("community", None)
        return d

    def ups(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT id, ip, name, location, snmp_version, enabled,
                          manufacturer, model, firmware, sys_name,
                          load_watts, load_percent, load_va, load_estimated, nominal_watts,
                          input_voltage, output_voltage, output_frequency,
                          battery_capacity, battery_runtime, battery_status, output_source,
                          last_seen, last_error, created
                   FROM ups ORDER BY id"""
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["load_kw"] = round(d["load_watts"] / 1000.0, 4) if d.get("load_watts") is not None else None
            out.append(d)
        return out

    def save_ups_poll(self, ups_id: int, data: dict) -> None:
        now = time.time()
        with self._lock:
            self.db.execute(
                """UPDATE ups SET manufacturer=?, model=?, firmware=?, sys_name=?,
                          load_watts=?, load_percent=?, load_va=?, load_estimated=?, nominal_watts=?,
                          input_voltage=?, output_voltage=?, output_frequency=?,
                          battery_capacity=?, battery_runtime=?, battery_status=?, output_source=?,
                          last_seen=?, last_error=NULL WHERE id=?""",
                (data.get("manufacturer", ""), data.get("model", ""), data.get("firmware", ""),
                 data.get("sys_name", ""), data.get("load_watts"), data.get("load_percent"),
                 data.get("load_va"), int(bool(data.get("load_estimated"))), data.get("nominal_watts"),
                 data.get("input_voltage"), data.get("output_voltage"), data.get("output_frequency"),
                 data.get("battery_capacity"), data.get("battery_runtime"),
                 data.get("battery_status", ""), data.get("output_source", ""),
                 now, ups_id),
            )
            self.db.commit()

    def set_ups_error(self, ups_id: int, error: str) -> None:
        with self._lock:
            self.db.execute("UPDATE ups SET last_error=? WHERE id=?", (error[:500], ups_id))
            self.db.commit()

    def switch_ports(self, switch_id: int) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM switch_ports WHERE switch_id=? ORDER BY if_index", (switch_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["fdb_vlans"] = json.loads(d.get("fdb_vlans") or "[]")
            out.append(d)
        return out

    def switch_fdb(self, switch_id: int, limit: int = 2000) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT m.mac, m.vlan, m.if_index, m.seen_at, p.name AS port_name, p.alias AS port_alias,
                          p.is_uplink
                   FROM mac_table m LEFT JOIN switch_ports p
                     ON p.switch_id=m.switch_id AND p.if_index=m.if_index
                   WHERE m.switch_id=? ORDER BY m.if_index, m.vlan, m.mac LIMIT ?""",
                (switch_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def mac_lookup(self, mac: str) -> list[dict]:
        mac = norm_mac(mac)
        if not mac:
            return []
        with self._lock:
            rows = self.db.execute(
                """SELECT s.id AS switch_id, s.name AS switch_name, s.ip AS switch_ip, p.if_index,
                          p.name AS port_name, p.alias AS port_alias, p.is_uplink, m.vlan, m.seen_at
                   FROM mac_table m JOIN switches s ON s.id=m.switch_id
                   LEFT JOIN switch_ports p ON p.switch_id=m.switch_id AND p.if_index=m.if_index
                   WHERE m.mac=? ORDER BY p.is_uplink ASC, m.seen_at DESC""",
                (mac,),
            ).fetchall()
        return [dict(r) for r in rows]

    def host_exists(self, ip: str) -> bool:
        with self._lock:
            return self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone() is not None

    def set_creds(self, ip: str, username: str, password: str | None) -> str | None:
        """Сохраняет логин/пароль. password=None или "" — оставить прежний пароль.
        Возвращает текст ошибки или None."""
        with self._lock:
            if not self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone():
                return "Хост не найден"
            if not password:
                row = self.db.execute("SELECT password FROM creds WHERE ip=?", (ip,)).fetchone()
                if not row:
                    return "Укажите пароль"
                password = row["password"]
            self.db.execute(
                "INSERT INTO creds (ip, username, password) VALUES (?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET username=excluded.username, password=excluded.password",
                (ip, username, password),
            )
            self.db.commit()
        return None

    def delete_creds(self, ip: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM creds WHERE ip=?", (ip,))
            self.db.commit()

    def get_creds(self, ip: str) -> tuple[str, str] | None:
        with self._lock:
            row = self.db.execute("SELECT username, password FROM creds WHERE ip=?", (ip,)).fetchone()
        return (row["username"], row["password"]) if row else None

    def set_info(self, ip: str, info: dict | None, error: str | None) -> None:
        with self._lock:
            if error:
                self.db.execute("UPDATE hosts SET info_error=? WHERE ip=?", (error, ip))
            else:
                now = time.time()
                self.db.execute(
                    "UPDATE hosts SET info=?, info_at=?, info_error=NULL WHERE ip=?",
                    (json.dumps(info, ensure_ascii=False), now, ip),
                )
                watts = power_watts_value(info)
                if watts is not None and self.db.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone():
                    self.db.execute("INSERT INTO power_samples (ts, ip, watts) VALUES (?, ?, ?)",
                                    (now, ip, watts))
            self.db.commit()

    def set_power_state(self, ip: str, state: str) -> None:
        """Быстро обновить состояние питания в уже собранной информации о сервере."""
        with self._lock:
            row = self.db.execute("SELECT info FROM hosts WHERE ip=?", (ip,)).fetchone()
            if not row or not row["info"]:
                return
            try:
                info = json.loads(row["info"])
            except ValueError:
                return
            if not isinstance(info, dict):
                return
            sysd = info.setdefault("system", {})
            if isinstance(sysd, dict):
                sysd["power_state"] = state
            self.db.execute("UPDATE hosts SET info=? WHERE ip=?",
                            (json.dumps(info, ensure_ascii=False), ip))
            if state == "Off":
                self.db.execute("INSERT INTO power_samples (ts, ip, watts) VALUES (?, ?, 0)",
                                (time.time(), ip))
            self.db.commit()

    def record_power_sample(self, ip: str, watts: float, ts: float | None = None) -> None:
        """Сохраняет замер мощности (Вт) для расчёта электроэнергии."""
        with self._lock:
            self.db.execute("INSERT INTO power_samples (ts, ip, watts) VALUES (?, ?, ?)",
                            (time.time() if ts is None else float(ts), ip, max(0.0, float(watts))))
            self.db.commit()

    def power_energy(self, now: float | None = None, ips: list[str] | None = None) -> dict:
        """Считает электроэнергию (кВт·ч) по замерам: час/сутки/неделя/месяц (30 дней)/всё время."""
        now = time.time() if now is None else float(now)
        with self._lock:
            if ips is None:
                rows = self.db.execute(
                    "SELECT ip, ts, watts FROM power_samples WHERE watts IS NOT NULL ORDER BY ip, ts"
                ).fetchall()
            else:
                wanted = list(ips)
                if not wanted:
                    rows = []
                else:
                    marks = ",".join("?" for _ in wanted)
                    rows = self.db.execute(
                        f"SELECT ip, ts, watts FROM power_samples WHERE watts IS NOT NULL "
                        f"AND ip IN ({marks}) ORDER BY ip, ts", wanted
                    ).fetchall()
        by_ip: dict[str, list[tuple[float, float]]] = {}
        for r in rows:
            by_ip.setdefault(r["ip"], []).append((float(r["ts"]), float(r["watts"])))
        periods = (("hour", 3600.0), ("day", 86400.0),
                   ("week", 7 * 86400.0), ("month", 30 * 86400.0))
        keys = [k for k, _ in periods] + ["all"]
        totals = {k: 0.0 for k in keys}
        out_hosts: dict[str, dict] = {}
        for ip, samples in by_ip.items():
            vals = {k: 0.0 for k in keys}
            for idx, (ts, watts) in enumerate(samples):
                end = samples[idx + 1][0] if idx + 1 < len(samples) else now
                if end <= ts or watts <= 0:
                    continue
                vals["all"] += watts * (end - ts) / 3_600_000.0
                for key, seconds in periods:
                    start = max(ts, now - seconds)
                    stop = min(end, now)
                    if stop > start:
                        vals[key] += watts * (stop - start) / 3_600_000.0
            entry = {k: round(v, 4) for k, v in vals.items()}
            entry.update({
                "samples": len(samples),
                "since": samples[0][0],
                "last_ts": samples[-1][0],
                "last_watts": samples[-1][1],
            })
            out_hosts[ip] = entry
            for k in keys:
                totals[k] += vals[k]
        return {
            "now": now,
            "by_host": out_hosts,
            "total": {k: round(v, 4) for k, v in totals.items()},
        }

    def scans(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["targets"] = json.loads(d["targets"])
            out.append(d)
        return out
