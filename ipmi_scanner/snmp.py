"""Минимальный SNMP-клиент: v2c на стандартной библиотеке, v3 — через net-snmp (snmpwalk/snmpget)."""
from __future__ import annotations

import os
import random
import re
import shutil
import socket
import subprocess
import tempfile

OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

_TAG_INT = 0x02
_TAG_OCTETS = 0x04
_TAG_NULL = 0x05
_TAG_OID = 0x06
_TAG_IPADDR = 0x40
_TAG_COUNTER32 = 0x41
_TAG_GAUGE32 = 0x42
_TAG_TIMETICKS = 0x43
_TAG_OPAQUE = 0x44
_TAG_COUNTER64 = 0x46
_TAG_NO_SUCH_OBJECT = 0x80
_TAG_NO_SUCH_INSTANCE = 0x81
_TAG_END_OF_MIB = 0x82

_PDU_GET = 0xA0
_PDU_GETNEXT = 0xA1
_PDU_RESPONSE = 0xA2
_PDU_GETBULK = 0xA5


class SnmpError(Exception):
    pass


def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(value)) + value


def _enc_int(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    if n > 0:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b
    b = (n + 1).to_bytes(((n + 1).bit_length() + 8) // 8, "big", signed=True)
    while len(b) > 1 and b[0] == 0xFF and b[1] & 0x80:
        b = b[1:]
    return b


def _enc_subid(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = []
    while n:
        out.append(n & 0x7F)
        n >>= 7
    out.reverse()
    return bytes([x | 0x80 for x in out[:-1]] + [out[-1]])


def encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in str(oid).strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError("некорректный OID")
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        out += _enc_subid(p)
    return _tlv(_TAG_OID, out)


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _decode_int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True) if raw else 0


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise SnmpError("короткий ответ SNMP")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise SnmpError("короткий ответ SNMP")
    ln = data[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or pos + n > len(data):
            raise SnmpError("некорректная длина ответа SNMP")
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + ln
    if end > len(data):
        raise SnmpError("короткий ответ SNMP")
    return tag, data[pos:end], end


def _parse_varbinds(raw: bytes) -> list[tuple[str, object]]:
    out: list[tuple[str, object]] = []
    pos = 0
    while pos < len(raw):
        tag, item, pos = _read_tlv(raw, pos)
        if tag != 0x30:
            continue
        t1, oid_raw, p = _read_tlv(item, 0)
        t2, val_raw, _ = _read_tlv(item, p)
        if t1 != _TAG_OID:
            continue
        oid = _decode_oid(oid_raw)
        val: object
        if t2 == _TAG_INT:
            val = _decode_int(val_raw)
        elif t2 in (_TAG_COUNTER32, _TAG_GAUGE32, _TAG_TIMETICKS, _TAG_COUNTER64):
            val = int.from_bytes(val_raw, "big")
        elif t2 == _TAG_OCTETS or t2 == _TAG_OPAQUE:
            val = val_raw
        elif t2 == _TAG_OID:
            val = _decode_oid(val_raw)
        elif t2 == _TAG_IPADDR:
            val = ".".join(str(b) for b in val_raw)
        elif t2 == _TAG_NULL:
            val = None
        elif t2 in (_TAG_NO_SUCH_OBJECT, _TAG_NO_SUCH_INSTANCE, _TAG_END_OF_MIB):
            val = None
        else:
            val = val_raw
        out.append((oid, val))
    return out


def parse_response(data: bytes) -> tuple[int, int, list[tuple[str, object]]]:
    tag, seq, _ = _read_tlv(data, 0)
    if tag != 0x30:
        raise SnmpError("ответ SNMP не является последовательностью")
    t, ver_raw, pos = _read_tlv(seq, 0)
    t2, comm_raw, pos = _read_tlv(seq, pos)
    tp, pdu_raw, _ = _read_tlv(seq, pos)
    if tp != _PDU_RESPONSE:
        raise SnmpError(f"неожиданный тип PDU SNMP: {tp:#x}")
    t3, req_raw, p = _read_tlv(pdu_raw, 0)
    t4, err_raw, p = _read_tlv(pdu_raw, p)
    t5, idx_raw, p = _read_tlv(pdu_raw, p)
    t6, vb_raw, p = _read_tlv(pdu_raw, p)
    return _decode_int(req_raw), _decode_int(err_raw), _parse_varbinds(vb_raw)


def build_request(pdu_type: int, community: str, oids: list[str], request_id: int,
                  non_repeaters: int = 0, max_repetitions: int = 0, version: int = 1) -> bytes:
    """version: 0 — SNMPv1, 1 — SNMPv2c (значение поля version в пакете)."""
    vbs = b"".join(_tlv(0x30, encode_oid(o) + _tlv(_TAG_NULL, b"")) for o in oids)
    if pdu_type == _PDU_GET:
        pdu_value = _tlv(_TAG_INT, _enc_int(request_id)) + _tlv(_TAG_INT, b"\x00") + _tlv(_TAG_INT, b"\x00") + _tlv(0x30, vbs)
    else:
        pdu_value = (_tlv(_TAG_INT, _enc_int(request_id)) + _tlv(_TAG_INT, _enc_int(non_repeaters))
                     + _tlv(_TAG_INT, _enc_int(max_repetitions)) + _tlv(0x30, vbs))
    return _tlv(0x30, _tlv(_TAG_INT, _enc_int(version)) + _tlv(_TAG_OCTETS, community.encode())
                + _tlv(pdu_type, pdu_value))


def _norm_oid(oid: str) -> str:
    return str(oid).strip().lstrip(".")


class SnmpClient:
    """SNMPv1/v2c через UDP/161 (стандартная библиотека)."""

    def __init__(self, host: str, community: str = "public", port: int = 161,
                 timeout: float = 2.0, retries: int = 1, version: int = 1):
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = max(0, retries)
        self.version = 0 if int(version) == 0 else 1  # 0 — SNMPv1, 1 — SNMPv2c
        self._id = random.randint(1, 0x7FFFFFF0)

    def _next_id(self) -> int:
        self._id = (self._id + 1) & 0x7FFFFFFF or 1
        return self._id

    def _exchange(self, pdu_type: int, oids: list[str], non_rep: int = 0, max_rep: int = 0) -> list[tuple[str, object]]:
        req_id = self._next_id()
        pkt = build_request(pdu_type, self.community, oids, req_id, non_rep, max_rep, version=self.version)
        last_err: Exception | None = None
        for _ in range(self.retries + 1):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                    sk.settimeout(self.timeout)
                    sk.sendto(pkt, (self.host, self.port))
                    while True:
                        data, _addr = sk.recvfrom(65535)
                        try:
                            rid, err, vbs = parse_response(data)
                        except SnmpError:
                            continue
                        if rid != req_id:
                            continue
                        if err:
                            if self.version == 0 and err == 2:
                                # SNMPv1: noSuchName — объекта нет; для GET это None, для walk — конец таблицы
                                return vbs
                            raise SnmpError(f"SNMP error-status={err}")
                        return vbs
            except (socket.timeout, OSError) as e:
                last_err = e
        raise SnmpError(f"нет ответа от {self.host}: {last_err}")

    def get(self, oid: str):
        vbs = self._exchange(_PDU_GET, [_norm_oid(oid)])
        if not vbs:
            return None
        return vbs[0][1]

    def walk(self, base: str, max_items: int = 20000) -> list[tuple[str, object]]:
        base = _norm_oid(base)
        prefix = base + "."
        out: list[tuple[str, object]] = []
        cur = base
        while len(out) < max_items:
            if self.version == 0:
                # SNMPv1 не поддерживает GETBULK
                vbs = self._exchange(_PDU_GETNEXT, [cur])
            else:
                try:
                    vbs = self._exchange(_PDU_GETBULK, [cur], 0, 50)
                except SnmpError:
                    # старые агенты могут не поддерживать GETBULK — откатываемся на GETNEXT
                    vbs = self._exchange(_PDU_GETNEXT, [cur])
            if not vbs:
                break
            progressed = False
            for oid, val in vbs:
                if val is None or not (oid == base or oid.startswith(prefix)):
                    return out
                if oid != cur:
                    progressed = True
                cur = oid
                out.append((oid, val))
                if len(out) >= max_items:
                    break
            if not progressed:
                break
        return out


# ---------------------------------------------------------------- v3 (net-snmp CLI)

def _v3_level(sw: dict) -> str:
    if str(sw.get("snmp_priv_pass") or ""):
        return "authPriv"
    if str(sw.get("snmp_auth_pass") or ""):
        return "authNoPriv"
    return "noAuthNoPriv"


def _v3_args(sw: dict, timeout: float, retries: int) -> list[str]:
    """Аргументы CLI без паролей: passphrase передаются только через snmp.conf (0600)."""
    user = str(sw.get("snmp_user") or "")
    auth = str(sw.get("snmp_auth_pass") or "")
    priv = str(sw.get("snmp_priv_pass") or "")
    args = ["-v3", "-l", _v3_level(sw), "-u", user]
    if auth:
        args += ["-a", str(sw.get("snmp_auth_proto") or "SHA")]
    if priv:
        args += ["-x", str(sw.get("snmp_priv_proto") or "AES")]
    args += ["-t", str(max(0.5, timeout)), "-r", str(max(0, retries))]
    return args


def _v3_conf(sw: dict) -> str:
    """Содержимое snmp.conf: пароли не попадают в командную строку/ps."""
    user = str(sw.get("snmp_user") or "")
    auth = str(sw.get("snmp_auth_pass") or "")
    priv = str(sw.get("snmp_priv_pass") or "")
    vals = (user, auth, priv)
    if any("\n" in v or "\r" in v or "\x00" in v for v in vals):
        raise SnmpError("Недопустимые символы в учётных данных SNMPv3")
    lines = ["defVersion 3", f"defSecurityLevel {_v3_level(sw)}"]
    if user:
        lines.append(f"defSecurityName {user}")
    if auth:
        lines.append(f"defAuthType {sw.get('snmp_auth_proto') or 'SHA'}")
        lines.append(f"defAuthPassphrase {auth}")
    if priv:
        lines.append(f"defPrivType {sw.get('snmp_priv_proto') or 'AES'}")
        lines.append(f"defPrivPassphrase {priv}")
    return "\n".join(lines) + "\n"


def _parse_cli_output(text: str) -> list[tuple[str, object]]:
    out: list[tuple[str, object]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(".") or " = " not in line:
            continue
        oid, _, rest = line.partition(" = ")
        oid = oid.strip().lstrip(".")
        if ":" in rest:
            typ, _, val = rest.partition(":")
            typ = typ.strip().upper()
            val = val.strip()
        else:
            typ, val = rest.strip().upper(), ""
        if typ in ("INTEGER", "GAUGE32", "COUNTER32", "COUNTER64", "INTEGER32"):
            try:
                v: object = int(val)
            except ValueError:
                v = val
        elif typ == "HEX-STRING":
            try:
                v = bytes.fromhex(val.replace(" ", ""))
            except ValueError:
                v = val
        elif typ == "STRING":
            v = val.strip('"').encode("utf-8", "replace")
        elif typ == "TIMETICKS":
            m = re.search(r"\((\d+)\)", val)
            v = int(m.group(1)) if m else val
        elif typ in ("NO SUCH OBJECT", "NO SUCH INSTANCE", "END OF MIB VIEW"):
            v = None
        else:
            v = val
        out.append((oid, v))
    return out


class SnmpV3Client:
    """SNMPv3 через snmpwalk/snmpget из net-snmp (USM/шифрование слишком сложны для stdlib)."""

    def __init__(self, host: str, sw: dict, timeout: float = 2.0, retries: int = 1):
        self.host = host
        self.sw = sw
        self.timeout = timeout
        self.retries = retries
        self._checked = False

    def _require(self, prog: str) -> str:
        path = shutil.which(prog)
        if not path:
            raise SnmpError(f"не найдена программа {prog} (пакет net-snmp) — нужна для SNMPv3")
        return path

    def _run(self, prog: str, oid: str) -> str:
        exe = self._require(prog)
        cmd = [exe] + _v3_args(self.sw, self.timeout, self.retries) + ["-On", self.host, _norm_oid(oid)]
        secret = bool(self.sw.get("snmp_auth_pass") or self.sw.get("snmp_priv_pass"))
        tmpdir = env = None
        try:
            if secret:
                tmpdir = tempfile.mkdtemp(prefix="ipmi-snmp-")
                os.chmod(tmpdir, 0o700)
                confdir = os.path.join(tmpdir, ".snmp")
                os.makedirs(confdir, mode=0o700, exist_ok=True)
                conf = os.path.join(confdir, "snmp.conf")
                fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(_v3_conf(self.sw))
                env = {**os.environ, "HOME": tmpdir, "SNMPCONFPATH": confdir}
            try:
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=self.timeout * (self.retries + 2) + 5, env=env)
            except subprocess.TimeoutExpired:
                raise SnmpError(f"нет ответа от {self.host}") from None
        finally:
            if tmpdir:
                shutil.rmtree(tmpdir, ignore_errors=True)
        if r.returncode != 0 and not r.stdout.strip():
            err = (r.stderr or "").strip()
            low = err.lower()
            # отсутствие опциональной таблицы/объекта — не ошибка всего опроса
            missing = ("no such object", "no such instance", "no more variables",
                       "end of mib", "no such name")
            if any(m in low for m in missing):
                return ""
            lines = err.splitlines()
            raise SnmpError(lines[-1] if lines else f"{prog}: код {r.returncode}")
        return r.stdout

    def get(self, oid: str):
        vbs = _parse_cli_output(self._run("snmpget", oid))
        return vbs[0][1] if vbs else None

    def walk(self, base: str, max_items: int = 20000) -> list[tuple[str, object]]:
        return _parse_cli_output(self._run("snmpwalk", base))[:max_items]


def make_client(host: str, sw: dict, timeout: float = 2.0, retries: int = 1):
    version = str(sw.get("snmp_version") or "2c").lower().replace("v", "")
    if version == "3":
        return SnmpV3Client(host, sw, timeout=timeout, retries=retries)
    wire_version = 0 if version == "1" else 1
    return SnmpClient(host, community=str(sw.get("community") or "public"), timeout=timeout,
                      retries=retries, version=wire_version)
