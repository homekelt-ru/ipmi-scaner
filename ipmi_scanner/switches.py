"""Опрос коммутаторов (Cisco, SNR, MikroTik и любые другие) по SNMP: порты, счётчики, MAC-таблица."""
from __future__ import annotations

import re

from . import snmp

# IF-MIB
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
IF_PHYS_ADDRESS = "1.3.6.1.2.1.2.2.1.6"
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
IF_CONTINUITY = "1.3.6.1.2.1.31.1.1.1.19"

# BRIDGE-MIB / Q-BRIDGE-MIB
DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"

_UPLINK_RE = re.compile(r"(uplink|trunk|port-?channel|^po\d|^ae\d|^bond|^lag)", re.I)


def text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").strip("\x00\r\n ")
    return str(v).strip()


def as_int(v, default=0) -> int:
    if v is None:
        return default
    try:
        return int(v)
    except (TypeError, ValueError):
        m = re.search(r"-?\d+", str(v))
        return int(m.group(0)) if m else default


def mac_str(raw) -> str | None:
    if isinstance(raw, bytes):
        b = raw
    else:
        s = str(raw or "").strip().lower().replace("-", ":")
        if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", s):
            return s
        if re.fullmatch(r"[0-9a-f]{12}", s):
            return ":".join(s[i:i + 2] for i in range(0, 12, 2))
        return None
    if len(b) != 6:
        return None
    return ":".join(f"{x:02x}" for x in b)


def _mac_from_oid_suffix(parts: list[str]) -> str | None:
    if len(parts) < 6:
        return None
    try:
        octets = [int(x) for x in parts[-6:]]
    except ValueError:
        return None
    if any(o < 0 or o > 255 for o in octets):
        return None
    return ":".join(f"{o:02x}" for o in octets)


def _is_unicast(mac: str) -> bool:
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return False
    return not (first & 1) and mac != "00:00:00:00:00:00"


def detect_vendor(descr: str, objid: str = "") -> str:
    low = (descr or "").lower()
    if "cisco" in low or objid.startswith("1.3.6.1.4.1.9."):
        return "Cisco"
    if "mikrotik" in low or "routeros" in low or objid.startswith("1.3.6.1.4.1.14988."):
        return "MikroTik"
    if "snr" in low:
        return "SNR"
    return (descr.split()[0] if descr.split() else "Неизвестно")[:32]


def _version(descr: str, vendor: str) -> str:
    if vendor == "Cisco":
        m = re.search(r"Version\s+([^\s,]+)", descr)
        return m.group(1) if m else ""
    if vendor == "MikroTik":
        m = re.search(r"RouterOS\s+([^\s,]+)", descr, re.I)
        return m.group(1) if m else ""
    m = re.search(r"(?:Version|Версия|Software)\s*:?\s*([^\s,;]+)", descr, re.I)
    return m.group(1) if m else ""


def _walk_map(cli, base: str) -> dict[str, object]:
    out: dict[str, object] = {}
    prefix = base + "."
    for oid, val in cli.walk(base):
        if oid.startswith(prefix):
            out[oid[len(prefix):]] = val
    return out


def _parse_fdb(cli, base: str, port_ifindex: dict[int, int], with_vlan: bool) -> list[dict]:
    rows: list[dict] = []
    prefix = base + "."
    vbs = cli.walk(base)
    for oid, val in vbs:
        if not oid.startswith(prefix):
            continue
        parts = oid[len(prefix):].split(".")
        if with_vlan:
            if len(parts) != 7:
                continue
            try:
                vlan = int(parts[0])
            except ValueError:
                continue
            mac = _mac_from_oid_suffix(parts[1:])
        else:
            if len(parts) != 6:
                continue
            vlan = 0
            mac = _mac_from_oid_suffix(parts)
        port_no = as_int(val, 0)
        if not mac or not _is_unicast(mac) or port_no <= 0:
            continue
        if_index = port_ifindex.get(port_no)
        if not if_index:
            continue
        rows.append({"if_index": if_index, "vlan": vlan, "mac": mac})
    return rows


def _read_fdb(cli, port_ifindex: dict[int, int]) -> list[dict]:
    """Q-BRIDGE-MIB с VLAN, иначе BRIDGE-MIB. Ошибка обеих таблиц — ошибка опроса,
    чтобы не затереть сохранённую MAC-таблицу пустой при сбое SNMP."""
    errors: list[snmp.SnmpError] = []
    ok = False
    try:
        rows = _parse_fdb(cli, DOT1Q_TP_FDB_PORT, port_ifindex, with_vlan=True)
        ok = True
        if rows:
            return rows
    except snmp.SnmpError as e:
        errors.append(e)
    try:
        rows = _parse_fdb(cli, DOT1D_TP_FDB_PORT, port_ifindex, with_vlan=False)
        ok = True
        if rows:
            return rows
    except snmp.SnmpError as e:
        errors.append(e)
    if errors and not ok:
        raise errors[0]
    return []


def poll(sw: dict, timeout: float = 2.0, retries: int = 1, uplink_macs: int = 8, client=None) -> dict:
    """Снимает с коммутатора порты, счётчики, MAC-таблицу. Возвращает данные для сохранения."""
    cli = client or snmp.make_client(str(sw["ip"]), sw, timeout=timeout, retries=retries)
    descr = text(cli.get(snmp.OID_SYS_DESCR))
    objid = text(cli.get(snmp.OID_SYS_OBJECT_ID))
    sys_name = text(cli.get(snmp.OID_SYS_NAME))
    vendor = detect_vendor(descr, objid)
    model = descr.splitlines()[0][:160] if descr else ""
    if vendor == "Cisco" and model:
        m = re.search(r"Cisco IOS[^,]*,\s*([^,]+?)\s+Software", descr)
        if m:
            model = ("Cisco " + m.group(1)).strip()[:160]
        else:
            m = re.search(r"(Cisco\s+\S+[^,]*?)(?:\s+Software|,|$)", descr)
            if m:
                model = m.group(1)[:160]

    names = _walk_map(cli, IF_NAME)
    descrs = _walk_map(cli, IF_DESCR)
    aliases = _walk_map(cli, IF_ALIAS)
    highspeed = _walk_map(cli, IF_HIGH_SPEED)
    speeds = _walk_map(cli, IF_SPEED)
    admin = _walk_map(cli, IF_ADMIN_STATUS)
    oper = _walk_map(cli, IF_OPER_STATUS)
    phys = _walk_map(cli, IF_PHYS_ADDRESS)
    in_oct = _walk_map(cli, IF_HC_IN_OCTETS)
    out_oct = _walk_map(cli, IF_HC_OUT_OCTETS)
    in_err = _walk_map(cli, IF_IN_ERRORS)
    out_err = _walk_map(cli, IF_OUT_ERRORS)
    in_disc = _walk_map(cli, IF_IN_DISCARDS)
    out_disc = _walk_map(cli, IF_OUT_DISCARDS)
    continuity = _walk_map(cli, IF_CONTINUITY)

    index_set: set[int] = set()
    for tbl in (names, descrs, aliases, admin, oper, phys, highspeed, speeds, in_oct, out_oct):
        for k in tbl:
            if k.isdigit():
                index_set.add(int(k))

    ports = []
    for idx in sorted(index_set):
        key = str(idx)
        name = text(names.get(key)) or text(descrs.get(key)) or f"if{idx}"
        alias = text(aliases.get(key))
        hs = as_int(highspeed.get(key), 0)
        sp = as_int(speeds.get(key), 0)
        speed_mbps = hs if hs > 0 else (sp // 1_000_000 if sp > 0 else 0)
        ports.append({
            "if_index": idx,
            "name": name[:100],
            "alias": alias[:160],
            "speed_mbps": speed_mbps,
            "admin_up": as_int(admin.get(key), 1) == 1,
            "oper_up": as_int(oper.get(key), 0) == 1,
            "mac": mac_str(phys.get(key)),
            "in_octets": as_int(in_oct.get(key), 0),
            "out_octets": as_int(out_oct.get(key), 0),
            "in_errors": as_int(in_err.get(key), 0),
            "out_errors": as_int(out_err.get(key), 0),
            "in_discards": as_int(in_disc.get(key), 0),
            "out_discards": as_int(out_disc.get(key), 0),
            "continuity": as_int(continuity.get(key), 0),
        })

    # bridge port -> ifIndex (нужен и для Q-BRIDGE, и для BRIDGE-MIB)
    base_port = _walk_map(cli, DOT1D_BASE_PORT_IFINDEX)
    port_ifindex = {as_int(k): as_int(v) for k, v in base_port.items() if as_int(v) > 0}

    fdb = _read_fdb(cli, port_ifindex)
    # если dot1dBasePortIfIndex пуст (часть MikroTik/SNR), считаем bridge port = ifIndex
    if not fdb and not port_ifindex:
        port_ifindex = {p["if_index"]: p["if_index"] for p in ports}
        fdb = _read_fdb(cli, port_ifindex)

    # дубликаты MAC на разных портах оставляем как есть; одинаковые (vlan, mac, if_index) убираем
    uniq: dict[tuple, dict] = {}
    for row in fdb:
        uniq[(row["if_index"], row["vlan"], row["mac"])] = row
    fdb = list(uniq.values())

    mac_count: dict[int, int] = {}
    for row in fdb:
        mac_count[row["if_index"]] = mac_count.get(row["if_index"], 0) + 1
    for p in ports:
        cnt = mac_count.get(p["if_index"], 0)
        p["mac_count"] = cnt
        p["is_uplink"] = bool(cnt >= uplink_macs or _UPLINK_RE.search(p["name"] + " " + p["alias"]))
        p["fdb_vlans"] = sorted({r["vlan"] for r in fdb if r["if_index"] == p["if_index"]})

    return {
        "vendor": vendor,
        "model": model,
        "serial": "",
        "os_version": _version(descr, vendor),
        "sys_name": sys_name,
        "ports": ports,
        "fdb": fdb,
    }
