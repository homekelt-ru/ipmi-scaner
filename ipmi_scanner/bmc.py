"""Вход в BMC с учётными данными и сбор информации.

Основной путь — Redfish (HTTPS, Basic Auth). Если Redfish недоступен —
запасной путь через ipmitool (IPMI 2.0 lanplus). Одна попытка входа на BMC:
при неверном пароле повторов нет, чтобы не заблокировать учётную запись.
"""
from __future__ import annotations

import base64
import json
import logging
import math
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request

from . import smbserver, supermicro

SCHEME = "https"  # в тестах подменяется на http
_LEGACY_MEDIA: dict[str, dict] = {}  # host -> последняя подключённая SMB-шара (для status)
log = logging.getLogger(__name__)
MAX_SENSORS = 300

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE  # у BMC почти всегда самоподписанный сертификат


class AuthError(Exception):
    pass


class Unavailable(Exception):
    pass


# ---------------------------------------------------------------- Redfish

def _err_detail(e: urllib.error.HTTPError) -> str:
    """Текст ошибки из тела ответа Redfish (если есть): Message, а если его нет (iLO) — MessageId и аргументы."""
    try:
        err = (json.loads(e.read(64 * 1024)) or {}).get("error") or {}
        parts = []
        for x in (err.get("@Message.ExtendedInfo") or [])[:3]:
            if not isinstance(x, dict):
                continue
            txt = str(x.get("Message") or "")
            if not txt:
                txt = str(x.get("MessageId") or "")
                args = x.get("MessageArgs")
                if args:
                    txt += " " + ", ".join(str(a) for a in args)[:150]
            if x.get("Resolution"):
                txt += f" ({str(x['Resolution'])[:120]})"
            if txt:
                parts.append(txt)
        if parts:
            return "; ".join(parts)[:400]
        return str(err.get("message") or "")[:300]
    except Exception:
        return ""


def _rf_call(host: str, method: str, path: str, auth: str, timeout: float, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        f"{SCHEME}://{host}{path}", data=data, method=method,
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "Authorization": auth, "User-Agent": "ipmi-scanner"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            raw = r.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise AuthError() from None
        detail = _err_detail(e)
        raise Unavailable(f"HTTP {e.code}" + (f": {detail}" if detail else "")) from None
    except Exception as e:
        raise Unavailable(str(e) or type(e).__name__) from None
    if not raw.strip():
        return {}
    try:
        out = json.loads(raw)
    except ValueError:
        raise Unavailable("неожиданный ответ") from None
    if not isinstance(out, dict):
        raise Unavailable("неожиданный ответ")
    return out


def _rf_get(host: str, path: str, auth: str, timeout: float) -> dict:
    return _rf_call(host, "GET", path, auth, timeout)


def _link(d: dict, key: str) -> str | None:
    v = d.get(key)
    return v.get("@odata.id") if isinstance(v, dict) else None


def _first_member(get, path: str) -> dict:
    members = get(path).get("Members") or []
    if members and isinstance(members[0], dict) and members[0].get("@odata.id"):
        return get(members[0]["@odata.id"])
    return {}


def _members(get, path: str | None, limit: int) -> list[dict]:
    """Элементы коллекции Redfish (процессоры, модули памяти), не больше limit штук."""
    if not path:
        return []
    out = []
    try:
        for m in (get(path).get("Members") or [])[:limit]:
            p = m.get("@odata.id") if isinstance(m, dict) else None
            if p:
                out.append(get(p))
    except Unavailable:
        pass
    return out


def _present(d: dict) -> bool:
    return (d.get("Status") or {}).get("State") != "Absent"


def _best_effort(fn):
    try:
        return fn()
    except Unavailable:
        return {}


def _watts(value) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        n = float(value)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(n) or n < 0:
        return None
    return int(n) if n.is_integer() else n


def _plausible_power(info: dict) -> None:
    """0 Вт при включённом сервере — отсутствие измерения, а не реальное потребление."""
    if info.get("power_watts") == 0 and info.get("system", {}).get("power_state") != "Off":
        info["power_watts"] = None
        info["power_source"] = None


def _redfish_power(get, chassis: dict) -> int | float | None:
    path = _link(chassis, "Power")
    if path:
        controls = _best_effort(lambda: get(path)).get("PowerControl")
        # Первый элемент — сводка шасси, остальные могут относиться к отдельным узлам.
        if isinstance(controls, list) and controls and isinstance(controls[0], dict):
            watts = _watts(controls[0].get("PowerConsumedWatts"))
            if watts is not None:
                return watts
    path = _link(chassis, "EnvironmentMetrics")
    if path:
        metric = _best_effort(lambda: get(path)).get("PowerWatts")
        if isinstance(metric, dict):
            return _watts(metric.get("Reading"))
    return None


def collect_redfish(host: str, username: str, password: str, timeout: float, get=None) -> dict:
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    get = get or (lambda p: _rf_get(host, p, auth, timeout))
    root = get("/redfish/v1/")
    if "RedfishVersion" not in root and "@odata.id" not in root:
        raise Unavailable("не Redfish")
    # первый запрос, который требует входа: на нём неверный пароль даёт 401
    s = _first_member(get, _link(root, "Systems") or "/redfish/v1/Systems")
    m = _best_effort(lambda: _first_member(get, _link(root, "Managers") or "/redfish/v1/Managers"))
    c = _best_effort(lambda: _first_member(get, _link(root, "Chassis") or "/redfish/v1/Chassis"))
    thermal = _best_effort(lambda: get(_link(c, "Thermal"))) if _link(c, "Thermal") else {}

    ps = s.get("ProcessorSummary") or {}
    ms = s.get("MemorySummary") or {}
    cpu_count, cpu_model, mem_gib = ps.get("Count"), ps.get("Model"), ms.get("TotalSystemMemoryGiB")
    if not cpu_count or not cpu_model:  # сводки нет — считаем по отдельным процессорам
        cpus = [p for p in _members(get, _link(s, "Processors"), 16)
                if _present(p) and p.get("ProcessorType") in (None, "CPU")]
        if cpus:
            cpu_count = len(cpus)
            cpu_model = cpus[0].get("Model") or cpus[0].get("Name")
    if not mem_gib:  # то же для памяти — суммируем модули
        mib = sum(d.get("CapacityMiB") or 0 for d in _members(get, _link(s, "Memory"), 64) if _present(d))
        if mib:
            mem_gib = round(mib / 1024, 1)
    system = {
        "manufacturer": s.get("Manufacturer"),
        "model": s.get("Model"),
        "serial": s.get("SerialNumber") or c.get("SerialNumber"),
        "part_number": s.get("PartNumber") or s.get("SKU"),
        "hostname": s.get("HostName"),
        "power_state": s.get("PowerState"),
        "health": (s.get("Status") or {}).get("Health"),
        "bios_version": s.get("BiosVersion"),
        "cpu_count": cpu_count,
        "cpu_model": cpu_model,
        "cpu_cores": ps.get("CoreCount"),
        "cpu_threads": ps.get("LogicalProcessorCount"),
        "memory_gib": mem_gib,
    }
    sensors = []
    for t in thermal.get("Temperatures") or []:
        if isinstance(t, dict) and t.get("ReadingCelsius") is not None:
            sensors.append({"name": t.get("Name"), "value": t["ReadingCelsius"], "unit": "°C",
                            "status": (t.get("Status") or {}).get("Health")})
    for f in thermal.get("Fans") or []:
        if isinstance(f, dict) and f.get("Reading") is not None:
            unit = {"RPM": "RPM", "Percent": "%"}.get(f.get("ReadingUnits"), f.get("ReadingUnits") or "")
            sensors.append({"name": f.get("Name") or f.get("FanName"), "value": f["Reading"], "unit": unit,
                            "status": (f.get("Status") or {}).get("Health")})
    watts = _redfish_power(get, c)
    return {
        "source": "redfish",
        "collected": time.time(),
        "system": system,
        "bmc": {"firmware": m.get("FirmwareVersion"), "model": m.get("Model")},
        "power_watts": watts,
        "power_source": "Redfish" if watts is not None else None,
        "sensors": sensors[:MAX_SENSORS],
    }


def host_nics(host: str, username: str, password: str, timeout: float, get=None) -> list[dict]:
    """MAC-адреса сетевых карт хоста из Redfish Systems/*/EthernetInterfaces (не BMC-порт)."""
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    get = get or (lambda p: _rf_get(host, p, auth, timeout))
    root = get("/redfish/v1/")
    systems_path = _link(root, "Systems") or "/redfish/v1/Systems"
    out: list[dict] = []
    seen: set[str] = set()
    for sm in (get(systems_path).get("Members") or [])[:4]:
        sp = sm.get("@odata.id") if isinstance(sm, dict) else None
        if not sp:
            continue
        system = _best_effort(lambda p=sp: get(p))
        hn = system.get("HostName") or ""
        eth_path = _link(system, "EthernetInterfaces")
        if not eth_path:
            continue
        try:
            members = (get(eth_path).get("Members") or [])[:32]
        except Unavailable:
            continue
        for em in members:
            ep = em.get("@odata.id") if isinstance(em, dict) else None
            if not ep:
                continue
            e = _best_effort(lambda p=ep: get(p))
            mac = str(e.get("PermanentMACAddress") or e.get("MACAddress") or "").strip().lower()
            if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or mac in seen:
                continue
            seen.add(mac)
            out.append({"mac": mac, "hostname": hn, "name": e.get("Name") or e.get("Id") or ""})
    return out


def _hex_bytes(text: str) -> list[int]:
    try:
        return [int(x, 16) for x in text.split()]
    except ValueError:
        return []


def _valid_mac(data: list[int]) -> str | None:
    if len(data) != 6 or any(b < 0 or b > 255 for b in data):
        return None
    if data[0] & 0x01:  # multicast/broadcast
        return None
    if data == [0] * 6 or data == [0xff] * 6:
        return None
    return ":".join(f"{b:02x}" for b in data)


def parse_supermicro_lan1(text: str) -> str | None:
    """LAN1 MAC из ответа Supermicro OEM 0x30 0x21: 10 байт, MAC — данные 5..10."""
    data = _hex_bytes(text)
    if len(data) >= 10:
        return _valid_mac(data[4:10])
    if len(data) == 6:
        return _valid_mac(data)
    return None


def parse_supermicro_lan_macs(text: str) -> list[str]:
    """Дополнительные System LAN (LAN2, LAN3, …) из ответа OEM 0x30 0x9f.

    Первый байт — количество дополнительных MAC (или LAN) после LAN1; далее
    идут MAC-адреса по 6 байт (LAN2, LAN3, …). Остальное может быть дополнено нулями.
    """
    data = _hex_bytes(text)
    if len(data) < 7:
        return []
    avail = (len(data) - 1) // 6
    count = data[0]
    limit = count if 1 <= count <= avail else avail
    out: list[str] = []
    for i in range(limit):
        mac = _valid_mac(data[1 + i * 6: 7 + i * 6])
        if not mac:
            break
        out.append(mac)
    return out


def host_nics_ipmi(host: str, username: str, password: str, timeout: float) -> list[dict]:
    """System LAN MAC-адреса (LAN1, LAN2, …) через OEM-команды Supermicro (X10 и новее)."""
    if not shutil.which("ipmitool"):
        return []
    try:
        rc, out, err = _ipmitool(host, username, password, ["raw", "0x30", "0x21"], timeout)
    except OSError:
        return []
    if rc != 0:
        if any(x in err.lower() for x in _AUTH_MARKERS):
            raise AuthError()
        return []
    out_nics: list[dict] = []
    lan1 = parse_supermicro_lan1(out)
    if lan1:
        out_nics.append({"mac": lan1, "name": "LAN1", "hostname": ""})
    try:
        rc2, out2, _ = _ipmitool(host, username, password, ["raw", "0x30", "0x9f"], timeout)
    except OSError:
        rc2, out2 = 1, ""
    if rc2 == 0:
        for n, mac in enumerate(parse_supermicro_lan_macs(out2), start=2):
            if mac not in {x["mac"] for x in out_nics}:
                out_nics.append({"mac": mac, "name": f"LAN{n}", "hostname": ""})
    return out_nics


# ---------------------------------------------------------------- ipmitool

_AUTH_MARKERS = ("rakp", "invalid user name", "unauthorized name", "password invalid", "authentication")


def _ipmitool(host: str, username: str, password: str, args: list[str], timeout: float) -> tuple[int, str, str]:
    # пароль — через переменную окружения (-E), чтобы он не попал в список процессов
    cmd = ["ipmitool", "-I", "lanplus", "-H", host, "-U", username, "-E",
           "-N", "3", "-R", "1", *args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, "IPMI_PASSWORD": password})
    except subprocess.TimeoutExpired:
        return 1, "", "timeout"
    return p.returncode, p.stdout, p.stderr


def parse_kv(text: str) -> dict[str, str]:
    """Разбор строк «Ключ : значение»; при повторах побеждает первое значение."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if " : " in line:
            k, v = line.split(" : ", 1)
            out.setdefault(k.strip(), v.strip())
    return out


def parse_sdr(text: str) -> list[dict]:
    sensors = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        name, reading, status = parts[:3]
        if not name or reading in ("", "no reading", "disabled") or status == "ns":
            continue
        m = re.match(r"^(-?\d+(?:\.\d+)?)\s*(.*)$", reading)
        if m:
            num = float(m.group(1))
            value = int(num) if num.is_integer() else num
            unit = m.group(2).replace("degrees C", "°C").replace("Volts", "V").strip()
        else:
            value, unit = reading, ""
        sensors.append({"name": name, "value": value, "unit": unit, "status": status})
    return sensors


def parse_dcmi_power(text: str) -> int | None:
    """Мгновенная мощность, без среднего за период и неактивных измерений."""
    state = re.search(r"^\s*Power reading state is:\s*(\S+)", text, re.I | re.M)
    if state and state[1].lower() != "activated":
        return None
    match = re.search(r"^\s*Instantaneous power reading:\s*(\d{1,5})\s*Watts?\s*$", text, re.I | re.M)
    if match and int(match[1]) < 0xffff:
        return int(match[1])
    return None


_SYSTEM_POWER_SENSORS = {
    "power", "system power", "sys power", "system pwr", "sys pwr", "system level",
    "total power", "total pwr", "chassis power", "server power", "input power",
    "power consumption", "pwr consumption", "power consumed", "power draw",
}


def _ipmi_power(host: str, username: str, password: str, timeout: float,
                sensors: list[dict] | None = None) -> tuple[int | float | None, str | None]:
    try:
        rc, out, err = _ipmitool(host, username, password, ["dcmi", "power", "reading"], timeout)
        watts = parse_dcmi_power(out) if rc == 0 else None
        if watts is not None:
            return watts, "DCMI"
        # После Redfish запрашиваем SDR только если BMC ответил на команду IPMI.
        if sensors is None:
            if rc and not re.search(r"DCMI request failed because:|invalid command|not supported|unsupported command", err, re.I):
                return None, None
            rc, out, _ = _ipmitool(host, username, password, ["sdr", "list"], timeout)
            sensors = parse_sdr(out) if not rc else []
    except (OSError, UnicodeError):
        # Недоступность дополнительного источника не отменяет сбор инвентаризации.
        pass
    # Не подменяем мощность сервера показаниями отдельного БП или CPU.
    for sensor in sensors or []:
        if sensor["unit"].lower() not in ("w", "watt", "watts"):
            continue
        if sensor["name"].lower() in _SYSTEM_POWER_SENSORS:
            watts = _watts(sensor["value"])
            if watts is not None:
                return watts, "IPMI SDR"
    return None, None


def collect_ipmitool(host: str, username: str, password: str, timeout: float) -> dict:
    rc, out, err = _ipmitool(host, username, password, ["mc", "info"], timeout)
    if rc != 0:
        if any(x in err.lower() for x in _AUTH_MARKERS):
            raise AuthError()
        raise Unavailable((err.strip().splitlines() or ["нет ответа"])[-1][:200])
    mc = parse_kv(out)

    def run(args):
        rc, o, _ = _ipmitool(host, username, password, args, timeout)
        return o if rc == 0 else ""

    fru = parse_kv(run(["fru", "print"]))
    chassis = parse_kv(run(["chassis", "status"]))
    sensors = parse_sdr(run(["sdr", "list"]))
    power = chassis.get("System Power")
    watts, power_source = _ipmi_power(host, username, password, timeout, sensors)
    return {
        "source": "ipmitool",
        "collected": time.time(),
        "system": {
            "manufacturer": fru.get("Product Manufacturer") or fru.get("Board Mfg"),
            "model": fru.get("Product Name") or fru.get("Board Product"),
            "serial": fru.get("Product Serial") or fru.get("Board Serial"),
            "part_number": fru.get("Product Part Number") or fru.get("Board Part Number"),
            "power_state": power.capitalize() if power else None,
            "health": None,
        },
        "bmc": {"firmware": mc.get("Firmware Revision"), "model": mc.get("Product ID")},
        "power_watts": watts,
        "power_source": power_source,
        "sensors": sensors[:MAX_SENSORS],
    }


# ---------------------------------------------------------------- вход

def collect(host: str, username: str, password: str, timeout: float = 15.0) -> dict:
    """Возвращает данные BMC либо {"error": "..."}; не бросает исключений."""
    try:
        info = collect_redfish(host, username, password, timeout)
    except AuthError:
        return {"error": "Неверный логин или пароль (Redfish)"}
    except Unavailable as e:
        rf_err = str(e)
    except Exception as e:  # некорректный ответ BMC и т.п.
        rf_err = f"{type(e).__name__}: {e}"
    else:
        _plausible_power(info)
        if info["power_watts"] is None and shutil.which("ipmitool"):
            info["power_watts"], info["power_source"] = _ipmi_power(host, username, password, timeout)
            _plausible_power(info)
        return info
    if not shutil.which("ipmitool"):
        return {"error": f"Redfish недоступен ({rf_err}), ipmitool не установлен"}
    try:
        info = collect_ipmitool(host, username, password, timeout)
    except AuthError:
        return {"error": "Неверный логин или пароль (IPMI)"}
    except Unavailable as e:
        return {"error": f"Redfish: {rf_err}; IPMI: {e}"}
    except Exception as e:
        return {"error": f"Redfish: {rf_err}; IPMI: {type(e).__name__}: {e}"}
    _plausible_power(info)
    return info


# ---------------------------------------------------------------- виртуальные носители

def _media_types(d: dict) -> list[str]:
    """MediaTypes в виде списка строк: у части BMC это строка «CD/DVD» или один элемент."""
    raw = d.get("MediaTypes")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out = []
    for x in raw:
        if isinstance(x, str):
            for part in re.split(r"[\s/,;]+", x):
                if part:
                    out.append(part)
    return out


def _is_optical(d: dict) -> bool:
    types = [t.upper() for t in _media_types(d)]
    if any(("CD" in t or "DVD" in t or "ISO" in t or "OPTICAL" in t) for t in types):
        return True
    # MediaTypes может быть пустым (например iBMC: Id «CD», MediaTypes []) — смотрим Id/Name
    label = f"{d.get('Id') or ''} {d.get('Name') or ''}".upper()
    return any(k in label for k in ("CD", "DVD", "ISO", "OPTICAL"))


def _find_cd(items: list[dict]) -> dict | None:
    """Находит виртуальный CD/DVD: по MediaTypes, затем по Id/Name, затем единственный не-флоппи носитель."""
    cd = next((d for d in items if _is_optical(d)), None)
    if cd is not None:
        return cd
    others = []
    for d in items:
        label = f"{d.get('Id') or ''} {d.get('Name') or ''} {_media_types(d)}".upper()
        if any(k in label for k in ("FLOPPY", "USB", "HDD", "DISK")):
            continue
        if "#VirtualMedia.InsertMedia" in (d.get("Actions") or {}) or not _media_types(d):
            others.append(d)
    return others[0] if len(others) == 1 else None


def _vm_summary(d: dict) -> dict:
    types = _media_types(d)
    if not types and _is_optical(d):
        types = ["CD"]
    return {
        "id": d.get("Id"), "name": d.get("Name"), "types": types,
        "inserted": bool(d.get("Inserted", d.get("Image"))), "image": d.get("Image") or d.get("ImageName"),
    }


def _smb_error(smb: dict | None) -> str:
    if not smb or not all(smb.get(k) for k in ("host", "share", "name")):
        return "образ для SMB должен быть выбран из локальной библиотеки"
    if smb.get("ready") is False:
        return ("Для старого Supermicro нужен SMB-сервер (порт 445), но он не запущен: "
                + str(smb.get("error") or "нет доступа к порту"))
    return ""


def _smb_image(smb: dict) -> str:
    return smb.get("unc") or f"\\\\{smb['host']}\\{smb['share']}\\{smb['name']}"


def _smb_reading(host: str, request: dict) -> bool:
    # Адрес веб-интерфейса может включать порт, SMB-сервер видит только IPv4.
    peer = host.partition(":")[0]
    return smbserver.is_reading(peer, request["smb"]["name"], request["started"])


def _smc_media(host: str, send, reload, cfg_path: str, cfg: dict, items: list[dict], op: str,
               smb: dict | None, web_action=None) -> tuple[str, list[dict]]:
    """Supermicro X11: проверяем через VM1 как Redfish, так и команды веб-интерфейса."""
    actions = cfg.get("Actions") or {}

    def write(stage, method, path, body):
        try:
            result = send(method, path, body)
        except Unavailable as e:
            raise Unavailable(f"{stage} {path}: {e}") from None
        if "error" in result:
            error = result["error"]
            detail = (error.get("message") or error.get("code")) if isinstance(error, dict) else None
            raise Unavailable(f"{stage} {path}: {detail or 'ошибка BMC'}")

    def change(action):
        nonlocal items
        pending = None
        if web_action:
            if action == "Mount":
                pending = {"image": _smb_image(smb), "smb": smb, "started": time.monotonic()}
            web_action(action)
        else:
            name = "IsoConfig." + action
            target = (actions.get("#" + name) or {}).get("target") or f"{cfg_path}/Actions/{name}"
            write(action, "POST", target, {})
        # У BMC обновление списка носителей может отставать от ответа на POST.
        attempts = 7 if web_action else 5
        for attempt in range(attempts):
            if attempt:
                time.sleep(1 if web_action else 0.5)
            try:
                items = reload()
            except Unavailable as e:
                if pending:
                    # Отказ проверки после успешного CGI не означает отказ Mount.
                    log.info("Supermicro %s: статус VM1 после Mount недоступен: %s", host, e)
                    items = []
                    _LEGACY_MEDIA[host] = pending
                    return
                raise Unavailable(f"{action}: не удалось проверить состояние VM1: {e}") from None
            cd = _find_cd(items)
            inserted = bool(cd and _vm_summary(cd)["inserted"])
            if action == "UnMount" and not inserted:
                previous = _LEGACY_MEDIA.get(host)
                if previous and "started" in previous and _smb_reading(host, previous):
                    continue
                _LEGACY_MEDIA.pop(host, None)
                return
            if action == "Mount" and inserted:
                image = str(cd.get("Image") or cd.get("ImageName") or "").replace("\\", "/")
                if not image or image.rsplit("/", 1)[-1] == smb["name"]:
                    _LEGACY_MEDIA.pop(host, None)
                    return
            # X11 может не показывать в VM1 диск, подключённый через op.cgi.
            if pending and not inserted and (_smb_reading(host, pending) or attempt == attempts - 1):
                _LEGACY_MEDIA[host] = pending
                return
        hint = f". Проверьте доступ BMC к {smb['host']}:445" if action == "Mount" else ""
        raise Unavailable(f"{action}: BMC не подтвердил изменение состояния CD/DVD в VM1{hint}")

    if op == "insert":
        error = _smb_error(smb)
        if error:
            raise Unavailable(error)
    cd = _find_cd(items)
    attached = cd and _vm_summary(cd)["inserted"]
    web_eject = web_action and (op == "eject" or host in _LEGACY_MEDIA)
    if op in ("insert", "eject") and (attached or web_eject):
        change("UnMount")
    message = ""
    if op == "insert":
        if not web_action:
            write("Save", "PATCH", cfg_path, {"Host": smb["host"], "Path": f"/{smb['share']}/{smb['name']}"})
        change("Mount")
        message = "Образ подключён по SMB (Supermicro)"
    elif op == "eject":
        message = "Образ отключён (Supermicro SMB)"
    if _find_cd(items) is None:
        items.append({"Id": "CD", "Name": "Virtual CD/DVD (SMB)", "MediaTypes": ["CD", "DVD"]})
    return message, items


def _media(host: str, username: str, password: str, op: str, url: str | None,
           boot_once: bool, timeout: float, smb: dict | None = None) -> dict:
    """Redfish VirtualMedia и расширение Supermicro для SMB."""
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    get = lambda p: _rf_call(host, "GET", p, auth, timeout)  # noqa: E731
    send = lambda m, p, b: _rf_call(host, m, p, auth, timeout, b)  # noqa: E731

    root = get("/redfish/v1/")
    redfish_10 = str(root.get("RedfishVersion")).split(".")[:2] == ["1", "0"]
    mgr = _first_member(get, _link(root, "Managers") or "/redfish/v1/Managers")
    vm_path = _link(mgr, "VirtualMedia")
    if not vm_path:  # некоторые BMC выставляют ссылку на VirtualMedia у системы, а не у менеджера
        try:
            sysd = _first_member(get, _link(root, "Systems") or "/redfish/v1/Systems")
            vm_path = _link(sysd, "VirtualMedia")
        except Unavailable:
            vm_path = None
    if not vm_path and redfish_10:
        vm_path = "/redfish/v1/Managers/1/VM1"
    if not vm_path:
        raise Unavailable("этот BMC не поддерживает виртуальные носители через Redfish")

    def load(collection) -> list[dict]:
        if vm_path.rstrip("/").endswith("/VM1") and not isinstance(collection.get("Members"), list) \
                and collection.get("Members@odata.count") != 0:
            raise Unavailable("Supermicro VM1: BMC не вернул список носителей")
        items = []
        for m in collection.get("Members") or []:
            path = m.get("@odata.id") if isinstance(m, dict) else (m if isinstance(m, str) else None)
            if path:
                d = get(path)
                d["_path"] = path
                items.append(d)
        return items

    collection = get(vm_path)
    items = load(collection)
    cd = _find_cd(items)
    smc = (collection.get("Oem") or {}).get("Supermicro") or {}
    cfg_path = _link(smc, "VirtualMediaConfig")
    if not cfg_path and vm_path.rstrip("/").endswith("/VM1") and \
            (not cd or "#VirtualMedia.InsertMedia" not in (cd.get("Actions") or {})):
        cfg_path = vm_path.rstrip("/") + "/CfgCD"
    if not cfg_path and not cd and redfish_10:
        # Некоторые старые прошивки не публикуют ссылку Oem (Supermicro FAQ 32432).
        cfg_path = "/redfish/v1/Managers/1/VM1/CfgCD"
    message = ""
    web_action = None
    smb_status = None
    if cfg_path:
        # На X11 список VM1 доступен и без лицензии на настройку CfgCD.
        cfg = {}
        if op != "status" or not (smc or vm_path.rstrip("/").endswith("/VM1")):
            try:
                cfg = get(cfg_path)
            except Unavailable as e:
                if not (str(e).startswith("HTTP 403") and "license" in str(e).lower()):
                    raise Unavailable(f"Supermicro GET {cfg_path}: {e}") from None

                def web_action(action):
                    if action == "Mount":
                        supermicro.mount(host, username, password, smb, timeout=timeout)
                    else:
                        supermicro.eject(host, username, password, timeout=timeout)

            else:
                if "error" in cfg or not ({"Host", "Path"} <= cfg.keys() or "#IsoConfig.Mount" in (cfg.get("Actions") or {})):
                    raise Unavailable(f"Supermicro {cfg_path}: нет параметров ISO")
        if cfg_path.endswith("/VM1/CfgCD") and vm_path.rstrip("/") != cfg_path.rsplit("/", 1)[0]:
            vm_path = cfg_path.rsplit("/", 1)[0]
            items = load(get(vm_path))
        # После первой записи не повторяем операцию через CGI: она могла уже выполниться.
        try:
            message, items = _smc_media(host, send, lambda: load(get(vm_path)), cfg_path, cfg, items, op, smb, web_action)
        except supermicro.AuthFailed:
            return {"error": "Неверный логин или пароль (веб-интерфейс BMC)"}
        except (supermicro.LegacyError, supermicro.Unsupported) as e:
            result = {"error": f"Supermicro Redfish: для CfgCD нужна лицензия (HTTP 403); Supermicro SMB: {e}"}
            if op == "insert":
                result["manual_smb"] = {"host": smb["host"], "path": f"\\{smb['share']}\\{smb['name']}"}
            return result
        except Unavailable as e:
            return {"error": f"Supermicro SMB: {e}"}
        cached = _LEGACY_MEDIA.get(host)
        if cached and "started" in cached and op in ("status", "insert"):
            cd = _find_cd(items)
            if cd and _vm_summary(cd)["inserted"]:
                _LEGACY_MEDIA.pop(host, None)
            else:
                reading = _smb_reading(host, cached)
                smb_status = _legacy_summary(cached["image"])
                smb_status[0].update(verified=reading, inserted=reading)
                if reading:
                    message = "BMC читает выбранный образ по SMB"
                else:
                    message = "Команда Mount отправлена. Проверьте Refresh Status в BMC"
    elif op != "status" and cd is None:
        found = ", ".join(
            f"{d.get('Name') or d.get('Id') or '?'} [{', '.join(_media_types(d)) or 'тип не указан'}]"
            for d in items) or "коллекция VirtualMedia пуста"
        raise Unavailable(f"у BMC нет виртуального CD/DVD (найдено: {found})")
    elif op == "insert":
        if cd.get("Inserted") or cd.get("Image"):  # уже подключён другой образ — iLO отвечает 400, пока не отключить
            eject_t = ((cd.get("Actions") or {}).get("#VirtualMedia.EjectMedia") or {}).get("target")
            try:
                if eject_t:
                    send("POST", eject_t, {})
                else:
                    send("PATCH", cd["_path"], {"Image": None})
            except Unavailable:
                pass  # если отключить не вышло, ошибка подключения ниже покажет причину
        target = ((cd.get("Actions") or {}).get("#VirtualMedia.InsertMedia") or {}).get("target")
        if target:
            send("POST", target, {"Image": url})
        else:  # старые реализации (например iLO 4): образ задаётся через PATCH
            send("PATCH", cd["_path"], {"Image": url})
        message = "Образ подключён"
    elif op == "eject":
        target = ((cd.get("Actions") or {}).get("#VirtualMedia.EjectMedia") or {}).get("target")
        if target:
            send("POST", target, {})
        else:
            send("PATCH", cd["_path"], {"Image": None})
        message = "Образ отключён"
    # X11 может впервые обратиться к ISO только при загрузке сервера.
    if op == "insert" and boot_once and web_action:
        message += ". " + _boot_cd_ipmi(host, username, password, timeout)[1]
    elif op == "insert" and boot_once:
        try:
            sysd = _first_member(get, _link(root, "Systems") or "/redfish/v1/Systems")
            send("PATCH", sysd.get("@odata.id") or "/redfish/v1/Systems/1",
                 {"Boot": {"BootSourceOverrideTarget": "Cd", "BootSourceOverrideEnabled": "Once"}})
            message += ", разовая загрузка с CD включена (перезагрузите сервер)"
        except Unavailable as e:
            message += f", но разовую загрузку включить не удалось: {e}"
    if op != "status" and not cfg_path:
        items = load(get(vm_path))
    return {"message": message, "media": smb_status or [_vm_summary(d) for d in items]}


def _boot_cd_ipmi(host: str, username: str, password: str, timeout: float) -> tuple[bool, str]:
    """Выставляет CD-ROM только на следующий старт, без перезагрузки и флага persistent."""
    if not shutil.which("ipmitool"):
        return False, "Не удалось задать загрузку с CD-ROM: ipmitool не установлен"
    try:
        rc, _, err = _ipmitool(host, username, password, ["chassis", "bootdev", "cdrom"], timeout)
    except OSError as e:
        return False, f"Не удалось запустить ipmitool: {e}"
    if rc == 0:
        return True, "Разовая загрузка с CD-ROM задана через IPMI на следующий запуск"
    detail = (err.strip().splitlines() or ["ошибка"])[-1][:200]
    return False, f"Не удалось задать разовую загрузку с CD-ROM: {detail}"


def _legacy_summary(image: str | None) -> list[dict]:
    return [{"id": "CD", "name": "Virtual CD/DVD (SMB)", "types": ["CD", "DVD"],
             "inserted": bool(image), "image": image, "verified": False}]


def media(host: str, username: str, password: str, op: str, url: str | None = None,
          boot_once: bool = False, timeout: float = 20.0, smb: dict | None = None) -> dict:
    """op: status | insert | eject | boot_cd. Возвращает {"media": [...], "message"} либо {"error"}.

    smb — параметры SMB-шары для старых Supermicro (host, share, name).
    """
    if op == "boot_cd":
        ok, message = _boot_cd_ipmi(host, username, password, timeout)
        return {"message": message, "media": []} if ok else {"error": message}
    rf_res, rf_err = None, ""
    try:
        res = _media(host, username, password, op, url, boot_once, timeout, smb)
        has_cd = any({"CD", "DVD"} & set(m.get("types") or []) for m in res.get("media") or [])
        if op != "status" or has_cd:
            return res
        rf_res = res  # status без CD — возможно, это старый Supermicro с SMB
    except AuthError:
        return {"error": "Неверный логин или пароль"}
    except Unavailable as e:
        rf_err = str(e)
    except Exception as e:
        rf_err = f"{type(e).__name__}: {e}"

    if op == "insert":
        error = _smb_error(smb)
        if error:
            return {"error": f"{rf_err}; {error}" if rf_err else error}
        log.info("Виртуальный CD %s: Redfish не дал CD (%s), пробую SMB-API Supermicro: %s",
                 host, rf_err, smb.get("unc"))
        try:
            supermicro.mount(host, username, password, smb, timeout=timeout)
        except supermicro.Unsupported as e:
            log.warning("Виртуальный CD %s: старый веб-API Supermicro не найден: %s", host, e)
            return rf_res if rf_res is not None else {
                "error": (rf_err or "у BMC нет виртуального CD/DVD")
                         + f"; старый веб-API Supermicro не найден ({e})"}
        except supermicro.AuthFailed:
            return {"error": "Неверный логин или пароль (веб-интерфейс BMC)"}
        except supermicro.LegacyError as e:
            log.warning("Виртуальный CD %s: ошибка веб-API Supermicro: %s", host, e)
            return {"error": f"{rf_err}; Supermicro SMB: {e}",
                    "manual_smb": {"host": smb["host"], "path": f"\\{smb['share']}\\{smb['name']}"}}
        except Exception as e:
            return {"error": f"Supermicro SMB: {type(e).__name__}: {e}"}
        image = _smb_image(smb)
        _LEGACY_MEDIA[host] = {"image": image, "smb": smb}
        message = "Команда Mount по SMB отправлена. Проверьте Refresh Status в BMC"
        if boot_once:
            message += ". " + _boot_cd_ipmi(host, username, password, timeout)[1]
        return {"message": message, "media": _legacy_summary(image)}

    if op == "eject":
        try:
            supermicro.eject(host, username, password, timeout=timeout)
        except supermicro.Unsupported:
            return rf_res if rf_res is not None else {"error": rf_err or "у BMC нет виртуального CD/DVD"}
        except supermicro.AuthFailed:
            return {"error": "Неверный логин или пароль (веб-интерфейс BMC)"}
        except supermicro.LegacyError as e:
            return {"error": f"Supermicro SMB: {e}"}
        except Exception as e:
            return {"error": f"Supermicro SMB: {type(e).__name__}: {e}"}
        _LEGACY_MEDIA.pop(host, None)
        return {"message": "Команда отключения отправлена. Проверьте Refresh Status в BMC",
                "media": _legacy_summary(None)}

    # status
    st = _LEGACY_MEDIA.get(host)
    if st is not None:
        return {"message": "", "media": _legacy_summary(st.get("image"))}
    try:
        if supermicro.probe(host, username, password, timeout):
            return {"message": "", "media": _legacy_summary(None)}
    except supermicro.AuthFailed:
        return {"error": "Неверный логин или пароль (веб-интерфейс BMC)"}
    except supermicro.LegacyError as e:
        rf_err = rf_err or str(e)
    except Exception:
        pass
    return rf_res if rf_res is not None else {"error": rf_err or "у BMC нет виртуального CD/DVD"}


# ---------------------------------------------------------------- питание и индикатор UID

_POWER_MESSAGES = {
    "on": "Команда включения отправлена",
    "off": "Команда мягкого выключения отправлена (ACPI)",
    "hard_off": "Команда жёсткого выключения отправлена",
    "reset": "Команда перезагрузки отправлена",
}


def _norm_power_state(value) -> str | None:
    s = str(value or "").strip().lower()
    return {"on": "On", "off": "Off"}.get(s)


def _rf_system(get) -> tuple[str, dict]:
    root = get("/redfish/v1/")
    members = get(_link(root, "Systems") or "/redfish/v1/Systems").get("Members") or []
    path = next((m.get("@odata.id") for m in members if isinstance(m, dict) and m.get("@odata.id")), None)
    if not path:
        raise Unavailable("BMC не вернул систему Redfish")
    return path, get(path)


def _power_redfish(host: str, auth: str, timeout: float, action: str) -> tuple[str | None, bool]:
    """Возвращает (состояние питания, пришлось ли вместо мягкого выключения делать жёсткое)."""
    get = lambda p: _rf_call(host, "GET", p, auth, timeout)  # noqa: E731
    path, sysd = _rf_system(get)
    target = ((sysd.get("Actions") or {}).get("#ComputerSystem.Reset") or {}).get("target")
    if not target:
        raise Unavailable("BMC не поддерживает управление питанием через Redfish")
    reset_types = {
        "on": ["On"],
        "off": ["GracefulShutdown", "ForceOff"],
        "hard_off": ["ForceOff"],
        "reset": ["ForceRestart", "PowerCycle", "GracefulRestart"],
    }[action]
    last_err = ""
    chosen = reset_types[0]
    sent = False
    for rt in reset_types:
        try:
            _rf_call(host, "POST", target, auth, timeout, {"ResetType": rt})
            chosen, sent = rt, True
            break
        except AuthError:
            raise
        except Unavailable as e:
            last_err = str(e)
    if not sent:
        raise Unavailable(last_err or "BMC отклонил команду питания")
    state = None
    try:
        state = _norm_power_state(get(path).get("PowerState"))
    except Unavailable:
        pass
    return state, action == "off" and chosen != "GracefulShutdown"


_IPMI_POWER_CMD = {"on": "on", "off": "soft", "hard_off": "off", "reset": "reset"}


def _ipmi_power_state(host: str, username: str, password: str, timeout: float) -> str | None:
    try:
        rc, out, _ = _ipmitool(host, username, password, ["chassis", "power", "status"], timeout)
    except OSError:
        return None
    if rc != 0:
        return None
    m = re.search(r"Chassis Power is\s+(on|off)\b", out, re.I)
    return _norm_power_state(m.group(1)) if m else None


def power(host: str, username: str, password: str, action: str, timeout: float = 20.0) -> dict:
    """Включение (on), мягкое выключение (off), жёсткое (hard_off), сброс (reset) через Redfish или IPMI."""
    if action not in _POWER_MESSAGES:
        return {"error": "action: on | off | hard_off | reset"}
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    rf_err = ""
    try:
        state, forced = _power_redfish(host, auth, timeout, action)
        message = _POWER_MESSAGES[action]
        if forced:
            message = "Мягкое выключение не поддерживается — отправлена команда жёсткого выключения"
        return {"message": message, "power_state": state}
    except AuthError:
        return {"error": "Неверный логин или пароль (Redfish)"}
    except Unavailable as e:
        rf_err = str(e)
    if not shutil.which("ipmitool"):
        return {"error": f"Redfish: {rf_err}; ipmitool не установлен"}
    try:
        rc, _, err = _ipmitool(host, username, password,
                               ["chassis", "power", _IPMI_POWER_CMD[action]], timeout)
    except OSError as e:
        return {"error": f"Не удалось запустить ipmitool: {e}"}
    if rc != 0:
        if any(x in err.lower() for x in _AUTH_MARKERS):
            return {"error": "Неверный логин или пароль (IPMI)"}
        detail = (err.strip().splitlines() or ["ошибка"])[-1][:200]
        return {"error": f"Redfish: {rf_err}; IPMI: {detail}"}
    return {"message": _POWER_MESSAGES[action],
            "power_state": _ipmi_power_state(host, username, password, timeout)}


def _uid_field(chassis: dict) -> bool | None:
    if isinstance(chassis.get("LocationIndicatorActive"), bool):
        return chassis["LocationIndicatorActive"]
    led = chassis.get("IndicatorLED")
    if isinstance(led, str) and led.strip():
        return led.strip().lower() in ("lit", "blinking")
    return None


def _uid_redfish(host: str, auth: str, timeout: float, action: str) -> bool:
    get = lambda p: _rf_call(host, "GET", p, auth, timeout)  # noqa: E731
    root = get("/redfish/v1/")
    c = _best_effort(lambda: _first_member(get, _link(root, "Chassis") or "/redfish/v1/Chassis"))
    path = c.get("@odata.id")
    if not path:
        raise Unavailable("BMC не вернул шасси Redfish")
    state = _uid_field(c)
    if action == "status":
        if state is None:
            raise Unavailable("BMC не сообщает состояние UID через Redfish")
        return state
    want = action == "on"
    if "LocationIndicatorActive" in c:
        _rf_call(host, "PATCH", path, auth, timeout, {"LocationIndicatorActive": want})
    elif "IndicatorLED" in c:
        _rf_call(host, "PATCH", path, auth, timeout, {"IndicatorLED": "Lit" if want else "Off"})
    else:
        target = ((c.get("Actions") or {}).get("#Chassis.Identify") or {}).get("target")
        if not target:
            raise Unavailable("BMC не поддерживает UID через Redfish")
        _rf_call(host, "POST", target, auth, timeout,
                 {"IdentifyLEDState": "Lit" if want else "Off"})
    try:
        after = _uid_field(get(path))
    except Unavailable:
        after = None
    return want if after is None else after


def _ipmi_uid_state(host: str, username: str, password: str, timeout: float) -> tuple[bool | None, str]:
    """Состояние UID из Get Chassis Status (byte 3: bit6 — поддержка, bits 5:4 — состояние)."""
    rc, out, err = _ipmitool(host, username, password, ["raw", "0x00", "0x01"], timeout)
    if rc != 0:
        return None, (err.strip().splitlines() or ["ошибка"])[-1][:200]
    try:
        data = [int(x, 16) for x in out.split()]
    except ValueError:
        return None, "неожиданный ответ IPMI"
    if len(data) < 3 or not (data[2] & 0x40):
        return None, ""
    return ((data[2] >> 4) & 0x03) != 0, ""


def uid(host: str, username: str, password: str, action: str = "status", timeout: float = 20.0) -> dict:
    """Чтение и переключение индикатора UID (Identify LED) через Redfish или IPMI."""
    if action not in ("status", "on", "off"):
        return {"error": "action: status | on | off"}
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    rf_err = ""
    try:
        state = _uid_redfish(host, auth, timeout, action)
        return {"uid": state, "message": "UID включён" if state else "UID выключен"}
    except AuthError:
        return {"error": "Неверный логин или пароль (Redfish)"}
    except Unavailable as e:
        rf_err = str(e)
    if not shutil.which("ipmitool"):
        return {"error": f"Redfish: {rf_err}; ipmitool не установлен"}
    if action == "status":
        try:
            state, err = _ipmi_uid_state(host, username, password, timeout)
        except OSError as e:
            return {"error": f"Не удалось запустить ipmitool: {e}"}
        if err:
            if any(x in err.lower() for x in _AUTH_MARKERS):
                return {"error": "Неверный логин или пароль (IPMI)"}
            return {"error": f"Redfish: {rf_err}; IPMI: {err}"}
        if state is None:
            return {"uid": None, "message": "BMC не сообщает состояние UID"}
        return {"uid": state, "message": "UID включён" if state else "UID выключен"}
    try:
        rc, _, err = _ipmitool(host, username, password,
                               ["chassis", "identify", "force" if action == "on" else "0"], timeout)
        temporary = False
        if rc != 0 and action == "on":
            rc, _, err = _ipmitool(host, username, password, ["chassis", "identify", "255"], timeout)
            temporary = rc == 0
    except OSError as e:
        return {"error": f"Не удалось запустить ipmitool: {e}"}
    if rc != 0:
        if any(x in err.lower() for x in _AUTH_MARKERS):
            return {"error": "Неверный логин или пароль (IPMI)"}
        detail = (err.strip().splitlines() or ["ошибка"])[-1][:200]
        return {"error": f"Redfish: {rf_err}; IPMI: {detail}"}
    state = None
    try:
        state, _ = _ipmi_uid_state(host, username, password, timeout)
    except OSError:
        pass
    if state is None:
        state = action == "on"
    if temporary:
        message = "UID включён временно (255 с: BMC не поддерживает длительное включение)"
    else:
        message = "UID включён" if state else "UID выключен"
    return {"uid": state, "message": message}
