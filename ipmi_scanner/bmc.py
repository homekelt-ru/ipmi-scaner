"""Вход в BMC с учётными данными и сбор информации.

Основной путь — Redfish (HTTPS, Basic Auth). Если Redfish недоступен —
запасной путь через ipmitool (IPMI 2.0 lanplus). Одна попытка входа на BMC:
при неверном пароле повторов нет, чтобы не заблокировать учётную запись.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request

from . import supermicro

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
    power = _best_effort(lambda: get(_link(c, "Power"))) if _link(c, "Power") else {}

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
    pc = power.get("PowerControl")
    pc = pc[0] if isinstance(pc, list) and pc and isinstance(pc[0], dict) else {}
    return {
        "source": "redfish",
        "collected": time.time(),
        "system": system,
        "bmc": {"firmware": m.get("FirmwareVersion"), "model": m.get("Model")},
        "power_watts": pc.get("PowerConsumedWatts"),
        "sensors": sensors[:MAX_SENSORS],
    }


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
    watts = next((s["value"] for s in sensors
                  if s["unit"].lower().startswith("watt") and re.search(r"pwr|power", s["name"], re.I)), None)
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
        "sensors": sensors[:MAX_SENSORS],
    }


# ---------------------------------------------------------------- вход

def collect(host: str, username: str, password: str, timeout: float = 15.0) -> dict:
    """Возвращает данные BMC либо {"error": "..."}; не бросает исключений."""
    try:
        return collect_redfish(host, username, password, timeout)
    except AuthError:
        return {"error": "Неверный логин или пароль (Redfish)"}
    except Unavailable as e:
        rf_err = str(e)
    except Exception as e:  # некорректный ответ BMC и т.п.
        rf_err = f"{type(e).__name__}: {e}"
    if not shutil.which("ipmitool"):
        return {"error": f"Redfish недоступен ({rf_err}), ipmitool не установлен"}
    try:
        return collect_ipmitool(host, username, password, timeout)
    except AuthError:
        return {"error": "Неверный логин или пароль (IPMI)"}
    except Unavailable as e:
        return {"error": f"Redfish: {rf_err}; IPMI: {e}"}
    except Exception as e:
        return {"error": f"Redfish: {rf_err}; IPMI: {type(e).__name__}: {e}"}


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
        "inserted": bool(d.get("Inserted")) or bool(d.get("Image")), "image": d.get("Image"),
    }


def _media(host: str, username: str, password: str, op: str, url: str | None,
           boot_once: bool, timeout: float) -> dict:
    """Redfish VirtualMedia (стандартный путь)."""
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    get = lambda p: _rf_call(host, "GET", p, auth, timeout)  # noqa: E731
    send = lambda m, p, b: _rf_call(host, m, p, auth, timeout, b)  # noqa: E731

    root = get("/redfish/v1/")
    mgr = _first_member(get, _link(root, "Managers") or "/redfish/v1/Managers")
    vm_path = _link(mgr, "VirtualMedia")
    if not vm_path:  # некоторые BMC выставляют ссылку на VirtualMedia у системы, а не у менеджера
        try:
            sysd = _first_member(get, _link(root, "Systems") or "/redfish/v1/Systems")
            vm_path = _link(sysd, "VirtualMedia")
        except Unavailable:
            vm_path = None
    if not vm_path:
        raise Unavailable("этот BMC не поддерживает виртуальные носители через Redfish")

    def load() -> list[dict]:
        items = []
        for m in get(vm_path).get("Members") or []:
            path = m.get("@odata.id") if isinstance(m, dict) else (m if isinstance(m, str) else None)
            if path:
                d = get(path)
                d["_path"] = path
                items.append(d)
        return items

    items = load()
    cd = _find_cd(items)
    if op != "status" and cd is None:
        found = ", ".join(
            f"{d.get('Name') or d.get('Id') or '?'} [{', '.join(_media_types(d)) or 'тип не указан'}]"
            for d in items) or "коллекция VirtualMedia пуста"
        raise Unavailable(f"у BMC нет виртуального CD/DVD (найдено: {found})")
    message = ""
    if op == "insert":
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
        if boot_once:
            try:
                sysd = _first_member(get, _link(root, "Systems") or "/redfish/v1/Systems")
                send("PATCH", sysd.get("@odata.id") or "/redfish/v1/Systems/1",
                     {"Boot": {"BootSourceOverrideTarget": "Cd", "BootSourceOverrideEnabled": "Once"}})
                message += ", разовая загрузка с CD включена (перезагрузите сервер)"
            except Unavailable as e:
                message += f", но разовую загрузку включить не удалось: {e}"
    elif op == "eject":
        target = ((cd.get("Actions") or {}).get("#VirtualMedia.EjectMedia") or {}).get("target")
        if target:
            send("POST", target, {})
        else:
            send("PATCH", cd["_path"], {"Image": None})
        message = "Образ отключён"
    if op != "status":
        items = load()
    return {"message": message, "media": [_vm_summary(d) for d in items]}


def _legacy_summary(image: str | None) -> list[dict]:
    return [{"id": "CD", "name": "Virtual CD/DVD (SMB)", "types": ["CD", "DVD"],
             "inserted": bool(image), "image": image}]


def media(host: str, username: str, password: str, op: str, url: str | None = None,
          boot_once: bool = False, timeout: float = 20.0, smb: dict | None = None) -> dict:
    """op: status | insert | eject. Возвращает {"media": [...], "message"} либо {"error"}.

    smb — параметры SMB-шары для старых Supermicro (host, share, name): у них нет Redfish
    VirtualMedia, и образ подключается через старый веб-API BMC.
    """
    rf_res, rf_err = None, ""
    try:
        res = _media(host, username, password, op, url, boot_once, timeout)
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
        if not (smb and smb.get("host") and smb.get("share") and smb.get("name")):
            log.warning("Виртуальный CD %s: Redfish не дал CD (%s), SMB-параметры не переданы", host, rf_err)
            if rf_res is not None:
                return rf_res
            return {"error": (rf_err or "у BMC нет виртуального CD/DVD")
                             + "; образ для SMB должен быть выбран из локальной библиотеки"}
        if smb.get("ready") is False:
            return {"error": "Для старого Supermicro нужен SMB-сервер (порт 445), но он не запущен: "
                             + str(smb.get("error") or "нет доступа к порту")}
        log.info("Виртуальный CD %s: Redfish не дал CD (%s), пробую SMB-API Supermicro: %s",
                 host, rf_err, smb.get("unc"))
        try:
            supermicro.mount(host, username, password, smb, timeout=timeout)
        except supermicro.Unsupported:
            log.warning("Виртуальный CD %s: старый веб-API Supermicro не найден", host)
            return rf_res if rf_res is not None else {
                "error": (rf_err or "у BMC нет виртуального CD/DVD")
                         + "; старый веб-API Supermicro не найден (проверены /rpc/ и /cgi/login.cgi)"}
        except supermicro.AuthFailed:
            return {"error": "Неверный логин или пароль (веб-интерфейс BMC)"}
        except supermicro.LegacyError as e:
            log.warning("Виртуальный CD %s: ошибка веб-API Supermicro: %s", host, e)
            return {"error": f"Supermicro SMB: {e}"}
        except Exception as e:
            return {"error": f"Supermicro SMB: {type(e).__name__}: {e}"}
        image = url or smb["unc"]
        _LEGACY_MEDIA[host] = {"image": image, "smb": smb}
        message = "Образ подключён по SMB (Supermicro)"
        if boot_once:
            if not shutil.which("ipmitool"):
                message += ", но разовую загрузку включить не удалось: ipmitool не установлен"
            else:
                rc, _, err = _ipmitool(host, username, password, ["chassis", "bootdev", "cdrom"], timeout)
                if rc == 0:
                    message += ", разовая загрузка с CD включена (перезагрузите сервер)"
                else:
                    detail = (err.strip().splitlines() or ["ошибка"])[-1][:200]
                    message += f", но разовую загрузку включить не удалось: {detail}"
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
        return {"message": "Образ отключён (Supermicro SMB)", "media": _legacy_summary(None)}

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
