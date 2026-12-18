"""Опрос ИБП Eaton (XUPS-MIB, 9SX/9PX и др.) по SNMP: нагрузка в Вт/кВт, батарея, напряжения."""
from __future__ import annotations

from . import snmp

# Eaton XUPS-MIB: enterprises(1).eaton(534).xups(1)
OID_IDENT_MANUFACTURER = "1.3.6.1.4.1.534.1.1.1.0"
OID_IDENT_MODEL = "1.3.6.1.4.1.534.1.1.2.0"
OID_IDENT_FIRMWARE = "1.3.6.1.4.1.534.1.1.3.0"

OID_BATTERY_RUNTIME = "1.3.6.1.4.1.534.1.2.1.0"      # секунды
OID_BATTERY_CAPACITY = "1.3.6.1.4.1.534.1.2.4.0"     # %
OID_BATTERY_STATUS = "1.3.6.1.4.1.534.1.2.5.0"

OID_INPUT_FREQUENCY = "1.3.6.1.4.1.534.1.3.1.0"      # 0.1 Гц
OID_INPUT_TABLE_VOLTAGE = "1.3.6.1.4.1.534.1.3.4.1.2"
OID_INPUT_TOTAL_VOLTAGE = "1.3.6.1.4.1.534.1.3.8.1.0"

OID_OUTPUT_LOAD_PERCENT = "1.3.6.1.4.1.534.1.4.1.0"  # %
OID_OUTPUT_FREQUENCY = "1.3.6.1.4.1.534.1.4.2.0"     # 0.1 Гц
OID_OUTPUT_TABLE_VOLTAGE = "1.3.6.1.4.1.534.1.4.4.1.2"
OID_OUTPUT_TABLE_WATTS = "1.3.6.1.4.1.534.1.4.4.1.4"
OID_OUTPUT_TABLE_PERCENT = "1.3.6.1.4.1.534.1.4.4.1.8"
OID_OUTPUT_TABLE_VA = "1.3.6.1.4.1.534.1.4.4.1.9"
OID_OUTPUT_SOURCE = "1.3.6.1.4.1.534.1.4.5.0"
OID_OUTPUT_TOTAL_VOLTAGE = "1.3.6.1.4.1.534.1.4.9.1.0"
OID_OUTPUT_TOTAL_WATTS = "1.3.6.1.4.1.534.1.4.9.3.0"
OID_OUTPUT_TOTAL_VA = "1.3.6.1.4.1.534.1.4.9.4.0"

OID_CONFIG_OUTPUT_WATTS = "1.3.6.1.4.1.534.1.10.3.0"  # номинал, Вт

_SOURCE = {
    1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery",
    6: "booster", 7: "reducer", 8: "parallel_capacity", 9: "parallel_redundant",
    10: "high_efficiency", 11: "maintenance_bypass",
}
_BATTERY_STATUS = {
    1: "charging", 2: "discharging", 3: "floating", 4: "resting",
    5: "unknown", 6: "disconnected", 7: "testing", 8: "check",
}


def text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").strip("\x00\r\n ")
    return str(v).strip()


def _number(v) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return float(str(v).strip().replace(",", "."))
    except ValueError:
        return None


def _walk_values(cli, base: str) -> list[float]:
    prefix = base + "."
    out: list[float] = []
    for oid, val in cli.walk(base):
        if not oid.startswith(prefix):
            continue
        n = _number(val)
        if n is not None:
            out.append(n)
    return out


def _sum_walk(cli, base: str) -> float | None:
    vals = _walk_values(cli, base)
    return sum(vals) if vals else None


def _first_walk(cli, base: str) -> float | None:
    vals = _walk_values(cli, base)
    return vals[0] if vals else None


def _max_walk(cli, base: str) -> float | None:
    vals = _walk_values(cli, base)
    return max(vals) if vals else None


def _scalar_or(cli, oid: str, fallback) -> float | None:
    v = _number(cli.get(oid))
    if v is not None:
        return v
    try:
        return fallback()
    except snmp.SnmpError:
        return None


def _frequency(v) -> float | None:
    n = _number(v)
    return round(n / 10.0, 1) if n is not None and n > 0 else None


def _enum(v, table: dict[int, str]) -> str:
    n = _number(v)
    if n is None:
        return ""
    return table.get(int(n), "")


def poll(ups: dict, timeout: float = 2.0, retries: int = 1, client=None) -> dict:
    """Снимает с ИБП Eaton идентификацию, нагрузку, батарею и питание по XUPS-MIB."""
    cli = client or snmp.make_client(str(ups["ip"]), ups, timeout=timeout, retries=retries)
    manufacturer = text(cli.get(OID_IDENT_MANUFACTURER))
    model = text(cli.get(OID_IDENT_MODEL))
    firmware = text(cli.get(OID_IDENT_FIRMWARE))
    sys_name = text(cli.get(snmp.OID_SYS_NAME))
    if not model:
        descr = text(cli.get(snmp.OID_SYS_DESCR))
        model = descr.splitlines()[0][:160] if descr else ""

    load_percent = _scalar_or(cli, OID_OUTPUT_LOAD_PERCENT,
                              lambda: _max_walk(cli, OID_OUTPUT_TABLE_PERCENT))
    nominal_watts = _number(cli.get(OID_CONFIG_OUTPUT_WATTS))
    load_watts = _scalar_or(cli, OID_OUTPUT_TOTAL_WATTS,
                            lambda: _sum_walk(cli, OID_OUTPUT_TABLE_WATTS))
    load_estimated = False
    if load_watts is None and load_percent is not None and nominal_watts:
        load_watts = round(load_percent * nominal_watts / 100.0, 1)
        load_estimated = True
    load_va = _scalar_or(cli, OID_OUTPUT_TOTAL_VA,
                         lambda: _sum_walk(cli, OID_OUTPUT_TABLE_VA))
    if load_watts is None and load_percent is None and load_va is None:
        raise snmp.SnmpError("ИБП не вернул данные XUPS-MIB (проверьте SNMP community и версию)")

    input_voltage = _scalar_or(cli, OID_INPUT_TOTAL_VOLTAGE,
                               lambda: _first_walk(cli, OID_INPUT_TABLE_VOLTAGE))
    output_voltage = _scalar_or(cli, OID_OUTPUT_TOTAL_VOLTAGE,
                                lambda: _first_walk(cli, OID_OUTPUT_TABLE_VOLTAGE))
    return {
        "manufacturer": manufacturer,
        "model": model,
        "firmware": firmware,
        "sys_name": sys_name,
        "load_watts": round(load_watts, 1) if load_watts is not None else None,
        "load_percent": round(load_percent, 1) if load_percent is not None else None,
        "load_va": round(load_va, 1) if load_va is not None else None,
        "load_estimated": int(load_estimated),
        "nominal_watts": round(nominal_watts, 1) if nominal_watts is not None else None,
        "input_voltage": round(input_voltage, 1) if input_voltage is not None else None,
        "output_voltage": round(output_voltage, 1) if output_voltage is not None else None,
        "output_frequency": _frequency(cli.get(OID_OUTPUT_FREQUENCY)),
        "battery_capacity": _number(cli.get(OID_BATTERY_CAPACITY)),
        "battery_runtime": _number(cli.get(OID_BATTERY_RUNTIME)),
        "battery_status": _enum(cli.get(OID_BATTERY_STATUS), _BATTERY_STATUS),
        "output_source": _enum(cli.get(OID_OUTPUT_SOURCE), _SOURCE),
    }
