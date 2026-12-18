"""Опрос датчиков температуры и влажности (SNR ERD-2.3 и совместимые) по SNMP."""
from __future__ import annotations

from . import snmp

# SNR-ERD-2.3 / SNR-ERD-2 MIB: snr(40418).snrErd(2).snrErd2(2).erd2measurements(4)
OID_SNR_ERD_TEMPERATURE = "1.3.6.1.4.1.40418.2.2.4.1.0"
OID_SNR_ERD_VOLTAGE = "1.3.6.1.4.1.40418.2.2.4.2.0"
OID_SNR_ERD_HUMIDITY = "1.3.6.1.4.1.40418.2.2.4.4.0"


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


def _temperature(v) -> float | None:
    n = _number(v)
    if n is None or n < -100 or n > 200:
        return None
    return round(n, 1)


def _humidity(v) -> float | None:
    n = _number(v)
    if n is None or n < 0:
        return None
    # Некоторые прошивки отдают влажность в десятых долях процента.
    if n > 100 and n <= 1000:
        n /= 10.0
    if n > 100:
        return None
    return round(n, 1)


def poll(sensor: dict, timeout: float = 2.0, retries: int = 1, client=None) -> dict:
    """Читает название, температуру, влажность и напряжение с датчика SNR ERD-2.3."""
    cli = client or snmp.make_client(str(sensor["ip"]), sensor, timeout=timeout, retries=retries)
    descr = text(cli.get(snmp.OID_SYS_DESCR))
    sys_name = text(cli.get(snmp.OID_SYS_NAME))
    raw_temp = cli.get(OID_SNR_ERD_TEMPERATURE)
    raw_hum = cli.get(OID_SNR_ERD_HUMIDITY)
    raw_volt = cli.get(OID_SNR_ERD_VOLTAGE)
    temperature = _temperature(raw_temp)
    if temperature is None:
        raise snmp.SnmpError("датчик не вернул температуру (SNR ERD-2.3?)")
    voltage = _number(raw_volt)
    if voltage is not None:
        voltage = round(voltage / 100.0, 2)  # 100 = 1.00 В
    model = descr.splitlines()[0][:160] if descr else ""
    return {
        "model": model,
        "sys_name": sys_name,
        "temperature": temperature,
        "humidity": _humidity(raw_hum),
        "voltage": voltage,
    }
