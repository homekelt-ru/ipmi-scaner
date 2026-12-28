from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field


@dataclass
class ScanConfig:
    networks: list[str] = field(default_factory=list)
    interval_minutes: int = 0  # 0 — только вручную (кнопка «Сканировать»)
    timeout: float = 1.5
    retries: int = 1
    rate: int = 1000
    redfish: bool = True
    redfish_timeout: float = 3.0


@dataclass
class WebConfig:
    listen: str = "127.0.0.1"
    port: int = 8623
    username: str = "admin"
    password: str = ""
    # Доверять X-Forwarded-For/X-Forwarded-Proto от обратного прокси (только если панель
    # действительно стоит за доверенным прокси: иначе IP можно подделать).
    trust_proxy: bool = False


@dataclass
class BmcConfig:
    # учётные данные по умолчанию для BMC, у которых нет своих
    username: str = ""
    password: str = ""
    timeout: float = 15.0
    max_parallel: int = 8
    interval_minutes: int = 30  # автоопрос серверов (сбор данных BMC); 0 — только вручную


@dataclass
class IsoConfig:
    # библиотека образов; BMC скачивает их с этого сервиса по HTTP (а старые Supermicro — по SMB). Пусто — выключено
    dir: str = ""
    port: int = 8624
    listen: str = "0.0.0.0"
    max_gb: float = 20.0  # лимит размера одного загружаемого образа
    host: str = ""  # адрес сервиса, который увидит BMC; пусто — определить автоматически
    smb_port: int = 445  # SMB1-шара для старых Supermicro (только SMB); 0 — выключить
    # репозиторий AlmaLinux для автоустановки (boot.iso ставит пакеты по сети)
    alma_repo: str = "https://repo.almalinux.org/almalinux/10"


@dataclass
class TunnelConfig:
    # временные туннели до веб-интерфейса BMC (кнопка «Веб-интерфейс BMC» в панели); port_min=0 — выключено
    port_min: int = 9443
    port_max: int = 9499
    idle_minutes: float = 15.0
    listen: str = "0.0.0.0"


@dataclass
class ConsoleConfig:
    # Разрешить автоматический переход на HTTP при входе в BMC для HTML5-консоли Supermicro.
    # По умолчанию только HTTPS: пароль BMC по HTTP передаётся открыто.
    allow_http: bool = False


@dataclass
class SwitchConfig:
    # опрос коммутаторов по SNMP: 0 — только вручную (кнопкой в панели)
    interval_minutes: int = 30
    timeout: float = 2.0
    retries: int = 1
    max_parallel: int = 8
    snmp_version: str = "2c"      # 2c | 3
    community: str = "public"     # по умолчанию для коммутаторов без своей строки
    username: str = ""            # SNMPv3
    auth_proto: str = "SHA"
    auth_pass: str = ""
    priv_proto: str = "AES"
    priv_pass: str = ""
    uplink_macs: int = 8          # порт с таким числом MAC считается магистралью
    resolve_hosts: bool = True    # определять MAC хостов по ARP/Redfish/IPMI System LAN


@dataclass
class SensorConfig:
    # опрос датчиков температуры/влажности (SNR ERD-2.3 и др.): 0 — только вручную
    interval_minutes: int = 5
    timeout: float = 2.0
    retries: int = 1
    max_parallel: int = 4
    snmp_version: str = "1"       # 1 | 2c (SNR ERD-2S/2.3 обычно отвечает по SNMPv1)
    community: str = "public"


@dataclass
class UpsConfig:
    # опрос ИБП Eaton по SNMP; 0 — только вручную
    interval_minutes: int = 1
    timeout: float = 2.0
    retries: int = 1
    max_parallel: int = 4
    snmp_version: str = "2c"
    community: str = "public"


@dataclass
class ClickHouseConfig:
    # необязательная история счётчиков портов; пусто — только SQLite (последние значения и 30 дней истории)
    url: str = ""
    database: str = "default"
    table: str = "port_counters"
    timeout: float = 5.0


@dataclass
class Config:
    scan: ScanConfig = field(default_factory=ScanConfig)
    web: WebConfig = field(default_factory=WebConfig)
    bmc: BmcConfig = field(default_factory=BmcConfig)
    iso: IsoConfig = field(default_factory=IsoConfig)
    tunnel: TunnelConfig = field(default_factory=TunnelConfig)
    console: ConsoleConfig = field(default_factory=ConsoleConfig)
    switches: SwitchConfig = field(default_factory=SwitchConfig)
    sensors: SensorConfig = field(default_factory=SensorConfig)
    ups: UpsConfig = field(default_factory=UpsConfig)
    clickhouse: ClickHouseConfig = field(default_factory=ClickHouseConfig)
    database: str = "./data/ipmi.db"


# Переменные окружения перекрывают конфиг (удобно для Docker).
_ENV = {
    "IPMI_NETWORKS": ("scan", "networks", lambda s: [x for x in s.replace(",", " ").split() if x]),
    "IPMI_INTERVAL_MINUTES": ("scan", "interval_minutes", int),
    "IPMI_TIMEOUT": ("scan", "timeout", float),
    "IPMI_RETRIES": ("scan", "retries", int),
    "IPMI_RATE": ("scan", "rate", int),
    "IPMI_REDFISH": ("scan", "redfish", lambda s: s.strip().lower() in ("1", "true", "yes", "on")),
    "IPMI_WEB_LISTEN": ("web", "listen", str),
    "IPMI_WEB_PORT": ("web", "port", int),
    "IPMI_WEB_USERNAME": ("web", "username", str),
    "IPMI_WEB_PASSWORD": ("web", "password", str),
    "IPMI_WEB_TRUST_PROXY": ("web", "trust_proxy", lambda s: s.strip().lower() in ("1", "true", "yes", "on")),
    "IPMI_DATABASE": (None, "database", str),
    "IPMI_BMC_USERNAME": ("bmc", "username", str),
    "IPMI_BMC_PASSWORD": ("bmc", "password", str),
    "IPMI_BMC_TIMEOUT": ("bmc", "timeout", float),
    "IPMI_BMC_INTERVAL_MINUTES": ("bmc", "interval_minutes", int),
    "IPMI_ISO_DIR": ("iso", "dir", str),
    "IPMI_ISO_PORT": ("iso", "port", int),
    "IPMI_ISO_LISTEN": ("iso", "listen", str),
    "IPMI_ISO_HOST": ("iso", "host", str),
    "IPMI_ISO_SMB_PORT": ("iso", "smb_port", int),
    "IPMI_ISO_MAX_GB": ("iso", "max_gb", float),
    "IPMI_ALMA_REPO": ("iso", "alma_repo", str),
    "IPMI_TUNNEL_PORT_MIN": ("tunnel", "port_min", int),
    "IPMI_TUNNEL_PORT_MAX": ("tunnel", "port_max", int),
    "IPMI_TUNNEL_IDLE_MINUTES": ("tunnel", "idle_minutes", float),
    "IPMI_TUNNEL_LISTEN": ("tunnel", "listen", str),
    "IPMI_CONSOLE_ALLOW_HTTP": ("console", "allow_http", lambda s: s.strip().lower() in ("1", "true", "yes", "on")),
    "IPMI_BMC_MAX_PARALLEL": ("bmc", "max_parallel", int),
    "IPMI_SWITCH_INTERVAL_MINUTES": ("switches", "interval_minutes", int),
    "IPMI_SWITCH_TIMEOUT": ("switches", "timeout", float),
    "IPMI_SWITCH_RETRIES": ("switches", "retries", int),
    "IPMI_SWITCH_MAX_PARALLEL": ("switches", "max_parallel", int),
    "IPMI_SWITCH_SNMP_VERSION": ("switches", "snmp_version", str),
    "IPMI_SWITCH_COMMUNITY": ("switches", "community", str),
    "IPMI_SWITCH_USERNAME": ("switches", "username", str),
    "IPMI_SWITCH_AUTH_PROTO": ("switches", "auth_proto", str),
    "IPMI_SWITCH_AUTH_PASS": ("switches", "auth_pass", str),
    "IPMI_SWITCH_PRIV_PROTO": ("switches", "priv_proto", str),
    "IPMI_SWITCH_PRIV_PASS": ("switches", "priv_pass", str),
    "IPMI_SWITCH_UPLINK_MACS": ("switches", "uplink_macs", int),
    "IPMI_SWITCH_RESOLVE_HOSTS": ("switches", "resolve_hosts", lambda s: s.strip().lower() in ("1", "true", "yes", "on")),
    "IPMI_SENSOR_INTERVAL_MINUTES": ("sensors", "interval_minutes", int),
    "IPMI_SENSOR_TIMEOUT": ("sensors", "timeout", float),
    "IPMI_SENSOR_RETRIES": ("sensors", "retries", int),
    "IPMI_SENSOR_MAX_PARALLEL": ("sensors", "max_parallel", int),
    "IPMI_SENSOR_SNMP_VERSION": ("sensors", "snmp_version", str),
    "IPMI_SENSOR_COMMUNITY": ("sensors", "community", str),
    "IPMI_UPS_INTERVAL_MINUTES": ("ups", "interval_minutes", int),
    "IPMI_UPS_TIMEOUT": ("ups", "timeout", float),
    "IPMI_UPS_RETRIES": ("ups", "retries", int),
    "IPMI_UPS_MAX_PARALLEL": ("ups", "max_parallel", int),
    "IPMI_UPS_SNMP_VERSION": ("ups", "snmp_version", str),
    "IPMI_UPS_COMMUNITY": ("ups", "community", str),
    "IPMI_CLICKHOUSE_URL": ("clickhouse", "url", str),
    "IPMI_CLICKHOUSE_DATABASE": ("clickhouse", "database", str),
    "IPMI_CLICKHOUSE_TABLE": ("clickhouse", "table", str),
    "IPMI_CLICKHOUSE_TIMEOUT": ("clickhouse", "timeout", float),
}


def load(path: str | None) -> Config:
    cfg = Config()
    if path:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
        for k, v in raw.get("scan", {}).items():
            if hasattr(cfg.scan, k):
                setattr(cfg.scan, k, v)
        for k, v in raw.get("web", {}).items():
            if hasattr(cfg.web, k):
                setattr(cfg.web, k, v)
        for k, v in raw.get("bmc", {}).items():
            if hasattr(cfg.bmc, k):
                setattr(cfg.bmc, k, v)
        for k, v in raw.get("iso", {}).items():
            if hasattr(cfg.iso, k):
                setattr(cfg.iso, k, v)
        for k, v in raw.get("tunnel", {}).items():
            if hasattr(cfg.tunnel, k):
                setattr(cfg.tunnel, k, v)
        for k, v in raw.get("console", {}).items():
            if hasattr(cfg.console, k):
                setattr(cfg.console, k, v)
        for k, v in raw.get("switches", {}).items():
            if hasattr(cfg.switches, k):
                setattr(cfg.switches, k, v)
        for k, v in raw.get("sensors", {}).items():
            if hasattr(cfg.sensors, k):
                setattr(cfg.sensors, k, v)
        for k, v in raw.get("ups", {}).items():
            if hasattr(cfg.ups, k):
                setattr(cfg.ups, k, v)
        for k, v in raw.get("clickhouse", {}).items():
            if hasattr(cfg.clickhouse, k):
                setattr(cfg.clickhouse, k, v)
        cfg.database = raw.get("storage", {}).get("database", cfg.database)
    for env, (section, key, conv) in _ENV.items():
        val = os.environ.get(env)
        if val is None or val == "":
            continue
        target = getattr(cfg, section) if section else cfg
        setattr(target, key, conv(val))
    return cfg
