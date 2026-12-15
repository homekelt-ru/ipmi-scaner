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


@dataclass
class BmcConfig:
    # учётные данные по умолчанию для BMC, у которых нет своих
    username: str = ""
    password: str = ""
    timeout: float = 15.0
    max_parallel: int = 8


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
class Config:
    scan: ScanConfig = field(default_factory=ScanConfig)
    web: WebConfig = field(default_factory=WebConfig)
    bmc: BmcConfig = field(default_factory=BmcConfig)
    iso: IsoConfig = field(default_factory=IsoConfig)
    tunnel: TunnelConfig = field(default_factory=TunnelConfig)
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
    "IPMI_DATABASE": (None, "database", str),
    "IPMI_BMC_USERNAME": ("bmc", "username", str),
    "IPMI_BMC_PASSWORD": ("bmc", "password", str),
    "IPMI_BMC_TIMEOUT": ("bmc", "timeout", float),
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
    "IPMI_BMC_MAX_PARALLEL": ("bmc", "max_parallel", int),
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
        cfg.database = raw.get("storage", {}).get("database", cfg.database)
    for env, (section, key, conv) in _ENV.items():
        val = os.environ.get(env)
        if val is None or val == "":
            continue
        target = getattr(cfg, section) if section else cfg
        setattr(target, key, conv(val))
    return cfg
