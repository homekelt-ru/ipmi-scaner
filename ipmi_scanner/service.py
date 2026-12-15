"""Запуск сканов (по кнопке и по расписанию) с защитой от параллельного запуска."""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
import urllib.parse

from concurrent.futures import ThreadPoolExecutor

from . import autoinstall, bmc, scanner, smbserver
from .tunnel import TunnelManager
from .config import Config
from .storage import Storage

log = logging.getLogger(__name__)


def _local_ip_for(target: str) -> str:
    """Адрес этого сервера в сторону BMC (пакеты не отправляются)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect((target, 9))
            return sk.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class ScanService:
    def __init__(self, cfg: Config, storage: Storage):
        self.cfg = cfg
        self.storage = storage
        self._lock = threading.Lock()
        self.running: dict | None = None
        self.next_run: float | None = None
        self._stop = threading.Event()
        self._clock = threading.Lock()
        self._collecting: set[str] = set()
        self._installing: set[str] = set()
        t = cfg.tunnel
        self.tunnels = TunnelManager(t.port_min, t.port_max, t.listen, t.idle_minutes * 60)

    @property
    def collecting(self) -> list[str]:
        with self._clock:
            return sorted(self._collecting)

    def has_default_creds(self) -> bool:
        return bool(self.cfg.bmc.username and self.cfg.bmc.password)

    def creds_for(self, ip: str) -> tuple[str, str] | None:
        creds = self.storage.get_creds(ip)
        if not creds and self.has_default_creds():
            creds = (self.cfg.bmc.username, self.cfg.bmc.password)
        return creds

    def iso_url(self, ip: str | None, name: str) -> str:
        """Ссылка на образ; ip — BMC, для которой строится ссылка (None — маршрут по умолчанию)."""
        host = self.cfg.iso.host or _local_ip_for(ip or "8.8.8.8")
        return f"http://{host}:{self.cfg.iso.port}/{urllib.parse.quote(name)}"

    def _smb_for(self, ip: str, url: str | None, file: str | None = None) -> dict | None:
        """Параметры SMB-шары для старого Supermicro, если образ есть в локальной библиотеке."""
        if not self.cfg.iso.dir or not url:
            return None
        host = self.cfg.iso.host or _local_ip_for(ip)
        name = file
        if not name:
            p = urllib.parse.urlparse(url)
            try:
                port = p.port
            except ValueError:
                port = None
            base = os.path.basename(urllib.parse.unquote(p.path))
            if p.scheme == "http" and p.hostname == host and port == self.cfg.iso.port and base:
                name = base
        if not name or "/" in name or "\\" in name or name.startswith("."):
            return None
        try:
            exists = os.path.isfile(os.path.join(self.cfg.iso.dir, name))
        except OSError:
            exists = False
        if not exists:
            return None
        smb = smbserver.smb_path(host, name)
        smb["ready"] = smbserver.is_running()
        if not smb["ready"]:
            smb["error"] = smbserver.start_error() or "SMB-сервер не запущен"
        return smb

    def media(self, ip: str, op: str, url: str | None, boot_once: bool, file: str | None = None) -> dict:
        creds = self.creds_for(ip)
        if not creds:
            return {"error": "Не заданы логин и пароль"}
        log.info("Виртуальный носитель %s: %s %s", ip, op, url or "")
        smb = self._smb_for(ip, url, file) if op == "insert" else None
        return bmc.media(ip, creds[0], creds[1], op, url, boot_once, timeout=self.cfg.bmc.timeout, smb=smb)

    def autoinstall(self, ip: str, image: str, params: dict) -> dict:
        """Собирает образ автоустановки из boot.iso, подключает его к BMC и включает разовую загрузку с CD."""
        if not self.creds_for(ip):
            return {"error": "Не заданы логин и пароль"}
        with self._clock:
            if ip in self._installing:
                return {"error": "Для этого сервера образ уже собирается"}
            self._installing.add(ip)
        try:
            log.info("Автоустановка %s: сборка образа из %s", ip, image)
            try:
                name = autoinstall.make_image(self.cfg.iso.dir, image, ip, params, self.cfg.iso.alma_repo)
            except autoinstall.BuildError as e:
                return {"error": f"Сборка образа: {e}"}
            res = self.media(ip, "insert", self.iso_url(ip, name), True, file=name)
            if "error" in res:
                autoinstall.cleanup(self.cfg.iso.dir, ip=ip)
                return res
            res["message"] = "Образ автоустановки собран и подключён. Перезагрузите сервер — установка начнётся сама"
            return res
        finally:
            with self._clock:
                self._installing.discard(ip)

    def collect_async(self, ips: list[str]) -> tuple[bool, str]:
        """Сбор данных с BMC в фоне: по одной попытке входа на каждый."""
        with self._clock:
            ips = [ip for ip in ips if ip not in self._collecting]
            if not ips:
                return False, "Сбор данных уже выполняется"
            self._collecting.update(ips)
        threading.Thread(target=self._collect_many, args=(ips,), daemon=True).start()
        return True, f"Сбор данных: {len(ips)} BMC"

    def _collect_many(self, ips: list[str]) -> None:
        workers = max(1, min(self.cfg.bmc.max_parallel, len(ips)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(self._collect_one, ips))

    def _collect_one(self, ip: str) -> None:
        try:
            creds = self.creds_for(ip)
            if not creds:
                self.storage.set_info(ip, None, "Не заданы логин и пароль")
                return
            res = bmc.collect(ip, creds[0], creds[1], timeout=self.cfg.bmc.timeout)
            if "error" in res:
                self.storage.set_info(ip, None, res["error"])
            else:
                self.storage.set_info(ip, res, None)
        except Exception as e:
            log.exception("Сбор данных с %s", ip)
            self.storage.set_info(ip, None, f"Внутренняя ошибка: {type(e).__name__}")
        finally:
            with self._clock:
                self._collecting.discard(ip)

    def start_async(self, targets: list[str] | None = None) -> tuple[bool, str]:
        targets = targets or self.cfg.scan.networks
        if not targets:
            return False, "Не заданы сети для сканирования"
        try:
            count = len(scanner.expand_targets(targets))
        except ValueError as e:
            return False, str(e)
        if not self._lock.acquire(blocking=False):
            return False, "Скан уже выполняется"
        self.running = {"targets": targets, "started": time.time(), "count": count}
        threading.Thread(target=self._run, args=(targets,), daemon=True).start()
        return True, f"Скан запущен: {count} адресов"

    def _run(self, targets: list[str]) -> None:
        scan_id = self.storage.start_scan(targets)
        try:
            s = self.cfg.scan
            results = scanner.scan(
                targets, timeout=s.timeout, retries=s.retries, rate=s.rate,
                use_redfish=s.redfish, redfish_timeout=s.redfish_timeout,
            )
            self.storage.finish_scan(scan_id, targets, results)
        except Exception as e:
            log.exception("Ошибка скана")
            self.storage.finish_scan(scan_id, targets, None, error=str(e))
        finally:
            self.running = None
            self._lock.release()

    def scheduler_loop(self) -> None:
        interval = self.cfg.scan.interval_minutes * 60
        if interval <= 0 or not self.cfg.scan.networks:
            log.info("Плановое сканирование выключено")
            return
        self.next_run = time.time() + 5
        while not self._stop.is_set():
            if time.time() >= self.next_run:
                ok, msg = self.start_async()
                log.info("Плановый скан: %s", msg)
                self.next_run = time.time() + interval
            self._stop.wait(5)

    def stop(self) -> None:
        self._stop.set()
