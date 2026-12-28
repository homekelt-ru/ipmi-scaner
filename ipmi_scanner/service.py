"""Запуск сканов (по кнопке и по расписанию) с защитой от параллельного запуска."""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
import urllib.parse

from concurrent.futures import ThreadPoolExecutor

from . import autoinstall, bmc, metrics, scanner, sensors, smbserver, switches, ups
from .console import ConsoleManager
from .tunnel import TunnelManager
from .config import Config
from .storage import Storage, norm_mac

log = logging.getLogger(__name__)


def _direct_ipv4(ip: str) -> bool:
    """Адрес в прямо подключённой сети (без маршрутизатора) — по /proc/net/route."""
    try:
        n = int.from_bytes(socket.inet_aton(ip), "little")
        with open("/proc/net/route", encoding="ascii") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 8:
                    continue
                dest, gw, flags, mask = parts[1], parts[2], int(parts[3], 16), parts[7]
                if not flags & 0x1:  # RTF_UP
                    continue
                if dest == "00000000" and mask == "00000000":
                    continue
                d = int(dest, 16)
                m = int(mask, 16)
                if (n & m) == (d & m):
                    return not (flags & 0x2)  # RTF_GATEWAY
    except (OSError, ValueError):
        return False
    return False


def _arp_mac(ip: str, wait: float = 0.8) -> str | None:
    """MAC для IPv4 в своей L2-сети: шлём UDP-пакет (вызывает ARP) и читаем таблицу соседей."""
    if not _direct_ipv4(ip):
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.settimeout(0.05)
            sk.sendto(b"\x00", (ip, 9))
    except OSError:
        pass
    deadline = time.time() + wait
    while True:
        try:
            with open("/proc/net/arp", encoding="ascii") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == ip and int(parts[2], 16) & 0x2:
                        mac = norm_mac(parts[3])
                        if mac and mac != "00:00:00:00:00:00":
                            return mac
        except (OSError, ValueError):
            pass
        if time.time() >= deadline:
            return None
        time.sleep(0.1)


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
        self._polling_switches: set[int] = set()
        self._polling_sensors: set[int] = set()
        self._polling_ups: set[int] = set()
        self._resolving: set[str] = set()
        self._next_switch_poll: float | None = None
        self._next_sensor_poll: float | None = None
        self._next_ups_poll: float | None = None
        self._next_collect: float | None = None
        self._next_host_resolve: float | None = None
        self.ch_metrics = (metrics.ClickHouseMetrics(cfg.clickhouse.url, cfg.clickhouse.database,
                                                    cfg.clickhouse.table, cfg.clickhouse.timeout)
                           if cfg.clickhouse.url else None)
        t = cfg.tunnel
        self.tunnels = TunnelManager(t.port_min, t.port_max, t.listen, t.idle_minutes * 60)
        self.consoles = ConsoleManager(idle_seconds=t.idle_minutes * 60,
                                       allow_http=cfg.console.allow_http)

    @property
    def collecting(self) -> list[str]:
        with self._clock:
            return sorted(self._collecting)

    @property
    def polling_switches(self) -> list[int]:
        with self._clock:
            return sorted(self._polling_switches)

    @property
    def resolving_hosts(self) -> list[str]:
        with self._clock:
            return sorted(self._resolving)

    @property
    def polling_sensors(self) -> list[int]:
        with self._clock:
            return sorted(self._polling_sensors)

    @property
    def polling_ups(self) -> list[int]:
        with self._clock:
            return sorted(self._polling_ups)

    @property
    def next_collect(self) -> float | None:
        return self._next_collect

    @property
    def next_switch_poll(self) -> float | None:
        return self._next_switch_poll

    @property
    def next_sensor_poll(self) -> float | None:
        return self._next_sensor_poll

    @property
    def next_ups_poll(self) -> float | None:
        return self._next_ups_poll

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
            # сетевые параметры из формы сохраняем в карточку сервера (host IPv4)
            err = self.storage.set_host_network(ip, {
                "host_ip": params.get("address", ""), "host_mask": params.get("netmask", ""),
                "host_gw": params.get("gateway", ""), "host_dns": params.get("dns") or [],
                "host_hostname": params.get("hostname", ""),
            }, source="autoinstall")
            if err:
                log.warning("Автоустановка %s: сеть сервера не сохранена: %s", ip, err)
                res["message"] = ("Образ автоустановки собран. " + res["message"]
                                  + f" Внимание: сеть сервера не сохранена в карточке: {err}")
            else:
                self.resolve_hosts_async([ip])
                res["message"] = "Образ автоустановки собран. " + res["message"]
            return res
        finally:
            with self._clock:
                self._installing.discard(ip)

    def power(self, ip: str, action: str) -> dict:
        creds = self.creds_for(ip)
        if not creds:
            return {"error": "Не заданы логин и пароль"}
        log.info("Питание %s: %s", ip, action)
        res = bmc.power(ip, creds[0], creds[1], action, timeout=self.cfg.bmc.timeout)
        if "error" not in res and res.get("power_state"):
            self.storage.set_power_state(ip, res["power_state"])
        return res

    def uid(self, ip: str, action: str) -> dict:
        creds = self.creds_for(ip)
        if not creds:
            return {"error": "Не заданы логин и пароль"}
        return bmc.uid(ip, creds[0], creds[1], action, timeout=self.cfg.bmc.timeout)

    def collect_scheduled_async(self) -> tuple[bool, str]:
        """Запускает сбор данных для всех онлайн-BMC с сохранёнными или стандартными учётными данными."""
        ips = [h["ip"] for h in self.storage.hosts()
               if h["online"] and (h["has_creds"] or self.has_default_creds())]
        if not ips:
            return False, "Нет BMC с заданными логином и паролем"
        return self.collect_async(ips)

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
                try:
                    self._discover_host_macs(ip, creds)
                except Exception as e:
                    log.debug("System LAN MAC %s: %s", ip, e)
        except Exception as e:
            log.exception("Сбор данных с %s", ip)
            self.storage.set_info(ip, None, f"Внутренняя ошибка: {type(e).__name__}")
        finally:
            with self._clock:
                self._collecting.discard(ip)

    # --- коммутаторы ---

    def _switch_conn(self, sw: dict) -> dict:
        s = self.cfg.switches
        return {
            **sw,
            "community": sw.get("community") or s.community,
            "snmp_version": sw.get("snmp_version") or s.snmp_version,
            "snmp_user": sw.get("snmp_user") or s.username,
            "snmp_auth_proto": sw.get("snmp_auth_proto") or s.auth_proto,
            "snmp_auth_pass": sw.get("snmp_auth_pass") or s.auth_pass,
            "snmp_priv_proto": sw.get("snmp_priv_proto") or s.priv_proto,
            "snmp_priv_pass": sw.get("snmp_priv_pass") or s.priv_pass,
        }

    def poll_switches_async(self, ids: list[int] | None = None) -> tuple[bool, str]:
        sws = self.storage.switches()
        if ids is None:
            ids = [s["id"] for s in sws if s["enabled"]]
        known = {s["id"] for s in sws}
        ids = [int(i) for i in ids if int(i) in known]
        if not ids:
            return False, "Нет коммутаторов для опроса" if not sws else "Не выбраны коммутаторы"
        with self._clock:
            ids = [i for i in ids if i not in self._polling_switches]
            if not ids:
                return False, "Опрос коммутаторов уже выполняется"
            self._polling_switches.update(ids)
        threading.Thread(target=self._poll_many, args=(ids,), daemon=True).start()
        return True, f"Опрос коммутаторов: {len(ids)}"

    def _poll_many(self, ids: list[int]) -> None:
        workers = max(1, min(self.cfg.switches.max_parallel, len(ids)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(self._poll_one_switch, ids))
        if self.cfg.switches.resolve_hosts:
            self._resolve_all_hosts()

    def _poll_one_switch(self, switch_id: int) -> None:
        try:
            sw = self.storage.get_switch(switch_id, secrets=True)
            if not sw:
                return
            conn = self._switch_conn(sw)
            log.info("Опрос коммутатора %s (%s)", sw["ip"], sw.get("name") or sw.get("vendor") or "")
            data = switches.poll(conn, timeout=self.cfg.switches.timeout, retries=self.cfg.switches.retries,
                                 uplink_macs=self.cfg.switches.uplink_macs)
            self.storage.save_switch_poll(switch_id, data)
            if self.ch_metrics:
                try:
                    self.ch_metrics.record(switch_id, data.get("ports") or [], int(time.time()))
                except Exception as e:
                    log.warning("ClickHouse: не удалось записать счётчики (%s)", e)
        except Exception as e:
            log.warning("Коммутатор %s: ошибка опроса: %s", switch_id, e)
            self.storage.set_switch_error(switch_id, str(e) or type(e).__name__)
        finally:
            with self._clock:
                self._polling_switches.discard(switch_id)

    # --- датчики температуры и влажности ---

    def _sensor_conn(self, sensor: dict) -> dict:
        c = self.cfg.sensors
        return {
            **sensor,
            "community": sensor.get("community") or c.community,
            "snmp_version": sensor.get("snmp_version") or c.snmp_version,
        }

    def poll_sensors_async(self, ids: list[int] | None = None) -> tuple[bool, str]:
        rows = self.storage.sensors()
        if ids is None:
            ids = [s["id"] for s in rows if s["enabled"]]
        known = {s["id"] for s in rows}
        ids = [int(i) for i in ids if int(i) in known]
        if not ids:
            return False, "Нет датчиков для опроса" if not rows else "Не выбраны датчики"
        with self._clock:
            ids = [i for i in ids if i not in self._polling_sensors]
            if not ids:
                return False, "Опрос датчиков уже выполняется"
            self._polling_sensors.update(ids)
        threading.Thread(target=self._poll_many_sensors, args=(ids,), daemon=True).start()
        return True, f"Опрос датчиков: {len(ids)}"

    def _poll_many_sensors(self, ids: list[int]) -> None:
        workers = max(1, min(self.cfg.sensors.max_parallel, len(ids)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(self._poll_one_sensor, ids))

    def _poll_one_sensor(self, sensor_id: int) -> None:
        try:
            sensor = self.storage.get_sensor(sensor_id, secrets=True)
            if not sensor:
                return
            conn = self._sensor_conn(sensor)
            log.info("Опрос датчика %s (%s)", sensor["ip"], sensor.get("name") or sensor.get("location") or "")
            data = sensors.poll(conn, timeout=self.cfg.sensors.timeout, retries=self.cfg.sensors.retries)
            self.storage.save_sensor_poll(sensor_id, data)
        except Exception as e:
            log.warning("Датчик %s: ошибка опроса: %s", sensor_id, e)
            self.storage.set_sensor_error(sensor_id, str(e) or type(e).__name__)
        finally:
            with self._clock:
                self._polling_sensors.discard(sensor_id)

    def sensors_loop(self) -> None:
        interval = self.cfg.sensors.interval_minutes * 60
        if interval <= 0:
            log.info("Плановый опрос датчиков выключен")
            return
        self._next_sensor_poll = time.time() + 5
        while not self._stop.is_set():
            if self._next_sensor_poll and time.time() >= self._next_sensor_poll:
                ok, msg = self.poll_sensors_async()
                log.info("Плановый опрос датчиков: %s", msg)
                self._next_sensor_poll = time.time() + interval
            self._stop.wait(5)

    # --- ИБП Eaton ---

    def _ups_conn(self, row: dict) -> dict:
        c = self.cfg.ups
        return {
            **row,
            "community": row.get("community") or c.community,
            "snmp_version": row.get("snmp_version") or c.snmp_version,
        }

    def poll_ups_async(self, ids: list[int] | None = None) -> tuple[bool, str]:
        rows = self.storage.ups()
        if ids is None:
            ids = [u["id"] for u in rows if u["enabled"]]
        known = {u["id"] for u in rows}
        ids = [int(i) for i in ids if int(i) in known]
        if not ids:
            return False, "Нет ИБП для опроса" if not rows else "Не выбраны ИБП"
        with self._clock:
            ids = [i for i in ids if i not in self._polling_ups]
            if not ids:
                return False, "Опрос ИБП уже выполняется"
            self._polling_ups.update(ids)
        threading.Thread(target=self._poll_many_ups, args=(ids,), daemon=True).start()
        return True, f"Опрос ИБП: {len(ids)}"

    def _poll_many_ups(self, ids: list[int]) -> None:
        workers = max(1, min(self.cfg.ups.max_parallel, len(ids)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(self._poll_one_ups, ids))

    def _poll_one_ups(self, ups_id: int) -> None:
        try:
            row = self.storage.get_ups(ups_id, secrets=True)
            if not row:
                return
            conn = self._ups_conn(row)
            log.info("Опрос ИБП %s (%s)", row["ip"], row.get("name") or row.get("location") or "")
            data = ups.poll(conn, timeout=self.cfg.ups.timeout, retries=self.cfg.ups.retries)
            self.storage.save_ups_poll(ups_id, data)
        except Exception as e:
            log.warning("ИБП %s: ошибка опроса: %s", ups_id, e)
            self.storage.set_ups_error(ups_id, str(e) or type(e).__name__)
        finally:
            with self._clock:
                self._polling_ups.discard(ups_id)

    def ups_loop(self) -> None:
        interval = self.cfg.ups.interval_minutes * 60
        if interval <= 0:
            log.info("Плановый опрос ИБП выключен")
            return
        self._next_ups_poll = time.time() + 5
        while not self._stop.is_set():
            if self._next_ups_poll and time.time() >= self._next_ups_poll:
                ok, msg = self.poll_ups_async()
                log.info("Плановый опрос ИБП: %s", msg)
                self._next_ups_poll = time.time() + interval
            self._stop.wait(5)

    # --- MAC хостов (ARP / Redfish) ---

    def _discover_host_macs(self, bmc_ip: str, creds: tuple[str, str], row: dict | None = None) -> None:
        """Сохраняет MAC сетевых карт сервера: Redfish EthernetInterfaces или System LAN через IPMI."""
        row = row or self.storage.host_brief(bmc_ip)
        host_ip = row.get("host_ip") or None
        hostname = row.get("host_hostname") or row.get("name") or ""
        bmc_mac = norm_mac(row.get("mac"))
        nics: list[dict] = []
        source = ""
        try:
            nics = bmc.host_nics(bmc_ip, creds[0], creds[1], timeout=self.cfg.bmc.timeout)
            source = "redfish" if nics else ""
        except Exception as e:
            log.debug("Redfish host NIC %s: %s", bmc_ip, e)
            nics = []
        if not nics:
            try:
                nics = bmc.host_nics_ipmi(bmc_ip, creds[0], creds[1], timeout=self.cfg.bmc.timeout)
                source = "ipmi" if nics else ""
            except Exception as e:
                log.debug("IPMI System LAN MAC %s: %s", bmc_ip, e)
                nics = []
        if not source:
            return
        for src in ("redfish", "ipmi"):
            self.storage.clear_host_addresses(bmc_ip, "host", src)
        for nic in nics:
            mac = norm_mac(nic.get("mac"))
            if not mac or (bmc_mac and mac == bmc_mac):
                continue
            self.storage.set_host_address(
                bmc_ip, "host", mac, source, ip=host_ip,
                hostname=nic.get("hostname") or hostname, replace=False)

    def resolve_hosts_async(self, ips: list[str] | None = None) -> tuple[bool, str]:
        if ips is not None:
            rows = self.storage.hosts_for_resolve(ips=ips)
        else:
            rows = self.storage.hosts_for_resolve(only_with_ip=True)
        if not rows:
            return False, "Нет серверов с назначенным IPv4"
        with self._clock:
            todo = [r for r in rows if r["ip"] not in self._resolving]
            if not todo:
                return False, "Определение MAC уже выполняется"
            self._resolving.update(r["ip"] for r in todo)
        threading.Thread(target=self._resolve_many, args=(todo,), daemon=True).start()
        return True, f"Определение MAC: {len(todo)} сервер(ов)"

    def _resolve_many(self, rows: list[dict]) -> None:
        try:
            workers = max(1, min(self.cfg.bmc.max_parallel, len(rows)))
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(self._resolve_host_row, rows))
        finally:
            with self._clock:
                for r in rows:
                    self._resolving.discard(r["ip"])

    def _resolve_host_row(self, row: dict) -> None:
        bmc_ip = row["ip"]
        host_ip = row.get("host_ip") or None
        hostname = row.get("host_hostname") or row.get("name") or ""
        try:
            if host_ip:
                mac = _arp_mac(host_ip)
                if mac:
                    self.storage.set_host_address(bmc_ip, "host", mac, "arp", ip=host_ip, hostname=hostname)
            creds = self.creds_for(bmc_ip)
            if creds:
                self._discover_host_macs(bmc_ip, creds, row)
            if row.get("mac"):
                self.storage.set_host_address(bmc_ip, "bmc", row["mac"], "scan", ip=bmc_ip)
        except Exception:
            log.exception("Определение MAC для %s", bmc_ip)
        finally:
            with self._clock:
                self._resolving.discard(bmc_ip)

    def _resolve_all_hosts(self) -> None:
        rows = self.storage.hosts_with_host_ip()
        now = time.time()
        with self._clock:
            todo = [r for r in rows if r["ip"] not in self._resolving]
            if not todo:
                return
            self._resolving.update(r["ip"] for r in todo)
        self._next_host_resolve = now + max(60, (self.cfg.switches.interval_minutes or 5) * 60)
        threading.Thread(target=self._resolve_many, args=(todo,), daemon=True).start()

    def servers_loop(self) -> None:
        interval = self.cfg.bmc.interval_minutes * 60
        if interval <= 0:
            log.info("Плановый опрос серверов выключен")
            return
        self._next_collect = time.time() + 15
        while not self._stop.is_set():
            if time.time() >= self._next_collect:
                ok, msg = self.collect_scheduled_async()
                log.info("Плановый опрос серверов: %s", msg)
                self._next_collect = time.time() + interval
            self._stop.wait(5)

    def switches_loop(self) -> None:
        interval = self.cfg.switches.interval_minutes * 60
        if interval > 0:
            self._next_switch_poll = time.time() + 5
        else:
            log.info("Плановый опрос коммутаторов выключен")
        if self.cfg.switches.resolve_hosts:
            self._next_host_resolve = time.time() + 10
        while not self._stop.is_set():
            now = time.time()
            if interval > 0 and self._next_switch_poll and now >= self._next_switch_poll:
                ok, msg = self.poll_switches_async()
                log.info("Плановый опрос коммутаторов: %s", msg)
                self._next_switch_poll = now + interval
            if self._next_host_resolve and now >= self._next_host_resolve:
                self._resolve_all_hosts()
            self._stop.wait(5)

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
