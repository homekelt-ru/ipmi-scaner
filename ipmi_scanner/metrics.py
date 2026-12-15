"""Необязательная запись истории счётчиков портов в ClickHouse через HTTP (без драйверов)."""
from __future__ import annotations

import base64
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger(__name__)

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
COLUMNS = ("ts", "switch_id", "if_index", "in_octets", "out_octets", "in_errors", "out_errors",
           "in_discards", "out_discards", "oper_up", "speed_mbps")


class ClickHouseMetrics:
    def __init__(self, url: str, database: str = "default", table: str = "port_counters", timeout: float = 5.0):
        self.url = url.rstrip("/")
        self.database = database if _IDENT.fullmatch(database) else "default"
        self.table = table if _IDENT.fullmatch(table) else "port_counters"
        self.timeout = timeout
        self._created = False
        p = urllib.parse.urlparse(self.url)
        self._auth = None
        if p.username is not None:
            token = f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password or '')}".encode()
            self._auth = "Basic " + base64.b64encode(token).decode()

    def _headers(self) -> dict:
        h = {"User-Agent": "ipmi-scanner"}
        if self._auth:
            h["Authorization"] = self._auth
        return h

    def _post(self, query: str, body: bytes = b"") -> bytes:
        req = urllib.request.Request(
            f"{self.url}/?query={urllib.parse.quote(query)}", data=body, method="POST",
            headers={**self._headers(), "Content-Type": "application/octet-stream"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return r.read()

    def ensure_table(self) -> None:
        if self._created:
            return
        ddl = f"""CREATE TABLE IF NOT EXISTS {self.database}.{self.table} (
            ts DateTime,
            switch_id UInt32,
            if_index UInt32,
            in_octets UInt64,
            out_octets UInt64,
            in_errors UInt32,
            out_errors UInt32,
            in_discards UInt32,
            out_discards UInt32,
            oper_up UInt8,
            speed_mbps UInt32
        ) ENGINE = MergeTree
        PARTITION BY toYYYYMM(ts)
        ORDER BY (switch_id, if_index, ts)
        TTL ts + INTERVAL 180 DAY"""
        self._post(ddl)
        self._created = True

    def record(self, switch_id: int, ports: list[dict], ts: int) -> None:
        if not ports:
            return
        self.ensure_table()
        lines = []
        for p in ports:
            row = {
                "ts": int(ts), "switch_id": int(switch_id), "if_index": int(p["if_index"]),
                "in_octets": int(p.get("in_octets", 0)), "out_octets": int(p.get("out_octets", 0)),
                "in_errors": int(p.get("in_errors", 0)), "out_errors": int(p.get("out_errors", 0)),
                "in_discards": int(p.get("in_discards", 0)), "out_discards": int(p.get("out_discards", 0)),
                "oper_up": int(bool(p.get("oper_up"))), "speed_mbps": int(p.get("speed_mbps", 0)),
            }
            lines.append(json.dumps(row, separators=(",", ":")))
        query = f"INSERT INTO {self.database}.{self.table} ({', '.join(COLUMNS)}) FORMAT JSONEachRow"
        self._post(query, ("\n".join(lines) + "\n").encode())
