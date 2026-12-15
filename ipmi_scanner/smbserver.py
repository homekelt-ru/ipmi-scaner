"""Минимальный SMB1-сервер только для чтения: отдаёт ISO из библиотеки старым BMC Supermicro.

Старое веб-интерфейсу Supermicro (ATEN/Winbond) умеет подключать виртуальный CD только
через SMB-шару (Share Host / Path to Image), HTTP-ссылку оно не понимает. Здесь реализован
необходимый минимум SMB1 (NT LM 0.12): negotiate, session setup (гость), tree connect,
NT_CREATE, READ_ANDX, TRANS2 (stat/find) и служебные команды. Без пароля, только чтение,
файлы — только .iso/.img из корня каталога библиотеки.
"""
from __future__ import annotations

import fnmatch
import logging
import os
import socket
import struct
import threading
import time

log = logging.getLogger(__name__)

SHARE = "iso"
EXTS = (".iso", ".img")

# SMB1 commands
CMD_CLOSE = 0x04
CMD_ECHO = 0x2B
CMD_READ_ANDX = 0x2E
CMD_TRANSACTION2 = 0x32
CMD_TREE_DISCONNECT = 0x71
CMD_NEGOTIATE = 0x72
CMD_SESSION_SETUP_ANDX = 0x73
CMD_LOGOFF_ANDX = 0x74
CMD_TREE_CONNECT_ANDX = 0x75
CMD_NT_CREATE_ANDX = 0xA2

# NT status
STATUS_OK = 0x00000000
STATUS_NOT_IMPLEMENTED = 0xC0000002
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034

FLAG_REPLY = 0x80
FLAG_CASELESS = 0x08
FLAGS2_UNICODE = 0x8000
FLAGS2_NT_STATUS = 0x4000

CAP_RAW_MODE = 0x00000001
CAP_UNICODE = 0x00000004
CAP_LARGE_FILES = 0x00000008
CAP_NT_SMBS = 0x00000010
CAP_NT_STATUS = 0x00000040
CAP_LARGE_READX = 0x00004000

MAX_BUFFER = 65536
def _filetime(t: float | None = None) -> int:
    t = time.time() if t is None else t
    return int(t * 10_000_000) + 116444736000000000


def _u16(b: bytes, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]


def _u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


def _decode_name(b: bytes, unicode: bool) -> str:
    if unicode:
        b = b[: len(b) // 2 * 2]
        s = b.decode("utf-16-le", "ignore")
    else:
        s = b.decode("latin1", "ignore")
    return s.rstrip("\x00")


def _share_files(root: str) -> list[tuple[str, int, float]]:
    real = os.path.realpath(root)
    out = []
    try:
        names = sorted(os.listdir(real))
    except OSError:
        return []
    for n in names:
        if n.startswith(".") or not n.lower().endswith(EXTS):
            continue
        p = os.path.realpath(os.path.join(real, n))
        if os.path.dirname(p) != real or os.path.islink(os.path.join(real, n)) or not os.path.isfile(p):
            continue
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.append((n, st.st_size, st.st_mtime))
    return out


def _resolve(root: str, raw: str) -> tuple[str, int, float] | None:
    """Имя файла из запроса SMB -> существующий файл в корне библиотеки."""
    name = raw.replace("\\", "/").strip("\x00").lstrip("/")
    if not name or name.endswith("/"):
        return None
    # BMC может прислать путь с именем шары первым компонентом (\\host\iso\file.iso)
    name = name.rsplit("/", 1)[-1]
    if not name or name in (".", "..") or name.startswith(".") or not name.lower().endswith(EXTS):
        return None
    for n, size, mtime in _share_files(root):
        if n.lower() == name.lower():
            return n, size, mtime
    return None


class _Req:
    __slots__ = ("cmd", "status", "flags", "flags2", "pid_high", "security", "tid", "pid_low", "uid", "mid", "words", "data")

    def __init__(self, raw: bytes):
        if len(raw) < 35 or raw[:4] != b"\xffSMB":
            raise ValueError("not SMB1")
        self.cmd = raw[4]
        self.status = _u32(raw, 5)
        self.flags = raw[9]
        self.flags2 = _u16(raw, 10)
        self.pid_high = _u16(raw, 12)
        self.security = raw[14:22]
        self.tid = _u16(raw, 24)
        self.pid_low = _u16(raw, 26)
        self.uid = _u16(raw, 28)
        self.mid = _u16(raw, 30)
        wc = raw[32]
        we = 33 + wc * 2
        if len(raw) < we + 2:
            raise ValueError("truncated SMB packet")
        self.words = raw[33:we]
        bc = _u16(raw, we)
        ds = we + 2
        self.data = raw[ds:ds + bc]


class _Session:
    def __init__(self, server: SMB1Server, peer: str):
        self.server = server
        self.root = server.root
        self.peer = peer
        self.opened_at = 0.0
        self.reading = False
        self.unicode = True
        self.uid = 1
        self.tid = 1
        self.dir_fid = 0x4001
        self.fid = 0x4000
        self.file = None
        self.file_name = ""
        self.file_size = 0
        self.file_mtime = time.time()

    def close_file(self):
        if self.reading:
            with self.server.readers_lock:
                self.server.readers.discard(self)
            self.reading = False
        if self.file is not None:
            try:
                self.file.close()
            except OSError:
                pass
        self.file = None
        self.file_name = ""
        self.file_size = 0

    def open_file(self, name: str, size: int, mtime: float):
        self.close_file()
        path = os.path.join(os.path.realpath(self.root), name)
        self.file = open(path, "rb")
        self.opened_at = time.monotonic()
        self.file_name, self.file_size, self.file_mtime = name, size, mtime
        log.info("SMB: %s открыл %s (%d байт)", self.peer, name, size)


def _response(req: _Req, status: int = STATUS_OK, words: bytes = b"", data: bytes = b"",
              tid: int | None = None, uid: int | None = None) -> bytes:
    hdr = bytearray(32)
    hdr[0:4] = b"\xffSMB"
    hdr[4] = req.cmd
    struct.pack_into("<I", hdr, 5, status)
    hdr[9] = FLAG_REPLY | (req.flags & FLAG_CASELESS)
    struct.pack_into("<H", hdr, 10, req.flags2 & (FLAGS2_UNICODE | FLAGS2_NT_STATUS))
    struct.pack_into("<H", hdr, 12, req.pid_high)
    hdr[14:22] = req.security
    struct.pack_into("<H", hdr, 24, req.tid if tid is None else tid)
    struct.pack_into("<H", hdr, 26, req.pid_low)
    struct.pack_into("<H", hdr, 28, req.uid if uid is None else uid)
    struct.pack_into("<H", hdr, 30, req.mid)
    return bytes(hdr) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data


def _error(req: _Req, status: int) -> bytes:
    return _response(req, status)


def _handle_negotiate(sess: _Session, req: _Req) -> bytes:
    # dialects: 0x02 + строка + 0x00
    idx = 0xFFFF
    i = 0
    data = req.data
    n = 0
    while i < len(data) and data[i] == 0x02:
        i += 1
        end = data.find(b"\x00", i)
        if end < 0:
            end = len(data)
        if data[i:end] == b"NT LM 0.12":
            idx = n
        n += 1
        i = end + 1
    if idx == 0xFFFF:
        idx = 0
    w = bytearray(34)
    struct.pack_into("<H", w, 0, idx)
    w[2] = 0  # security mode: share level
    struct.pack_into("<H", w, 3, 50)
    struct.pack_into("<H", w, 5, 1)
    struct.pack_into("<I", w, 7, MAX_BUFFER)
    struct.pack_into("<I", w, 11, MAX_BUFFER)
    struct.pack_into("<I", w, 15, 0)
    caps = CAP_RAW_MODE | CAP_UNICODE | CAP_LARGE_FILES | CAP_NT_SMBS | CAP_NT_STATUS | CAP_LARGE_READX
    struct.pack_into("<I", w, 19, caps)
    struct.pack_into("<Q", w, 23, _filetime())
    struct.pack_into("<H", w, 31, 0)
    w[33] = 0
    # старые клиенты могут не поддерживать Unicode — тогда отвечаем в ANSI
    sess.unicode = bool(req.flags2 & FLAGS2_UNICODE)
    if not sess.unicode:
        struct.pack_into("<I", w, 19, caps & ~CAP_UNICODE)
    # В NEGOTIATE домен и имя сервера идут сразу за ключом, без выравнивания.
    # Лишний байт ломает декодирование UTF-16LE в Samba (NT_STATUS_INVALID_PARAMETER).
    names = _utf16("\0\0") if sess.unicode else b"\0\0"
    resp = bytearray(_response(req, words=bytes(w), data=names))
    struct.pack_into("<H", resp, 10, FLAGS2_NT_STATUS | (FLAGS2_UNICODE if sess.unicode else 0))
    return bytes(resp)


def _handle_session_setup(sess: _Session, req: _Req) -> bytes:
    w = bytearray(6)
    w[0] = 0xFF
    struct.pack_into("<H", w, 4, 1)  # guest
    if sess.unicode:
        data = b"\x00" + _utf16("Unix") + b"\x00\x00" + _utf16("IPMI Scanner") + b"\x00\x00" \
            + _utf16("WORKGROUP") + b"\x00\x00"
    else:
        data = b"Unix\x00IPMI Scanner\x00WORKGROUP\x00"
    return _response(req, words=bytes(w), data=data, uid=sess.uid)


def _handle_tree_connect(sess: _Session, req: _Req) -> bytes:
    w = bytearray(6)
    w[0] = 0xFF
    return _response(req, words=bytes(w), data=b"A:\x00FAT\x00", tid=sess.tid)


def _extract_create_name(sess: _Session, req: _Req) -> str:
    if len(req.words) < 48:
        return ""
    name_len = _u16(req.words, 5)
    if not name_len or not req.data:
        return ""
    data = req.data
    if sess.unicode and data[:1] == b"\x00":
        data = data[1:]
    return _decode_name(data[:name_len] if len(data) >= name_len else data, sess.unicode)


def _nt_create_words(fid: int, size: int, mtime: float, is_dir: bool) -> bytes:
    t = _filetime(mtime)
    w = bytearray(68)
    w[0] = 0xFF
    struct.pack_into("<H", w, 5, fid)
    struct.pack_into("<I", w, 7, 1)
    for off in (11, 19, 27, 35):
        struct.pack_into("<Q", w, off, t)
    struct.pack_into("<I", w, 43, 0x10 if is_dir else 0x01)
    if not is_dir:
        struct.pack_into("<Q", w, 47, size)
        struct.pack_into("<Q", w, 55, size)
    else:
        w[67] = 1
    return bytes(w)


def _handle_nt_create(sess: _Session, req: _Req) -> bytes:
    name = _extract_create_name(sess, req)
    name = name.replace("\\", "/").strip("/")
    if not name:
        return _response(req, words=_nt_create_words(sess.dir_fid, 0, time.time(), True), tid=sess.tid)
    found = _resolve(sess.root, name)
    if not found:
        return _error(req, STATUS_OBJECT_NAME_NOT_FOUND)
    fname, size, mtime = found
    try:
        sess.open_file(fname, size, mtime)
    except OSError:
        return _error(req, STATUS_OBJECT_NAME_NOT_FOUND)
    return _response(req, words=_nt_create_words(sess.fid, size, mtime, False), tid=sess.tid)


def _handle_read(sess: _Session, req: _Req) -> bytes:
    if len(req.words) < 20 or sess.file is None:
        return _error(req, STATUS_INVALID_HANDLE)
    fid = _u16(req.words, 4)
    if fid != sess.fid:
        return _error(req, STATUS_INVALID_HANDLE)
    off_lo = _u32(req.words, 6)
    max_count = _u16(req.words, 10)
    off = off_lo
    if len(req.words) >= 24:
        off |= _u32(req.words, 20) << 32
    max_count = min(max_count, MAX_BUFFER - 60)
    if off >= sess.file_size:
        max_count = 0
    else:
        max_count = min(max_count, sess.file_size - off)
    chunk = b""
    if max_count > 0:
        try:
            chunk = os.pread(sess.file.fileno(), max_count, off)
        except OSError:
            chunk = b""
    n = len(chunk)
    hdr = 0
    buf = bytearray(32 + 1 + 24 + 2 + 1 + n)
    buf[0:4] = b"\xffSMB"
    buf[4] = req.cmd
    struct.pack_into("<I", buf, 5, STATUS_OK)
    buf[9] = FLAG_REPLY | (req.flags & FLAG_CASELESS)
    struct.pack_into("<H", buf, 10, req.flags2 & (FLAGS2_UNICODE | FLAGS2_NT_STATUS))
    struct.pack_into("<H", buf, 12, req.pid_high)
    buf[14:22] = req.security
    struct.pack_into("<H", buf, 24, req.tid)
    struct.pack_into("<H", buf, 26, req.pid_low)
    struct.pack_into("<H", buf, 28, req.uid)
    struct.pack_into("<H", buf, 30, req.mid)
    buf[32] = 12
    words = 33
    buf[words] = 0xFF
    struct.pack_into("<H", buf, words + 4, 0xFFFF)
    struct.pack_into("<H", buf, words + 10, n)
    struct.pack_into("<H", buf, words + 12, 60)
    struct.pack_into("<H", buf, 57, 1 + n)
    buf[59] = 0
    if n:
        buf[60:60 + n] = chunk
    return bytes(buf)


def _handle_close(sess: _Session, req: _Req) -> bytes:
    if len(req.words) >= 2 and _u16(req.words, 0) == sess.fid:
        sess.close_file()
    return _response(req)


def _file_info(level: int, is_dir: bool, size: int, mtime: float) -> bytes | None:
    t = _filetime(mtime)
    attr = 0x10 if is_dir else 0x01
    if level == 0x0101:  # basic
        b = bytearray(40)
        for off in (0, 8, 16, 24):
            struct.pack_into("<Q", b, off, t)
        struct.pack_into("<I", b, 32, attr)
        return bytes(b)
    if level == 0x0102:  # standard
        b = bytearray(22)
        struct.pack_into("<Q", b, 0, size)
        struct.pack_into("<Q", b, 8, size)
        struct.pack_into("<I", b, 16, 1)
        if is_dir:
            b[21] = 1
        return bytes(b)
    if level == 0x0107:  # all
        b = bytearray(72)
        for off in (0, 8, 16, 24):
            struct.pack_into("<Q", b, off, t)
        struct.pack_into("<I", b, 32, attr)
        struct.pack_into("<Q", b, 40, size)
        struct.pack_into("<Q", b, 48, size)
        struct.pack_into("<I", b, 56, 1)
        if is_dir:
            b[61] = 1
        return bytes(b)
    return None


def _trans2_response(req: _Req, params: bytes, data: bytes) -> bytes:
    w = bytearray(20)
    struct.pack_into("<H", w, 0, len(params))
    struct.pack_into("<H", w, 2, len(data))
    struct.pack_into("<H", w, 6, len(params))
    param_off = 56
    struct.pack_into("<H", w, 8, param_off)
    struct.pack_into("<H", w, 12, len(data))
    data_off = param_off + len(params)
    pad = 0
    if data and data_off % 2:
        pad = 1
        data_off += 1
    struct.pack_into("<H", w, 14, data_off)
    body = b"\x00" + params + b"\x00" * pad + data
    return _response(req, words=bytes(w), data=body)


def _find_entries(sess: _Session, level: int, pattern: str, unicode: bool) -> bytes | None:
    pat = pattern.replace("\\", "/").strip("\x00").lstrip("/").rsplit("/", 1)[-1]
    if not pat:
        pat = "*"
    wildcard = any(c in pat for c in "*?[")
    files = [(n, sz, mt) for n, sz, mt in _share_files(sess.root)
             if fnmatch.fnmatch(n.lower(), pat.lower())
             and (wildcard is False or not n.startswith("auto-"))]  # список не раскрывает имена автоустановки
    if not files:
        return None
    entries = []
    for i, (name, size, mtime) in enumerate(files):
        nb = _utf16(name) if unicode else name.encode("latin1")
        t = _filetime(mtime)
        if level == 0x0104:  # FIND_FILE_BOTH_DIRECTORY_INFO
            e = bytearray(94 + len(nb))
            time_off, eof_off, alloc_off, attr_off, nlen_off, name_off = 8, 40, 48, 56, 60, 94
        else:  # FIND_FILE_DIRECTORY_INFO
            e = bytearray(64 + len(nb))
            time_off, eof_off, alloc_off, attr_off, nlen_off, name_off = 8, 40, 48, 56, 60, 64
        for off in (time_off, time_off + 8, time_off + 16, time_off + 24):
            struct.pack_into("<Q", e, off, t)
        struct.pack_into("<Q", e, eof_off, size)
        struct.pack_into("<Q", e, alloc_off, (size + 4095) // 4096 * 4096)
        struct.pack_into("<I", e, attr_off, 0x01)
        struct.pack_into("<I", e, nlen_off, len(nb))
        e[name_off:name_off + len(nb)] = nb
        entries.append(bytes(e))
    out = bytearray()
    for i, e in enumerate(entries):
        if i + 1 < len(entries):
            nxt = (len(e) + 3) & ~3
            e = e + b"\x00" * (nxt - len(e))
            out += e
            struct.pack_into("<I", out, len(out) - nxt, nxt)
        else:
            out += e
    return bytes(out)


def _handle_trans2(sess: _Session, req: _Req) -> bytes:
    if len(req.words) < 30:
        return _error(req, STATUS_NOT_IMPLEMENTED)
    setup_count = req.words[26]
    if setup_count < 1:
        return _error(req, STATUS_NOT_IMPLEMENTED)
    sub = _u16(req.words, 28)
    pcount = _u16(req.words, 18)
    poff = _u16(req.words, 20)
    header_len = 32 + 1 + len(req.words) + 2
    start = poff - header_len
    if start < 0 or start > len(req.data):
        params = b""
    else:
        params = req.data[start:start + pcount]
    if sub == 0x0001:  # FIND_FIRST2
        if len(params) < 12:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        level = _u16(params, 6)
        pat = _decode_name(params[12:], sess.unicode)
        entries = _find_entries(sess, level, pat, sess.unicode)
        if entries is None:
            return _error(req, STATUS_OBJECT_NAME_NOT_FOUND)
        rp = bytearray(10)
        struct.pack_into("<H", rp, 0, 1)
        struct.pack_into("<H", rp, 2, 1)
        struct.pack_into("<H", rp, 4, 1)
        return _trans2_response(req, bytes(rp), entries)
    if sub == 0x0003:  # QUERY_FS_INFO
        if len(params) < 2:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        level = _u16(params, 0)
        if level == 0x0103:
            b = bytearray(24)
            total = sum(sz for _, sz, _ in _share_files(sess.root))
            struct.pack_into("<Q", b, 0, total // 4096 + 1)
            struct.pack_into("<I", b, 16, 8)
            struct.pack_into("<I", b, 20, 512)
            data = bytes(b)
        elif level == 0x0104:
            data = struct.pack("<II", 7, 0x20)
        elif level == 0x0105:
            fs = _utf16("FAT") if sess.unicode else b"FAT"
            data = struct.pack("<III", 1, 255, len(fs)) + fs
        else:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        return _trans2_response(req, b"", data)
    if sub == 0x0005:  # QUERY_PATH_INFO
        if len(params) < 6:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        level = _u16(params, 0)
        path = _decode_name(params[6:], sess.unicode).replace("\\", "/").strip("/")
        if not path:
            info = _file_info(level, True, 0, time.time())
        else:
            found = _resolve(sess.root, path)
            if not found:
                return _error(req, STATUS_OBJECT_NAME_NOT_FOUND)
            info = _file_info(level, False, found[1], found[2])
        if info is None:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        return _trans2_response(req, b"", info)
    if sub == 0x0007:  # QUERY_FILE_INFO
        if len(params) < 4:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        fid = _u16(params, 0)
        level = _u16(params, 2)
        if fid == sess.fid:
            info = _file_info(level, False, sess.file_size, sess.file_mtime)
        else:
            info = _file_info(level, True, 0, time.time())
        if info is None:
            return _error(req, STATUS_NOT_IMPLEMENTED)
        return _trans2_response(req, b"", info)
    return _error(req, STATUS_NOT_IMPLEMENTED)


def _handle(sess: _Session, req: _Req) -> bytes | None:
    if req.cmd == CMD_NEGOTIATE:
        return _handle_negotiate(sess, req)
    if req.cmd == CMD_SESSION_SETUP_ANDX:
        return _handle_session_setup(sess, req)
    if req.cmd == CMD_TREE_CONNECT_ANDX:
        return _handle_tree_connect(sess, req)
    if req.cmd == CMD_NT_CREATE_ANDX:
        return _handle_nt_create(sess, req)
    if req.cmd == CMD_READ_ANDX:
        return _handle_read(sess, req)
    if req.cmd == CMD_CLOSE:
        return _handle_close(sess, req)
    if req.cmd == CMD_TRANSACTION2:
        return _handle_trans2(sess, req)
    if req.cmd == CMD_TREE_DISCONNECT:
        sess.close_file()
        return _response(req)
    if req.cmd == CMD_LOGOFF_ANDX:
        sess.close_file()
        w = bytearray(4)
        w[0] = 0xFF
        return _response(req, words=bytes(w))
    if req.cmd == CMD_ECHO:
        w = struct.pack("<H", 1)
        return _response(req, words=w, data=req.data)
    return _error(req, STATUS_NOT_IMPLEMENTED)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError
        out += chunk
    return bytes(out)


def _write_packet(sock: socket.socket, typ: int, data: bytes) -> None:
    n = len(data)
    sock.sendall(bytes([typ, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]) + data)


def _serve_conn(conn: socket.socket, server: SMB1Server, addr) -> None:
    sess = _Session(server, addr[0])
    log.info("SMB: подключение от %s", addr[0])
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            hdr = _read_exact(conn, 4)
            typ = hdr[0]
            length = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
            if length == 0:
                if typ == 0x81:  # NetBIOS session request (порт 139)
                    _write_packet(conn, 0x82, b"")
                continue
            if length > 0x100000:
                break
            body = _read_exact(conn, length)
            if typ != 0x00:
                continue
            try:
                req = _Req(body)
                resp = _handle(sess, req)
            except Exception:
                log.debug("SMB: некорректный пакет от %s", addr, exc_info=True)
                break
            if resp is not None:
                _write_packet(conn, 0x00, resp)
                # READ_ANDX: 60 байт до данных. Открытие и чтение EOF не считаем.
                if req.cmd == CMD_READ_ANDX and not sess.reading and len(resp) > 60:
                    sess.reading = True
                    with server.readers_lock:
                        server.readers.add(sess)
                    log.info("SMB: %s читает %s", sess.peer, sess.file_name)
    except (EOFError, OSError):
        pass
    finally:
        sess.close_file()
        try:
            conn.close()
        except OSError:
            pass
        log.debug("SMB: соединение с %s закрыто", addr)


class SMB1Server:
    def __init__(self, root: str, listen: str, port: int):
        self.root = os.path.realpath(root)
        self.listen = listen
        self.port = port
        self.sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.error: str | None = None
        self.readers: set[_Session] = set()
        self.readers_lock = threading.Lock()

    @property
    def running(self) -> bool:
        return self.sock is not None and not self._stop.is_set()

    def start(self) -> "SMB1Server":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.listen, self.port))
            sock.listen(64)
        except OSError:
            sock.close()
            raise
        self.sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log.info("SMB-шара для старых BMC: %s -> //%s:%d/%s", self.root, self.listen, self.port, SHARE)
        return self

    def _loop(self) -> None:
        assert self.sock is not None
        self.sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_serve_conn, args=(conn, self, addr), daemon=True).start()

    def shutdown(self) -> None:
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self._thread is not None:
            self._thread.join(timeout=2)


_server: SMB1Server | None = None
_start_error: str | None = None


def is_running() -> bool:
    return bool(_server and _server.running)


def is_reading(peer: str, name: str, since: float = 0.0) -> bool:
    """Этот BMC открыл указанный образ после since и уже получил данные по SMB."""
    server = _server
    if not server or not server.running:
        return False
    with server.readers_lock:
        return any(s.peer == peer and s.file_name.casefold() == name.casefold() and s.opened_at >= since
                   for s in server.readers)


def start_error() -> str | None:
    return _start_error


def start(cfg) -> SMB1Server | None:
    """Запускает SMB-шару на cfg.iso.dir / cfg.iso.smb_port (0 — выключена)."""
    global _server, _start_error
    os.makedirs(cfg.dir, exist_ok=True)
    if not cfg.smb_port:
        _start_error = "SMB-шара выключена (iso.smb_port = 0)"
        return None
    listen = cfg.listen or "0.0.0.0"
    try:
        _server = SMB1Server(cfg.dir, listen, cfg.smb_port).start()
        _start_error = None
        return _server
    except OSError as e:
        _start_error = str(e)
        log.warning("SMB-шара не запущена (порт %d): %s. Старые Supermicro (только SMB) "
                    "не смогут подключить образ", cfg.smb_port, e)
        return None


def smb_path(host: str, name: str) -> dict[str, str]:
    return {"host": host, "share": SHARE, "name": name, "unc": f"\\\\{host}\\{SHARE}\\{name}"}
