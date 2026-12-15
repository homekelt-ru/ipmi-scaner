"""Подключение виртуального CD/DVD на старых BMC Supermicro (ATEN/Winbond) через их веб-API.

Redfish на таких платах либо отсутствует, либо не отдаёт VirtualMedia. Старый веб-интерфейс
умеет монтировать ISO только с SMB-шары (Share Host / Path to Image). Варианты API:
- /rpc/WEBSES/create.asp + /rpc/setvmdrive.asp + /rpc/unsetvmdrive.asp (X8 и часть X9/X10);
- /cgi/login.cgi + /cgi/op.cgi (X11SSH-F, страница vm_cdrom);
- /cgi/login.cgi + /cgi/virtual_media_share_img.cgi + /cgi/uisopin.cgi (другая прошивка ATEN).
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

SCHEME = "https"

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

_HAPI_RE = re.compile(r"HAPI_STATUS\s*:\s*(\d+)", re.I)
_COOKIE_RE = re.compile(r"'SESSION_COOKIE'\s*:\s*'([^']+)'", re.I)


class Unsupported(Exception):
    """У BMC нет старого веб-API Supermicro."""


class AuthFailed(Exception):
    """Неверный логин или пароль веб-интерфейса BMC."""


class LegacyError(Exception):
    """Вебо-API ответил ошибкой."""


def _request(host: str, path: str, data: dict[str, str] | None = None, *,
             cookie: str | None = None, referer: str | None = None, timeout: float = 20.0,
             method: str | None = None, scheme: str | None = None) -> tuple[int, list[str], str]:
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
    sch = scheme or SCHEME
    url = f"{sch}://{host}{path}"
    req = urllib.request.Request(url, data=body, method=method or ("POST" if body is not None else "GET"))
    # старые CGI ATEN бывают чувствительны к заголовкам браузера (Referer/Origin/UA)
    req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
    if path == "/cgi/op.cgi":
        req.add_header("Accept", "text/javascript, text/html, application/xml, text/xml, */*")
        req.add_header("X-Requested-With", "XMLHttpRequest")
        req.add_header("X-Prototype-Version", "1.5.0")
    else:
        req.add_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    req.add_header("Accept-Language", "en-US,en;q=0.9")
    req.add_header("Origin", f"{sch}://{host}")
    req.add_header("Referer", referer or f"{sch}://{host}/")
    if body is not None:
        charset = "; charset=UTF-8" if path == "/cgi/op.cgi" else ""
        req.add_header("Content-Type", "application/x-www-form-urlencoded" + charset)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            raw = r.read(1024 * 1024)
            code = r.status
            headers = r.headers
    except urllib.error.HTTPError as e:
        raw = e.read(256 * 1024)
        code = e.code
        headers = e.headers
    except Exception as e:
        raise LegacyError(str(e) or type(e).__name__) from None
    cookies = (headers.get_all("Set-Cookie") or []) if headers is not None else []
    return code, cookies, raw.decode("utf-8", "ignore")


def _hapi(body: str) -> int | None:
    m = _HAPI_RE.search(body)
    return int(m.group(1)) if m else None


# ---------------------------------------------------------------- /rpc/* (старый ATEN)

def _rpc_login(host: str, user: str, password: str, timeout: float, scheme: str = SCHEME) -> str:
    code, _, body = _request(host, "/rpc/WEBSES/create.asp",
                             {"WEBVAR_USERNAME": user, "WEBVAR_PASSWORD": password}, timeout=timeout,
                             scheme=scheme)
    if code == 404 or ("HAPI_STATUS" not in body and "WEBVAR_JSONVAR_WEB_SESSION" not in body):
        raise Unsupported(f"rpc /rpc/WEBSES/create.asp: HTTP {code}")
    tok = _COOKIE_RE.search(body)
    if code == 200 and tok and _hapi(body) in (0, None):
        return tok.group(1)
    raise AuthFailed()


def _rpc_post(host: str, path: str, token: str, data: dict[str, str], timeout: float,
              scheme: str = SCHEME) -> tuple[int, str]:
    code, _, body = _request(host, path, data, cookie=f"SessionCookie={token}", timeout=timeout, scheme=scheme)
    if code == 404:
        raise LegacyError(f"Вход выполнен, {path}: HTTP 404")
    if code == 200 and _hapi(body) is None:
        raise LegacyError(f"{path}: нет подтверждения HAPI_STATUS")
    return code, body


def _rpc_logout(host: str, token: str, timeout: float, scheme: str = SCHEME) -> None:
    try:
        _request(host, "/rpc/WEBSES/logout.asp", {}, cookie=f"SessionCookie={token}",
                 timeout=min(timeout, 5), scheme=scheme)
    except Exception:
        pass


def _rpc_mount(host: str, token: str, smb: dict, timeout: float, scheme: str = SCHEME) -> None:
    host_smb, share, name = smb["host"], smb["share"], smb["name"]
    base = {"VMDrive": "1", "ImageType": "1", "ShareHost": host_smb, "ShareName": share,
            "Username": "", "Password": ""}
    variants = [
        {**base, "PathToImage": "/" + name},
        {**base, "PathToImage": "\\" + name},
        {**base, "PathToImage": name},
        {k: v for k, v in base.items() if k != "ShareName"} | {"PathToImage": f"\\{share}\\{name}"},
        {**base, "VMDrive": "2", "PathToImage": "/" + name},
    ]
    last = ""
    for form in variants:
        code, body = _rpc_post(host, "/rpc/setvmdrive.asp", token, form, timeout, scheme=scheme)
        if code == 200 and _hapi(body) == 0:
            return
        last = f"HTTP {code}" + (f", HAPI_STATUS={_hapi(body)}" if _hapi(body) is not None else "")
        # если прошивка приняла запрос, но ответила иначе — не перебираем дальше при явной ошибке входа
        if _hapi(body) == 2 or "login" in body.lower():
            break
    raise LegacyError(f"setvmdrive.asp: не удалось подключить образ ({last or 'нет ответа'})")


def _rpc_eject(host: str, token: str, timeout: float, scheme: str = SCHEME) -> None:
    code, body = _rpc_post(host, "/rpc/unsetvmdrive.asp", token, {"Type": "1"}, timeout, scheme=scheme)
    if code != 200:
        raise LegacyError(f"unsetvmdrive.asp: HTTP {code}")
    h = _hapi(body)
    if h not in (0, None):
        raise LegacyError(f"unsetvmdrive.asp: HAPI_STATUS={h}")


# ---------------------------------------------------------------- /cgi/* (ATEN lighttpd)

def _cgi_login(host: str, user: str, password: str, timeout: float, scheme: str = SCHEME) -> str:
    code, cookies, body = _request(host, "/cgi/login.cgi", {"name": user, "pwd": password},
                                   timeout=timeout, scheme=scheme,
                                   cookie="langSetFlag=0; language=English",
                                   referer=f"{scheme}://{host}/")
    if code == 404:
        raise Unsupported(f"cgi /cgi/login.cgi: HTTP 404")
    sid = ""
    for c in cookies:
        m = re.search(r"(?:^|\s|,)\s*SID=([^;,\s]*)", c)
        if m and m.group(1):
            sid = m.group(1)
    if code != 200 or not sid or "login_alert" in body:
        if code == 200 and not sid and ("login" in body.lower() or "password" in body.lower()):
            raise AuthFailed()
        if code in (200, 401, 403):
            raise AuthFailed()
        raise Unsupported(f"cgi /cgi/login.cgi: HTTP {code}")
    return sid


def _cgi_cookie(sid: str) -> str:
    return f"SID={sid}; langSetFlag=0; language=English"


def _cgi_logout(host: str, sid: str, timeout: float, scheme: str = SCHEME) -> None:
    try:
        _request(host, "/cgi/logout.cgi", cookie=_cgi_cookie(sid), timeout=min(timeout, 5), scheme=scheme)
    except Exception:
        pass


def _cgi_post(host: str, sid: str, stage: str, path: str, data: dict, timeout: float, scheme: str,
              *, optional: bool = False) -> str | None:
    cookie = _cgi_cookie(sid)
    page = "man_ikvm"
    context = f"Вход выполнен, {stage} {path}"
    if path == "/cgi/op.cgi":
        page = "vm_cdrom"
        cookie = "mainpage=vmedia; subpage=vm_cdrom; " + cookie
        context += f" ({data['op']})"
    try:
        code, _, body = _request(host, path, data, cookie=cookie, timeout=timeout, scheme=scheme,
                                 referer=f"{scheme}://{host}/cgi/url_redirect.cgi?url_name={page}")
    except LegacyError as e:
        raise LegacyError(f"{context}: {e}") from None
    if optional and code == 404:
        return None
    if code != 200:
        raise LegacyError(f"{context}: HTTP {code}")
    low = body.lower()
    if ("login_alert" in low or "login.cgi" in low or re.search(r"""type\s*=\s*['"]?password""", low)
            or re.search(r"""location(?:\.href)?\s*=\s*['"](?:(?:\.\./|/)?(?:index\.html?)?|[^'"]*login[^'"]*)['"]""", low)):
        raise LegacyError(f"{context}: BMC вернул страницу входа (HTTP 200)")
    if re.search(r'\bfail(?:ed|ure)?\b|\binvalid\b|can\s*not mount|\berror\b(?!["\s]*[:=]\s*(?:0|false|null)\b)'
                 r'|"success"\s*:\s*false', low):
        raise LegacyError(f"{context}: BMC сообщил об ошибке (HTTP 200)")
    return body


def _cgi_apply(host: str, sid: str, form: dict, action: str, timeout: float, scheme: str) -> None:
    _cgi_post(host, sid, "Save", "/cgi/virtual_media_share_img.cgi", form, timeout, scheme)
    _cgi_post(host, sid, action, "/cgi/uisopin.cgi", {}, timeout, scheme)


def _cgi_mount(host: str, sid: str, smb: dict, timeout: float, scheme: str = SCHEME) -> None:
    path = f"\\{smb['share']}\\{smb['name']}"
    form = {"host": smb["host"], "path": path, "user": "", "pwd": "", "_": ""}
    saved = _cgi_post(host, sid, "Save", "/cgi/op.cgi", {"op": "config_iso", **form},
                      timeout, scheme, optional=True)
    if saved is None:
        _cgi_apply(host, sid, form, "Mount", timeout, scheme)
        return
    _cgi_post(host, sid, "Mount", "/cgi/op.cgi", {"op": "mount_iso", "_": ""}, timeout, scheme)


def _cgi_eject(host: str, sid: str, timeout: float, scheme: str = SCHEME) -> None:
    result = _cgi_post(host, sid, "UnMount", "/cgi/op.cgi", {"op": "umount_iso", "_": ""},
                       timeout, scheme, optional=True)
    if result is not None:
        return
    # Только старый CGI без op.cgi очищает настройки шары.
    form = {"host": "", "path": "", "user": "", "pwd": "", "_": ""}
    _cgi_apply(host, sid, form, "UnMount", timeout, scheme)


# ---------------------------------------------------------------- вход для обоих вариантов

def _login(host: str, user: str, password: str, timeout: float) -> tuple[str, str, str]:
    """Возвращает (вариант, токен/SID, схема). Пробует HTTPS, затем HTTP."""
    schemes = [SCHEME] if SCHEME != "https" else ["https", "http"]
    last: Exception | None = None
    why: list[str] = []
    for scheme in schemes:
        try:
            return "rpc", _rpc_login(host, user, password, timeout, scheme=scheme), scheme
        except Unsupported as e:
            why.append(f"{scheme} {e}")
        except AuthFailed:
            raise
        except LegacyError as e:
            last = e
            why.append(f"{scheme} {e}")
            continue
        try:
            return "cgi", _cgi_login(host, user, password, timeout, scheme=scheme), scheme
        except Unsupported as e:
            why.append(f"{scheme} {e}")
            continue
        except AuthFailed:
            raise
        except LegacyError as e:
            last = e
            why.append(f"{scheme} {e}")
            continue
    if isinstance(last, LegacyError) and not any("HTTP" in x for x in why):
        raise last
    raise Unsupported("; ".join(why))


def mount(host: str, user: str, password: str, smb: dict, timeout: float = 20.0) -> None:
    variant, token, scheme = _login(host, user, password, timeout)
    if variant == "rpc":
        try:
            _rpc_mount(host, token, smb, timeout, scheme=scheme)
        finally:
            _rpc_logout(host, token, timeout, scheme=scheme)
    else:
        try:
            _cgi_mount(host, token, smb, timeout, scheme=scheme)
        finally:
            _cgi_logout(host, token, timeout, scheme=scheme)


def eject(host: str, user: str, password: str, timeout: float = 20.0) -> None:
    variant, token, scheme = _login(host, user, password, timeout)
    if variant == "rpc":
        try:
            _rpc_eject(host, token, timeout, scheme=scheme)
        finally:
            _rpc_logout(host, token, timeout, scheme=scheme)
    else:
        try:
            _cgi_eject(host, token, timeout, scheme=scheme)
        finally:
            _cgi_logout(host, token, timeout, scheme=scheme)


def probe(host: str, user: str, password: str, timeout: float = 20.0) -> bool:
    """Есть ли у BMC старый веб-API Supermicro; сессия сразу закрывается."""
    variant, token, scheme = _login(host, user, password, timeout)
    if variant == "rpc":
        _rpc_logout(host, token, timeout, scheme=scheme)
    else:
        _cgi_logout(host, token, timeout, scheme=scheme)
    return True
