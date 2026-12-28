"""Подключение виртуального CD/DVD на старых BMC Supermicro (ATEN/Winbond) через их веб-API.

Redfish на таких платах либо отсутствует, либо не отдаёт VirtualMedia. Старый веб-интерфейс
умеет монтировать ISO только с SMB-шары (Share Host / Path to Image). Варианты API:
- /rpc/WEBSES/create.asp + /rpc/setvmdrive.asp + /rpc/unsetvmdrive.asp (X8 и часть X9/X10);
- /cgi/login.cgi + /cgi/op.cgi (X11SSH-F, страница vm_cdrom);
- /cgi/login.cgi + /cgi/virtual_media_share_img.cgi + /cgi/uisopin.cgi (другая прошивка ATEN).
"""
from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

SCHEME = "https"

def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Старые ATEN BMC нередко умеют только TLS 1.0/1.1 и слабые шифры.
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    return ctx


_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE
_CONSOLE_CTX = _tls_context()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Не передаёт секретные заголовки и запросы на другой узел/схему."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        def origin(u):
            port = u.port or (443 if u.scheme.lower() == "https" else 80 if u.scheme.lower() == "http" else None)
            return u.scheme.lower(), (u.hostname or "").lower(), port
        if origin(old) != origin(new):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to another host refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirectHandler(), urllib.request.HTTPSHandler(context=_CTX))
_CONSOLE_OPENER = urllib.request.build_opener(_SafeRedirectHandler(),
                                              urllib.request.HTTPSHandler(context=_CONSOLE_CTX))

_HAPI_RE = re.compile(r"HAPI_STATUS\s*:\s*(\d+)", re.I)
_COOKIE_RE = re.compile(r"'SESSION_COOKIE'\s*:\s*'([^']+)'", re.I)
_HTML5_PATH = "/cgi/url_redirect.cgi?url_name=man_ikvm_html5_bootstrap"
_NOVNC_RFB_PATH = "/novnc/include/rfb.js"
_REDFISH_SESSIONS = "/redfish/v1/SessionService/Sessions"
_REDFISH_IKVM_PATHS = ("/redfish/v1/Managers/1/Oem/Supermicro/IKVM",
                       "/redfish/v1/Managers/1/IKVM")
_ENTRY_VALUE_RE = re.compile(r"""id=["']entry_value["']\s+value=["']([^"']{1,24})["']""", re.I)
_BASE64_FORM_RE = re.compile(r"pwd\.value\s*=\s*btoa\s*\(")
_CHECK_RE = re.compile(r"""name=["']?check["']?[^>]*value=["']?([0-9A-Za-z]{1,8})""")


class Unsupported(Exception):
    """У BMC нет старого веб-API Supermicro."""


class AuthFailed(Exception):
    """Неверный логин или пароль веб-интерфейса BMC."""


class LegacyError(Exception):
    """Вебо-API ответил ошибкой."""


def _request_full(host: str, path: str, data: dict[str, str] | None = None, *,
                  cookie: str | None = None, referer: str | None = None, timeout: float = 20.0,
                  method: str | None = None, scheme: str | None = None,
                  headers: dict[str, str] | None = None,
                  json_body: dict | None = None, legacy_tls: bool = False) -> tuple[int, object, list[str], str]:
    body = None
    ctype = ""
    if json_body is not None:
        body = json.dumps(json_body).encode()
        ctype = "application/json"
    elif data is not None:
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
        if ctype:
            req.add_header("Content-Type", ctype)
        else:
            charset = "; charset=UTF-8" if path == "/cgi/op.cgi" else ""
            req.add_header("Content-Type", "application/x-www-form-urlencoded" + charset)
    if cookie:
        req.add_header("Cookie", cookie)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    opener = _CONSOLE_OPENER if legacy_tls else _OPENER
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read(1024 * 1024)
            code = r.status
            resp_headers = r.headers
    except urllib.error.HTTPError as e:
        raw = e.read(256 * 1024)
        code = e.code
        resp_headers = e.headers
    except Exception as e:
        reason = getattr(e, "reason", e)
        msg = str(reason) or type(e).__name__
        msg = re.sub(r"https?://\S+", "<url>", msg)
        raise LegacyError(msg) from None
    cookies = (resp_headers.get_all("Set-Cookie") or []) if resp_headers is not None else []
    return code, resp_headers, cookies, raw.decode("utf-8", "ignore")


def _request(host: str, path: str, data: dict[str, str] | None = None, *,
             cookie: str | None = None, referer: str | None = None, timeout: float = 20.0,
             method: str | None = None, scheme: str | None = None,
             headers: dict[str, str] | None = None,
             json_body: dict | None = None, legacy_tls: bool = False) -> tuple[int, list[str], str]:
    code, _, cookies, body = _request_full(host, path, data, cookie=cookie, referer=referer,
                                            timeout=timeout, method=method, scheme=scheme,
                                            headers=headers, json_body=json_body,
                                            legacy_tls=legacy_tls)
    return code, cookies, body


def _header(headers, name: str) -> str:
    try:
        return (headers.get(name) or "").strip()
    except Exception:
        return ""


@dataclass
class ConsoleLaunch:
    """Параметры сессии HTML5-консоли Supermicro (без вывода секретов в лог)."""
    token: str
    cookie: str
    scheme: str
    client_type: bool = False
    variant: str = "cgi"          # cgi | redfish
    sid: str = ""
    redfish_session: str = ""
    redfish_token: str = ""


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


def _cgi_logout(host: str, sid: str, timeout: float, scheme: str = SCHEME,
                legacy_tls: bool = False) -> None:
    try:
        _request(host, "/cgi/logout.cgi", cookie=_cgi_cookie(sid), timeout=min(timeout, 5),
                 scheme=scheme, legacy_tls=legacy_tls)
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


# ---------------------------------------------------------------- HTML5-консоль (Supermicro)

def _sid_from_cookies(cookies: list[str]) -> str:
    for c in cookies:
        m = re.search(r"(?:^|;\s*)SID=([^;,\s]+)", c)
        if m and m.group(1):
            return m.group(1)
    return ""


def _html5_cookie(sid: str) -> str:
    return f"SID={sid}; langSetFlag=0; language=English"


def _console_cgi_login(host: str, user: str, password: str, timeout: float, scheme: str) -> str:
    form = {"name": user, "pwd": password}
    try:
        code, _, _, page = _request_full(host, "/", timeout=min(timeout, 8), scheme=scheme,
                                         legacy_tls=True)
    except LegacyError:
        code, page = 0, ""
    if code == 200 and _BASE64_FORM_RE.search(page):
        check = _CHECK_RE.search(page)
        form = {
            "name": base64.b64encode(user.encode()).decode(),
            "pwd": base64.b64encode(password.encode()).decode(),
            "check": check.group(1) if check else "00",
        }
    code, _, cookies, body = _request_full(host, "/cgi/login.cgi", form, timeout=timeout, scheme=scheme,
                                           cookie="langSetFlag=0; language=English",
                                           referer=f"{scheme}://{host}/", legacy_tls=True)
    if code in (400, 404, 405):
        raise Unsupported(f"cgi /cgi/login.cgi: HTTP {code}")
    sid = _sid_from_cookies(cookies)
    low = body.lower()
    if code in (401, 403) or "login_alert" in low:
        raise AuthFailed()
    if code != 200 or not sid:
        raise Unsupported(f"cgi /cgi/login.cgi: HTTP {code}" + (" без SID" if code == 200 else ""))
    return sid


def _entry_value(page: str) -> str | None:
    m = _ENTRY_VALUE_RE.search(page)
    if not m:
        tag = re.search(r"<input\b[^>]*\bid=[\"']entry_value[\"'][^>]*>", page, re.I)
        if tag:
            m = re.search(r"\bvalue=[\"']([^\"']{1,24})[\"']", tag.group(0), re.I)
    if not m:
        return None
    token = m.group(1)
    if not token or len(token) > 24 or not token.isascii() or not token.isprintable() or any(c.isspace() for c in token):
        return None
    return token


def _novnc_client_type(host: str, timeout: float, scheme: str, *,
                       cookie: str | None = None, headers: dict[str, str] | None = None) -> bool:
    try:
        code, _, body = _request(host, _NOVNC_RFB_PATH, timeout=min(timeout, 8), scheme=scheme,
                                 cookie=cookie, headers=headers, legacy_tls=True)
    except LegacyError:
        return False
    return code == 200 and "clientType" in body


def _redfish_path(value: str) -> str:
    if not value or len(value) > 512 or any(ch in value for ch in "\r\n\x00\\"):
        raise LegacyError("Redfish вернул некорректный путь iKVM")
    u = urllib.parse.urlsplit(value)
    if u.scheme or u.netloc:
        raise LegacyError("Redfish вернул ссылку iKVM на другой узел")
    path = u.path
    if u.query:
        path += "?" + u.query
    if not path.startswith("/") or path.startswith("//"):
        raise LegacyError("Redfish вернул некорректный путь iKVM")
    return path


def _redfish_logout(host: str, scheme: str, session: str, token: str, timeout: float = 5.0) -> None:
    if not (session and token):
        return
    try:
        _request(host, session, method="DELETE",
                 headers={"X-Auth-Token": token, "Accept": "application/json"},
                 timeout=min(timeout, 5), scheme=scheme, legacy_tls=True)
    except Exception:
        pass


def _console_redfish_launch(host: str, user: str, password: str, timeout: float, scheme: str,
                            sid: str = "", cookie: str = "") -> ConsoleLaunch:
    rcode, rheaders, rcookies, _ = _request_full(
        host, _REDFISH_SESSIONS, timeout=timeout, scheme=scheme, method="POST",
        json_body={"UserName": user, "Password": password},
        headers={"Accept": "application/json"}, legacy_tls=True)
    if rcode in (401, 403):
        raise AuthFailed()
    rf_token = ""
    rf_session = ""
    if rcode in (200, 201):
        rf_token = _header(rheaders, "X-Auth-Token")
        if rf_token and (len(rf_token) > 256 or any(ch in rf_token for ch in "\r\n")):
            raise LegacyError("Redfish вернул некорректный токен сессии")
        loc = _header(rheaders, "Location")
        if loc.startswith(_REDFISH_SESSIONS + "/"):
            try:
                rf_session = _redfish_path(loc)
            except LegacyError:
                rf_session = ""
        if not sid:
            for c in rcookies:
                m = re.search(r"(?:^|;\s*)SID=([^;,\s]+)", c)
                if m and m.group(1):
                    sid = m.group(1)
                    break
    elif rcode not in (404, 405):
        raise LegacyError(f"Redfish /SessionService/Sessions: HTTP {rcode}")
    try:
        if sid and not cookie:
            cookie = _html5_cookie(sid)
        headers = {"Accept": "application/json"}
        if rf_token:
            headers["X-Auth-Token"] = rf_token
        else:
            basic = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {basic}"
        uri = ""
        for path in _REDFISH_IKVM_PATHS:
            code, _, _, body = _request_full(host, path, timeout=timeout, scheme=scheme, headers=headers,
                                             cookie=cookie, referer=f"{scheme}://{host}/", legacy_tls=True)
            if code == 404:
                continue
            if code in (401, 403):
                raise AuthFailed()
            if code != 200:
                raise LegacyError(f"Redfish {path}: HTTP {code}")
            try:
                doc = json.loads(body)
            except ValueError:
                raise LegacyError(f"Redfish {path}: некорректный JSON") from None
            if not isinstance(doc, dict) or not isinstance(doc.get("URI"), str):
                raise LegacyError(f"Redfish {path}: нет URI консоли")
            uri = _redfish_path(doc["URI"])
            break
        if not uri:
            raise Unsupported("Redfish iKVM не найден")
        page_headers = {"Accept": "text/html,application/xhtml+xml,*/*"}
        if rf_token:
            page_headers["X-Auth-Token"] = rf_token
        code, _, _, page = _request_full(host, uri, timeout=timeout, scheme=scheme,
                                         headers=page_headers, cookie=cookie,
                                         referer=f"{scheme}://{host}/", legacy_tls=True)
        if code in (401, 403):
            raise AuthFailed()
        if code != 200:
            raise LegacyError(f"страница HTML5-консоли: HTTP {code}")
        token = _entry_value(page)
        if not token:
            raise LegacyError("на странице HTML5-консоли нет токена entry_value")
        client_type = _novnc_client_type(host, timeout, scheme, cookie=cookie or None)
        return ConsoleLaunch(token=token, cookie=cookie, scheme=scheme, client_type=client_type,
                             variant="redfish", sid=sid, redfish_session=rf_session,
                             redfish_token=rf_token)
    except Exception:
        _redfish_logout(host, scheme, rf_session, rf_token, timeout)
        raise


def console_launch(host: str, user: str, password: str, timeout: float = 20.0,
                   allow_http: bool = False) -> ConsoleLaunch:
    """Входит в веб-интерфейс BMC и находит параметры HTML5-консоли Supermicro."""
    if not user:
        raise AuthFailed()
    if SCHEME != "https":
        schemes = [SCHEME]
    elif allow_http:
        schemes = ["https", "http"]
    else:
        schemes = ["https"]
    why: list[str] = []
    last: LegacyError | None = None
    for scheme in schemes:
        sid = ""
        keep_sid = False
        try:
            try:
                sid = _console_cgi_login(host, user, password, timeout, scheme)
            except AuthFailed:
                raise
            except Unsupported as e:
                why.append(f"{scheme} {e}")
            except LegacyError as e:
                last = e
                why.append(f"{scheme} {e}")
                continue
            if sid:
                cookie = _html5_cookie(sid)
                try:
                    code, _, _, page = _request_full(
                        host, _HTML5_PATH, timeout=timeout, scheme=scheme, cookie=cookie,
                        referer=f"{scheme}://{host}/cgi/url_redirect.cgi?url_name=man_ikvm",
                        legacy_tls=True)
                    if code in (401, 403):
                        raise AuthFailed()
                    if code == 200:
                        token = _entry_value(page)
                        if token:
                            client_type = _novnc_client_type(host, timeout, scheme, cookie=cookie)
                            keep_sid = True
                            return ConsoleLaunch(token=token, cookie=cookie, scheme=scheme,
                                                 client_type=client_type, variant="cgi", sid=sid)
                        why.append(f"{scheme} HTML5-страница не содержит токен")
                    elif code == 404:
                        why.append(f"{scheme} HTML5-страница: HTTP 404")
                    else:
                        why.append(f"{scheme} HTML5-страница: HTTP {code}")
                except AuthFailed:
                    raise
                except LegacyError as e:
                    last = e
                    why.append(f"{scheme} HTML5-страница: {e}")
            try:
                launch = _console_redfish_launch(host, user, password, timeout, scheme, sid=sid,
                                                 cookie=_html5_cookie(sid) if sid else "")
                keep_sid = bool(sid)
                return launch
            except AuthFailed:
                raise
            except Unsupported as e:
                why.append(f"{scheme} {e}")
            except LegacyError as e:
                last = e
                why.append(f"{scheme} {e}")
        finally:
            if sid and not keep_sid:
                _cgi_logout(host, sid, timeout, scheme=scheme, legacy_tls=True)
    if last is not None and not any("HTTP" in x for x in why):
        raise last
    raise Unsupported("; ".join(why) or "HTML5-консоль Supermicro не найдена")


def console_logout(host: str, launch: ConsoleLaunch, timeout: float = 5.0) -> None:
    """Закрывает веб-сессию BMC, открытую для консоли."""
    if launch.sid:
        _cgi_logout(host, launch.sid, timeout, scheme=launch.scheme, legacy_tls=True)
    _redfish_logout(host, launch.scheme, launch.redfish_session, launch.redfish_token, timeout)
