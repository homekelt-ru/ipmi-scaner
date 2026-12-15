"""Автоустановка AlmaLinux 10: kickstart из параметров формы + boot.iso с вшитым ks.cfg.

Берётся boot.iso из библиотеки образов (UEFI и BIOS одновременно), в копию добавляется /ks.cfg,
а в загрузочные конфиги (isolinux для BIOS, grub для UEFI, в т.ч. внутри efiboot.img) дописывается
`inst.ks=hd:LABEL=<метка>:/ks.cfg inst.text`. Пакеты ставятся по сети из репозитория AlmaLinux.
Режим загрузки (UEFI/BIOS) определяется самим установщиком — выбирать его не нужно.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time

PREFIX = "auto-"            # имена собранных образов; скрыты из библиотеки
KEEP_SECONDS = 24 * 3600    # старые собранные образы удаляются при следующей сборке
KS_ARGS = "inst.ks=hd:LABEL={label}:/ks.cfg inst.text"

_HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
_DISK_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
_TZ_RE = re.compile(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}")
_IFACE_RE = re.compile(r"link|[A-Za-z0-9_.:-]{1,15}")


class BuildError(Exception):
    pass


# --- параметры ---------------------------------------------------------------------------

def _ipv4(v, what: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except ValueError:
        raise ValueError(f"{what}: нужен IPv4-адрес") from None


def _netmask(v) -> str:
    s = str(v or "").strip() or "255.255.255.0"
    if s.lstrip("/").isdigit():  # 24 или /24
        n = int(s.lstrip("/"))
        if not 1 <= n <= 30:
            raise ValueError("Маска: префикс от 1 до 30")
        return str(ipaddress.IPv4Network(f"0.0.0.0/{n}").netmask)
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{s}")
    except ValueError:
        raise ValueError("Маска: например 255.255.255.0 или 24") from None
    if not 1 <= net.prefixlen <= 30:
        raise ValueError("Маска: префикс от 1 до 30")
    return str(net.netmask)


def validate(p: dict) -> dict:
    """Проверяет форму; возвращает очищенные значения или бросает ValueError с понятным текстом."""
    c: dict = {}
    c["address"] = _ipv4(p.get("address"), "IP-адрес")
    c["netmask"] = _netmask(p.get("netmask"))
    c["gateway"] = _ipv4(p.get("gateway"), "Шлюз")
    iface = ipaddress.IPv4Interface(f"{c['address']}/{c['netmask']}")
    if ipaddress.IPv4Address(c["gateway"]) not in iface.network:
        raise ValueError("Шлюз не входит в сеть адреса")
    dns = str(p.get("dns") or "").replace(",", " ").split() or ["77.88.8.8", "77.88.8.1"]
    if len(dns) > 3:
        raise ValueError("DNS: не более трёх адресов")
    c["dns"] = [_ipv4(x, "DNS") for x in dns]
    host = str(p.get("hostname") or "").strip()
    if not host or len(host) > 253 or not _HOST_RE.fullmatch(host):
        raise ValueError("Имя хоста: латиница, цифры, - и точки")
    c["hostname"] = host
    pwd = p.get("password")
    if not isinstance(pwd, str) or len(pwd) < 8 or len(pwd) > 128 or any(ord(ch) < 32 or ord(ch) > 126 for ch in pwd):
        raise ValueError("Пароль root: 8–128 символов, латиница, цифры и знаки")
    c["password"] = pwd
    disk = str(p.get("disk") or "").strip().removeprefix("/dev/")
    if disk and not _DISK_RE.fullmatch(disk):
        raise ValueError("Диск: например sda или nvme0n1 (пусто — первый внутренний диск)")
    c["disk"] = disk
    nic = str(p.get("iface") or "").strip() or "link"
    if not _IFACE_RE.fullmatch(nic):
        raise ValueError("Интерфейс: например eno1 (пусто — первый с линком)")
    c["iface"] = nic
    tz = str(p.get("timezone") or "").strip() or "Asia/Yekaterinburg"
    if not _TZ_RE.fullmatch(tz):
        raise ValueError("Часовой пояс: например Asia/Yekaterinburg")
    c["timezone"] = tz
    return c


# --- kickstart ---------------------------------------------------------------------------

def hash_password(pwd: str) -> str:
    """SHA-512 crypt: в ISO попадает хеш, а не пароль."""
    try:
        import crypt  # есть в Python 3.12 (в 3.13 удалён)
        h = crypt.crypt(pwd, crypt.mksalt(crypt.METHOD_SHA512))
        if h:
            return h
    except Exception:
        pass
    if shutil.which("openssl"):
        r = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=pwd, capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip().startswith("$6$"):
            return r.stdout.strip()
    raise BuildError("Не удалось получить хеш пароля (нужен Python ≤ 3.12 или openssl)")


KS_TEMPLATE = """\
# Сгенерировано ipmi-scanner: автоустановка AlmaLinux 10 (UEFI и BIOS определяются автоматически)
text
reboot
lang en_US.UTF-8
keyboard us
timezone {timezone} --utc
firstboot --disable
selinux --enforcing
firewall --enabled --ssh
network --bootproto=static --device={iface} --ip={address} --netmask={netmask} --gateway={gateway} --nameserver={dns} --hostname={hostname} --onboot=yes --activate
rootpw --iscrypted {pwhash}
url --url="{repo}/BaseOS/{arch}/os/"
repo --name=AppStream --baseurl="{repo}/AppStream/{arch}/os/"

%include /tmp/ks-part.cfg

%packages
@^minimal-environment
%end

%pre --interpreter=/bin/bash
DISK="{disk}"
if [ -z "$DISK" ]; then
  # первый внутренний диск: не съёмный, не USB, не zram/ram
  DISK=$(lsblk -dn -o NAME,TYPE,RM,TRAN | awk '$2=="disk" && $3==0 && $4!="usb" && $1!~/^(zram|ram|loop)/ {{print $1; exit}}')
fi
if [ ! -b "/dev/$DISK" ]; then
  # не перезагружаться молча: показать причину на консоли и ждать
  for t in /dev/console /dev/tty1; do
    {{ echo; echo "*** AUTOINSTALL ERROR: disk /dev/$DISK not found. Available disks:"; lsblk -dn -o NAME,SIZE,TYPE,RM,TRAN; echo "Reboot manually (Ctrl+Alt+Del)."; }} > $t 2>&1
  done
  sleep 86400
fi
if [ -d /sys/firmware/efi ]; then MODE=UEFI; else MODE=BIOS; fi
{{
echo "ignoredisk --only-use=$DISK"
echo "zerombr"
echo "clearpart --all --initlabel --disklabel=gpt --drives=$DISK"
if [ "$MODE" = UEFI ]; then
  echo "part /boot/efi --fstype=efi --size=600 --ondisk=$DISK"
else
  echo "part biosboot --fstype=biosboot --size=1 --ondisk=$DISK"
fi
echo "part /boot --fstype=xfs --size=1024 --ondisk=$DISK"
echo "part / --fstype=xfs --size=1 --grow --ondisk=$DISK"
echo "bootloader --boot-drive=$DISK"
}} > /tmp/ks-part.cfg
%end

%post
cat > /etc/ssh/sshd_config.d/01-root-login.conf <<EOT
PermitRootLogin yes
EOT
systemctl enable sshd
%end
"""


def arch_of(image_name: str) -> str:
    """boot.iso для старых CPU (x86-64-v2) ставит пакеты из другого каталога репозитория."""
    return "x86_64_v2" if "x86_64_v2" in image_name.lower() else "x86_64"


def render_ks(c: dict, repo: str, arch: str = "x86_64") -> str:
    return KS_TEMPLATE.format(
        timezone=c["timezone"], iface=c["iface"], address=c["address"], netmask=c["netmask"],
        gateway=c["gateway"], dns=",".join(c["dns"]), hostname=c["hostname"],
        pwhash=hash_password(c["password"]), repo=repo.rstrip("/"), arch=arch, disk=c["disk"])


# --- ISO ---------------------------------------------------------------------------------

_LINE_RE = re.compile(r"^(\s*(?:linux|linuxefi|append)\b.*\binst\.stage2=.*?)\s*$", re.M)
_LABEL_RE = re.compile(r"inst\.stage2=hd:LABEL=(\S+)")


def patch_bootcfg(text: str, label: str) -> tuple[str, int]:
    """Дописывает inst.ks в строки ядра, делает меню автозапускаемым. Возвращает (текст, число правок)."""
    args = KS_ARGS.format(label=label)
    text, n = _LINE_RE.subn(lambda m: f"{m.group(1)} {args}", text)
    text = re.sub(r"^(\s*set\s+default\s*=\s*).*$", r'\g<1>"0"', text, flags=re.M)  # grub: первый пункт (Install), не Test media
    if re.search(r"^\s*label\s+linux\s*$", text, re.M | re.I):  # isolinux: "menu default" переносим на label linux
        text = re.sub(r"^[ \t]*menu\s+default[ \t]*\r?\n", "", text, flags=re.M | re.I)
        text = re.sub(r"^([ \t]*label\s+linux[ \t]*)$", r"\1\n  menu default", text, count=1, flags=re.M | re.I)
    text = re.sub(r"^(\s*set\s+timeout\s*=\s*)\S+", r"\g<1>1", text, flags=re.M)   # grub (секунды)
    text = re.sub(r"^(\s*timeout\s+)\d+", r"\g<1>10", text, flags=re.M | re.I)     # isolinux (1/10 с)
    return text, n


def find_label(*texts: str) -> str | None:
    for t in texts:
        m = _LABEL_RE.search(t)
        if m:
            return m.group(1)
    return None


def _run(cmd: list[str], timeout: float = 900) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise BuildError(f"Не найдена программа {cmd[0]} (в Docker-образе её ставит Dockerfile)") from None
    except subprocess.TimeoutExpired:
        raise BuildError(f"{cmd[0]}: превышено время ожидания") from None


def _extract(src: str, iso_path: str, dest: str) -> bool:
    r = _run(["xorriso", "-osirrox", "on", "-indev", src, "-extract", iso_path, dest], 300)
    return r.returncode == 0 and os.path.exists(dest)


def build_iso(src: str, ks_text: str, dst: str, workdir: str) -> None:
    """Копия src (boot.iso) с ks.cfg и исправленными загрузочными конфигами -> dst."""
    if not os.path.isfile(src):
        raise BuildError("Исходный образ не найден")
    ks = os.path.join(workdir, "ks.cfg")
    with open(ks, "w", encoding="utf-8") as f:
        f.write(ks_text)

    configs = {}  # путь в ISO -> локальный файл
    for p in ("/isolinux/isolinux.cfg", "/EFI/BOOT/grub.cfg", "/EFI/BOOT/BOOT.conf", "/boot/grub2/grub.cfg"):
        local = os.path.join(workdir, p.strip("/").replace("/", "_"))
        if _extract(src, p, local):
            configs[p] = local
    efiboot = os.path.join(workdir, "efiboot.img")
    has_efiboot = _extract(src, "/images/efiboot.img", efiboot)
    if has_efiboot:
        os.chmod(efiboot, 0o644)
        for name in ("grub.cfg", "BOOT.conf"):
            local = os.path.join(workdir, "efi_" + name)
            r = _run(["mcopy", "-n", "-i", efiboot, f"::/EFI/BOOT/{name}", local], 60)
            if r.returncode == 0 and os.path.exists(local):
                configs["efiboot:" + name] = local
    if not configs:
        raise BuildError("В образе не найдены загрузочные конфиги — нужен официальный AlmaLinux boot.iso")

    texts = {k: open(v, encoding="utf-8", errors="replace").read() for k, v in configs.items()}
    label = find_label(*texts.values())
    if not label:
        raise BuildError("В образе нет inst.stage2=hd:LABEL=… — это не boot.iso/DVD AlmaLinux")
    patched = 0
    for k, local in configs.items():
        new, n = patch_bootcfg(texts[k], label)
        patched += n
        with open(local, "w", encoding="utf-8") as f:
            f.write(new)
    if not patched:
        raise BuildError("Не удалось изменить строки загрузки образа")
    if has_efiboot:
        for k, local in configs.items():
            if k.startswith("efiboot:"):
                r = _run(["mcopy", "-n", "-o", "-i", efiboot, local, f"::/EFI/BOOT/{k.split(':', 1)[1]}"], 60)
                if r.returncode != 0:
                    raise BuildError("Не удалось записать конфиг в efiboot.img: " + r.stderr.strip()[-200:])

    cmd = ["xorriso", "-indev", src, "-outdev", dst, "-boot_image", "any", "replay", "-map", ks, "/ks.cfg"]
    for p, local in configs.items():
        if not p.startswith("efiboot:"):
            cmd += ["-map", local, p]
    if has_efiboot:
        cmd += ["-map", efiboot, "/images/efiboot.img"]
    cmd += ["-commit"]
    r = _run(cmd)
    if r.returncode != 0 or not os.path.exists(dst):
        raise BuildError("xorriso: " + (r.stderr.strip() or r.stdout.strip())[-300:])


# --- каталог образов ---------------------------------------------------------------------

def image_name(ip: str) -> str:
    return f"{PREFIX}{ip.replace('.', '-')}-{secrets.token_hex(8)}.iso"  # имя — секрет: раздаётся без пароля


def cleanup(root: str, ip: str | None = None, older_than: float | None = None) -> int:
    """Удаляет собранные образы: конкретного BMC и/или старше older_than секунд."""
    n = 0
    try:
        names = os.listdir(root)
    except OSError:
        return 0
    now = time.time()
    for name in names:
        if not name.startswith(PREFIX) or not name.endswith(".iso"):
            continue
        p = os.path.join(root, name)
        by_ip = ip is not None and name.startswith(f"{PREFIX}{ip.replace('.', '-')}-")
        old = older_than is not None and now - os.path.getmtime(p) > older_than
        if by_ip or old:
            try:
                os.remove(p)
                n += 1
            except OSError:
                pass
    return n


def make_image(root: str, src_name: str, ip: str, c: dict, repo: str) -> str:
    """Собирает образ для BMC ip в каталоге root; возвращает имя файла."""
    src = os.path.join(root, src_name)
    if not os.path.isfile(src):
        raise BuildError("Исходный образ не найден в библиотеке")
    need = os.path.getsize(src) + 300 * 1024 ** 2
    if shutil.disk_usage(root).free < need:
        raise BuildError("Недостаточно места на диске для сборки образа")
    cleanup(root, ip=ip)
    cleanup(root, older_than=KEEP_SECONDS)
    ks_text = render_ks(c, repo, arch_of(src_name))
    name = image_name(ip)
    work = tempfile.mkdtemp(prefix=".build-", dir=root)
    tmp = os.path.join(work, "out.iso")
    try:
        build_iso(src, ks_text, tmp, work)
        os.replace(tmp, os.path.join(root, name))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return name
