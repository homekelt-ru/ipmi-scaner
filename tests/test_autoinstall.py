import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import autoinstall as ai  # noqa: E402

GOOD = dict(address="192.168.1.10", netmask="24", gateway="192.168.1.1", dns="8.8.8.8 1.1.1.1",
            hostname="alma10.local", password="S3cret-pass")
LABEL = "AlmaLinux-10-0-x86_64-boot"
GRUB = f'''set default="1"
set timeout=60
menuentry 'Install AlmaLinux 10' --class fedora {{
\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL={LABEL} quiet
\tinitrdefi /images/pxeboot/initrd.img
}}
'''
ISOLINUX = f'''default vesamenu.c32
timeout 600
label linux
  menu label ^Install AlmaLinux 10
  kernel vmlinuz
  append initrd=initrd.img inst.stage2=hd:LABEL={LABEL} quiet
'''


class ValidateTest(unittest.TestCase):
    def test_ok(self):
        c = ai.validate(GOOD)
        self.assertEqual((c["netmask"], c["dns"], c["iface"], c["timezone"]), ("255.255.255.0", ["8.8.8.8", "1.1.1.1"], "link", "Asia/Yekaterinburg"))

    def test_bad(self):
        for k, v in [("address", "300.1.1.1"), ("gateway", "10.0.0.1"), ("netmask", "99"), ("hostname", "bad host;rm"),
                     ("password", "short"), ("disk", "sda; rm -rf /"), ("dns", "a.b"), ("iface", "e n"), ("timezone", "../x y")]:
            with self.assertRaises(ValueError, msg=k):
                ai.validate({**GOOD, k: v})

    def test_ks(self):
        ks = ai.render_ks(ai.validate({**GOOD, "disk": "nvme0n1"}), "https://repo.example/10/")
        self.assertIn("--ip=192.168.1.10 --netmask=255.255.255.0 --gateway=192.168.1.1 --nameserver=8.8.8.8,1.1.1.1 --hostname=alma10.local", ks)
        self.assertIn('url --url="https://repo.example/10/BaseOS/x86_64/os/"', ks)
        self.assertIn('DISK="nvme0n1"', ks)
        self.assertIn("rootpw --iscrypted $6$", ks)
        self.assertIn("/AppStream/x86_64_v2/os/", ai.render_ks(ai.validate(GOOD), "https://r", ai.arch_of("AlmaLinux-10-latest-x86_64_v2-boot.iso")))
        self.assertEqual(ai.arch_of("AlmaLinux-10-latest-x86_64-boot.iso"), "x86_64")
        self.assertNotIn("S3cret-pass", ks)
        self.assertNotRegex(ks, r"\{[a-z_]+\}")  # нет неподставленных полей


class PatchTest(unittest.TestCase):
    def test_patch(self):
        out, n = ai.patch_bootcfg(GRUB, LABEL)
        self.assertEqual(n, 1)
        self.assertIn(f"inst.stage2=hd:LABEL={LABEL} quiet inst.ks=hd:LABEL={LABEL}:/ks.cfg inst.text", out)
        self.assertIn("set timeout=1", out)
        self.assertIn('set default="0"', ai.patch_bootcfg(GRUB.replace('default="0"', 'default="1"'), LABEL)[0])
        iso = ISOLINUX.replace("label linux\n", "label check\n  menu default\nlabel linux\n")
        out, n = ai.patch_bootcfg(iso, LABEL)
        self.assertEqual(out.count("menu default"), 1)
        self.assertRegex(out, r"label linux\n  menu default")
        out, n = ai.patch_bootcfg(ISOLINUX, LABEL)
        self.assertEqual(n, 1)
        self.assertIn("timeout 10\n", out)


@unittest.skipUnless(shutil.which("xorriso") and shutil.which("mcopy") and shutil.which("mformat"), "нужны xorriso и mtools")
class BuildTest(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory() as t:
            tree = os.path.join(t, "tree")
            for d in ("isolinux", "EFI/BOOT", "images"):
                os.makedirs(os.path.join(tree, d))
            open(os.path.join(tree, "isolinux/isolinux.cfg"), "w").write(ISOLINUX)
            open(os.path.join(tree, "EFI/BOOT/grub.cfg"), "w").write(GRUB)
            img = os.path.join(tree, "images/efiboot.img")
            subprocess.run(["mformat", "-C", "-T", "4096", "-i", img, "::"], check=True, capture_output=True)
            subprocess.run(["mmd", "-i", img, "::/EFI", "::/EFI/BOOT"], check=True, capture_output=True)
            g = os.path.join(t, "g.cfg"); open(g, "w").write(GRUB)
            subprocess.run(["mcopy", "-i", img, g, "::/EFI/BOOT/grub.cfg"], check=True, capture_output=True)
            lib = os.path.join(t, "lib"); os.makedirs(lib)
            src = os.path.join(lib, "boot.iso")
            subprocess.run(["xorriso", "-as", "mkisofs", "-V", LABEL, "-o", src, tree], check=True, capture_output=True)

            c = ai.validate(GOOD)
            name = ai.make_image(lib, "boot.iso", "10.0.0.5", c, "https://repo.example/10")
            self.assertTrue(name.startswith("auto-10-0-0-5-"))
            out = os.path.join(lib, name)
            ex = os.path.join(t, "ex")
            subprocess.run(["xorriso", "-osirrox", "on", "-indev", out, "-extract", "/", ex], check=True, capture_output=True)
            self.assertIn("rootpw --iscrypted", open(os.path.join(ex, "ks.cfg")).read())
            self.assertIn("inst.ks=hd:LABEL=" + LABEL, open(os.path.join(ex, "isolinux/isolinux.cfg")).read())
            self.assertIn("inst.ks=hd:LABEL=" + LABEL, open(os.path.join(ex, "EFI/BOOT/grub.cfg")).read())
            r = subprocess.run(["mtype", "-i", os.path.join(ex, "images/efiboot.img"), "::/EFI/BOOT/grub.cfg"], capture_output=True, text=True)
            self.assertIn("inst.ks=hd:LABEL=" + LABEL, r.stdout)
            r = subprocess.run(["xorriso", "-indev", out, "-pvd_info"], capture_output=True, text=True)
            self.assertIn(LABEL, r.stdout + r.stderr)  # метка тома сохранена
            self.assertEqual([f for f in os.listdir(lib) if f.startswith(".")], [])  # рабочий каталог убран
            # повторная сборка для того же BMC заменяет прежний образ
            name2 = ai.make_image(lib, "boot.iso", "10.0.0.5", c, "https://repo.example/10")
            self.assertEqual(sorted(f for f in os.listdir(lib) if f.startswith("auto-")), [name2])
            self.assertEqual(ai.cleanup(lib, ip="10.0.0.5"), 1)

    def test_not_alma(self):
        with tempfile.TemporaryDirectory() as t:
            tree = os.path.join(t, "tree"); os.makedirs(tree)
            open(os.path.join(tree, "readme"), "w").write("x")
            src = os.path.join(t, "boot.iso")
            subprocess.run(["xorriso", "-as", "mkisofs", "-o", src, tree], check=True, capture_output=True)
            with self.assertRaises(ai.BuildError):
                ai.make_image(t, "boot.iso", "10.0.0.5", ai.validate(GOOD), "https://r")



class WebTest(unittest.TestCase):
    """POST /api/autoinstall: проверки входа и вызов сервиса (сборка и BMC подменены)."""

    def test_endpoint(self):
        import http.client, json, threading
        from http.server import ThreadingHTTPServer
        from ipmi_scanner import web
        from ipmi_scanner.config import Config
        from ipmi_scanner.scanner import HostResult
        from ipmi_scanner.service import ScanService
        from ipmi_scanner.storage import Storage
        with tempfile.TemporaryDirectory() as t:
            cfg = Config(); cfg.iso.dir = os.path.join(t, "iso"); os.makedirs(cfg.iso.dir)
            open(os.path.join(cfg.iso.dir, "boot.iso"), "wb").write(b"x")
            open(os.path.join(cfg.iso.dir, "auto-1-1-1-1-abcd.iso"), "wb").write(b"x")
            st = Storage(os.path.join(t, "t.db"))
            sid = st.start_scan(["10.0.0.0/24"])
            st.finish_scan(sid, ["10.0.0.0/24"], [HostResult(ip="10.0.0.5")])
            st.set_creds("10.0.0.5", "admin", "pw")
            svc = ScanService(cfg, st)
            calls = []
            svc.autoinstall = lambda ip, image, params: calls.append((ip, image, params)) or {"message": "ok", "media": []}
            srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(cfg, st, svc))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def post(path, body):
                    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
                    c.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
                    r = c.getresponse(); d = json.loads(r.read()); c.close()
                    return r.status, d
                body = {**GOOD, "ip": "10.0.0.5", "image": "boot.iso", "confirm": True}
                self.assertEqual(post("/api/autoinstall", {**body, "confirm": False})[0], 400)
                self.assertEqual(post("/api/autoinstall", {**body, "image": "nope.iso"})[0], 400)
                self.assertEqual(post("/api/autoinstall", {**body, "image": "auto-1-1-1-1-abcd.iso"})[0], 400)
                self.assertEqual(post("/api/autoinstall", {**body, "gateway": "9.9.9.9"})[0], 400)
                self.assertEqual(post("/api/autoinstall", {**body, "ip": "10.9.9.9"})[0], 404)
                self.assertEqual(calls, [])
                st_, d = post("/api/autoinstall", body)
                self.assertEqual((st_, d["ok"]), (200, True))
                self.assertEqual(calls[0][:2], ("10.0.0.5", "boot.iso"))
                c = http.client.HTTPConnection("127.0.0.1", srv.server_port); c.request("GET", "/api/iso")
                names = [f["name"] for f in json.loads(c.getresponse().read())["files"]]
                self.assertEqual(names, ["boot.iso"])  # собранные образы скрыты
            finally:
                srv.shutdown()



class ErrDetailTest(unittest.TestCase):
    def test_messageid_only(self):
        import io, json, urllib.error
        from ipmi_scanner import bmc
        body = json.dumps({"error": {"message": "See @Message.ExtendedInfo", "@Message.ExtendedInfo": [
            {"MessageId": "iLO.2.15.PropertyValueFormatError", "MessageArgs": ["http://x/a.iso", "Image"]}]}}).encode()
        e = urllib.error.HTTPError("u", 400, "Bad", {}, io.BytesIO(body))
        self.assertIn("PropertyValueFormatError http://x/a.iso, Image", bmc._err_detail(e))


if __name__ == "__main__":
    unittest.main()
