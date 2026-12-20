"""v1.3 tests: QR encoder, profile page (password + 2FA for any user),
paginated/filterable audit log, consistent app shell.

Run with:  python -m unittest discover -s tests -v
"""

import http.cookiejar
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server as srv  # noqa: E402

ADMIN_PW = "AdminPass12345!"
VIEWER_PW = "ViewerPass12345!"
MEMBER_PW = "MemberPass12345!"
NEWPW = "NewMemberPass123!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ProfileAuditTestCase(unittest.TestCase):
    member_pw = MEMBER_PW

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.shared = base / "shared"
        cls.shared.mkdir(parents=True)
        (cls.shared / "hello.txt").write_text("hello private world", encoding="utf-8")
        cls.data_dir = base / "data"

        # seed a long audit log BEFORE the server starts (pagination fodder)
        cls.data_dir.mkdir(parents=True, exist_ok=True)
        lines = []
        for i in range(120):
            event = "login_success" if i % 2 == 0 else "download"
            lines.append(json.dumps({
                "ts": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
                "event": event, "user": f"seeduser{i}", "ip": "127.0.0.1",
                "ua": "seed-agent", "detail": f"SEED-{i:03d}",
            }))
        (cls.data_dir / "audit.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

        cfg = {
            "host": "127.0.0.1", "port": 8000, "max_upload_mb": 2048,
            "max_storage_mb": 0, "session_hours": 168, "audit_log": "data/audit.log",
            "users": [
                srv.make_user_record("admin", ADMIN_PW, "admin"),
                srv.make_user_record("member", MEMBER_PW, "user"),
                srv.make_user_record("viewer", VIEWER_PW, "viewer"),
            ],
        }
        cls.config_path = base / "config.json"
        srv.save_config(cls.config_path, cfg)

        cls.port = free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "server.py"),
             "--config", str(cls.config_path), "--shared", str(cls.shared),
             "--data-dir", str(cls.data_dir),
             "--host", "127.0.0.1", "--port", str(cls.port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(cls.base_url + "/health", timeout=2) as r:
                    if r.status == 200:
                        return
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("server did not start in time")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.tmp.cleanup()

    def opener(self):
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def req(self, opener, path, data=None, method=None, headers=None):
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers or {})
        try:
            with opener.open(request, timeout=10) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace"), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", "replace"), e.headers

    def login(self, opener, username, password):
        _, url, _, _ = self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": username, "password": password, "next": "/"}).encode())
        if "/login/2fa" in url:
            cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            user = next(u for u in cfg["users"] if u["username"] == username)
            self.req(opener, "/login/2fa", data=urllib.parse.urlencode(
                {"code": srv.totp_code(user["totp_secret"])}).encode())
        status, _, body, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200, f"{username} could not browse")
        m = re.search(r'const CSRF = "([^"]+)"', body)
        self.assertIsNotNone(m)
        return m.group(1)

    # -- QR encoder unit checks ------------------------------------------------
    def test_01_qr_structure_and_svg(self):
        m = srv.qr_matrix("HELLO", "M", version=1, mask=0)
        self.assertEqual(len(m), 21)
        self.assertEqual(m[0][:7], [1] * 7)          # finder top-left row
        self.assertEqual(m[6][:7], [1] * 7)
        self.assertEqual(m[3][3], 1)                 # finder centre
        self.assertEqual(m[0][-7:], [1] * 7)         # finder top-right
        self.assertEqual(m[-7][0], 1)                # finder bottom-left corner
        self.assertEqual(m[13][8], 1)                # dark module (x=8, y=size-8)
        svg = srv.qr_svg("otpauth://totp/PrivateFiles:admin?secret=JBSWY3DPEHPK3PXP&issuer=PrivateFiles")
        self.assertIn("<svg", svg)
        self.assertIn("<path", svg)
        # encoding is deterministic for a forced mask
        self.assertEqual(srv.qr_matrix("HELLO", "M", version=1, mask=0), m)

    # -- profile -----------------------------------------------------------------
    def test_02_profile_password_change(self):
        opener = self.opener()
        csrf = self.login(opener, "member", type(self).member_pw)

        status, _, body, _ = self.req(opener, "/profile")
        self.assertEqual(status, 200)
        self.assertIn('class="sidebar"', body)        # consistent app shell
        self.assertIn("Profile &amp; security", body)
        self.assertIn("Change password", body)
        self.assertIn("member", body)

        # wrong current password -> rejected, password unchanged
        self.req(opener, "/profile/password", method="POST", data=urllib.parse.urlencode({
            "csrf_token": csrf, "current_password": "wrong-password",
            "new_password": NEWPW, "confirm_password": NEWPW}).encode())
        fresh = self.opener()
        status, _, _, _ = self.req(fresh, "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": type(self).member_pw, "next": "/"}).encode())
        self.assertEqual(status, 200, "password must be unchanged after wrong-current attempt")

        # mismatched confirmation -> rejected
        self.req(opener, "/profile/password", method="POST", data=urllib.parse.urlencode({
            "csrf_token": csrf, "current_password": type(self).member_pw,
            "new_password": NEWPW, "confirm_password": "different123"}).encode())

        # correct change -> old password dies, new one works
        self.req(opener, "/profile/password", method="POST", data=urllib.parse.urlencode({
            "csrf_token": csrf, "current_password": type(self).member_pw,
            "new_password": NEWPW, "confirm_password": NEWPW}).encode())
        type(self).member_pw = NEWPW
        status, _, _, _ = self.req(self.opener(), "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": MEMBER_PW, "next": "/"}).encode())
        self.assertEqual(status, 401, "old password must stop working")
        self.login(self.opener(), "member", NEWPW)

    def test_03_profile_two_factor_qr_and_login(self):
        opener = self.opener()
        csrf = self.login(opener, "member", type(self).member_pw)

        status, _, body, _ = self.req(opener, "/profile/totp/start", method="POST",
                                       data=urllib.parse.urlencode({"csrf_token": csrf}).encode())
        self.assertEqual(status, 200, body[:200])
        self.assertIn("<svg", body, "QR code SVG must be shown for enrolment")
        m = re.search(r'<div class="secret">([A-Z2-7]{16,})</div>', body)
        self.assertIsNotNone(m, "manual secret key must be shown as fallback")
        secret = m.group(1)

        status, _, body, _ = self.req(opener, "/profile/totp/confirm", method="POST",
                                       data=urllib.parse.urlencode(
                                           {"csrf_token": csrf, "code": srv.totp_code(secret)}).encode())
        self.assertEqual(status, 200)
        self.assertIn("2FA enabled", body)
        self.assertRegex(body, r"[0-9A-F]{4}-[0-9A-F]{4}")

        # a fresh login now demands the second factor (helper completes it)
        fresh = self.opener()
        _, url, _, _ = self.req(fresh, "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": type(self).member_pw, "next": "/"}).encode())
        self.assertIn("/login/2fa", url)
        self.login(self.opener(), "member", type(self).member_pw)

    # -- audit pagination ----------------------------------------------------------
    def test_04_audit_pagination_and_filter(self):
        admin = self.opener()
        self.login(admin, "admin", ADMIN_PW)

        status, _, page1, _ = self.req(admin, "/admin/audit?page=1&per=50")
        self.assertEqual(status, 200)
        self.assertIn('class="sidebar"', page1, "audit page keeps the app shell")
        self.assertIn("Page 1 of", page1)
        seeds1 = set(re.findall(r"SEED-\d+", page1))
        self.assertTrue(seeds1, "page 1 should contain seeded events")

        status, _, page2, _ = self.req(admin, "/admin/audit?page=2&per=50")
        self.assertEqual(status, 200)
        seeds2 = set(re.findall(r"SEED-\d+", page2))
        self.assertTrue(seeds2)
        self.assertFalse(seeds1 & seeds2, "pages must not overlap")

        # filter narrows to exactly the matching event
        status, _, body, _ = self.req(admin, "/admin/audit?q=SEED-042")
        self.assertIn("SEED-042", body)
        self.assertIn("Page 1 of 1", body)
        self.assertNotIn("SEED-043", body)

        # non-admins cannot read the log
        viewer = self.opener()
        self.login(viewer, "viewer", VIEWER_PW)
        status, _, _, _ = self.req(viewer, "/admin/audit")
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
