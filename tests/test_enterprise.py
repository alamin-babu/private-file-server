"""Enterprise-feature tests: roles, 2FA, admin dashboard, audit log, backups.

Run with:  python -m unittest discover -s tests -v
"""

import base64
import http.cookiejar
import json
import os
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
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server as srv  # noqa: E402  (the SUT, for hashing/TOTP helpers)

ADMIN_PW = "AdminPass12345!"
VIEWER_PW = "ViewerPass12345!"
MEMBER_PW = "MemberPass12345!"
TOTP_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")
RECOVERY_CODE = "ABCD-1234"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class EnterpriseTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.shared = base / "shared"
        cls.shared.mkdir(parents=True)
        (cls.shared / "hello.txt").write_text("hello private world", encoding="utf-8")
        cls.data_dir = base / "data"

        member = srv.make_user_record("member", MEMBER_PW, "user")
        member["totp_secret"] = TOTP_SECRET
        member["totp_enabled"] = True
        member["recovery_hashes"] = [srv.recovery_hash(RECOVERY_CODE)]

        cfg = {
            "host": "127.0.0.1", "port": 8000, "max_upload_mb": 2048,
            "max_storage_mb": 0, "session_hours": 168, "audit_log": "data/audit.log",
            "users": [
                srv.make_user_record("admin", ADMIN_PW, "admin"),
                srv.make_user_record("viewer", VIEWER_PW, "viewer"),
                member,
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

    # -- helpers -----------------------------------------------------------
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
        """Password login; transparently completes TOTP step if enabled."""
        _, url, _, _ = self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": username, "password": password, "next": "/"}).encode())
        if "/login/2fa" in url:
            cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            user = next(u for u in cfg["users"] if u["username"] == username)
            code = srv.totp_code(user["totp_secret"])
            _, url, _, _ = self.req(opener, "/login/2fa",
                                    data=urllib.parse.urlencode({"code": code}).encode())
        status, _, body, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200, f"{username} could not browse")
        m = re.search(r'const CSRF = "([^"]+)"', body)
        self.assertIsNotNone(m)
        return m.group(1)

    def admin_login(self, opener):
        return self.login(opener, "admin", ADMIN_PW)

    # -- TOTP unit vectors (RFC 4226) ---------------------------------------
    def test_totp_rfc_vectors(self):
        # secret = ASCII "12345678901234567890", counters 0,1,2 => known codes
        self.assertEqual(srv.totp_code(TOTP_SECRET, at=0), "755224")
        self.assertEqual(srv.totp_code(TOTP_SECRET, at=59), "287082")   # counter 1
        self.assertEqual(srv.totp_code(TOTP_SECRET, at=30), "287082")   # counter 1
        self.assertTrue(srv.verify_totp(TOTP_SECRET, "287082", at=59))
        self.assertFalse(srv.verify_totp(TOTP_SECRET, "000000", at=59))

    # -- roles ---------------------------------------------------------------
    def test_viewer_is_read_only(self):
        opener = self.opener()
        csrf = self.login(opener, "viewer", VIEWER_PW)
        _, _, body, _ = self.req(opener, "/browse/")
        self.assertIn("Read-only account", body)
        self.assertNotIn('id="drop"', body)

        status, _, body, _ = self.req(opener, "/upload/", data=b"x", method="PUT",
                                       headers={"X-File-Name": "nope.txt", "X-CSRF-Token": csrf})
        self.assertEqual(status, 403, body)

        status, _, _, _ = self.req(opener, "/admin")
        self.assertEqual(status, 403)

    def test_member_totp_login_and_recovery_code(self):
        opener = self.opener()
        # password alone must NOT grant access
        _, url, _, _ = self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": MEMBER_PW, "next": "/"}).encode())
        self.assertIn("/login/2fa", url)
        _, url, body, _ = self.req(opener, "/browse/")
        self.assertIn("/login", url)
        self.assertNotIn("hello.txt", body)

        # wrong code rejected, right code accepted
        status, _, _, _ = self.req(opener, "/login/2fa",
                                    data=urllib.parse.urlencode({"code": "000000"}).encode())
        self.assertEqual(status, 401)
        status, url, body, _ = self.req(opener, "/login/2fa", data=urllib.parse.urlencode(
            {"code": srv.totp_code(TOTP_SECRET)}).encode())
        self.assertEqual(status, 200)

        # recovery code works once, then is burned
        opener2 = self.opener()
        self.req(opener2, "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": MEMBER_PW, "next": "/"}).encode())
        _, _, _, _ = self.req(opener2, "/login/2fa",
                               data=urllib.parse.urlencode({"code": RECOVERY_CODE}).encode())
        status, _, body, _ = self.req(opener2, "/browse/")
        self.assertEqual(status, 200)
        self.assertIn("hello.txt", body)

        opener3 = self.opener()
        self.req(opener3, "/login", data=urllib.parse.urlencode(
            {"username": "member", "password": MEMBER_PW, "next": "/"}).encode())
        status, _, _, _ = self.req(opener3, "/login/2fa",
                                    data=urllib.parse.urlencode({"code": RECOVERY_CODE}).encode())
        self.assertEqual(status, 401, "recovery code must be single-use")

    # -- admin dashboard -------------------------------------------------------
    def test_admin_dashboard_and_user_management(self):
        admin = self.opener()
        csrf = self.admin_login(admin)
        status, _, body, _ = self.req(admin, "/admin")
        self.assertEqual(status, 200)
        self.assertIn("Owner Dashboard", body)
        self.assertIn('class="admin-tabs"', body)
        self.assertIn('href="/admin/users"', body)
        # users live on their own tab now
        status, _, body, _ = self.req(admin, "/admin/users")
        self.assertEqual(status, 200)
        self.assertIn("viewer", body)
        self.assertIn("Create user", body)

        # create a user through the dashboard
        status, url, _, _ = self.req(admin, "/admin/users/create", data=urllib.parse.urlencode(
            {"csrf_token": csrf, "username": "newbie", "password": "NewbiePass12345!",
             "role": "user"}).encode(), method="POST")
        self.assertIn("/admin", url)

        newbie = self.opener()
        ncsrf = self.login(newbie, "newbie", "NewbiePass12345!")
        # newbie (role=user) can upload...
        status, _, body, _ = self.req(newbie, "/upload/", data=b"hi", method="PUT",
                                       headers={"X-File-Name": "newbie.txt", "X-CSRF-Token": ncsrf})
        self.assertEqual(status, 201, body)
        # ...but cannot open the admin dashboard
        status, _, _, _ = self.req(newbie, "/admin")
        self.assertEqual(status, 403)

        # disabling kills the live session immediately
        self.req(admin, "/admin/users/newbie/disable",
                 data=urllib.parse.urlencode({"csrf_token": csrf}).encode(), method="POST")
        _, url, _, _ = self.req(newbie, "/browse/")
        self.assertIn("/login", url)

        # re-enable -> can sign in again
        self.req(admin, "/admin/users/newbie/enable",
                 data=urllib.parse.urlencode({"csrf_token": csrf}).encode(), method="POST")
        self.login(self.opener(), "newbie", "NewbiePass12345!")

    def test_admin_sections_navigation(self):
        admin = self.opener()
        self.admin_login(admin)
        for path, needle in [
            ("/admin/sessions", "Active sessions"),
            ("/admin/shares", "Share links"),
            ("/admin/backups", "Backups of shared"),
            ("/admin/audit", "Audit log"),
        ]:
            status, _, body, _ = self.req(admin, path)
            self.assertEqual(status, 200, path)
            self.assertIn(needle, body, path)
            self.assertIn('class="sidebar"', body, path)
            self.assertIn('class="admin-tabs"', body, path)
        # accent theme picker is present in the top bar
        status, _, body, _ = self.req(admin, "/admin")
        self.assertIn('id="accent-select"', body)

        viewer = self.opener()
        self.login(viewer, "viewer", VIEWER_PW)
        for path in ("/admin/users", "/admin/sessions", "/admin/shares", "/admin/backups"):
            status, _, _, _ = self.req(viewer, path)
            self.assertEqual(status, 403, path)

    def test_admin_backup(self):
        admin = self.opener()
        csrf = self.admin_login(admin)
        self.req(admin, "/admin/backup/create",
                 data=urllib.parse.urlencode({"csrf_token": csrf}).encode(), method="POST")
        zips = list((self.data_dir / "backups").glob("*.zip"))
        self.assertEqual(len(zips), 1)
        self.assertTrue(zipfile.is_zipfile(zips[0]))
        with zipfile.ZipFile(zips[0]) as zf:
            self.assertIn("hello.txt", zf.namelist())
        status, _, _, _ = self.req(admin, "/admin/backup/download/" + zips[0].name)
        self.assertEqual(status, 200)

    def test_admin_totp_enrolment(self):
        admin = self.opener()
        csrf = self.admin_login(admin)
        status, _, body, _ = self.req(admin, "/admin/totp/start",
                                       data=urllib.parse.urlencode({"csrf_token": csrf}).encode(),
                                       method="POST")
        self.assertEqual(status, 200)
        m = re.search(r"[A-Z2-7]{32}", body)
        self.assertIsNotNone(m, "enrolment secret not shown")
        secret = m.group(0)
        status, _, body, _ = self.req(admin, "/admin/totp/confirm",
                                       data=urllib.parse.urlencode(
                                           {"csrf_token": csrf, "code": srv.totp_code(secret)}).encode(),
                                       method="POST")
        self.assertEqual(status, 200)
        self.assertIn("2FA enabled", body)
        self.assertRegex(body, r"[0-9A-F]{4}-[0-9A-F]{4}")
        # admin login from now on goes through 2FA (helper handles it)
        self.login(self.opener(), "admin", ADMIN_PW)

    def test_audit_log_records_events_without_secrets(self):
        # generate a failure ourselves instead of depending on another test
        self.req(self.opener(), "/login", data=urllib.parse.urlencode(
            {"username": "admin", "password": "definitely-wrong"}).encode())
        self.login(self.opener(), "admin", ADMIN_PW)
        log_path = self.data_dir / "data" / "audit.log"
        # audit is resolved relative to the data dir's parent -> <tmp>/data/audit.log
        # (fall back to a search, config may relocate it)
        if not log_path.exists():
            candidates = list(Path(self.tmp.name).rglob("audit.log"))
            self.assertTrue(candidates, "audit log not created")
            log_path = candidates[0]
        text = log_path.read_text(encoding="utf-8", errors="replace")
        for event in ("login_success", "login_failure", "upload", "user_created", "user_disabled"):
            self.assertIn(event, text)
        for secret in (ADMIN_PW, VIEWER_PW, MEMBER_PW, "NewbiePass12345!", "password_hash"):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
