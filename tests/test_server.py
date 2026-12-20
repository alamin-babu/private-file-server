"""End-to-end tests: start the real server on a scratch port and hammer it.

Run with:  python -m unittest discover -s tests -v
Standard library only, like the server itself.
"""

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
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "TestPass12345!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.shared = base / "shared"
        (cls.shared / "sub").mkdir(parents=True)
        (cls.shared / "hello.txt").write_text("hello private world", encoding="utf-8")
        (cls.shared / "sub" / "nested.txt").write_text("nested file", encoding="utf-8")
        (cls.shared / ".secret").write_text("should never be served", encoding="utf-8")

        cls.config = base / "config.json"
        env = dict(os.environ, FILESERVER_SETUP_PASSWORD=PASSWORD)
        subprocess.run(
            [sys.executable, str(ROOT / "server.py"), "--setup", "--config", str(cls.config)],
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, check=True, timeout=60,
        )

        cls.port = free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "server.py"),
             "--config", str(cls.config), "--shared", str(cls.shared),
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

    def login(self, opener):
        status, url, _, _ = self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": "admin", "password": PASSWORD, "next": "/"}).encode())
        self.assertNotIn("/login", url, f"login failed (status {status})")
        status, _, body, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200)
        m = re.search(r'const CSRF = "([^"]+)"', body)
        self.assertIsNotNone(m, "CSRF token not found on listing page")
        return m.group(1)

    # -- tests -------------------------------------------------------------
    def test_health(self):
        status, _, body, _ = self.req(self.opener(), "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body.strip(), "ok")

    def test_unauthenticated_redirects_to_login(self):
        _, url, body, _ = self.req(self.opener(), "/browse/")
        self.assertIn("/login", url)
        self.assertIn("Sign in", body)

    def test_unauthenticated_download_is_blocked(self):
        _, _, body, _ = self.req(self.opener(), "/download/hello.txt")
        self.assertNotIn("hello private world", body)

    def test_wrong_password_rejected(self):
        status, _, body, _ = self.req(self.opener(), "/login", data=urllib.parse.urlencode(
            {"username": "admin", "password": "wrong-password"}).encode())
        self.assertEqual(status, 401)
        self.assertIn("Invalid username or password", body)

    def test_login_browse_and_dotfile_hidden(self):
        opener = self.opener()
        self.login(opener)
        status, _, body, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200)
        self.assertIn("hello.txt", body)
        self.assertIn("sub", body)
        # dotfile must not appear as a listing entry (note: the CSS class
        # ".secret" legitimately exists in the page <style>, so check precisely)
        self.assertNotIn('data-name=".secret"', body)
        self.assertNotIn("should never be served", body)

    def test_download(self):
        opener = self.opener()
        self.login(opener)
        status, _, body, _ = self.req(opener, "/download/hello.txt")
        self.assertEqual(status, 200)
        self.assertIn("hello private world", body)

    def test_traversal_and_dotfile_blocked(self):
        opener = self.opener()
        self.login(opener)
        for path in ("/download/../config.json",
                     "/download/%2e%2e/config.json",
                     "/download/%2e%2e%2fserver.py",
                     "/download/.secret",
                     "/browse/../"):
            status, _, body, _ = self.req(opener, path)
            self.assertEqual(status, 404, path)
            self.assertNotIn("password_hash", body)
            self.assertNotIn("should never be served", body)

    def test_upload_requires_csrf(self):
        opener = self.opener()
        self.login(opener)
        status, _, _, _ = self.req(opener, "/upload/sub", data=b"x", method="PUT",
                                    headers={"X-File-Name": "evil.txt"})
        self.assertEqual(status, 403)

    def test_upload_mkdir_delete_flow(self):
        opener = self.opener()
        csrf = self.login(opener)

        status, _, body, _ = self.req(
            opener, "/upload/sub", data=b"uploaded-content", method="PUT",
            headers={"X-File-Name": "up.txt", "X-CSRF-Token": csrf})
        self.assertEqual(status, 201, body)

        status, _, body, _ = self.req(opener, "/download/sub/up.txt")
        self.assertEqual(status, 200)
        self.assertIn("uploaded-content", body)

        status, _, body, _ = self.req(
            opener, "/mkdir", method="POST",
            data=json.dumps({"parent": "", "name": "newdir"}).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertEqual(status, 201, body)
        self.assertTrue((self.shared / "newdir").is_dir())

        status, _, body, _ = self.req(opener, "/delete/sub/up.txt", method="DELETE",
                                       headers={"X-CSRF-Token": csrf})
        self.assertEqual(status, 200, body)
        self.assertFalse((self.shared / "sub" / "up.txt").exists())

    def test_security_headers(self):
        opener = self.opener()
        self.login(opener)
        _, _, _, headers = self.req(opener, "/browse/")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src", headers.get("Content-Security-Policy") or "")


if __name__ == "__main__":
    unittest.main()
