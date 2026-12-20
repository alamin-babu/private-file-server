"""v1.2 feature tests: favorites, recent, search, rename, ZIP, shares, trash.

Run with:  python -m unittest discover -s tests -v
"""

import http.cookiejar
import io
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
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server as srv  # noqa: E402

ADMIN_PW = "AdminPass12345!"
VIEWER_PW = "ViewerPass12345!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FeaturesTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.shared = base / "shared"
        (cls.shared / "sub").mkdir(parents=True)
        (cls.shared / "sub2").mkdir(parents=True)
        (cls.shared / "hello.txt").write_text("hello private world", encoding="utf-8")
        (cls.shared / "rename-me.txt").write_text("rename me", encoding="utf-8")
        (cls.shared / "sub" / "nested-unique.txt").write_text("nested", encoding="utf-8")
        (cls.shared / "sub2" / "inner.txt").write_text("inner", encoding="utf-8")
        cls.data_dir = base / "data"

        cfg = {
            "host": "127.0.0.1", "port": 8000, "max_upload_mb": 2048,
            "max_storage_mb": 0, "session_hours": 168, "audit_log": "data/audit.log",
            "users": [
                srv.make_user_record("admin", ADMIN_PW, "admin"),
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

    def raw(self, opener, path, data=None, method=None, headers=None):
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers or {})
        try:
            with opener.open(request, timeout=10) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def login(self, opener, username, password):
        self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": username, "password": password, "next": "/"}).encode())
        status, _, body, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200)
        m = re.search(r'const CSRF = "([^"]+)"', body)
        self.assertIsNotNone(m)
        return m.group(1), body

    def test_favorites_recent_search(self):
        opener = self.opener()
        csrf, _ = self.login(opener, "admin", ADMIN_PW)

        # recent: downloading a file puts it on the Recent page
        self.req(opener, "/download/hello.txt")
        status, _, body, _ = self.req(opener, "/recent")
        self.assertEqual(status, 200)
        self.assertIn("hello.txt", body)
        self.assertIn("Recent", body)

        # favorites toggle on/off
        status, _, body, _ = self.req(
            opener, "/star", method="POST",
            data=json.dumps({"path": "hello.txt"}).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertEqual(status, 200, body)
        self.assertTrue(json.loads(body)["starred"])
        status, _, body, _ = self.req(opener, "/starred")
        self.assertIn("hello.txt", body)

        status, _, body, _ = self.req(
            opener, "/star", method="POST",
            data=json.dumps({"path": "hello.txt"}).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertFalse(json.loads(body)["starred"])

        # global search finds nested files, misses nonsense
        status, _, body, _ = self.req(opener, "/search?q=unique")
        self.assertEqual(status, 200)
        self.assertIn("nested-unique.txt", body)
        self.assertIn("/download/sub/nested-unique.txt", body)
        status, _, body, _ = self.req(opener, "/search?q=zzzz-no-match")
        self.assertIn("No files match", body)

    def test_rename_and_folder_zip(self):
        opener = self.opener()
        csrf, body = self.login(opener, "admin", ADMIN_PW)
        self.assertIn("/download-zip/sub2", body)

        status, _, body, _ = self.req(
            opener, "/rename", method="POST",
            data=json.dumps({"path": "rename-me.txt", "name": "renamed.txt"}).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertEqual(status, 200, body)
        self.assertTrue((self.shared / "renamed.txt").is_file())
        self.assertFalse((self.shared / "rename-me.txt").exists())

        status, raw = self.raw(opener, "/download-zip/sub2")
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            self.assertIn("inner.txt", zf.namelist())

    def test_share_links(self):
        opener = self.opener()
        csrf, _ = self.login(opener, "admin", ADMIN_PW)

        status, _, body, _ = self.req(
            opener, "/share/hello.txt", method="POST",
            data=json.dumps({"hours": 24}).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        self.assertEqual(status, 201, body)
        share_url = json.loads(body)["url"]
        token = urllib.parse.urlparse(share_url).path.split("/")[-1]

        # anyone (no login) can download via the link
        status, raw = self.raw(self.opener(), f"/s/{token}")
        self.assertEqual(status, 200)
        self.assertIn(b"hello private world", raw)

        # viewer cannot mint share links
        v_opener = self.opener()
        vcsrf, _ = self.login(v_opener, "viewer", VIEWER_PW)
        status, _, _, _ = self.req(
            v_opener, "/share/hello.txt", method="POST",
            data=json.dumps({"hours": 1}).encode(),
            headers={"X-CSRF-Token": vcsrf, "Content-Type": "application/json"})
        self.assertEqual(status, 403)
        # viewer cannot open Trash either
        status, _, _, _ = self.req(v_opener, "/trash")
        self.assertEqual(status, 403)

        # expire it in state -> 410
        state_path = self.data_dir / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        for s in state["shares"]:
            if s["token"] == token:
                s["exp"] = 1
        state_path.write_text(json.dumps(state), encoding="utf-8")
        status, _ = self.raw(self.opener(), f"/s/{token}")
        self.assertEqual(status, 410)

    def test_trash_restore_and_delete_forever(self):
        opener = self.opener()
        csrf, _ = self.login(opener, "admin", ADMIN_PW)

        status, _, body, _ = self.req(opener, "/upload/", data=b"victim", method="PUT",
                                       headers={"X-File-Name": "victim.txt", "X-CSRF-Token": csrf})
        self.assertEqual(status, 201, body)
        status, _, body, _ = self.req(opener, "/delete/victim.txt", method="DELETE",
                                       headers={"X-CSRF-Token": csrf})
        self.assertEqual(status, 200, body)
        self.assertFalse((self.shared / "victim.txt").exists(), "file should leave shared/ into Trash")

        status, _, body, _ = self.req(opener, "/trash")
        self.assertEqual(status, 200)
        self.assertIn("victim.txt", body)
        m = re.search(r"/trash/([0-9]+-[A-Za-z0-9_-]+)/restore", body)
        self.assertIsNotNone(m)
        trash_id = m.group(1)

        self.req(opener, f"/trash/{trash_id}/restore",
                 data=urllib.parse.urlencode({"csrf_token": csrf}).encode(), method="POST")
        self.assertEqual((self.shared / "victim.txt").read_text(encoding="utf-8"), "victim")

        # delete again, then forever-cleans it
        self.req(opener, "/delete/victim.txt", method="DELETE", headers={"X-CSRF-Token": csrf})
        _, _, body, _ = self.req(opener, "/trash")
        trash_id = re.search(r"/trash/([0-9]+-[A-Za-z0-9_-]+)/restore", body).group(1)
        self.req(opener, f"/trash/{trash_id}/delete-permanent",
                 data=urllib.parse.urlencode({"csrf_token": csrf}).encode(), method="POST")
        _, _, body, _ = self.req(opener, "/trash")
        self.assertNotIn("victim.txt", body)


if __name__ == "__main__":
    unittest.main()
