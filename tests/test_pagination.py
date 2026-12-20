"""v1.5 scaling tests: server-side pagination/sorting, folder tree.

Run with:  python -m unittest discover -s tests -v
"""

import http.cookiejar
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
sys.path.insert(0, str(ROOT))
import server as srv  # noqa: E402

ADMIN_PW = "AdminPass12345!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PaginationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.shared = base / "shared"
        many = cls.shared / "many"
        (many / "subfolder").mkdir(parents=True)
        (cls.shared / "hello.txt").write_text("hello", encoding="utf-8")
        for i in range(120):
            (many / f"f{i:03d}.txt").write_text("x" * i, encoding="utf-8")
        cls.data_dir = base / "data"

        cfg = {
            "host": "127.0.0.1", "port": 8000, "max_upload_mb": 2048,
            "max_storage_mb": 0, "session_hours": 168, "audit_log": "data/audit.log",
            "users": [srv.make_user_record("admin", ADMIN_PW, "admin")],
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

    def req(self, opener, path, data=None, method=None):
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        try:
            with opener.open(request, timeout=10) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", "replace")

    def login(self, opener):
        self.req(opener, "/login", data=urllib.parse.urlencode(
            {"username": "admin", "password": ADMIN_PW, "next": "/"}).encode())
        status, _, _ = self.req(opener, "/browse/")
        self.assertEqual(status, 200)

    @staticmethod
    def entry_names(body):
        return re.findall(r'class="entry"[^>]*data-name="([^"]+)"', body)

    def test_default_pagination(self):
        opener = self.opener()
        self.login(opener)
        status, _, body = self.req(opener, "/browse/many")
        self.assertEqual(status, 200)
        names = self.entry_names(body)
        # 120 files + 1 folder, 48 per page -> page 1 has 48 rows, no f119 yet
        self.assertEqual(len(names), 48)
        self.assertIn("f000.txt", names)
        self.assertNotIn("f119.txt", names)
        self.assertIn("Page 1 of 3", body)
        self.assertIn("121 total", body)  # 120 files + 1 folder

        status, _, body = self.req(opener, "/browse/many?page=3&per=48")
        names = self.entry_names(body)
        self.assertEqual(len(names), 25)  # 121 entries - 96
        self.assertIn("f119.txt", names)
        self.assertIn("Page 3 of 3", body)

    def test_per_page_and_clamping(self):
        opener = self.opener()
        self.login(opener)
        status, _, body = self.req(opener, "/browse/many?page=2&per=10")
        self.assertEqual(status, 200)
        self.assertIn("Page 2 of 13", body)  # 121 entries / 10
        self.assertIn("f010.txt", self.entry_names(body))
        self.assertIn("per=10", body)
        self.assertIn("page=3", body)

        status, _, body = self.req(opener, "/browse/many?page=999&per=48")
        self.assertIn("Page 3 of 3", body)  # clamped, not an error page
        self.assertIn("f119.txt", self.entry_names(body))

    def test_server_side_sorting(self):
        opener = self.opener()
        self.login(opener)
        status, _, body = self.req(opener, "/browse/many?sort=largest&per=24")
        self.assertEqual(status, 200)
        files = [n for n in self.entry_names(body) if n.endswith(".txt")]
        self.assertEqual(files[0], "f119.txt")   # biggest file first
        self.assertEqual(files[1], "f118.txt")

        status, _, body = self.req(opener, "/browse/many?sort=smallest&per=24")
        files = [n for n in self.entry_names(body) if n.endswith(".txt")]
        self.assertEqual(files[0], "f000.txt")   # 0 bytes first

        # invalid sort falls back to name order instead of erroring
        status, _, body = self.req(opener, "/browse/many?sort=nonsense&per=24")
        self.assertEqual(status, 200)
        files = [n for n in self.entry_names(body) if n.endswith(".txt")]
        self.assertEqual(files[0], "f000.txt")

    def test_folder_tree_in_sidebar(self):
        opener = self.opener()
        self.login(opener)
        status, _, body = self.req(opener, "/browse/many")
        self.assertEqual(status, 200)
        self.assertIn("side-tree", body)
        self.assertIn('href="/browse/many/subfolder"', body)
        self.assertIn('href="/browse/many"', body)


if __name__ == "__main__":
    unittest.main()
