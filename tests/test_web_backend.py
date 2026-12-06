"""The web server serves the page and solves challenges over HTTP."""

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from backend.server import Handler, safe_path


class QuietHandler(Handler):
    def log_message(self, fmt, *args):
        pass


class WebServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Port 0 asks the system for any free port.
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as response:
                return response.status, response.headers.get("Content-Type"), response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers.get("Content-Type"), error.read()

    def post(self, path, payload):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        request = urllib.request.Request(
            self.base + path, data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {}

    # ---- pages and files ---------------------------------------------

    def test_page_is_served(self):
        status, content_type, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertTrue(content_type.startswith("text/html"))
        self.assertIn(b"CipherMind", body)

    def test_page_files_are_served(self):
        for path, kind in [
            ("/style.css", "text/css"),
            ("/app.js", "text/javascript"),
            ("/assets/favicon.svg", "image/svg+xml"),
            ("/assets/fonts/atkinson-hyperlegible-next-latin-400-normal.woff2", "font/woff2"),
        ]:
            with self.subTest(path=path):
                status, content_type, body = self.get(path)
                self.assertEqual(status, 200)
                self.assertTrue(content_type.startswith(kind))
                self.assertTrue(body)

    def test_health(self):
        status, _, body = self.get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_unknown_page_is_404(self):
        for path in ("/missing.html", "/workbench/", "/solve"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 404)

    def test_files_outside_webapp_are_not_served(self):
        for path in ("/../main.py", "/..%2Fmain.py", "/assets/../../README.md"):
            with self.subTest(path=path):
                status, _, body = self.get(path)
                self.assertEqual(status, 404)
                self.assertNotIn(b"argparse", body)

    # ---- solving -----------------------------------------------------

    def test_solve_multi_layer(self):
        status, result = self.post(
            "/api/solve",
            {"input": "5545645465336b3062444e6c4e563877633139774d48457a66513d3d"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["answer"], "CTF{l4y3r5_0f_c0d3}")
        self.assertEqual(len(result["steps"]), 3)

    def test_solve_with_flag_prefix(self):
        import base64

        status, result = self.post(
            "/api/solve",
            {"input": base64.b64encode(b"HTB{custom_prefix}").decode(), "flag_prefix": "HTB{"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["answer"], "HTB{custom_prefix}")

    def test_empty_input_is_rejected(self):
        for payload in ({"input": ""}, {"input": "   "}, {}, {"input": 42}):
            with self.subTest(payload=payload):
                status, result = self.post("/api/solve", payload)
                self.assertEqual(status, 400)
                self.assertIn("error", result)

    def test_bad_request_is_rejected(self):
        for body in (b"not json", b"[1, 2, 3]"):
            with self.subTest(body=body):
                status, result = self.post("/api/solve", body)
                self.assertEqual(status, 400)
                self.assertIn("error", result)

    def test_other_post_paths_are_404(self):
        self.assertEqual(self.post("/solve", {"input": "abc"})[0], 404)


class SafePathTests(unittest.TestCase):
    def test_stays_inside_the_folder(self):
        with tempfile.TemporaryDirectory() as root:
            base = os.path.join(root, "webapp")
            sibling = os.path.join(root, "webapp-old")
            os.makedirs(base)
            os.makedirs(sibling)
            open(os.path.join(base, "index.html"), "w").close()
            open(os.path.join(sibling, "secret.txt"), "w").close()

            real = os.path.realpath(base)
            self.assertEqual(safe_path("/", base), os.path.join(real, "index.html"))
            self.assertEqual(safe_path("/style.css", base), os.path.join(real, "style.css"))
            self.assertIsNone(safe_path("/../secret.txt", base))
            # A sibling folder whose name starts with "webapp" is still outside.
            self.assertIsNone(safe_path("/../webapp-old/secret.txt", base))


if __name__ == "__main__":
    unittest.main()
