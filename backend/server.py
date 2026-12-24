"""
CipherMind web server (Python standard library only).

Serves the web page and connects it to the real engine, so a challenge
pasted in the browser is solved by the same Python code as the
command-line tool:

    GET  /             the page: paste a challenge, get the answer (webapp/)
    POST /api/solve    solve one challenge and return JSON
    GET  /health       quick check that the server is running

Run from the project root:
    python3 backend/server.py          # http://localhost:8000
    python3 backend/server.py 8080     # a different port

The server listens on 127.0.0.1 only, so only this computer can reach it.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Let the server import the engine from the project root.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend import simple_api  # noqa: E402

WEBAPP = os.path.join(ROOT, "webapp")
VERSION = "1.0"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}

MAX_BODY = 1_000_000  # 1 MB input cap


def safe_path(url_path, base=None):
    """
    Map a URL path to a file inside webapp/, or None if it points outside.

    commonpath blocks "../" tricks and also sibling folders whose names
    only start the same way (such as webapp-old/).
    """
    base = os.path.realpath(base or WEBAPP)
    relative = url_path.lstrip("/") or "index.html"
    full = os.path.realpath(os.path.join(base, relative))
    if os.path.commonpath([base, full]) != base:
        return None
    if os.path.isdir(full):
        full = os.path.join(full, "index.html")
    return full


class Handler(BaseHTTPRequestHandler):
    """Handle one HTTP request: a page file, /health or /api/solve."""

    server_version = "CipherMind/" + VERSION

    # ---- helpers -----------------------------------------------------

    def _send_json(self, obj, status=200):
        """Send a Python dict as a JSON response."""
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, url_path):
        """Send a file from webapp/, or 404 if it does not exist there."""
        full = safe_path(url_path)
        if not full or not os.path.isfile(full):
            self.send_error(404, "Not found")
            return

        with open(full, "rb") as handle:
            data = handle.read()

        extension = os.path.splitext(full)[1]
        content_type = CONTENT_TYPES.get(extension, "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---- routes ------------------------------------------------------

    def do_GET(self):
        """Answer /health, or send a page file."""
        path = self.path.split("?")[0]
        if path == "/health":
            self._send_json({"status": "ok", "version": VERSION})
            return
        self._serve_file(path)

    def do_POST(self):
        """Only /api/solve accepts POST."""
        path = self.path.split("?")[0]
        if path != "/api/solve":
            self.send_error(404, "Not found")
            return
        self._solve()

    def _solve(self):
        """Plain text in, plain-language result out."""
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                self._send_json({"error": "That input is too large (limit 1 MB)."}, status=413)
                return
            payload = json.loads(self.rfile.read(length) or b"{}")
            text = payload.get("input", "")
            if not isinstance(text, str) or not text.strip():
                self._send_json({"error": "Paste a challenge first."}, status=400)
                return
            result = simple_api.solve_for_people(
                text, payload.get("flag_prefix"), payload.get("wordlist")
            )
            self._send_json(result)
        except (ValueError, TypeError, AttributeError):
            # Not JSON, or JSON that is not an object (such as a list).
            self._send_json({"error": "The request could not be read."}, status=400)
        except Exception as error:  # keep the server alive on engine errors
            self._send_json({"error": f"Something went wrong while solving: {error}"}, status=500)

    def log_message(self, fmt, *args):
        """Print one short line per request."""
        sys.stderr.write(f"  {self.address_string()} {fmt % args}\n")


def main(argv=None):
    """Start the web server. The first argument, if given, is the port."""
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        port = int(argv[0])
    else:
        port = 8000

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("CipherMind web server")
    print(f"  Open:  http://localhost:{port}")
    print("  Stop:  Ctrl+C")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        server.server_close()


if __name__ == "__main__":
    main()
