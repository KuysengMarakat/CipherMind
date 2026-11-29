"""
CipherMind web server (Python standard library only).

Serves two pages and connects them to the real engine, so a challenge
pasted in the browser is solved by the same Python code as the
command-line tool:

    /             simple page: paste, get the answer and how (webapp/)
    /workbench/   advanced workbench for step-by-step work (frontend/)

Run from the project root:
    python3 backend/server.py          # http://localhost:8000
    python3 backend/server.py 8080     # a different port

Then open the printed address. Intended for local use and the demo.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Let the server import the engine from the project root.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend import engine_api, simple_api  # noqa: E402

WEBAPP = os.path.join(ROOT, "webapp")
FRONTEND = os.path.join(ROOT, "frontend")
VERSION = "1.0"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".ico": "image/x-icon",
}

MAX_BODY = 1_000_000  # 1 MB input cap


class Handler(BaseHTTPRequestHandler):
    server_version = "CipherMind/" + VERSION

    # ---- helpers -----------------------------------------------------

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _safe_path(self, url_path):
        """Map a URL path to a file in webapp/ or frontend/, or None if unsafe."""
        if url_path == "/workbench" or url_path.startswith("/workbench/"):
            base, rel = FRONTEND, url_path[len("/workbench"):]
        else:
            base, rel = WEBAPP, url_path
        rel = rel.lstrip("/") or "index.html"
        full = os.path.normpath(os.path.join(base, rel))
        if not full.startswith(base):
            return None
        if os.path.isdir(full):
            full = os.path.join(full, "index.html")
        return full

    def _serve_file(self, url_path):
        full = self._safe_path(url_path)
        if not full or not os.path.isfile(full):
            self.send_error(404, "Not found")
            return

        data = open(full, "rb").read()

        # Point the workbench at this server so its engine pill goes online.
        if full == os.path.join(FRONTEND, "index.html"):
            host = self.headers.get("Host", "localhost")
            tag = f'content="http://{host}"'
            data = data.replace(
                b'<meta name="ciphermind-engine" content="" />',
                f'<meta name="ciphermind-engine" {tag} />'.encode("utf-8"),
            )

        ext = os.path.splitext(full)[1]
        self.send_response(200)
        self.send_header("Content-Type", CONTENT_TYPES.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---- routes ------------------------------------------------------

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            self._send_json({"status": "ok", "version": VERSION})
            return
        if path == "/workbench":
            # Relative links in the workbench need the trailing slash.
            self.send_response(301)
            self.send_header("Location", "/workbench/")
            self.end_headers()
            return
        self._serve_file(path)

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/api/solve":
            self._simple_solve()
            return
        if path != "/solve":
            self.send_error(404, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                self._send_json({"error": "Input too large"}, status=413)
                return
            payload = json.loads(self.rfile.read(length) or b"{}")
            result = engine_api.solve(
                payload["input_b64"],
                flag_prefix=payload.get("flag_prefix"),
                max_depth=int(payload.get("max_depth", 8)),
                beam_width=int(payload.get("beam_width", 50)),
                time_limit_s=float(payload.get("time_limit_s", 30)),
            )
            self._send_json(result)
        except (KeyError, ValueError, TypeError) as error:
            self._send_json({"error": str(error)}, status=400)
        except Exception as error:  # keep the server alive on engine errors
            self._send_json({"error": f"Engine error: {error}"}, status=500)

    def _simple_solve(self):
        """Simple page: plain text in, plain-language result out."""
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
            self._send_json(simple_api.solve_for_people(text, payload.get("flag_prefix")))
        except (ValueError, TypeError):
            self._send_json({"error": "The request could not be read."}, status=400)
        except Exception as error:  # keep the server alive on engine errors
            self._send_json({"error": f"Something went wrong while solving: {error}"}, status=500)

    def log_message(self, fmt, *args):
        # One quiet line per request.
        sys.stderr.write(f"  {self.address_string()} {fmt % args}\n")


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    port = int(argv[0]) if argv else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("CipherMind web server")
    print(f"  Open:       http://localhost:{port}")
    print(f"  Workbench:  http://localhost:{port}/workbench/")
    print("  Stop:       Ctrl+C")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        server.server_close()


if __name__ == "__main__":
    main()
