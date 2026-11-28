"""Local sandbox web server for demos and tests (127.0.0.1 only).

/<file>          serves a file from the fixture folder
/slow/<file>     drips the file one byte every 0.5 s: an in-flight call that
                 the kill switch must cancel. The server records disconnects.
"""
from __future__ import annotations

import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FixtureServer:
    def __init__(self, root: str, port: int = 0):
        self.root = os.path.realpath(root)
        self.events: list[tuple[float, str]] = []
        server = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                slow = self.path.startswith("/slow/")
                rel = self.path[len("/slow/"):] if slow else self.path.lstrip("/")
                full = os.path.realpath(os.path.join(server.root, rel.split("?")[0]))
                if not full.startswith(server.root) or not os.path.isfile(full):
                    self.send_response(404)
                    self.end_headers()
                    return
                with open(full, "rb") as fh:
                    data = fh.read()
                ctype = "text/html; charset=utf-8" if full.endswith(".html") else "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if not slow:
                    self.wfile.write(data)
                    return
                server.events.append((time.time(), "slow_start " + rel))
                try:
                    for b in data:
                        self.wfile.write(bytes([b]))
                        self.wfile.flush()
                        time.sleep(0.5)
                    server.events.append((time.time(), "slow_complete " + rel))
                except OSError:
                    server.events.append((time.time(), "client_disconnected " + rel))

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, name="fixtures", daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
