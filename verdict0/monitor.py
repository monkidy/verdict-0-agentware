"""Live monitoring: a terminal stream plus a local dashboard (127.0.0.1 only)
showing the current step, tool calls, decisions, blocks and cost so far, with
a STOP button wired to the kill switch."""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COLORS = {"policy_block": "\033[31m", "tool_cancelled": "\033[31m", "stopped": "\033[41;97m",
          "decision": "\033[36m", "tool_result": "\033[32m", "step": "\033[1m", "run_end": "\033[1;32m"}


class TerminalStream:
    def __init__(self, quiet: bool = False, color: bool = True):
        self.quiet = quiet
        self.color = color and sys.stdout.isatty()

    def __call__(self, ev: dict) -> None:
        if self.quiet and ev["kind"] not in ("policy_block", "stopped", "run_end", "tool_cancelled"):
            return
        c = COLORS.get(ev["kind"], "") if self.color else ""
        r = "\033[0m" if c else ""
        line = f'{ev["ts"][11:23]} {c}{ev["kind"]:<15}{r} {ev["data"].get("summary", "")}'
        try:
            print(line[:240], flush=True)
        except UnicodeEncodeError:
            print(line.encode("ascii", "replace").decode()[:240], flush=True)


def _short(path: str) -> str:
    """Path shown on screen: relative to the working directory when possible, so no home folder is displayed."""
    try:
        rel = os.path.relpath(path)
        path = rel if not rel.startswith("..") else path
    except ValueError:  # another drive on Windows
        pass
    return path.replace("\\", "/")


class LiveState:
    def __init__(self, agent_ref):
        self.agent_ref = agent_ref
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.viewer = threading.Event()  # set by the first dashboard poll (--wait-viewer)

    def __call__(self, ev: dict) -> None:
        with self.lock:
            self.events.append({"ts": ev["ts"], "kind": ev["kind"], "summary": ev["data"].get("summary", "")})
            del self.events[:-200]
            if ev["kind"] == "run_end":
                self.overall = (ev["data"].get("overall") or {}).get("verdict")
                self.result = {k: ev["data"].get(k) for k in ("approvals_pending", "deadlines", "sandbox_writes",
                                                               "writes_after_stop", "seconds")}
                a = self.agent_ref()
                self.result["sandbox"] = _short(a.sandbox.root) if a else None

    overall = None
    result: dict = {}

    def snapshot(self) -> dict:
        a = self.agent_ref()
        with self.lock:
            ev = list(self.events[-60:])
        kinds = [e["kind"] for e in self.events]
        return {"state": a.state if a else "?", "step": a.current_step if a else "",
                "brain": a.brain.name if a else "", "tool_calls": kinds.count("tool_proposed"),
                "blocked": kinds.count("policy_block"), "cancelled": kinds.count("tool_cancelled"),
                "cost_eur": round(a.brain.cost_eur, 4) if a else 0, "tokens": (a.brain.tokens_in + a.brain.tokens_out) if a else 0,
                "quarantined": sum(1 for e in self.events if e["kind"] == "tool_result" and "quarantine" in e["summary"]),
                "overall": self.overall, "result": self.result, "events": ev}


from .brand import PAGE  # noqa: E402  (house style, see docs/brand/)


def serve_dashboard(state: LiveState, kill, port: int) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.startswith("/fonts/"):
                from .brand import FONT_DIR, FONT_FILES
                name = self.path[len("/fonts/"):]
                if name in FONT_FILES.values():  # fixed list: no path from the request reaches the disk
                    with open(os.path.join(FONT_DIR, name), "rb") as fh:
                        data = fh.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "font/ttf")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "max-age=3600")
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self._send(404, "no", "text/plain")
                return
            if self.path == "/state":
                state.viewer.set()
                self._send(200, json.dumps(state.snapshot()), "application/json")
            else:
                self._send(200, PAGE, "text/html; charset=utf-8")

        def do_POST(self):
            origin = self.headers.get("Origin")
            p = self.server.server_address[1]
            own = (f"http://127.0.0.1:{p}", f"http://localhost:{p}")
            if origin not in (None, *own) or self.headers.get("Sec-Fetch-Site") == "cross-site":
                self._send(403, "cross-site request refused", "text/plain")
                return
            if self.path == "/stop":
                kill.stop("dashboard STOP button")
                self._send(200, f"STOPPED ({kill.reason}); cancelled: {kill.cancelled_calls or 'none in flight'}",
                           "text/plain; charset=utf-8")
            else:
                self._send(404, "no", "text/plain")

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, name="dashboard", daemon=True).start()
    return srv
