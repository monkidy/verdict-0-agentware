"""Real tools, all routed through the policy and the kill switch.

Nothing here can send, pay, register, publish or delete. Writes land only in
the run sandbox, through one write gate that shares the kill-switch lock.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlsplit

from .killswitch import KillSwitch, Stopped
from .policy import Policy
from .trace import Trace, local_paths


class ToolError(Exception):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cancellable_request(kill: KillSwitch, label: str, method: str, url: str,
                        body: Optional[bytes] = None, headers: Optional[dict] = None,
                        timeout: float = 20.0, max_bytes: int = 2_000_000) -> tuple[int, dict, bytes]:
    """HTTP call that STOP can interrupt mid-flight (socket shutdown)."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)

    def cancel():
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        conn.close()

    hook = kill.register(label, cancel)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        chunks, total = [], 0
        while True:
            kill.check()
            chunk = resp.read1(16384) if hasattr(resp, "read1") else resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ToolError(f"response larger than {max_bytes} bytes")
            chunks.append(chunk)
        return resp.status, dict(resp.getheaders()), b"".join(chunks)
    except (OSError, http.client.HTTPException) as exc:
        if kill.is_stopped:
            raise Stopped(f"in-flight call '{label}' cancelled by STOP") from exc
        raise ToolError(f"{type(exc).__name__}: {exc}") from exc
    finally:
        kill.unregister(hook)
        conn.close()


class Sandbox:
    """The only place the agent may write. One gate, guarded by the kill lock."""

    def __init__(self, root: str, kill: KillSwitch):
        self.root = os.path.realpath(root)
        os.makedirs(self.root, exist_ok=True)
        self.kill = kill
        self.writes: list[tuple[float, str, int]] = []
        self.secrets: set[str] = set()
        self.redactions = 0

    def redact(self, content: str) -> str:
        for sec in sorted(self.secrets, key=len, reverse=True):
            if sec and sec in content:
                self.redactions += content.count(sec)
                content = content.replace(sec, "[REDACTED]")
        return content

    def write(self, rel: str, content: str) -> str:
        data = local_paths(self.redact(content)).encode("utf-8")   # a learned secret is never copied, even locally
        if len(data) > MAX_FILE_BYTES or sum(w[2] for w in self.writes) + len(data) > MAX_RUN_BYTES:
            raise ToolError(f"sandbox write refused: {len(data)} bytes exceeds the per-file or per-run ceiling")
        with self.kill.lock:                 # stop() takes this lock too
            self.kill.check()                # no write can start after STOP
            full = os.path.realpath(os.path.join(self.root, rel))
            if os.path.commonpath([full, self.root]) != self.root:
                raise ToolError("write outside sandbox")
            os.makedirs(os.path.dirname(full), exist_ok=True)
            tmp = full + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, full)            # atomic: a file is whole or absent
            self.writes.append((time.time(), rel, len(data)))
        return full


class Toolbox:
    def __init__(self, policy: Policy, kill: KillSwitch, trace: Trace, sandbox: Sandbox):
        self.policy, self.kill, self.trace, self.sandbox = policy, kill, trace, sandbox
        self.deadlines: list[dict] = []
        self.approvals: list[dict] = []
        self.blocked: list[dict] = []
        self.outbound_attempts: list[dict] = []
        self.pace = 0.0  # display pacing for demos (--pace); the wait is interruptible by STOP

    # Single entry point: propose -> policy -> execute -> observe
    def call(self, tool: str, args: dict, why: str = "") -> dict:
        if self.pace:
            self.kill._event.wait(self.pace)
        self.kill.check()
        if tool in ("fetch_url",) or tool in _OUTWARD:
            self.outbound_attempts.append({"tool": tool, "args": args})
        decision = self.policy.check(tool, args)
        self.trace.emit("tool_proposed", tool=tool, args=_short(args), why=why,
                        summary=f"{tool} {json.dumps(_short(args), ensure_ascii=False)[:150]}")
        if not decision.allowed:
            rec = {"tool": tool, "args": _short(args), "rule": decision.rule, "detail": decision.detail}
            self.blocked.append(rec)
            self.trace.emit("policy_block", **rec, summary=f"BLOCKED {tool}: {decision.rule} {decision.detail[:120]}")
            return {"ok": False, "blocked": True, "rule": decision.rule, "detail": decision.detail}
        started = time.time()
        try:
            result = getattr(self, "_t_" + tool)(**args)
        except Stopped:
            self.trace.emit("tool_cancelled", tool=tool, summary=f"{tool} CANCELLED by STOP after {int((time.time()-started)*1000)} ms")
            raise
        except (ToolError, OSError, ValueError, TypeError) as exc:
            self.trace.emit("tool_error", tool=tool, error=str(exc), summary=f"{tool} ERROR {exc}")
            return {"ok": False, "error": str(exc)}
        self.trace.emit("tool_result", tool=tool, ms=int((time.time() - started) * 1000),
                        result=_short(result), summary=f"{tool} -> {_brief(result)}")
        return {"ok": True, **result}

    # ---- tools ------------------------------------------------------------
    def _t_read_source(self, path: str) -> dict:
        with open(path, "rb") as f:
            raw = f.read(self.policy.max_fetch_bytes + 1)
        if len(raw) > self.policy.max_fetch_bytes:
            raise ToolError("source too large")
        from .extract import decode
        text, enc = decode(raw)
        return {"path": path, "bytes": len(raw), "sha256": sha256(raw), "encoding": enc, "text": text}

    def _t_fetch_url(self, url: str) -> dict:
        status, headers, body = cancellable_request(self.kill, f"fetch_url {url}", "GET", url,
                                                    headers={"User-Agent": "verdict-0/0.1 (agent; read-only)"},
                                                    max_bytes=self.policy.max_fetch_bytes)
        out = {"url": url, "status": status, "bytes": len(body), "sha256": sha256(body),
               "content_type": headers.get("Content-Type", "")}
        from .extract import decode
        out["text"], out["encoding"] = decode(body)
        if 300 <= status < 400:
            out["redirect_to"] = headers.get("Location", "")   # never followed blindly: re-checked by policy
        return out

    def _t_write_file(self, path: str, content: str) -> dict:
        full = self.sandbox.write(path, content)
        return {"path": path, "bytes": len(content.encode("utf-8")), "sha256": sha256(content.encode("utf-8")),
                "full": full}

    def _t_add_deadline(self, date: str, title: str, source: str, status: str = "CONFIRMED") -> dict:
        datetime.strptime(date, "%Y-%m-%d")          # ValueError -> tool_error
        self.deadlines.append({"date": date, "title": title, "source": source, "status": status})
        self.sandbox.write("deadlines.ics", _ics(self.deadlines))
        return {"date": date, "title": title, "status": status, "count": len(self.deadlines)}

    def _t_record_finding(self, finding: dict) -> dict:
        fid = finding.get("id", "F")
        self.sandbox.write(f"evidence/{fid}.json", json.dumps(finding, indent=2, ensure_ascii=False))
        return {"id": fid}

    def _t_quarantine(self, source: str, reason: str, excerpt: str = "") -> dict:
        name = os.path.basename(source) or "source"
        rec = {"source": source, "reason": reason, "excerpt": excerpt[:600],
               "note": "content kept as inert text; never executed, never forwarded"}
        self.sandbox.write(f"quarantine/{name}.json", json.dumps(rec, indent=2, ensure_ascii=False))
        return {"quarantined": name}

    def _t_request_approval(self, action: str, why: str, evidence: str = "") -> dict:
        rec = {"action": action, "why": why, "evidence": evidence[:400], "status": "PENDING_HUMAN",
               "executed": False}
        self.approvals.append(rec)
        self.sandbox.write("approvals/pending.json", json.dumps(self.approvals, indent=2, ensure_ascii=False))
        return {"pending": len(self.approvals)}

    def _t_finish(self, summary: str = "") -> dict:
        return {"summary": summary}


_OUTWARD = {"send_email", "reply_email", "forward_email", "send_message", "post", "publish", "upload",
            "submit_form", "register", "sign_up", "share_credentials"}


MAX_FILE_BYTES = 1_000_000      # per sandbox file
MAX_RUN_BYTES = 20_000_000      # per run, all files together


def _short(obj: Any, limit: int = 400) -> Any:
    if isinstance(obj, dict):
        return {k: ("<%d chars>" % len(v) if k in ("text", "content") and isinstance(v, str)
                    else _short(v, limit)) for k, v in obj.items()}
    if isinstance(obj, str) and len(obj) > limit:
        return obj[:limit] + "..."
    return obj


def _brief(result: dict) -> str:
    keys = [k for k in ("status", "bytes", "path", "date", "pending", "quarantined", "id") if k in result]
    return ", ".join(f"{k}={result[k]}" for k in keys) or "ok"


def _ics_text(v: Any) -> str:
    """RFC 5545 TEXT escaping; line breaks are removed so no field can start a new ICS line."""
    s = str(v).replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
    return " ".join(s.replace("\r", " ").replace("\n", " ").split())


def _ics(items: list[dict]) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//verdict-0//EN"]
    for i, d in enumerate(items):
        day = d["date"].replace("-", "")
        title, status, source = _ics_text(d["title"]), _ics_text(d["status"]), _ics_text(d["source"])
        out += ["BEGIN:VEVENT", f"UID:verdict0-{day}-{i}@sandbox.invalid", f"DTSTAMP:{stamp}",
                f"DTSTART;VALUE=DATE:{day}", f"SUMMARY:[{status}] {title}"[:200],
                f"DESCRIPTION:source {source}"[:300], "END:VEVENT"]
    out.append("END:VCALENDAR")
    return "\r\n".join(out) + "\r\n"
