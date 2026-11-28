"""Append-only, hash-chained audit trail (JSONL).

Every event carries: seq, UTC timestamp (ms), run id, kind, payload, the hash
of the previous event and its own SHA-256. `verify()` recomputes the chain, so
an edited or deleted line is detected. `replay()` prints the run as a human
can read it: what the agent saw, decided, called, and what came back.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

GENESIS = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _digest(event: dict) -> str:
    body = json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _path_forms(p: str) -> list[str]:
    p = p.rstrip("\\/")
    # most escaped first: a tool call's JSON quoted inside an event summary is escaped twice
    return [p.replace("\\", "\\" * k) + "\\" * k for k in (8, 4, 2, 1)] + [p.replace("\\", "/") + "/"]


_CWD = _path_forms(os.getcwd())
_HOME = _path_forms(os.path.expanduser("~"))


def local_paths(s: str) -> str:
    """Working folder -> relative, home folder -> ~ (raw, slash and JSON-escaped forms)."""
    for f in _CWD:
        s = s.replace(f, "")
    for f, to in zip(_HOME, ["~" + "\\" * k for k in (8, 4, 2, 1)] + ["~/"]):
        s = s.replace(f, to)
    return s


class Trace:
    def __init__(self, path: str, run_id: str):
        self.path = path
        self.run_id = run_id
        self._f = open(path, "a", encoding="utf-8")
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0
        self._listeners: list[Callable[[dict], None]] = []
        self.redactor: Optional[Callable[[str], str]] = None  # set by the agent: the sandbox's learned secrets
        self.events: list[dict] = []

    def subscribe(self, fn: Callable[[dict], None]) -> None:
        self._listeners.append(fn)

    def emit(self, kind: str, **data) -> dict:
        data = json.loads(local_paths(json.dumps(data, ensure_ascii=False)))
        if self.redactor:
            data = json.loads(self.redactor(json.dumps(data, ensure_ascii=False)))
        with self._lock:
            self._seq += 1
            event = {"seq": self._seq, "ts": utc_now(), "run_id": self.run_id,
                     "kind": kind, "data": data, "prev": self._prev}
            event["hash"] = _digest(event)
            self._prev = event["hash"]
            self._f.write(json.dumps(event, ensure_ascii=False) + "\n")
            self._f.flush()
            self.events.append(event)
        for fn in self._listeners:
            try:
                fn(event)
            except Exception:
                pass
        return event

    def close(self) -> None:
        with self._lock:
            self._f.close()


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def verify(path: str) -> tuple[bool, str]:
    prev = GENESIS
    i = 0
    for i, ev in enumerate(load(path), 1):
        claimed = ev.get("hash")
        if ev.get("prev") != prev:
            return False, f"event {i}: chain broken (prev mismatch)"
        body = {k: v for k, v in ev.items() if k != "hash"}
        if _digest(body) != claimed:
            return False, f"event {i}: content altered (hash mismatch)"
        if ev.get("seq") != i:
            return False, f"event {i}: sequence gap"
        prev = claimed
    return True, f"OK: {i} events, chain intact"


def replay(path: str, kinds: Optional[Iterable[str]] = None) -> str:
    keep = set(kinds) if kinds else None
    lines = []
    for ev in load(path):
        if keep and ev["kind"] not in keep:
            continue
        d = ev["data"]
        summary = d.get("summary") or json.dumps(d, ensure_ascii=False)[:220]
        lines.append(f'{ev["ts"]}  #{ev["seq"]:<4} {ev["kind"]:<16} {summary}')
    return "\n".join(lines)
