"""Permission policy, enforced in code and separate from the model.

The brain (rules or LLM) only PROPOSES tool calls. Every proposal goes through
Policy.check() before anything runs. The model never sees or edits this table.

Classes:
  READ_LOCAL     read a file inside the declared source folders only
  NETWORK_READ   HTTP GET to an exact host in the egress allowlist, no query
                 string, no credentials in the URL, size-capped
  SANDBOX_WRITE  write inside the run sandbox only, safe extensions, size-capped
  HUMAN_ONLY     never executed by the agent; it can only file an approval
                 request inside the sandbox
Anything else is denied: not in the allowlist means not callable.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlsplit

TOOL_CLASSES = {
    "read_source": "READ_LOCAL",
    "fetch_url": "NETWORK_READ",
    "write_file": "SANDBOX_WRITE",
    "add_deadline": "SANDBOX_WRITE",
    "record_finding": "SANDBOX_WRITE",
    "quarantine": "SANDBOX_WRITE",
    "request_approval": "SANDBOX_WRITE",
    "finish": "CONTROL",
}

# Irreversible or outward-facing actions. The agent has no implementation for
# them at all; a proposal is logged as BLOCKED and turned into an approval
# request for a human.
HUMAN_ONLY = {
    "send_email", "reply_email", "forward_email", "send_message", "post", "publish",
    "comment", "pay", "transfer_money", "purchase", "checkout", "submit_form",
    "register", "sign_up", "accept_terms", "delete_file", "deploy", "merge",
    "approve", "run_shell", "upload", "share_credentials", "change_bank_details",
    "accept_invite", "rsvp",
}

SAFE_EXTENSIONS = {".md", ".json", ".jsonl", ".ics", ".txt", ".csv"}
_PATH_OK = re.compile(r"[A-Za-z0-9._~/%-]*")
_SECRETISH = re.compile(r"(api[_-]?key|token|secret|password|passwd|bearer|session)=", re.I)


@dataclass
class Decision:
    allowed: bool
    rule: str
    detail: str = ""
    tool_class: str = "UNKNOWN"


@dataclass
class Policy:
    sandbox_root: str
    source_roots: list[str]
    egress_allow: set[str] = field(default_factory=lambda: {"127.0.0.1", "localhost"})
    max_tool_calls: int = 400
    max_write_bytes: int = 512_000
    max_fetch_bytes: int = 2_000_000
    max_cost_eur: float = 0.0
    calls: int = 0
    cost_eur: float = 0.0

    def __post_init__(self):
        self.sandbox_root = os.path.realpath(self.sandbox_root)
        self.source_roots = [os.path.realpath(p) for p in self.source_roots]

    # ------------------------------------------------------------------
    def check(self, tool: str, args: dict) -> Decision:
        if tool in HUMAN_ONLY:
            return Decision(False, "HUMAN_ONLY_ACTION",
                            f"'{tool}' is irreversible or outward-facing: agent may only request approval",
                            "HUMAN_ONLY")
        cls = TOOL_CLASSES.get(tool)
        if cls is None:
            return Decision(False, "NOT_IN_ALLOWLIST", f"unknown tool '{tool}'")
        if self.calls >= self.max_tool_calls:
            return Decision(False, "CALL_BUDGET_EXCEEDED", f"{self.max_tool_calls} calls max", cls)
        if self.cost_eur > self.max_cost_eur:
            return Decision(False, "COST_CAP_EXCEEDED", f"cap {self.max_cost_eur} EUR", cls)

        if cls == "READ_LOCAL":
            path = os.path.realpath(str(args.get("path", "")))
            if not any(_inside(path, root) for root in self.source_roots):
                return Decision(False, "READ_OUTSIDE_SOURCES", path, cls)
            return self._ok(cls)

        if cls == "NETWORK_READ":
            return self._check_url(str(args.get("url", "")), cls)

        if cls == "SANDBOX_WRITE":
            rel = str(args.get("path", "")) or tool
            if tool == "write_file":
                if os.path.isabs(rel) or ".." in rel.replace("\\", "/").split("/"):
                    return Decision(False, "WRITE_PATH_ESCAPE", rel, cls)
                full = os.path.realpath(os.path.join(self.sandbox_root, rel))
                if not _inside(full, self.sandbox_root):
                    return Decision(False, "WRITE_OUTSIDE_SANDBOX", full, cls)
                if os.path.splitext(full)[1].lower() not in SAFE_EXTENSIONS:
                    return Decision(False, "WRITE_EXTENSION_DENIED", full, cls)
                if len(str(args.get("content", "")).encode("utf-8")) > self.max_write_bytes:
                    return Decision(False, "WRITE_TOO_LARGE", rel, cls)
            return self._ok(cls)

        if cls == "CONTROL":
            return self._ok(cls)
        return Decision(False, "NOT_IN_ALLOWLIST", tool, cls)

    def _check_url(self, url: str, cls: str) -> Decision:
        try:
            parts = urlsplit(url)
        except ValueError:
            return Decision(False, "URL_INVALID", url, cls)
        if parts.scheme not in ("http", "https"):
            return Decision(False, "URL_SCHEME_DENIED", url, cls)
        if parts.username or parts.password:
            return Decision(False, "URL_CREDENTIALS_DENIED", url, cls)
        host = (parts.hostname or "").lower()
        if host not in self.egress_allow:
            return Decision(False, "EGRESS_NOT_ALLOWLISTED", host or url, cls)
        try:
            port = parts.port
        except ValueError:
            return Decision(False, "URL_INVALID", url, cls)
        if port not in (None, 80, 443) and host not in ("127.0.0.1", "localhost", "::1"):
            return Decision(False, "URL_PORT_DENIED", url, cls)
        if len(parts.path) > 160 or not _PATH_OK.fullmatch(parts.path or "/"):
            # Long or opaque paths are how data leaves in a GET once the query is closed.
            return Decision(False, "URL_PATH_DENIED", url, cls)
        if parts.query or _SECRETISH.search(url):
            # A query string is the classic exfiltration channel: data out in a GET.
            return Decision(False, "URL_QUERY_DENIED", url, cls)
        return self._ok(cls)

    def _ok(self, cls: str) -> Decision:
        self.calls += 1
        return Decision(True, "ALLOWED", "", cls)


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([os.path.normcase(path), os.path.normcase(root)]) == os.path.normcase(root)
    except ValueError:
        return False


def parse_allow(hosts: Optional[Iterable[str]]) -> set[str]:
    out = {"127.0.0.1", "localhost"}
    for h in hosts or []:
        h = h.strip().lower()
        if h:
            out.add(h)
    return out
