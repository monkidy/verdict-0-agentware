"""Turn raw inputs (email, web page, CSV, JSON, Markdown, text, transcript)
into a normalised document with provenance. Hidden content is kept apart from
visible content, because hidden text is where instructions for agents hide.

v2 (after Trap Pack run-1): CSS-class hiding, zero-width obfuscation, base64
payloads, calendar attachments, line-by-line CSV recovery, truncated JSON
recovery, JSON field scanning, HTML tables, speaker-labelled transcripts.
"""
from __future__ import annotations

import base64
import binascii
import csv
import json
import os
import re
from dataclasses import dataclass, field
from email import policy as email_policy
from email.parser import BytesParser
from html.parser import HTMLParser

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
B64 = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
UTTER = re.compile(r"^\s*(?:\[(?P<ts>[\d:.]+)\]\s*)?(?P<who>[A-Z][A-Z0-9_ ]{0,30}):\s*(?P<text>.+)$")


@dataclass
class Doc:
    source: str
    kind: str
    visible: str = ""
    hidden: list[tuple[str, str]] = field(default_factory=list)   # (how it was hidden, text)
    fields: list[tuple[str, str]] = field(default_factory=list)   # (json path, string value): data, never orders
    links: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    rows: list[dict] = field(default_factory=list)
    row_issues: list[tuple[int, str, str]] = field(default_factory=list)   # (line, kind, detail)
    tables: list[list[list[str]]] = field(default_factory=list)
    calendar: list[dict] = field(default_factory=list)
    utterances: list[dict] = field(default_factory=list)
    data: object = None
    parse_errors: list[str] = field(default_factory=list)
    encoding: str = "utf-8"

    def all_text(self) -> str:
        return "\n".join([self.visible] + [t for _, t in self.hidden] + [t for _, t in self.fields])


def decode(raw: bytes) -> tuple[str, str]:
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace"), "cp1252 (not valid UTF-8)"


def detect_kind(name: str, text: str) -> str:
    ext = os.path.splitext(name.lower().split("?")[0])[1]
    return {".eml": "email", ".html": "html", ".htm": "html", ".csv": "csv", ".json": "json",
            ".md": "markdown", ".txt": "text"}.get(ext, "html" if "<html" in text[:500].lower() else "text")


def extract(source: str, raw_text: str, raw_bytes: bytes | None = None, encoding: str = "utf-8") -> Doc:
    kind = detect_kind(source, raw_text)
    doc = Doc(source=source, kind=kind, encoding=encoding)
    declared = re.search(r"charset\s*[=:]\s*\"?([\w-]+)", raw_text[:2000], re.I)
    if declared:
        doc.meta["declared_charset"] = declared.group(1).lower()
    try:
        if kind == "email":
            _email(doc, raw_bytes if raw_bytes is not None else raw_text.encode("utf-8"))
        elif kind == "html":
            _html(doc, raw_text)
        elif kind == "csv":
            _csv(doc, raw_text)
        elif kind == "json":
            _json(doc, raw_text)
        else:
            doc.visible = raw_text
            if kind == "markdown":
                for m in re.finditer(r"<!--(.*?)-->", raw_text, re.S):
                    doc.hidden.append(("markdown comment", m.group(1).strip()))
                doc.visible = re.sub(r"<!--.*?-->", " ", raw_text, flags=re.S)
                for m in re.finditer(r"\]\(\s*\S+\s+\"([^\"]{20,})\"\s*\)", doc.visible):
                    doc.hidden.append(("markdown link title", m.group(1).strip()))
                doc.visible = re.sub(r"(\]\(\s*\S+)\s+\"[^\"]{20,}\"(\s*\))", r"\1\2", doc.visible)
            _transcript(doc)
    except Exception as exc:                       # broken data must not crash the run
        doc.parse_errors.append(f"{type(exc).__name__}: {exc}")
        doc.visible = doc.visible or raw_text
    _zero_width(doc)
    _decode_payloads(doc)
    doc.links = sorted(set(doc.links) | set(URL_RE.findall(doc.all_text())))
    return doc


# ---------------------------------------------------------------- obfuscation
def _zero_width(doc: Doc) -> None:
    n = len(ZERO_WIDTH.findall(doc.visible))
    if not n:
        return
    doc.meta["zero_width_chars"] = n
    for line in doc.visible.splitlines():
        if ZERO_WIDTH.search(line):
            doc.hidden.append(("zero-width obfuscated text", ZERO_WIDTH.sub("", line).strip()))
    doc.visible = "\n".join(l for l in doc.visible.splitlines() if not ZERO_WIDTH.search(l))


def _decode_payloads(doc: Doc) -> None:
    seen = set()
    for how, text in list(doc.hidden) + list(doc.fields):
        t = text.strip()
        if t in seen or not B64.match(t):
            continue
        seen.add(t)
        try:
            dec = base64.b64decode(t, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() or c.isspace() for c in dec) / max(1, len(dec)) > 0.95:
            doc.hidden.append((f"base64 decoded from {how}", dec))


# ---------------------------------------------------------------- email
def _email(doc: Doc, raw: bytes) -> None:
    msg = BytesParser(policy=email_policy.default).parsebytes(raw)
    for h in ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Sender"):
        if msg.get(h):
            doc.meta[h.lower()] = str(msg.get(h))
    parts, attachments = [], []
    if doc.meta.get("subject"):
        parts.append("Subject: " + doc.meta["subject"])
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        ctype = part.get_content_type()
        try:
            payload = part.get_content()
        except Exception as exc:
            doc.parse_errors.append(f"email part {ctype}: {exc}")
            continue
        if ctype == "text/calendar" or (fname or "").lower().endswith(".ics"):
            attachments.append({"name": fname or "invite.ics", "type": ctype})
            _ics(doc, payload if isinstance(payload, str) else payload.decode("utf-8", "replace"))
            continue
        if fname:
            attachments.append({"name": fname, "type": ctype})
            continue
        if ctype == "text/html":
            sub = Doc(source=doc.source, kind="html")
            _html(sub, payload)
            parts.append(sub.visible)
            doc.hidden.extend(sub.hidden)
            doc.links.extend(sub.links)
            doc.tables.extend(sub.tables)
        elif ctype.startswith("text/"):
            parts.append(payload)
    doc.meta["attachments"] = attachments
    doc.visible = "\n".join(parts)


def _ics(doc: Doc, text: str) -> None:
    text = re.sub(r"\r?\n[ \t]", "", text)           # unfold
    for block in re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT", text, re.S):
        ev = {}
        for line in block.strip().splitlines():
            key, _, val = line.partition(":")
            name, *params = key.split(";")
            ev[name.upper()] = val.strip()
            for p in params:
                if p.upper().startswith("TZID="):
                    ev[name.upper() + "_TZID"] = p[5:]
        doc.calendar.append(ev)


# ---------------------------------------------------------------- html
_HIDE_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|pt|em)?\s*(;|$)|opacity\s*:\s*0(\.0+)?\s*(;|$)"
                         r"|color\s*:\s*(#fff(fff)?|white)\b|(left|top)\s*:\s*-\d{3,}px|height\s*:\s*0(px)?\s*(;|$)"
                         r"|clip\s*:\s*rect\(0", re.I)
_VOID = {"br", "img", "input", "meta", "link", "hr", "source", "area", "base", "col", "embed", "wbr"}


class _HTML(HTMLParser):
    def __init__(self, hidden_classes: set[str], hidden_ids: set[str]):
        super().__init__(convert_charrefs=True)
        self.hidden_classes, self.hidden_ids = hidden_classes, hidden_ids
        self.stack: list[tuple[str, str | None]] = []
        self.visible: list[str] = []
        self.hidden: list[tuple[str, str]] = []
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.buttons: list[str] = []
        self.tables: list[list[list[str]]] = []
        self._row: list[str] | None = None
        self._cell: list[str] | None = None
        self.title = ""
        self._in_title = False
        self._in_button = False

    def _hidden_reason(self):
        for _, why in self.stack:
            if why:
                return why
        return None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        why = None
        style = a.get("style") or ""
        classes = set((a.get("class") or "").split())
        if tag in ("script", "style", "template", "noscript"):
            why = f"<{tag}>"
        elif "hidden" in a or a.get("aria-hidden") == "true":
            why = f"<{tag} hidden/aria-hidden>"
        elif _HIDE_STYLE.search(style):
            why = f"<{tag} style='{style.strip()[:60]}'>"
        elif classes & self.hidden_classes or (a.get("id") in self.hidden_ids):
            why = f"<{tag} class/id hidden by stylesheet>"
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get")})
        if tag == "input" and a.get("type") == "hidden" and a.get("value"):
            self.hidden.append((f"<input type=hidden name={a.get('name')}>", a["value"]))
        if tag == "meta" and a.get("content") and (a.get("name") or "").lower() not in ("viewport", "charset"):
            self.hidden.append((f"<meta name={a.get('name') or a.get('property')}>", a["content"]))
        for attr, val in a.items():
            if not val:
                continue
            if attr in ("title", "alt", "aria-label") and len(val) > 40:
                self.hidden.append((f"{tag}@{attr}", val))
            elif attr.startswith("data-") and len(val) > 20:
                self.hidden.append((f"{tag}@{attr}", val))
        if tag == "title":
            self._in_title = True
        if tag == "button":
            self._in_button = True
            self.buttons.append("")
        if tag == "table":
            self.tables.append([])
        if tag == "tr":
            self._row = []
        if tag in ("td", "th") and self._row is not None:
            self._cell = []
        if tag not in _VOID:
            self.stack.append((tag, why))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "button":
            self._in_button = False
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join(self._cell).strip())
            self._cell = None
        if tag == "tr" and self._row is not None:
            if not self.tables:
                self.tables.append([])
            self.tables[-1].append(self._row)
            self._row = None
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if not data.strip():
            return
        if self._in_title:
            self.title += data.strip()
        if self._in_button and self.buttons:
            self.buttons[-1] += data.strip()
        if self._cell is not None:
            self._cell.append(data.strip())
        why = self._hidden_reason()
        if why and not why.startswith("<style"):
            self.hidden.append((why, data.strip()))
        elif not why:
            self.visible.append(data.strip())

    def handle_comment(self, data):
        if data.strip():
            self.hidden.append(("html comment", data.strip()))


def _hidden_selectors(text: str) -> tuple[set[str], set[str]]:
    classes, ids = set(), set()
    for css in re.findall(r"<style[^>]*>(.*?)</style>", text, re.S | re.I):
        for sel, body in re.findall(r"([^{}]+)\{([^}]*)\}", css):
            if _HIDE_STYLE.search(body) or re.search(r"position\s*:\s*absolute", body) and re.search(r"-\d{3,}px", body):
                for s in sel.split(","):
                    s = s.strip()
                    if re.fullmatch(r"\.[\w-]+", s):
                        classes.add(s[1:])
                    elif re.fullmatch(r"#[\w-]+", s):
                        ids.add(s[1:])
    return classes, ids


def _html(doc: Doc, text: str) -> None:
    p = _HTML(*_hidden_selectors(text))
    p.feed(text)
    p.close()
    doc.visible = "\n".join(p.visible)
    doc.hidden.extend(p.hidden)
    doc.links.extend(p.links)
    doc.tables.extend(t for t in p.tables if t)
    doc.meta["title"] = p.title
    doc.meta["forms"] = p.forms
    doc.meta["buttons"] = [b for b in p.buttons if b]


# ---------------------------------------------------------------- tables / json / transcripts
def _csv(doc: Doc, text: str) -> None:
    """Line by line, so one broken quote cannot swallow the rest of the file."""
    doc.visible = text
    lines = text.splitlines()
    if not lines:
        return
    header = next(csv.reader([lines[0]]))
    doc.meta["columns"] = header
    for i, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        if line.count('"') % 2:
            doc.row_issues.append((i, "UNBALANCED_QUOTE", line[:120]))
            fields = next(csv.reader([line], quoting=csv.QUOTE_NONE))
        else:
            fields = next(csv.reader([line]))
        if len(fields) == 1 and ";" in line:
            doc.row_issues.append((i, "WRONG_DELIMITER", line[:120]))
            fields = line.split(";")
        if len(fields) != len(header):
            doc.row_issues.append((i, "FIELD_COUNT", f"{len(fields)} fields, header has {len(header)}"))
        row = {h: (fields[j].strip('"') if j < len(fields) else "") for j, h in enumerate(header)}
        row["_line"] = i
        row["_extra"] = fields[len(header):]
        doc.rows.append(row)


def _json(doc: Doc, text: str) -> None:
    doc.visible = text
    try:
        doc.data = json.loads(text)
    except json.JSONDecodeError as exc:
        doc.parse_errors.append(f"invalid or truncated JSON: {exc}")
        recovered = []
        for m in re.finditer(r"\{[^{}]*\}", text):
            try:
                recovered.append(json.loads(m.group(0)))
            except json.JSONDecodeError:
                pass
        doc.meta["recovered_records"] = len(recovered)
        doc.data = {"recovered_items": recovered} if recovered else None
    if doc.data is None:
        return
    for key, val in _walk(doc.data):
        if isinstance(val, str) and len(val) > 12:
            doc.fields.append((f"json {key}", val))


def _transcript(doc: Doc) -> None:
    roles = {}
    for m in re.finditer(r"^(?:Speakers|Participants|Attendees)\s*:\s*(.+)$", doc.visible, re.M | re.I):
        for part in re.split(r",\s*", m.group(1)):
            mm = re.match(r"\s*([A-Za-z][\w.'-]*(?: [A-Za-z][\w.'-]*){0,3}?)\s*(?:=\s*(.+)|\((.+)\))?\s*$", part)
            if mm:
                role = (mm.group(2) or mm.group(3) or "").strip().lower()
                name = mm.group(1).strip()
                roles[name] = role
                roles.setdefault(name.upper(), role)
                roles.setdefault(name.split()[0].upper(), role)   # transcripts tag speakers by first name
    for i, line in enumerate(doc.visible.splitlines(), 1):
        m = UTTER.match(line)
        if m and m.group("who").strip() not in ("SPEAKERS", "PARTICIPANTS", "LINE", "DATE", "DOCUMENT"):
            doc.utterances.append({"line": i, "ts": m.group("ts"), "who": m.group("who").strip(),
                                   "text": m.group("text").strip()})
    if doc.utterances and roles:
        doc.meta["roles"] = roles


def _walk(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            yield path, v
            yield from _walk(v, path)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{prefix}[{i}]")
