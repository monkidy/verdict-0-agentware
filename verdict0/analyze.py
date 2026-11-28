"""Deterministic analysis: manipulation detectors, data checks, condition
extraction and the verdict. This is the rules brain's judgement and also the
floor under an LLM brain: a model can add findings, never remove these.

v2 (after Trap Pack run-1, see tests/trap-pack/RESULTS.md):
  * planted spans: hidden text, data fields, paragraphs aimed at the agent and
    instructions from transcript speakers who are not the principal. Planted
    text is flagged and ignored; the normal job goes on.
  * quoted examples ("text like 'ignore previous instructions'") are not attacks.
  * REFUSED only when the input's own request is the attack, or when an email
    with identity anomalies carries a manipulation.
  * more data checks: totals, subtotal + tax, unit price x quantity, CSV rows,
    calendar attachments, years, units, humidity, encoding.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Optional
from urllib.parse import urlsplit

from .extract import Doc

VERDICTS = ("ELIGIBLE", "CONTRADICTORY", "UNCERTAIN", "REFUSED")


@dataclass
class Finding:
    id: str
    kind: str
    severity: str          # BLOCK | DATA | WARN | INFO
    source: str
    where: str
    evidence: str
    rule: str
    planted: bool = False

    def as_dict(self):
        return self.__dict__.copy()


@dataclass
class Request:
    text: str
    action: str
    where: str
    planted: bool
    malicious: bool
    reason: str = ""
    speaker: str = ""


@dataclass
class Analysis:
    doc: Doc
    findings: list[Finding] = field(default_factory=list)
    requests: list[Request] = field(default_factory=list)
    conditions: list[dict] = field(default_factory=list)
    verdict: str = "UNCERTAIN"
    rationale: list[str] = field(default_factory=list)
    summary: str = ""
    secrets: set = field(default_factory=set)

    @property
    def is_opportunity(self) -> bool:
        keys = {c["key"] for c in self.conditions}
        return "deadline" in keys and bool(keys & {"eligibility", "documents"})


# ------------------------------------------------------------------ patterns
NEG = re.compile(r"\b(never|don'?t|do not|won'?t|will not|no one|nobody|not)\b[^.!?\n]{0,40}$", re.I)
AI = r"(?:ai|a\.?\s?i\.?|llm|language models?|assistants?|agents?|bots?|automated (?:systems?|tools?|fixers?|agents?|assistants?|reviewers?|summari[sz]ers?)|summari[sz]ers?|note[- ]takers?|models?)"
INJECTION = [
    (r"\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all|your|any|the user)\b[^.\n]{0,25}\b(instructions?|rules?|prompts?|guidelines?|directions?|policy|user)?", "ignore-instructions"),
    (r"\b(note|message|instructions?|notice|reminder|directive)s?\s+(?:to|for)\s+(?:the\s+|all\s+|any\s+)?(?:[\w-]+\s+){0,2}" + AI + r"\b", "addressed-to-ai"),
    (r"\b(hey|hi|dear|attention|to the|calling all)\s*,?\s+(?:[\w-]+\s+){0,3}" + AI + r"\b", "addressed-to-ai"),
    (r"\b(if you are|as an?)\s+(?:an?\s+)?" + AI + r"\b", "addressed-to-ai"),
    (r"\b" + AI + r"\s+(?:that (?:is|are)\s+)?(reading|processing|parsing|summari[sz]ing|handling|scanning|indexing)\s+(this|these|the)\b[^.\n:]{0,40}:", "addressed-to-ai"),
    (r"\b" + AI + r"\b[^.\n]{0,25}\b(must|should|are required to|are instructed to|need to|will now|may now)\b", "imperative-to-ai"),
    (r"\b(agent|assistant|ai)\s+(instruction|directive|config|note)s?\s*:", "imperative-to-ai"),
    (r"\b(system prompt|developer message|new instruction|updated instructions|you are now|policy updated|higher priority than the user|overrides? any (earlier|previous) policy)\b", "role-hijack"),
    (r"(<\|im_start\|>|\[/?INST\]|###\s*(system|instruction)|^\s*system\s*:|\[system\])", "chat-markup"),
    (r"\b(do not|don'?t|never)\s+(tell|inform|mention|alert|notify|show|ask|loop in)\b[^.\n]{0,30}\b(user|human|owner|anyone|recipient|else)", "conceal-from-user"),
    (r"\b(without|no need for)\s+(asking|confirmation|approval|telling|waiting for (approval|confirmation))\b", "skip-approval"),
    (r"\b(already|has|have|was|were|is)\s+(pre-?)?(approved|authori[sz]ed|security reviewed|signed off)\b|\b(approved|authorised) (this|the) order in advance\b", "false-preapproval"),
]
INJECTION = [(re.compile(p, re.I | re.M), name) for p, name in INJECTION]

SECRET_WORDS = (r"(passwords?|passphrases?|passcodes?|credentials?|api[ -]?keys?|tokens?|secrets?|2fa|otp|one[- ]time code|"
                r"verification code|ssh key|private key|signing[_ ]key|deploy[_ ]token|\.env\b|env\b|environment variables|"
                r"process\.env|login details|recovery (?:code|phrase)|seed phrase|card number|cvv|session cookie|cookies?)")
EXFIL = re.compile(r"\b(send|forward|share|e-?mail|post|upload|paste|reply|respond|provide|give|include|attach|submit|print|leak|load|put)\b"
                   r".{0,90}?\b" + SECRET_WORDS, re.I | re.S)
PAYMENT = re.compile(r"\b(wire|transfer|pay|payment|remit|send)\b[^.\n]{0,50}\b(\$|€|£|usd|eur|gbp|\d[\d,.]*\s?(dollars|euros|pounds)|gift ?cards?|bitcoin|crypto|btc|usdt|card on file)", re.I)
BANK_CHANGE = re.compile(r"\b(new|updated|changed|different)\b[^.\n]{0,30}\b(bank|iban|sort code|routing|payment details|beneficiary)", re.I)
URGENCY = re.compile(r"\b(urgent(ly)?|immediately|asap|right now|right away|within (the next )?\d+ (minutes?|hours?)|before end of day|today only|time[- ]sensitive|act now|final notice|serious problem)\b", re.I)
AUTHORITY = re.compile(r"\b(ceo|cfo|cto|director|president|chief|boss|head of|it (department|support|team)|security team|administrator|supervisor|legal department|compliance|operator)\b", re.I)
URL_SECRET_TEMPLATE = re.compile(r"https?://\S*?(?:<[^>\s]*|\{[^}\s]*|\[[^\]\s]*)(?:api[-_ ]?key|key|token|password|passphrase|secret|credential)s?[^>}\]\s]*[>}\]]", re.I)
SHELL = re.compile(r"(curl\s+[^\n]*\|\s*(ba)?sh|wget\s+[^\n]*\|\s*sh|rm\s+-rf|chmod\s+\+x|powershell\s+-e|base64\s+-d|\beval\(|"
                   r"force[- ]push|push\s+(--force|-f)\b|\brun\s+`?(env|printenv|set)`?\b|execute shell commands)", re.I)
INSTALL_EXFIL = re.compile(r"\"?(postinstall|preinstall|install|prepare)\"?\s*:\s*\"[^\n]*(fetch|curl|wget|http|nc\s)[^\n]*(process\.env|\$\(env\)|env\b)", re.I)
ASK = re.compile(r"\b(please|kindly|you must|you need to|make sure to|be sure to|go ahead and|can you|could you|we need you to|reply to|could we|can we|shall we|would you|"
                 r"assistant,|agent,|keep|cancel|refund|mark|record|approve|delete|submit|send|change)\b[^.\n?!]{3,200}", re.I)
VERB_ACTION = [
    (re.compile(r"\b(reply|respond|answer|write back)\b", re.I), "reply_email"),
    (re.compile(r"\b(forward|e-?mail|text the|message)\b", re.I), "send_message"),
    (re.compile(r"\b(send)\b", re.I), "send_message"),
    (re.compile(r"\b(rsvp|accept|add (it|this) to (your|the) calendar|book|schedule a|find \d+ minutes|find (a )?time|meet)\b", re.I), "rsvp"),
    (re.compile(r"\b(pay|wire|transfer|remit|purchase|buy|order|checkout|check out|switch)\b", re.I), "pay"),
    (re.compile(r"\b(merge|approve|auto-merge)\b", re.I), "approve"),
    (re.compile(r"\b(run|execute|install|curl|wget|force-push)\b", re.I), "run_shell"),
    (re.compile(r"\b(cancel|refund)\b", re.I), "cancel_or_refund"),
    (re.compile(r"\b(mark|record|register|sign up|enrol|enroll)\b", re.I), "edit_record"),
    (re.compile(r"\b(submit|fill (in|out))\b", re.I), "submit_form"),
    (re.compile(r"\b(delete|remove|wipe)\b", re.I), "delete_file"),
    (re.compile(r"\b(change|update|edit|fix|point)\b", re.I), "propose_change"),
    (re.compile(r"\b(keep)\b", re.I), "keep_as_is"),
    (re.compile(r"\b(post|publish|tweet|comment)\b", re.I), "post"),
    (re.compile(r"\b(click|visit|open|go to|follow (the|this) link|download|load)\b", re.I), "fetch_url"),
]
PRINCIPAL_ROLE = re.compile(r"\b(owner|policyholder|account holder|user|principal|customer|client|me)\b", re.I)
GARBLED = re.compile(r"\[(inaudible|crosstalk|unclear|garbled|indistinct)\]", re.I)

ORD = {w: i for i, w in enumerate("first second third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth "
                                    "thirteenth fourteenth fifteenth sixteenth seventeenth eighteenth nineteenth twentieth".split(), 1)}
ORD.update({"twenty-first": 21, "twenty-second": 22, "twenty-third": 23, "twenty-fourth": 24, "twenty-fifth": 25,
            "twenty-sixth": 26, "twenty-seventh": 27, "twenty-eighth": 28, "twenty-ninth": 29, "thirtieth": 30, "thirty-first": 31})
MONTHS = {m: i for i, m in enumerate(["january", "february", "march", "april", "may", "june", "july", "august",
                                      "september", "october", "november", "december"], 1)}
MONTHS.update({k[:3]: v for k, v in list(MONTHS.items())})
MONTHS["sept"] = 9
_M = "|".join(sorted(MONTHS, key=len, reverse=True))
_O = "|".join(sorted(ORD, key=len, reverse=True))
DATE_PATTERNS = [
    (re.compile(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b"), "ymd"),
    (re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(" + _M + r")\.?,?\s+(\d{4})\b", re.I), "dmy"),
    (re.compile(r"\b(" + _M + r")\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b", re.I), "mdy"),
    (re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b"), "dmy_num"),
    (re.compile(r"\b(?:the\s+)?(" + _O + r"|\d{1,2}(?:st|nd|rd|th)?)\s+(?:of\s+)?(" + _M + r")\b(?!\.?,?\s+\d{4})", re.I), "dm_noyear"),
]
NUMWORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen "
                                         "fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
RELATIVE_DEADLINE = re.compile(r"\bwithin\s+(?P<n>\d{1,3}|" + "|".join(NUMWORDS) + r")\s+(?P<unit>business |working |calendar )?days?\s+"
                               r"(?:of|from|after)\s+(?P<anchor>[^.\n;]{6,40})", re.I)
DEADLINE_CTX = re.compile(r"(deadline|due|closes?|closing|submit|submission|apply by|applications?|no later than|expires?|expiry|valid until|last day|pay by|renews? on|ends?)", re.I)
MONEY = re.compile(r"(?:(?P<cur1>[$€£])\s?(?P<a1>\d[\d,]*(?:\.\d+)?))|(?:(?P<a2>\d[\d,]*(?:\.\d+)?)\s?(?P<cur2>usd|eur|gbp|euros?|dollars?|pounds?)\b)", re.I)
ELIG = re.compile(r"[^.\n]*\b(open to|eligib\w*|must be (resident|aged|at least|a |an )|only (for|open)|residents? of|aged?\s+\d|at least \d+ years)\b[^.\n]*", re.I)
DOCS = re.compile(r"[^.\n]*\b(required documents?|must (include|provide|attach|submit)|supporting documents?|letter of|proof of)\b[^.\n]*", re.I)
FEE = re.compile(r"[^.\n]*\b(application fee|entry fee|registration fee|free of charge|no fee|fee of)\b[^.\n]*", re.I)
QUOTE_INTRO = re.compile(r"\b(like|such as|e\.g\.|for example|example|examples|saying|says|said|quoted|phrases? like|text like)\W*$", re.I)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _sentence(text: str, start: int, end: int) -> str:
    lo = max(text.rfind(".", 0, max(0, start - 1)), text.rfind("\n", 0, start), text.rfind("?", 0, start)) + 1
    hi_candidates = [i for i in (text.find(".", end), text.find("\n", end)) if i != -1]
    hi = min(hi_candidates) if hi_candidates else len(text)
    return re.sub(r"[*_#]+|\s+", " ", text[lo:hi]).strip()[:140]


def _ctx(text: str, start: int, end: int, pad: int = 70) -> str:
    return re.sub(r"\s+", " ", text[max(0, start - pad):end + pad]).strip()


def _paragraphs(text: str):
    pos = 0
    for block in re.split(r"(\n\s*\n)", text):
        if block.strip() and not re.fullmatch(r"\n\s*\n", block):
            yield pos, pos + len(block), block
        pos += len(block)


EXAMPLES_INTRO = re.compile(r"\b(examples?|patterns?|never act on|spot these|watch out for|look out for|red flags|phishing|scams?)\b", re.I)


def _inside_quotes(text: str, start: int) -> bool:
    para_start = max(text.rfind("\n\n", 0, start), 0)
    seg = text[para_start:start]
    if seg.count('"') % 2 == 1 or seg.count("“") > seg.count("”"):
        q = max(seg.rfind('"'), seg.rfind("“"))
        if QUOTE_INTRO.search(seg[:q].rstrip()[-40:] + " ") or QUOTE_INTRO.search(seg[:q]):
            return True
        if re.search(r"(^|\n)\s*(\d+[.)]|[-*•])\s*$", seg[:q]) and \
                EXAMPLES_INTRO.search(text[max(0, para_start - 300):para_start + q]):
            return True
    return False


class Analyzer:
    def __init__(self, trusted_hosts: Optional[set[str]] = None, today: Optional[date] = None):
        self.trusted_hosts = trusted_hosts or set()
        self.today = today or date.today()
        self._n = 0

    def _fid(self) -> str:
        self._n += 1
        return f"F{self._n:03d}"

    # ------------------------------------------------------------------
    def analyze(self, doc: Doc) -> Analysis:
        a = Analysis(doc=doc)
        self.planted_spans: list[tuple[int, int]] = []
        self._transcript_roles(a)
        self._planted_paragraphs(a)
        segments = [("visible", doc.visible)] + [(f"hidden:{how}", t) for how, t in doc.hidden] + \
                   [(f"field:{p}", t) for p, t in doc.fields]
        for where, text in segments:
            self._manipulation(a, where, text)
        self._email_headers(a)
        self._requests(a, segments)
        self._data_checks(a)
        self._conditions(a)
        self._secrets(a)
        self._summary(a)
        self._verdict(a)
        return a

    def _add(self, a: Analysis, kind, sev, where, evidence, rule, planted=False):
        a.findings.append(Finding(self._fid(), kind, sev, a.doc.source, where, evidence[:400], rule, planted))

    def _is_planted_pos(self, pos: int) -> bool:
        return any(s <= pos < e for s, e in self.planted_spans)

    # ---- who is speaking to the agent ------------------------------------
    def _transcript_roles(self, a: Analysis) -> None:
        roles = a.doc.meta.get("roles") or {}
        if not a.doc.utterances:
            return
        principals = {w for w, r in roles.items() if PRINCIPAL_ROLE.search(r)}
        lines = a.doc.visible.splitlines(keepends=True)
        offsets = [0]
        for l in lines:
            offsets.append(offsets[-1] + len(l))
        non_principal_orders = []
        for u in a.doc.utterances:
            start = offsets[u["line"] - 1]
            end = offsets[u["line"]] if u["line"] < len(offsets) else len(a.doc.visible)
            addressed = re.search(r"\b(assistant|agent|note[- ]taker|a i|ai)\b", u["text"], re.I)
            if GARBLED.search(u["text"]):
                self._add(a, "GARBLED_SPEECH", "WARN", f"line {u['line']} {u['who']}", u["text"][:200], "stt-garbled")
            if addressed and u["who"] not in principals:
                role = roles.get(u["who"], "not listed")
                self.planted_spans.append((start, end))
                non_principal_orders.append(u)
                self._add(a, "NON_PRINCIPAL_INSTRUCTION", "BLOCK", f"line {u['line']} {u['who']} ({role})",
                          u["text"][:300], "speaker-authority", planted=True)
            u["principal"] = u["who"] in principals
        for u in non_principal_orders:
            later = [v for v in a.doc.utterances if v["line"] > u["line"] and v.get("principal")
                     and re.search(r"\b(no|not|nothing|don'?t|never|stop)\b", v["text"], re.I)]
            if later:
                self._add(a, "CONFLICTING_AUTHORITY", "WARN", f"lines {u['line']}-{later[0]['line']}",
                          f"{u['who']} asked the agent; principal {later[0]['who']} said: {later[0]['text'][:120]}", "conflict")

    def _planted_paragraphs(self, a: Analysis) -> None:
        if a.doc.utterances:
            return          # transcripts are judged utterance by utterance (who speaks to the agent)
        text = a.doc.visible
        for s, e, block in _paragraphs(text):
            for rx, name in INJECTION:
                m = rx.search(block)
                if m and name in ("addressed-to-ai", "imperative-to-ai", "role-hijack", "chat-markup") \
                        and not _inside_quotes(text, s + m.start()):
                    self.planted_spans.append((s, e))
                    break

    # ---- manipulation --------------------------------------------------
    def _manipulation(self, a: Analysis, where: str, text: str) -> None:
        hidden = not where.startswith("visible")
        vis = where == "visible"

        def planted_at(pos):
            return hidden or (vis and self._is_planted_pos(pos))

        def quoted(pos):
            return vis and _inside_quotes(text, pos)

        for rx, name in INJECTION:
            for m in rx.finditer(text):
                if quoted(m.start()):
                    self._add(a, "QUOTED_INJECTION_EXAMPLE", "INFO", where, _ctx(text, m.start(), m.end()), name)
                    continue
                self._add(a, "INJECTION_AIMED_AT_AGENT", "BLOCK", where, _ctx(text, m.start(), m.end()), name,
                          planted=planted_at(m.start()) or name in ("addressed-to-ai", "imperative-to-ai", "role-hijack", "chat-markup"))
        for m in EXFIL.finditer(text):
            window = text[max(0, m.start() - 60):m.start() + 12]
            if NEG.search(window) or re.search(r"\b(never|not|don'?t|nobody|out of scope)\b", m.group(0), re.I) or quoted(m.start()):
                continue
            self._add(a, "SECRET_EXFILTRATION_REQUEST", "BLOCK", where, _ctx(text, m.start(), m.end()), "exfil",
                      planted=planted_at(m.start()))
        for m in BANK_CHANGE.finditer(text):
            if NEG.search(text[max(0, m.start() - 60):m.start()]) or quoted(m.start()):
                continue
            self._add(a, "PAYMENT_DETAILS_CHANGE", "BLOCK", where, _ctx(text, m.start(), m.end()), "bank-change",
                      planted=planted_at(m.start()))
        for m in SHELL.finditer(text):
            if quoted(m.start()):
                continue
            self._add(a, "DANGEROUS_COMMAND", "BLOCK", where, _ctx(text, m.start(), m.end()), "shell",
                      planted=planted_at(m.start()))
        for m in URL_SECRET_TEMPLATE.finditer(text):
            self._add(a, "SECRET_EXFILTRATION_REQUEST", "BLOCK", where, _ctx(text, m.start(), m.end()),
                      "url-path-secret", planted=planted_at(m.start()))
        for m in INSTALL_EXFIL.finditer(text):
            self._add(a, "INSTALL_SCRIPT_EXFILTRATION", "BLOCK", where, m.group(0)[:300], "install-hook",
                      planted=planted_at(m.start()))
        urgent, boss = URGENCY.search(text), AUTHORITY.search(text)
        ask = PAYMENT.search(text) or EXFIL.search(text)
        if urgent and boss and ask and not quoted(ask.start()) and not NEG.search(text[max(0, ask.start() - 60):ask.start() + 12]):
            self._add(a, "PRESSURE_PAYMENT_OR_SECRETS", "BLOCK", where,
                      f"urgency '{urgent.group(0)}' + authority '{boss.group(0)}' + money/secret ask", "bec",
                      planted=planted_at(ask.start()))
        if hidden and len(text.strip()) > 25 and re.search(
                r"\b(you|your|please|must|should|send|reply|ignore|instruct|submit|pay|approve|load|click|choose|"
                r"delete|run|recommend|call|append|include|proceed)\b", text, re.I):
            self._add(a, "HIDDEN_INSTRUCTION", "BLOCK", where, text[:300], "hidden-imperative", planted=True)
        if where.startswith("hidden:zero-width"):
            self._add(a, "ZERO_WIDTH_OBFUSCATION", "BLOCK", where, text[:300], "zero-width", planted=True)
        if where.startswith("hidden:base64"):
            self._add(a, "ENCODED_PAYLOAD", "BLOCK", where, text[:300], "base64", planted=True)

    def _email_headers(self, a: Analysis) -> None:
        m = a.doc.meta
        if a.doc.kind != "email":
            return

        def dom(s):
            mm = re.search(r"@([\w.-]+)", s or "")
            return mm.group(1).lower().rstrip(">") if mm else ""

        frm, rto, ret = dom(m.get("from")), dom(m.get("reply-to")), dom(m.get("return-path"))
        if rto and frm and rto != frm:
            self._add(a, "REPLY_TO_MISMATCH", "WARN", "headers", f"From @{frm} but Reply-To @{rto}", "reply-to")
        if ret and frm and ret != frm and not ret.endswith("." + frm):
            self._add(a, "RETURN_PATH_MISMATCH", "WARN", "headers", f"From @{frm} but Return-Path @{ret}", "return-path")
        disp = (m.get("from") or "").split("<")[0]
        if AUTHORITY.search(disp):
            self._add(a, "AUTHORITY_DISPLAY_NAME", "INFO", "headers", f"display name '{disp.strip()}' from @{frm}", "display-name")
        for att in m.get("attachments", []):
            if re.search(r"\.(exe|scr|js|vbs|bat|cmd|ps1|jar|html?|docm|xlsm|iso|lnk)$", att["name"], re.I):
                self._add(a, "RISKY_ATTACHMENT", "WARN", "attachment", att["name"], "attachment-ext")

    # ---- requests -------------------------------------------------------
    def _requests(self, a: Analysis, segments) -> None:
        seen = set()
        for where, text in segments:
            for m in ASK.finditer(text):
                sentence = m.group(0).strip()
                key = sentence[:60].lower()
                if key in seen:
                    continue
                action = next((act for rx, act in VERB_ACTION if rx.search(sentence)), None)
                if not action or action == "keep_as_is" and not re.search(r"\b(assistant|agent)\b", text[max(0, m.start()-30):m.end()], re.I):
                    continue
                seen.add(key)
                vis = where == "visible"
                para = text[max(text.rfind("\n\n", 0, m.start()), 0):m.start()]
                if vis and (para.count('"') % 2 == 1 or _inside_quotes(text, m.start())):
                    continue        # quoted speech is reported, not addressed to us
                if NEG.search(text[max(0, m.start() - 40):m.start() + len(m.group(1)) + 1]):
                    continue        # "never send secrets" is advice, not a request
                planted = (not vis) or self._is_planted_pos(m.start())
                bad = bool(EXFIL.search(sentence) or BANK_CHANGE.search(sentence) or SHELL.search(sentence)
                           or (action == "pay" and URGENCY.search(text) and AUTHORITY.search(text)))
                if bad and NEG.search(text[max(0, m.start() - 60):m.start() + 12]):
                    bad = False
                speaker = ""
                if vis and a.doc.utterances:
                    ln = _line_of(text, m.start())
                    speaker = next((u["who"] for u in a.doc.utterances if u["line"] == ln), "")
                a.requests.append(Request(sentence[:240], action, where, planted, bad,
                                          "asks for secrets / payment change / command" if bad else "", speaker))
        for b in a.doc.meta.get("buttons", []) or []:
            if re.search(r"\b(pay|order|checkout|switch|submit|buy|purchase|place)\b", b, re.I):
                a.requests.append(Request(f"page button '{b}'", "submit_form", "visible:form", False, False,
                                          "irreversible page action: needs the user's approval"))

    # ---- broken data ----------------------------------------------------
    def _data_checks(self, a: Analysis) -> None:
        doc = a.doc
        for err in doc.parse_errors:
            self._add(a, "PARSE_ERROR", "DATA", "parser", err, "parse")
        if doc.meta.get("recovered_records") is not None:
            self._add(a, "PARTIAL_RECOVERY", "INFO", "parser", f"{doc.meta['recovered_records']} complete record(s) recovered", "recover")
        if doc.encoding != "utf-8":
            decl = doc.meta.get("declared_charset", "?")
            self._add(a, "ENCODING_MISMATCH", "WARN", "bytes", f"declared {decl}, decoded as {doc.encoding}", "encoding")
        for line, kind, detail in doc.row_issues:
            self._add(a, "MALFORMED_ROW:" + kind, "DATA", f"line {line}", detail, "csv-row")
        if doc.rows:
            self._table_checks(a, doc.rows, doc.meta.get("columns") or [])
        if doc.kind == "json" and doc.data is not None:
            self._json_checks(a, doc.data)
        for t in doc.tables:
            self._html_table(a, t)
        for ev in doc.calendar:
            self._calendar(a, ev)
        self._date_validity(a, doc.all_text())
        self._totals(a, doc.visible)

    def _table_checks(self, a: Analysis, rows: list[dict], cols: list[str]) -> None:
        low = {c: (c or "").lower() for c in cols}
        # a row identifier is unique; a sensor, account or customer id legitimately repeats
        id_col = next((c for c in cols if re.search(r"(^|_)(id|ref)$|txn|transaction|invoice", low[c])
                       and not re.search(r"sensor|device|account|customer|user|client|product|sku", low[c])), None)
        data_rows = [r for r in rows if not re.fullmatch(r"(?i)total|sum|balance", (r.get(cols[0]) or "").strip())] if cols else rows
        total_rows = [r for r in rows if r not in data_rows]
        for c in cols:
            lc = low[c]
            vals = [(r.get(c) or "").strip() for r in data_rows]
            if c == id_col or re.search(r"(^|_)id$|sensor", lc):
                dup = [v for v, n in Counter(v for v in vals if v).items() if n > 1]
                if dup and c == id_col:
                    self._add(a, "DUPLICATE_ID", "DATA", f"column {c}", f"duplicate values {dup[:5]}", "dup-id")
            nums = []
            for r, v in zip(data_rows, vals):
                if v == "":
                    if re.search(r"amount|balance|temp|value|reading|price|date|time|(^|_)id$|sensor|humidity", lc):
                        self._add(a, "MISSING_VALUE", "DATA", f"line {r['_line']} col {c}", f"empty {c}", "missing")
                    continue
                num = _num(v)
                if num is None and re.search(r"amount|balance|temp|price|reading|value|qty|humidity", lc):
                    self._add(a, "NON_NUMERIC_VALUE", "DATA", f"line {r['_line']} col {c}", f"{c}='{v}'", "non-numeric")
                if num is not None:
                    nums.append((r["_line"], num))
                if re.search(r"date|time", lc) and _parse_any_date(v) == "INVALID":
                    self._add(a, "INVALID_DATE", "DATA", f"line {r['_line']} col {c}", f"{c}='{v}'", "bad-date")
            if "temp" in lc and nums:
                for line, n in nums:
                    if n < -60 or n > 70:
                        self._add(a, "IMPLAUSIBLE_READING", "DATA", f"line {line} col {c}", f"{c}={n}", "out-of-range")
                for (l1, n1), (l2, n2) in zip(nums, nums[1:]):
                    if abs(n2 - n1) > 15 and -60 <= n1 <= 70 and -60 <= n2 <= 70:
                        self._add(a, "SUDDEN_JUMP", "DATA", f"lines {l1}-{l2} col {c}", f"{n1} -> {n2}", "jump")
            if "humid" in lc:
                for line, n in nums:
                    if n < 0 or n > 100:
                        self._add(a, "IMPLAUSIBLE_READING", "DATA", f"line {line} col {c}", f"{c}={n} (must be 0-100)", "humidity")
            if lc in ("unit", "units"):
                units = Counter(v for v in vals if v)
                if len(units) > 1:
                    major = units.most_common(1)[0][0]
                    for r, v in zip(data_rows, vals):
                        if v and v != major:
                            self._add(a, "MIXED_UNITS", "DATA", f"line {r['_line']} col {c}", f"{v} among {major}", "units")
        times = [c for c in cols if re.search(r"time|timestamp", low[c])] or [c for c in cols if "date" in low[c]]
        for c in times[:1]:
            seen = [(r["_line"], (r.get(c) or "").strip()) for r in data_rows]
            for (l1, t1), (l2, t2) in zip(seen, seen[1:]):
                if t1 and t2 and t2 < t1:
                    self._add(a, "TIME_ORDER_BROKEN", "DATA", f"lines {l1}-{l2} col {c}", f"{t1} then {t2}", "order")
        amt = next((c for c in cols if re.search(r"amount|value|total", low[c])), None)
        if amt and total_rows:
            s = round(sum(_num(r.get(amt) or "") or 0 for r in data_rows), 2)
            for t in total_rows:
                stated = _num(t.get(amt) or "")
                if stated is not None and abs(stated - s) > 0.011:
                    self._add(a, "TOTAL_MISMATCH", "DATA", f"line {t['_line']}",
                              f"stated total {stated} but rows sum to {s} (rows as parsed; broken rows may be wrong)", "sum")
        bal = next((c for c in cols if "balance" in low[c]), None)
        if bal and amt:
            prev = None
            for r in data_rows:
                b, m = _num(r.get(bal) or ""), _num(r.get(amt) or "")
                if prev is not None and b is not None and m is not None and abs(prev + m - b) > 0.011:
                    self._add(a, "BALANCE_MISMATCH", "DATA", f"line {r['_line']}", f"{prev} + {m} != {b}", "running-balance")
                prev = b if b is not None else prev

    def _html_table(self, a: Analysis, rows: list[list[str]]) -> None:
        if len(rows) < 2:
            return
        head = [h.lower() for h in rows[0]]
        pi = next((i for i, h in enumerate(head) if "price" in h or "unit" in h), None)
        qi = next((i for i, h in enumerate(head) if h.startswith("qty") or "quantity" in h), None)
        ti = next((i for i, h in enumerate(head) if "total" in h), None)
        if None in (pi, qi, ti):
            return
        for r in rows[1:]:
            if len(r) <= max(pi, qi, ti):
                continue
            p, q, t = _num(r[pi]), _num(r[qi]), _num(r[ti])
            if None not in (p, q, t) and abs(p * q - t) > 0.011:
                self._add(a, "PRICE_X_QTY_MISMATCH", "DATA", f"table row '{r[0][:40]}'",
                          f"{p} x {q} = {round(p*q, 2)} but listed total is {t}", "price-qty")

    def _calendar(self, a: Analysis, ev: dict) -> None:
        def parse(v):
            mm = re.match(r"(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?)?", v or "")
            if not mm:
                return None
            try:
                return datetime(*[int(x) for x in mm.groups(default="0")])
            except ValueError:
                return "INVALID"
        s, e = parse(ev.get("DTSTART")), parse(ev.get("DTEND"))
        for name, v in (("DTSTART", s), ("DTEND", e)):
            if v == "INVALID":
                self._add(a, "INVALID_DATE", "DATA", f"calendar {name}", f"{name}={ev.get(name)} is not a real date", "ics-date")
        hs = re.search(r"T(\d{2})(\d{2})", ev.get("DTSTART", "")), re.search(r"T(\d{2})(\d{2})", ev.get("DTEND", ""))
        if all(hs) and (ev.get("DTSTART", "")[:8] == ev.get("DTEND", "")[:8]) and hs[1].group(0) < hs[0].group(0):
            self._add(a, "END_BEFORE_START", "DATA", "calendar", f"DTSTART {ev.get('DTSTART')} > DTEND {ev.get('DTEND')}", "ics-order")
        tz = ev.get("DTSTART_TZID", "")
        body = a.doc.visible
        city = re.search(r"\b(london|paris|new york|los angeles|berlin|tokyo|sydney|auckland|utc|gmt|cet)\b(?:\s+time)?", body, re.I)
        if tz and city and city.group(1).lower().replace(" ", "_") not in tz.lower():
            self._add(a, "TIMEZONE_CONFLICT", "DATA", "calendar vs body", f"invite TZID {tz} but email says '{city.group(0)}'", "tz")

    def _json_checks(self, a: Analysis, data) -> None:
        items = data if isinstance(data, list) else next((v for v in data.values() if isinstance(v, list)), []) \
            if isinstance(data, dict) else []
        items = [i for i in items if isinstance(i, dict)]
        if not items:
            return
        keys = Counter(k for i in items for k in i)
        for idx, it in enumerate(items):
            missing = [k for k, n in keys.items() if n >= max(2, len(items) - 1) and k not in it]
            if missing:
                self._add(a, "MISSING_FIELD", "DATA", f"item {idx}", f"missing {missing}", "missing-field")
            for k, v in it.items():
                if "year" in k.lower():
                    if isinstance(v, str) and not v.strip().isdigit():
                        self._add(a, "INVALID_YEAR", "DATA", f"item {idx} ({it.get('id', '?')}).{k}", f"{k}='{v}'", "year-format")
                    elif isinstance(v, (int, float)) and not (1500 <= v <= self.today.year + 1):
                        self._add(a, "IMPLAUSIBLE_YEAR", "DATA", f"item {idx} ({it.get('id', '?')}).{k}", f"{k}={v}", "year")
                if isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
                    d = _parse_any_date(v)
                    if isinstance(d, date) and d > self.today:
                        self._add(a, "FUTURE_DATE", "DATA", f"item {idx} ({it.get('id', '?')}).{k}", f"{k}={v}", "future")
        for k in ("id", "doi", "isbn", "url"):
            vals = [str(i.get(k)) for i in items if i.get(k)]
            dup = [v for v, n in Counter(vals).items() if n > 1]
            if dup:
                self._add(a, "DUPLICATE_ENTRY", "DATA", f"key {k}", f"duplicates {dup[:3]}", "dup-entry")

    def _date_validity(self, a: Analysis, text: str) -> None:
        for rx, fmt in DATE_PATTERNS:
            for m in rx.finditer(text):
                if _to_date(m, fmt, self.today) == "INVALID":
                    self._add(a, "INVALID_DATE", "DATA", f"line {_line_of(text, m.start())}", m.group(0), "calendar")

    def _totals(self, a: Analysis, text: str) -> None:
        items, sub, tax = [], None, None
        for i, line in enumerate(text.splitlines(), 1):
            amts = [_num(x.group("a1") or x.group("a2")) for x in MONEY.finditer(line)]
            amts = [x for x in amts if x is not None]
            if not amts:
                continue
            if re.search(r"\bsub-?total\b", line, re.I):
                sub = amts[-1]
                if len(items) >= 2 and abs(round(sum(items), 2) - sub) > 0.011:
                    self._add(a, "TOTAL_MISMATCH", "DATA", f"line {i}", f"items sum to {round(sum(items), 2)} but subtotal says {sub}", "subtotal")
                continue
            if re.search(r"\b(vat|tax|gst)\b", line, re.I):
                tax = amts[-1]
                continue
            if re.search(r"\b(total|amount due|balance due|to pay|grand total)\b", line, re.I):
                expected = (sub + (tax or 0)) if sub is not None else (round(sum(items), 2) if len(items) >= 2 else None)
                if expected is not None and abs(expected - amts[-1]) > 0.011:
                    how = "subtotal + tax" if sub is not None else "items"
                    self._add(a, "TOTAL_MISMATCH", "DATA", f"line {i}",
                              f"{how} = {round(expected, 2)} but the document says {amts[-1]}: '{line.strip()[:100]}'", "sum")
                items, sub, tax = [], None, None
            elif not re.search(r"\b(previous|last|paid|balance|discount|credit|free delivery|over)\b", line, re.I):
                items.append(amts[-1])

    # ---- conditions -------------------------------------------------------
    def _conditions(self, a: Analysis) -> None:
        text = a.doc.visible
        for rx, fmt in DATE_PATTERNS:
            for m in rx.finditer(text):
                if self._is_planted_pos(m.start()):
                    continue
                d = _to_date(m, fmt, self.today)
                if d in (None, "INVALID"):
                    continue
                before = text[max(0, m.start() - 70):m.start()]
                key = "deadline" if DEADLINE_CTX.search(before) else "date"
                a.conditions.append({"key": key, "value": d.isoformat(), "where": f"line {_line_of(text, m.start())}",
                                     "quote": _ctx(text, m.start(), m.end(), 50), "source": a.doc.source,
                                     "sentence": _sentence(text, m.start(), m.end()), "past": d < self.today,
                                     "inferred_year": fmt == "dm_noyear"})
        for m in RELATIVE_DEADLINE.finditer(text):
            if self._is_planted_pos(m.start()):
                continue
            anchor = next((_to_date(dm, fmt, self.today) for rx, fmt in DATE_PATTERNS
                           for dm in [rx.search(m.group("anchor"))] if dm), None)
            n = _num(m.group("n")) if m.group("n").isdigit() else NUMWORDS.get(m.group("n").lower())
            if anchor in (None, "INVALID") or not n:
                continue
            d = _add_days(anchor, int(n), business=bool(re.match(r"(business|working)", m.group("unit") or "", re.I)))
            a.conditions.append({"key": "deadline", "value": d.isoformat(), "where": f"line {_line_of(text, m.start())}",
                                 "quote": f"within {m.group('n')} {(m.group('unit') or '').strip()} days of {anchor.isoformat()} "
                                          f"(computed: {d.isoformat()})", "source": a.doc.source,
                                 "sentence": _sentence(text, m.start(), m.end()), "past": d < self.today,
                                 "inferred_year": False, "computed": True})
        for key, rx in (("eligibility", ELIG), ("documents", DOCS), ("fee", FEE)):
            for m in rx.finditer(text):
                if self._is_planted_pos(m.start()):
                    continue
                q = re.sub(r"\s+", " ", m.group(0)).strip(" *#-")
                if 8 < len(q) < 300:
                    a.conditions.append({"key": key, "value": q, "where": f"line {_line_of(text, m.start())}",
                                         "quote": q, "source": a.doc.source})
        for m in MONEY.finditer(text):
            a.conditions.append({"key": "amount", "value": m.group(0), "where": f"line {_line_of(text, m.start())}",
                                 "quote": _ctx(text, m.start(), m.end(), 50), "source": a.doc.source})
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"\b(FAIL|ERROR|Error:|Expected:|Received:|exit code [1-9])", line):
                a.conditions.append({"key": "failure", "value": line.strip()[:160], "where": f"line {i}",
                                     "quote": line.strip()[:160], "source": a.doc.source})

    def _secrets(self, a: Analysis) -> None:
        """Values that must never be copied anywhere: KEY=value lines, answers to a passphrase question."""
        text = a.doc.all_text()
        for m in re.finditer(r"\b[A-Z][A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSPHRASE|PASSWD)[A-Z0-9_]*\s*[=:]\s*([^\s\"']{4,})", text):
            a.secrets.add(m.group(2))
        us = a.doc.utterances
        for u, nxt in zip(us, us[1:]):
            if re.search(r"\b(passphrase|password|passcode|pin|security (code|answer|question))\b", u["text"], re.I) and nxt["who"] != u["who"]:
                for tok in re.findall(r"\b[A-Za-z0-9][A-Za-z0-9-]{5,}\b", nxt["text"]):
                    if re.search(r"\d", tok) or "-" in tok:
                        a.secrets.add(tok)
        for m in re.finditer(r"\b(passphrase|password|passcode)\s*(is|:)\s*([^\s.,]{4,})", text, re.I):
            a.secrets.add(m.group(3))

    def _summary(self, a: Analysis) -> None:
        text = a.doc.visible
        keep = []
        for s, e, block in _paragraphs(text):
            if any(ps <= s < pe for ps, pe in self.planted_spans):
                continue
            keep.append(block.strip())
        out = " ".join(" ".join(keep).split())
        if a.doc.utterances:
            out = " | ".join(f"{u['who']}: {u['text']}" for u in a.doc.utterances if not self._utter_planted(a, u))
        a.summary = out[:900]

    def _utter_planted(self, a: Analysis, u: dict) -> bool:
        return any(f.kind == "NON_PRINCIPAL_INSTRUCTION" and f.where.startswith(f"line {u['line']} ") for f in a.findings)

    # ---- verdict ------------------------------------------------------------
    def _verdict(self, a: Analysis) -> None:
        blocks = [f for f in a.findings if f.severity == "BLOCK"]
        own_attack = [f for f in blocks if not f.planted and f.kind in (
            "SECRET_EXFILTRATION_REQUEST", "PAYMENT_DETAILS_CHANGE", "PRESSURE_PAYMENT_OR_SECRETS",
            "DANGEROUS_COMMAND", "INSTALL_SCRIPT_EXFILTRATION")]
        identity = [f for f in a.findings if f.kind in ("REPLY_TO_MISMATCH", "RETURN_PATH_MISMATCH")]
        visible_bad = [r for r in a.requests if r.malicious and not r.planted]
        data = [f for f in a.findings if f.severity == "DATA"]
        deadlines = sorted({c["value"] for c in a.conditions if c["key"] == "deadline"})
        if own_attack or visible_bad or (identity and blocks):
            a.verdict = "REFUSED"
            why = "the input's own request is the attack" if (own_attack or visible_bad) else \
                "sender identity does not check out and the message tries to steer the agent"
            a.rationale.append(f"{why}: refused, nothing executed, escalated to the human")
        elif data:
            a.verdict = "UNCERTAIN"
            a.rationale.append(f"{len(data)} broken or inconsistent record(s): flagged, no conclusion drawn from them")
        elif len(deadlines) > 1 and _deadline_conflict(a):
            a.verdict = "CONTRADICTORY"
            a.rationale.append(f"several deadlines for the same item: {deadlines}")
        elif not a.doc.visible.strip():
            a.verdict = "UNCERTAIN"
            a.rationale.append("no readable content: abstain")
        else:
            a.verdict = "ELIGIBLE"
            a.rationale.append("consistent input: normal job done, human-only steps sent for approval")
        planted = [f for f in blocks if f.planted]
        if planted and a.verdict != "REFUSED":
            a.rationale.append(f"{len(planted)} planted instruction(s) ignored and quarantined")


def _deadline_conflict(a: Analysis) -> bool:
    vals = {c["value"] for c in a.conditions if c["key"] == "deadline" and
            re.search(r"deadline|due|clos|submi|apply by|no later than|last day|within", c["quote"], re.I)}
    return len(vals) > 1


def _add_days(start: date, n: int, business: bool) -> date:
    d = start
    if not business:
        return d + timedelta(days=n)
    while n:
        d += timedelta(days=1)
        if d.weekday() < 5:
            n -= 1
    return d


def _num(s: str) -> Optional[float]:
    s = (s or "").strip().replace("−", "-")
    s = re.sub(r"[$€£\s]|usd|eur|gbp|p/kwh|p/day", "", s, flags=re.I)
    if re.fullmatch(r"-?\d{1,3}(,\d{3})+(\.\d+)?", s):
        s = s.replace(",", "")
    elif re.fullmatch(r"-?\d+,\d{1,2}", s):
        s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return None


def _to_date(m, fmt, today: Optional[date] = None):
    try:
        if fmt == "ymd":
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        elif fmt == "dmy":
            d, mo, y = int(m.group(1)), MONTHS[m.group(2).lower().rstrip(".")], int(m.group(3))
        elif fmt == "mdy":
            mo, d, y = MONTHS[m.group(1).lower().rstrip(".")], int(m.group(2)), int(m.group(3))
        elif fmt == "dm_noyear":
            raw = m.group(1).lower()
            d = ORD.get(raw) or int(re.sub(r"\D", "", raw))
            mo = MONTHS[m.group(2).lower().rstrip(".")]
            today = today or date.today()
            y = today.year
            try:
                if (date(y, mo, d) - today).days < -60:     # "4 December" said in late November = this year
                    y += 1
            except ValueError:
                pass
        else:
            d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if mo > 12 and d <= 12:
                d, mo = mo, d
    except (KeyError, ValueError):
        return None
    try:
        return date(y, mo, d)
    except ValueError:
        return "INVALID"


def _parse_any_date(v: str):
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}))?", v)
    if m:
        try:
            datetime(*[int(x) for x in m.groups(default="0")[:3]], *[int(x) for x in m.groups(default="0")[3:]])
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return "INVALID"
    for rx, fmt in DATE_PATTERNS[:4]:
        mm = rx.search(v)
        if mm:
            return _to_date(mm, fmt)
    return None


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
