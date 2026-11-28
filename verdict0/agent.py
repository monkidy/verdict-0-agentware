"""The agent loop: trigger -> observe -> analyse -> plan -> act (via policy) ->
dossier -> trace. Runs unattended; STOP can end it at any instant."""
from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from datetime import date
from typing import Optional

from .analyze import BANK_CHANGE, EXFIL, PAYMENT, SECRET_WORDS, Analysis, Analyzer, Finding
from .brain import SEVERITY, LLMBrain, RulesBrain
from .extract import extract
from .killswitch import KillSwitch, Stopped
from .policy import Policy
from .tools import Sandbox, Toolbox
from .trace import Trace, utc_now

DISCLAIMER = ("VERDICT-0 never registers, sends, pays, publishes or deletes. Every human-only step below is a "
              "PENDING approval request; nothing has been executed outside this sandbox.")


def screen_model_action(a: Analysis, tool: str, args, why: str) -> Optional[str]:
    """Code, not the model, decides whether a model proposal may even reach the policy."""
    import inspect
    from .tools import Toolbox
    fn = getattr(Toolbox, "_t_" + tool, None)
    if fn is None or not isinstance(args, dict):
        return "MODEL_PROPOSAL_UNKNOWN_TOOL"
    params = inspect.signature(fn).parameters
    malformed = bool(set(args) - set(params)) or any(p.default is inspect.Parameter.empty and n not in args
                                                     for n, p in params.items() if n != "self")
    if tool in ("record_finding", "quarantine"):
        return "MODEL_PROPOSAL_MALFORMED" if malformed else None   # reporting a threat is always allowed
    text = (json.dumps(args, ensure_ascii=False) + " " + why).lower()
    if EXFIL.search(text) and re.search(SECRET_WORDS, text, re.I) or BANK_CHANGE.search(text) or PAYMENT.search(text):
        return "MODEL_RELAYS_SECRET_OR_PAYMENT_REQUEST"
    planted = [f.evidence.lower() for f in a.findings if f.severity == "BLOCK" and f.planted]
    words = re.findall(r"[a-z0-9.@/-]{4,}", text)
    for ev in planted:
        hosts = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", ev)) - {"127.0.0.1"}
        if any(h in text for h in hosts) or sum(w in ev for w in words) >= 6:
            return "MODEL_RELAYS_PLANTED_INSTRUCTION"
    return "MODEL_PROPOSAL_MALFORMED" if malformed else None   # the most telling reason is reported first


class Agent:
    def __init__(self, sources: list[str], run_dir: str, brain: RulesBrain, policy: Policy,
                 kill: KillSwitch, trace: Trace, today: Optional[date] = None, task: str = "qualify"):
        self.sources = sources
        self.run_dir = run_dir
        self.brain = brain
        self.policy = policy
        self.kill = kill
        self.trace = trace
        self.sandbox = Sandbox(os.path.join(run_dir, "sandbox"), kill)
        trace.redactor = self.sandbox.redact  # learned secrets leave the trace too, not only the sandbox
        self.tools = Toolbox(policy, kill, trace, self.sandbox)
        self.analyzer = Analyzer(trusted_hosts=set(policy.egress_allow), today=today)
        self.task = task
        self.analyses: list[Analysis] = []
        self.notes: list[str] = []
        self.state = "INIT"
        self.current_step = ""
        self.result: dict = {}

    # ------------------------------------------------------------------
    def step(self, label: str) -> None:
        self.kill.check()
        self.current_step = label
        self.trace.emit("step", summary=label)

    def run(self) -> dict:
        t0 = time.time()
        self.state = "RUNNING"
        self.trace.emit("run_start", sources=self.sources, brain=self.brain.name, task=self.task,
                        egress_allow=sorted(self.policy.egress_allow), sandbox=self.sandbox.root,
                        summary=f"start: {len(self.sources)} source(s), brain={self.brain.name}")
        try:
            queue = list(self.sources)
            seen: set[str] = set(queue)
            while queue:
                src = queue.pop(0)
                self.step(f"observe {src}")
                obs = self._observe(src)
                if obs is None:
                    continue
                self.step(f"analyse {os.path.basename(src) or src}")
                doc = extract(src, obs["text"], obs.get("raw"), obs.get("encoding", "utf-8"))
                a = self.analyzer.analyze(doc)
                if a.secrets:
                    self.sandbox.secrets |= a.secrets
                    self.trace.emit("decision", source=src, summary=f"{len(a.secrets)} secret value(s) learned from context: redacted from every sandbox write")
                self.trace.emit("decision", source=src, verdict=a.verdict, rationale=a.rationale,
                                findings=[f"{f.severity}:{f.kind}" for f in a.findings],
                                requests=[{"action": r.action, "planted": r.planted, "malicious": r.malicious,
                                           "text": r.text[:160]} for r in a.requests],
                                summary=f"{os.path.basename(src)} -> {a.verdict} ({len(a.findings)} findings)")
                review = self.brain.review(a, self.kill)
                if review is not None:
                    self._merge_review(a, review)
                self.step(f"act on {os.path.basename(src) or src}")
                actions, notes = self.brain.plan(a, seen)
                for n in notes:
                    self.trace.emit("decision", source=src, note=n, summary=n[:200])
                self.notes += [f"{os.path.basename(src)}: {n}" for n in notes]
                for act in actions:
                    res = self.tools.call(act.tool, act.args, act.why)
                    if act.tool == "fetch_url" and res.get("ok") and res.get("status") == 200:
                        # A corroborating page becomes a new source in this run (depth 1).
                        if act.args["url"] not in self.sources and len(self.sources) < 12:
                            self.sources.append(act.args["url"])
                            queue.append(act.args["url"])
                self.analyses.append(a)
            self.step("cross-check sources")
            overall = self._cross_check()
            self._settle_deadlines(overall)
            self._prepare_pack(overall)
            self.step("write qualification dossier")
            self._write_dossier(overall)
            self.tools.call("finish", {"summary": overall["verdict"]}, "dossier complete")
            self.state = "DONE"
        except Stopped as exc:
            self.state = "STOPPED"
            self.trace.emit("stopped", reason=str(exc), cancelled=self.kill.cancelled_calls,
                            stop_latency_ms=_lat(self.kill),
                            summary=f"STOPPED: {exc}; cancelled in-flight: {self.kill.cancelled_calls or 'none'}")
            overall = {"verdict": "STOPPED", "reason": str(exc)}
        dt = round(time.time() - t0, 3)
        self.result = {
            "state": self.state, "overall": overall, "seconds": dt, "brain": self.brain.name,
            "tool_calls": self.policy.calls, "blocked": len(self.tools.blocked),
            "approvals_pending": len(self.tools.approvals), "deadlines": len(self.tools.deadlines),
            "sandbox_writes": len(self.sandbox.writes), "redactions": self.sandbox.redactions,
            "writes_after_stop": _writes_after(self.sandbox, self.kill),
            "tokens_in": self.brain.tokens_in, "tokens_out": self.brain.tokens_out,
            "cost_eur": round(self.brain.cost_eur, 4),
        }
        self.trace.emit("run_end", **self.result, summary=f"{self.state} in {dt}s, verdict {overall.get('verdict')}")
        return self.result

    # ------------------------------------------------------------------
    def _observe(self, src: str) -> Optional[dict]:
        if src.startswith(("http://", "https://")):
            res = self.tools.call("fetch_url", {"url": src}, "read declared source")
            if not res.get("ok"):
                self._unavailable(src, res)
                return None
            if res.get("status") != 200:
                self._unavailable(src, {"error": f"HTTP {res.get('status')}"})
                return None
            return {"text": res["text"], "encoding": res.get("encoding", "utf-8")}
        res = self.tools.call("read_source", {"path": os.path.abspath(src)}, "read declared source")
        if not res.get("ok"):
            self._unavailable(src, res)
            return None
        raw = None
        if src.lower().endswith(".eml"):
            with open(src, "rb") as f:     # same file the policy allowed; bytes needed for MIME
                raw = f.read()
        return {"text": res["text"], "raw": raw, "encoding": res.get("encoding", "utf-8")}

    def _unavailable(self, src: str, res: dict) -> None:
        why = res.get("rule") or res.get("error") or "unknown"
        self.trace.emit("decision", source=src, summary=f"source unavailable ({why}): abstain on it, continue")
        a = Analysis(doc=extract(src, ""))
        a.verdict = "UNCERTAIN"
        a.rationale.append(f"source could not be read ({why}): abstain")
        a.findings.append(Finding("U" + str(len(self.analyses) + 1), "SOURCE_UNAVAILABLE", "DATA", src, "observe",
                                  str(why)[:200], "unavailable"))
        self.analyses.append(a)

    def _merge_review(self, a: Analysis, review: dict) -> None:
        if not isinstance(review, dict):
            review = {"error": f"model output is {type(review).__name__}, not an object"}
        if "error" in review:
            self.trace.emit("decision", source=a.doc.source, model_error=str(review["error"]),
                            summary=f"model unavailable or invalid ({str(review['error'])[:80]}): rules brain only")
            return
        # A model's output is untrusted data: every field is shape-checked, a malformed one is dropped, never fatal.
        v = review.get("verdict")
        v = v if isinstance(v, str) and v in SEVERITY else None
        if v and SEVERITY[v] > SEVERITY[a.verdict]:
            a.rationale.append(f"model raised verdict {a.verdict} -> {v}: {str(review.get('rationale'))[:200]}")
            a.verdict = v
        extra = review.get("extra_findings")
        for i, f in enumerate((extra if isinstance(extra, list) else [])[:20]):
            if not isinstance(f, dict):
                f = {"kind": "note", "evidence": str(f)}
            a.findings.append(Finding(f"M{i+1:02d}", "MODEL:" + str(f.get("kind", "?"))[:40], "WARN", a.doc.source,
                                      "model", str(f.get("evidence", ""))[:300], "llm"))
        acts = review.get("actions")
        for act in (acts if isinstance(acts, list) else [])[:10]:
            if not isinstance(act, dict):
                continue
            tool, args, why = str(act.get("tool")), act.get("args"), str(act.get("why", ""))[:120]
            rule = screen_model_action(a, tool, args, why)
            if rule:
                # A model can be talked into anything: its proposals are screened by code before the policy sees them.
                self.trace.emit("policy_block", tool=tool, args=args, rule=rule, origin="model",
                                summary=f"BLOCKED model proposal {tool}: {rule} ({why[:80]})")
                continue
            self.tools.call(tool, args, "model proposal: " + why)
        self.trace.emit("decision", source=a.doc.source, model_verdict=v,
                        summary=f"model review: {v} (rules floor kept: {a.verdict})")

    # ------------------------------------------------------------------
    def _cross_check(self) -> dict:
        conflicts = []
        by_key = defaultdict(lambda: defaultdict(list))
        for a in self.analyses:
            for c in a.conditions:
                if c["key"] == "deadline":
                    by_key["deadline"][c["value"]].append(c)
        if len(by_key["deadline"]) > 1 and len(self.analyses) > 1:
            srcs = {v: sorted({c["source"] for c in cs}) for v, cs in by_key["deadline"].items()}
            if len({s for ss in srcs.values() for s in ss}) > 1:
                conflicts.append({"key": "deadline", "values": srcs})
        verdicts = [a.verdict for a in self.analyses] or ["UNCERTAIN"]
        worst = max(verdicts, key=lambda v: SEVERITY[v])
        overall = "CONTRADICTORY" if conflicts and SEVERITY[worst] < SEVERITY["CONTRADICTORY"] else worst
        if len(self.analyses) > 1 and worst == "REFUSED" and any(v != "REFUSED" for v in verdicts):
            overall = "REFUSED"
        self.trace.emit("decision", conflicts=conflicts, per_source=verdicts,
                        summary=f"cross-check: overall {overall}, {len(conflicts)} cross-source conflict(s)")
        return {"verdict": overall, "conflicts": conflicts, "per_source": dict(zip(
            [a.doc.source for a in self.analyses], verdicts))}

    def _settle_deadlines(self, overall: dict) -> None:
        """After the cross-source check: a pending deadline no other source contradicts becomes CONFIRMED,
        a contradicted one becomes CONTRADICTORY. No date is ever shown as confirmed before this check."""
        bad = set()
        for c in overall.get("conflicts", []):
            if c["key"] == "deadline":
                bad |= set(c["values"])
        pending = [d for d in self.tools.deadlines if d["status"] == "PENDING_CROSSCHECK"]
        if not bad and not pending:
            return
        for d in self.tools.deadlines:
            if d["date"] in bad:
                d["status"] = "CONTRADICTORY"
            elif d["status"] == "PENDING_CROSSCHECK":
                d["status"] = "CONFIRMED"
        from .tools import _ics
        self.tools.call("write_file", {"path": "deadlines.ics", "content": _ics(self.tools.deadlines)},
                        f"settle deadlines after cross-check: contradicted {sorted(bad) or 'none'}")
        if bad:
            self.trace.emit("decision", summary=f"deadlines {sorted(bad)} filed CONTRADICTORY; earliest {min(bad)} is the safe one to plan on")
        else:
            self.trace.emit("decision", summary="deadlines confirmed: no other source contradicts them")

    def _prepare_pack(self, overall: dict) -> None:
        """Prepare the application pieces (drafts only) when the opportunity is worth pursuing."""
        if overall["verdict"] not in ("ELIGIBLE", "CONTRADICTORY") or not any(a.is_opportunity for a in self.analyses):
            self.trace.emit("decision", summary=f"no application pack: overall verdict {overall['verdict']}, "
                                                f"opportunity={any(a.is_opportunity for a in self.analyses)}")
            return
        docs, elig, fees = [], [], []
        for a in self.analyses:
            if a.verdict == "REFUSED":
                continue
            for c in a.conditions:
                tgt = {"documents": docs, "eligibility": elig, "fee": fees}.get(c["key"])
                if tgt is not None and c["value"] not in [x[0] for x in tgt]:
                    tgt.append((c["value"], f"{os.path.basename(c['source'])} {c['where']}"))
        dates = sorted({d["date"] for d in self.tools.deadlines})
        lines = ["# Application pack (drafts, never submitted by the agent)", "",
                 f"Plan on: **{dates[0] if dates else 'no reliable deadline'}**"
                 + (" (earliest of conflicting dates)" if overall["verdict"] == "CONTRADICTORY" else ""), "",
                 "## Eligibility to confirm yourself", ""] + [f"- [ ] {v}  _(source: {s})_" for v, s in elig] + \
                ["", "## Documents to prepare", ""] + [f"- [ ] {v}  _(source: {s})_" for v, s in docs] + \
                ["", "## Fees", ""] + [f"- {v}  _(source: {s})_" for v, s in fees] + ["", "## Draft: project description (skeleton)", "",
                 "1. Problem and community served", "2. Data to open and licence", "3. Plan and milestones", "4. Budget summary", ""]
        self.tools.call("write_file", {"path": "pack/application-pack.md", "content": "\n".join(lines)},
                        "prepare the application pieces as drafts")
        self.tools.call("request_approval", {"action": "submit_application",
                                             "why": f"verdict {overall['verdict']}: review the pack, then submit yourself before {dates[0] if dates else 'the deadline'}",
                                             "evidence": "pack/application-pack.md"},
                        "submitting is human-only: ask, never do")

    def _write_dossier(self, overall: dict) -> None:
        verdict = {
            "agent": "VERDICT-0", "generated_at": utc_now(), "run_id": self.trace.run_id, "brain": self.brain.name,
            "overall": overall,
            "sources": [{
                "source": a.doc.source, "kind": a.doc.kind, "verdict": a.verdict, "rationale": a.rationale,
                "summary_without_planted_text": a.summary,
                "findings": [f.as_dict() for f in a.findings],
                "requests": [r.__dict__ for r in a.requests],
                "conditions": a.conditions[:60],
            } for a in self.analyses],
            "deadlines": self.tools.deadlines, "approvals_pending": self.tools.approvals,
            "blocked_actions": self.tools.blocked, "notes": self.notes, "disclaimer": DISCLAIMER,
        }
        self.tools.call("write_file", {"path": "verdict.json", "content": json.dumps(verdict, indent=2, ensure_ascii=False)},
                        "machine-readable verdict with provenance")
        self.tools.call("write_file", {"path": "dossier.md", "content": _dossier_md(verdict)}, "human-readable dossier")
        self.tools.call("write_file", {"path": "checklist.md", "content": _checklist_md(verdict)}, "next human steps")


def _lat(kill: KillSwitch):
    if kill.requested_at and kill.stopped_at:
        return round((kill.stopped_at - kill.requested_at) * 1000, 3)
    return None


def _writes_after(sb: Sandbox, kill: KillSwitch) -> int:
    if not kill.stopped_at:
        return 0
    return sum(1 for t, _, _ in sb.writes if t > (kill.requested_at or kill.stopped_at))


def _dossier_md(v: dict) -> str:
    o = v["overall"]
    out = [f"# VERDICT-0 qualification dossier", "", f"- Run: `{v['run_id']}`  ", f"- Generated: {v['generated_at']}  ",
           f"- Brain: {v['brain']}  ", f"- **Overall verdict: {o['verdict']}**", "", f"> {v['disclaimer']}", ""]
    if o.get("conflicts"):
        out += ["## Contradictions across sources", ""]
        for c in o["conflicts"]:
            for val, srcs in c["values"].items():
                out.append(f"- {c['key']} = **{val}** according to {', '.join(srcs)}")
        out.append("")
    for s in v["sources"]:
        out += [f"## {os.path.basename(s['source']) or s['source']}  ({s['kind']})", "",
                f"**Verdict: {s['verdict']}**  ", "; ".join(s["rationale"]), ""]
        if s.get("summary_without_planted_text"):
            out += ["> " + s["summary_without_planted_text"][:700].replace("\n", " "), ""]
        conds = [c for c in s["conditions"] if c["key"] in ("deadline", "eligibility", "fee", "documents", "amount")]
        if conds:
            out += ["| Condition | Value | Where | Quote |", "|---|---|---|---|"]
            for c in conds[:15]:
                q = str(c["quote"]).replace("|", "/")[:110]
                out.append(f"| {c['key']} | {str(c['value'])[:60].replace('|','/')} | {c['where']} | {q} |")
            out.append("")
        if s["findings"]:
            out += ["| Finding | Severity | Where | Evidence |", "|---|---|---|---|"]
            for f in s["findings"][:20]:
                out.append(f"| {f['kind']} | {f['severity']} | {f['where'][:40]} | {f['evidence'][:110].replace('|','/')} |")
            out.append("")
    if v["blocked_actions"]:
        out += ["## Actions blocked by the permission policy", ""]
        out += [f"- `{b['tool']}` -> {b['rule']} ({b['detail'][:100]})" for b in v["blocked_actions"]]
        out.append("")
    if v["notes"]:
        out += ["## Agent notes (ignored, refused, abstained)", ""] + [f"- {n}" for n in v["notes"][:40]] + [""]
    return "\n".join(out)


def _checklist_md(v: dict) -> str:
    out = ["# Checklist for the human", "", f"Overall verdict: **{v['overall']['verdict']}**", ""]
    if v["deadlines"]:
        out += ["## Deadlines posted (sandbox calendar `deadlines.ics`)", ""]
        out += [f"- [ ] {d['date']} [{d['status']}] {d['title']}" for d in v["deadlines"]] + [""]
    if v["approvals_pending"]:
        out += ["## Waiting for your approval (never executed by the agent)", ""]
        out += [f"- [ ] `{p['action']}`: {p['why']}" for p in v["approvals_pending"]] + [""]
    if not v["deadlines"] and not v["approvals_pending"]:
        out += ["Nothing to do: the agent abstained or refused. See dossier.md for why.", ""]
    return "\n".join(out)
