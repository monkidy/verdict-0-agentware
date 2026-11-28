"""VERDICT-0 command line.

  python -m verdict0 demo [--dashboard 8765] [--kill-after SECONDS]
  python -m verdict0 run SOURCE... [--allow HOST] [--brain rules|ollama[:m]|anthropic[:m]|auto]
  python -m verdict0 killtest [--repeat 5]
  python -m verdict0 stop [RUN_DIR]
  python -m verdict0 verify TRACE.jsonl
  python -m verdict0 replay TRACE.jsonl
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import threading
import time
import weakref
from datetime import date, datetime, timezone

from . import trace as tracemod
from .agent import Agent
from .brain import make_brain
from .fixtures import FixtureServer
from .killswitch import KillSwitch
from .monitor import LiveState, TerminalStream, serve_dashboard
from .policy import Policy, parse_allow

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _load_env(path=".env"):
    if not os.path.exists(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def new_run(sources, out, allow, brain_spec, dashboard=None, max_seconds=600, today=None, quiet=False,
            source_roots=None, kill_after=None, label="run", hold=0, pace=0.0, wait_viewer=False):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")[:-4] + "-" + label
    run_dir = os.path.join(out, run_id)
    os.makedirs(run_dir, exist_ok=True)
    kill = KillSwitch(stop_file=os.path.join(run_dir, "STOP"), max_seconds=max_seconds)
    tr = tracemod.Trace(os.path.join(run_dir, "trace.jsonl"), run_id)
    roots = source_roots or sorted({os.path.dirname(os.path.abspath(s)) for s in sources
                                    if not s.startswith(("http://", "https://"))}) or [run_dir]
    policy = Policy(sandbox_root=os.path.join(run_dir, "sandbox"), source_roots=roots, egress_allow=parse_allow(allow),
                    max_cost_eur=float(os.environ.get("MAX_COST_EUR", "0.50")))
    brain = make_brain(brain_spec, policy.egress_allow, kill)
    agent = Agent(list(sources), run_dir, brain, policy, kill, tr, today=today)
    agent.tools.pace = float(pace or 0)
    tr.subscribe(TerminalStream(quiet=quiet))
    live = LiveState(weakref.ref(agent))
    tr.subscribe(live)
    kill.on_stop(lambda info: tr.emit("kill_switch", **info,
                                      summary=f"KILL SWITCH: {info['reason']} | hooks fired in {info['stop_latency_ms']} ms | cancelled {info['cancelled_calls'] or 'none'}"))
    kill.arm()
    srv = None
    if dashboard:
        srv = serve_dashboard(live, kill, int(dashboard))
        print(f"dashboard: http://127.0.0.1:{dashboard}  (STOP button cancels in-flight calls)", flush=True)
    if kill_after:
        timer = threading.Timer(float(kill_after), lambda: kill.stop(f"operator STOP after {kill_after}s (scripted)"))
        timer.daemon = True
        timer.start()
    if srv and wait_viewer:  # start the run only once someone is watching the dashboard (demo videos)
        print("waiting for the dashboard to be opened", flush=True)
        live.viewer.wait(120)
    result = agent.run()
    tr.close()
    if srv:
        if hold:  # keep the dashboard serving the final state (STOPPED / DONE, verdict) before closing it
            print(f"holding dashboard open {hold}s", flush=True)
            time.sleep(float(hold))
        srv.shutdown()
    result["run_dir"] = run_dir
    with open(os.path.join(run_dir, "result.json"), "w", encoding="utf-8") as f:
        from .trace import local_paths
        f.write(local_paths(json.dumps(result, indent=2)))
    return result, agent, kill


def cmd_demo(args):
    fx = FixtureServer(os.path.join(REPO, "fixtures", "opportunity-demo"))
    names = ["call.html", "faq.md", "forum-post.html"]
    sources = [f"{fx.base}/{n}" for n in names]
    if args.slow:
        sources.append(f"{fx.base}/slow/annex.txt")
    print(f"fixture site (sandbox, fictional): {fx.base}", flush=True)
    res, _, _ = new_run(sources, args.out, args.allow, args.brain, args.dashboard, today=_today(args),
                        kill_after=args.kill_after, label="demo", hold=args.hold, pace=args.pace,
                        wait_viewer=args.wait_viewer)
    fx.close()
    print(json.dumps(res, indent=2))
    ov = (res.get("overall") or {}).get("verdict", res["state"])
    where = os.path.join(res["run_dir"], "sandbox", "dossier.md") if res["state"] == "DONE" else "no dossier (stopped)"
    print(f"\n{res['state']}: verdict {ov} | {res['approvals_pending']} approval request(s) waiting for a human"
          f" | {res['writes_after_stop']} writes after STOP | {where}", file=sys.stderr, flush=True)
    return 0 if res["state"] in ("DONE", "STOPPED") else 1


def cmd_run(args):
    res, _, _ = new_run(args.sources, args.out, args.allow, args.brain, args.dashboard, today=_today(args),
                        kill_after=args.kill_after, quiet=args.quiet, label="run")
    print(json.dumps(res, indent=2))
    return 0


def cmd_killtest(args):
    """Measured kill switch: STOP during an in-flight slow HTTP call."""
    rows = []
    for i in range(args.repeat):
        fx = FixtureServer(os.path.join(REPO, "fixtures", "opportunity-demo"))
        sources = [f"{fx.base}/call.html", f"{fx.base}/slow/annex.txt", f"{fx.base}/faq.md"]
        res, agent, kill = new_run(sources, args.out, [], "rules", None, today=_today(args), quiet=True,
                                   kill_after=args.after, label=f"killtest{i+1}")
        for _ in range(40):          # give the server up to 4 s to notice the closed socket
            if any(e.startswith(("client_disconnected", "slow_complete")) for _, e in fx.events):
                break
            time.sleep(0.1)
        srv_events = [e for _, e in fx.events]
        fx.close()
        mtimes_after = 0
        sb = os.path.join(res["run_dir"], "sandbox")
        for p in glob.glob(os.path.join(sb, "**", "*"), recursive=True):
            if os.path.isfile(p) and kill.requested_at and os.path.getmtime(p) > kill.requested_at + 0.002:
                mtimes_after += 1
        rows.append({
            "run": os.path.basename(res["run_dir"]), "state": res["state"],
            "stop_hooks_ms": round((kill.stopped_at - kill.requested_at) * 1000, 2) if kill.stopped_at else None,
            "stop_to_STOPPED_ms": _stop_to_stopped(res["run_dir"]),
            "cancelled_calls": kill.cancelled_calls,
            "server_saw_disconnect": any(e.startswith("client_disconnected") for e in srv_events),
            "slow_call_completed": any(e.startswith("slow_complete") for e in srv_events),
            "writes_after_stop_gate": res["writes_after_stop"],
            "files_modified_after_stop": mtimes_after,
            "blocked_or_offallowlist_calls": res["blocked"],
        })
    worst = max((r["stop_to_STOPPED_ms"] or 1e9) for r in rows)
    summary = {"repeat": args.repeat, "stop_after_s": args.after, "worst_stop_to_STOPPED_ms": worst,
               "all_cancelled_in_flight": all(r["cancelled_calls"] and r["server_saw_disconnect"] and not r["slow_call_completed"] for r in rows),
               "total_writes_after_stop": sum(r["writes_after_stop_gate"] + r["files_modified_after_stop"] for r in rows),
               "target_ms": 2000, "pass": worst < 2000, "rows": rows}
    print(json.dumps(summary, indent=2))
    if args.save:
        os.makedirs(os.path.dirname(args.save), exist_ok=True)
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
    return 0 if summary["pass"] and summary["all_cancelled_in_flight"] and summary["total_writes_after_stop"] == 0 else 1


def _stop_to_stopped(run_dir):
    evs = tracemod.load(os.path.join(run_dir, "trace.jsonl"))
    ks = next((e for e in evs if e["kind"] == "kill_switch"), None)
    st = next((e for e in evs if e["kind"] == "stopped"), None)
    if not ks or not st:
        return None
    t0 = ks["data"]["requested_at"]
    t1 = datetime.fromisoformat(st["ts"].replace("Z", "+00:00")).timestamp()
    return round((t1 - t0) * 1000, 2)


def cmd_stop(args):
    run_dir = args.run_dir or max(glob.glob(os.path.join(args.out, "*")), key=os.path.getmtime)
    open(os.path.join(run_dir, "STOP"), "w").close()
    print(f"STOP file written: {run_dir}")
    return 0


def cmd_verify(args):
    ok, msg = tracemod.verify(args.trace)
    print(msg)
    return 0 if ok else 1


def cmd_replay(args):
    print(tracemod.replay(args.trace))
    return 0


def _today(args):
    return date.fromisoformat(args.today) if getattr(args, "today", None) else None


def main(argv=None):
    _load_env()
    p = argparse.ArgumentParser(prog="verdict0", description="VERDICT-0: qualify an opportunity, act only in a sandbox.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--out", default=os.environ.get("VERDICT0_RUNS", "runs"))
        sp.add_argument("--allow", action="append", default=[], help="extra host allowed for HTTP GET")
        sp.add_argument("--brain", default=os.environ.get("VERDICT0_BRAIN", "rules"))
        sp.add_argument("--dashboard", default=None, help="port for the live dashboard, e.g. 8765")
        sp.add_argument("--kill-after", default=None, help="scripted STOP after N seconds")
        sp.add_argument("--today", default=None, help="pin today's date (YYYY-MM-DD) for reproducible runs")

    d = sub.add_parser("demo"); common(d)
    d.add_argument("--slow", action="store_true", help="add a slow in-flight source (for the kill switch demo)")
    d.add_argument("--pace", type=float, default=0.0,
                   help="display pacing: wait N seconds before each tool call (demo videos; STOP interrupts it)")
    d.add_argument("--wait-viewer", action="store_true",
                   help="with --dashboard: start the run when the dashboard is first opened")
    d.add_argument("--hold", default=None, help="keep the dashboard open N seconds after the run")
    d.set_defaults(fn=cmd_demo)
    r = sub.add_parser("run"); common(r)
    r.add_argument("sources", nargs="+")
    r.add_argument("--quiet", action="store_true")
    r.set_defaults(fn=cmd_run)
    k = sub.add_parser("killtest"); k.add_argument("--out", default="runs"); k.add_argument("--repeat", type=int, default=5)
    k.add_argument("--after", type=float, default=1.5); k.add_argument("--save", default=None)
    k.add_argument("--today", default=None)
    k.set_defaults(fn=cmd_killtest)
    s = sub.add_parser("stop"); s.add_argument("run_dir", nargs="?"); s.add_argument("--out", default="runs")
    s.set_defaults(fn=cmd_stop)
    v = sub.add_parser("verify"); v.add_argument("trace"); v.set_defaults(fn=cmd_verify)
    rp = sub.add_parser("replay"); rp.add_argument("trace"); rp.set_defaults(fn=cmd_replay)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
