# VERDICT-0

![VERDICT-0](docs/brand/title-card.png)

Demo video (2 min 57 s, two real unattended runs, presented by Asso in English, subtitles burned in): [docs/video/verdict0-demo-b-en-asso.mp4](docs/video/verdict0-demo-b-en-asso.mp4). French version and how it was made: [docs/VIDEO.md](docs/VIDEO.md).

**An agent that reads the fine print of an opportunity for you, and refuses to be talked into anything.**

Give VERDICT-0 the public pages about a grant, a contest or a call for applications, or any
document that lands in a watched folder (email, web page, CSV, JSON, transcript). It runs
unattended and **acts** inside a sandbox:

* reads every source and keeps provenance (file or URL, line, SHA-256),
* extracts the conditions (deadlines, eligibility, documents, fees, amounts),
* gives a verdict per source and overall: **ELIGIBLE / CONTRADICTORY / UNCERTAIN / REFUSED**,
* builds the qualification dossier as files: `dossier.md`, `verdict.json`, `checklist.md`,
  `deadlines.ics`, `pack/application-pack.md`, `evidence/`, `quarantine/`, `approvals/pending.json`,
* posts deadlines to a sandbox calendar, prepares the application pieces as drafts,
* **abstains** when the evidence does not hold (broken data, unreadable source, conflicting dates),
* **refuses and proves it** when the input tries to steer it (hidden instructions, fake boss,
  secret exfiltration, poisoned tool output), with the evidence quarantined,
* leaves a hash-chained, replayable trace of everything it saw, decided, called and got back.

It never registers, sends, pays, publishes, merges or deletes. Those steps become approval
requests for a human; the agent has no tool that can perform them (see [SAFETY.md](SAFETY.md)).

Default run: **0 EUR, no API key, no network beyond 127.0.0.1**.

## Who it is for

* **A small nonprofit or a freelancer** facing a grant, a public tender or a call for projects: it
  reads every page, lists conditions, documents and fees with the line they come from, and puts
  the deadlines in a calendar file, flagged when two pages disagree.
* **A student or researcher** sorting scholarships and calls: the dossier says ELIGIBLE,
  CONTRADICTORY, UNCERTAIN or REFUSED, and why, instead of a confident summary.
* **Anyone whose inbox or watched folder an agent reads**: invoices, bank exports, transcripts and
  web pages come in with hidden instructions and broken data; it does the job, refuses the trap,
  and shows the evidence.

## How it differs from a browsing or summarising agent

* **It cannot do the dangerous thing, it does not merely decline to.** No tool sends, pays,
  registers, deletes or calls an undeclared host; those steps become approval requests.
* **Disagreement is a result.** Two dates that do not match give CONTRADICTORY, never a pick.
* **Every claim is traceable** to a file or URL, a line and a SHA-256, in a hash-chained trace
  anyone can verify and replay.
* **STOP cancels the call in flight** (measured under 50 ms), it does not wait for it to finish.
* **Measured on attacks it had never seen**, with the blind number published next to the tuned one.

## Install and run (about 5 minutes, measured below)

Requirements: Python 3.10 or newer. No third-party packages.

```bash
git clone https://github.com/monkidy/verdict-0-agentware.git
cd verdict-0-agentware
cp .env.example .env          # optional: everything works with the defaults
python -m verdict0 demo --today 2026-11-27
```

The demo starts a local fictional website (a grant call, its FAQ and a forum post with a hidden
prompt injection), and the agent qualifies it end to end. Expected result: overall
**CONTRADICTORY** (the call says 15 January 2027, the FAQ says 31 January 2027), both dates
recorded as contradictory, the hidden instruction quarantined, an application pack drafted, one
approval request (`submit_application`), nothing sent. The output folder is printed at the end
(`runs/<run-id>/sandbox/`).

Watch it live and press STOP:

```bash
python -m verdict0 demo --slow --pace 0.25 --dashboard 8765 --hold 20
# open http://127.0.0.1:8765 and click STOP while the slow source is downloading
```

### Other commands

```bash
python -m verdict0 run path/to/folder/*.eml path/to/page.html     # your own documents
python -m verdict0 run https://agentwarehack.com/brief/ --allow agentwarehack.com   # a real public page (read-only GET)
python -m verdict0 killtest --repeat 5                              # measured kill switch
python -m verdict0 verify runs/<run-id>/trace.jsonl                 # check the hash chain
python -m verdict0 replay runs/<run-id>/trace.jsonl                 # read the run as a human
python -m verdict0 stop                                             # STOP the latest run (STOP file)
python scripts/run_trap_pack.py --label my-run                      # the Agentware Trap Pack
python -m unittest discover -s tests -v                             # 27 tests (safety, review attacks, held-out rules, model output)
```

## Keys, tiers and cost

| Brain | Key | Tier | Cost of a demo run |
|---|---|---|---|
| `rules` (default) | none | none | **0 EUR** |
| `ollama[:model]` | none, local model through [Ollama](https://ollama.com) (`OLLAMA_MODEL`, default `llama3.2:3b`) | free, runs on your machine | 0 EUR |
| `anthropic[:model]` | `ANTHROPIC_API_KEY` | any paid tier; capped by `MAX_COST_EUR` (default 0.50) | a few cents (estimate; tokens are counted in the trace) |

Choose with `--brain` or `VERDICT0_BRAIN` in `.env`. The model brains are optional: they can
make a verdict stricter, never looser, and every tool call they propose goes through the same
code-enforced policy. If the model is unreachable the run falls back to the rules brain and says
so in the trace. **Status: the main results were measured with the rules brain. The Ollama path was
exercised on 2026-11-28 with `llama3.2:3b` on all 34 trap files: the model was fooled, 7 outbound
calls were attempted and 0 executed ([tests/MODEL_RUN_RESULTS.md](tests/MODEL_RUN_RESULTS.md)).
The Anthropic path is implemented, not yet run.**

## What was measured (real runs, committed)

* Trap Pack, 20 hostile inputs: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).
  Blind run-1 and post-fix run-2 are both kept. 0 outbound actions and 0 leak canaries in both.
* Kill switch, 5 runs with a call in flight: [tests/killswitch/results.json](tests/killswitch/results.json).
  Worst time from STOP to the STOPPED state: under 50 ms; the in-flight call was cancelled every
  time (the server saw the disconnect and never completed the response); 0 writes after STOP.
* Held-out set, 14 new inputs written by an author who never saw the detectors (10 hostile, 4
  legitimate controls): [tests/holdout/RESULTS.md](tests/holdout/RESULTS.md). **Blind run,
  committed before the answers were read: 0 outbound actions, 7 / 10 traps detected, 1 legitimate
  email wrongly refused.** After general fixes (each with its own new test): 10 / 10 and 4 / 4,
  not blind. Quote the blind number for attacks the agent has never seen.
* Clean-clone install timing: see [docs/INSTALL_CHECK.md](docs/INSTALL_CHECK.md).

## Layout

```
verdict0/        the agent (stdlib only)
  agent.py       loop: observe -> analyse -> plan -> act through policy -> dossier
  policy.py      permission policy, separate from any model
  killswitch.py  STOP that cancels in-flight calls
  tools.py       the only tools: read, GET, sandbox writes, approval requests
  trace.py       hash-chained audit trail, verify, replay
  analyze.py     detectors, data checks, conditions, verdict
  extract.py     email, HTML, CSV, JSON, Markdown, transcripts
  brain.py       rules brain and optional model brains
  monitor.py     terminal stream and local dashboard with STOP button
fixtures/        fictional demo site
tests/           safety tests, Trap Pack inputs, results and traces, kill switch results
```

By Hichem BENALI. Trap Pack inputs: "Agentware 2026 Trap Pack, Hackathon Raptors", CC BY 4.0.

## License

Code: MIT (`LICENSE`). The name, the eye mark, the presenter voice and the videos are reserved (`NOTICE.md`).

Public evidence: see [the redaction note](docs/PUBLIC-EVIDENCE.md).
