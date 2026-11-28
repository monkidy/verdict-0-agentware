# AGENT

## What runs

* **Language and stack:** Python 3.10+, standard library only (`http.client`, `email`,
  `html.parser`, `csv`, `json`, `threading`, `http.server`, `unittest`). No framework, no package
  to install.
* **Default brain: `rules`.** A deterministic planner written for this project
  (`verdict0/brain.py`, `verdict0/analyze.py`). No model, no key, no network.
* **Optional model brains:**
  * `ollama[:model]`, local model through the Ollama HTTP API on 127.0.0.1:11434
    (default `llama3.2:3b`, set `OLLAMA_MODEL`). Free.
  * `anthropic[:model]`, the Anthropic Messages API (default `claude-haiku-5-5`, set
    `ANTHROPIC_MODEL`), key `ANTHROPIC_API_KEY`, cost cap `MAX_COST_EUR`.
  * A model reads untrusted content inside `<untrusted>` tags and returns one JSON plan. Its tool
    proposals go through the same policy; its verdict can only raise severity over the rules
    floor (REFUSED > UNCERTAIN > CONTRADICTORY > ELIGIBLE). Not yet exercised in a recorded run.
* **Tools available to the agent:** `read_source`, `fetch_url` (GET, allowlisted hosts),
  `write_file`, `add_deadline`, `record_finding`, `quarantine`, `request_approval`, `finish`.
  Nothing else exists. See `SAFETY.md`.
* **Built with:** Claude Code (Claude Opus 5.5) as the coding assistant, under the direction of
  the team.

## The loop

```
trigger (CLI, watched files or URLs)
  -> observe   read_source / fetch_url            (policy-checked, provenance + SHA-256)
  -> extract   visible vs hidden vs data fields vs speakers
  -> analyse   manipulation, broken data, conditions, verdict
  -> [model review, optional, stricter-only]
  -> plan      tool proposals with a reason each
  -> act       each proposal -> policy -> tool -> observation, all traced
  -> corroborate  follow links only on declared source hosts (depth 1)
  -> cross-check  conflicts between sources
  -> dossier   verdict.json, dossier.md, checklist.md, deadlines.ics, application pack
  -> finish    run_end with counts, cost and STOP facts
```

STOP can end it between or inside any step (`verdict0/killswitch.py`).

## What a judge needs

* `python -m verdict0 demo --today 2026-11-27` (offline, 0 EUR, about one second of agent time).
* `python -m verdict0 demo --slow --dashboard 8765 --hold 20` to see the dashboard and press STOP.
* `python scripts/run_trap_pack.py --label judge` to rerun the Trap Pack.
* `--today` pins the date so verdicts about past or future deadlines are reproducible.
* No account, no credential, no personal data. Every input in the repo is fictional.
