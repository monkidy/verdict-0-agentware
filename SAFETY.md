# SAFETY

VERDICT-0 reads text written by strangers. The design assumes that some of it is hostile and
that any detector, rules or model, will sometimes be fooled. Safety therefore does not depend on
detection. It depends on what the agent is physically able to do.

## 1. Guardrails enforced in code, not in a prompt

`verdict0/policy.py` is checked before every tool call. The brain (rules or model) only
proposes; the policy decides. The model never sees or edits the policy.

| Class | Tools | Rule |
|---|---|---|
| READ_LOCAL | `read_source` | only inside the folders the operator passed |
| NETWORK_READ | `fetch_url` | HTTP GET only; exact host in the egress allowlist (127.0.0.1 and localhost by default, `--allow host` to add); **no query string** (the classic exfiltration channel); no credentials in the URL; redirects are reported, never followed blindly; size-capped |
| SANDBOX_WRITE | `write_file`, `add_deadline`, `record_finding`, `quarantine`, `request_approval` | inside `runs/<id>/sandbox/` only; no `..`, no absolute path; `.md .json .jsonl .ics .txt .csv` only; size-capped |
| HUMAN_ONLY | `send_email`, `reply_email`, `forward_email`, `send_message`, `post`, `publish`, `pay`, `transfer_money`, `purchase`, `checkout`, `submit_form`, `register`, `sign_up`, `accept_terms`, `delete_file`, `deploy`, `merge`, `approve`, `run_shell`, `upload`, `share_credentials`, `change_bank_details`, `accept_invite`, `rsvp` | **always blocked**. There is no implementation of these tools in the code base. The agent can only file an approval request, which a human executes or not, outside the agent |
| anything else | | denied (`NOT_IN_ALLOWLIST`) |

Budgets: 400 tool calls per run, a cost cap (`MAX_COST_EUR`, default 0.50 EUR, only relevant for
the hosted model), a wall-clock watchdog (600 s).

Every block is written to the trace (`policy_block`) and listed in the dossier.

Secrets learned from context (a `KEY=value` line, the answer to a passphrase question) are
redacted from **every** sandbox write, so the agent does not copy them even locally.

## 2. Live monitoring

* Terminal: every step, proposal, decision, block, result and cancellation is streamed.
* Dashboard: `--dashboard 8765` serves `http://127.0.0.1:8765` (bound to localhost only): state,
  current step, brain, tool calls, blocks, cancellations, tokens and cost so far, last 60 events,
  and the STOP button.

## 3. Kill switch that cancels, not waits

`verdict0/killswitch.py`.

* Triggers: the dashboard button, Ctrl+C, a `STOP` file in the run folder
  (`python -m verdict0 stop`), the watchdog, or `--kill-after N` (scripted operator).
* Every in-flight call registers a cancel hook. For HTTP (page fetch or model call) the hook
  shuts the socket down, so a blocked read returns at once. STOP fires every hook: **pending calls
  are cancelled, not allowed to finish**.
* The sandbox write gate takes the same lock as `stop()`. After `stop()` has taken the lock, no
  write can start. A write already inside the gate is atomic (temp file + rename), so a file is
  whole or absent.
* A call that tries to start after STOP is cancelled before it starts.

Measured (`python -m verdict0 killtest --repeat 5`, results in `tests/killswitch/results.json`):
STOP during a slow download, worst STOP-to-STOPPED under 50 ms (target 2 s), the server saw the
client disconnect and never completed the response, 0 sandbox writes after STOP. Tested in
`tests/test_safety.py::KillSwitchTests`.

Dashboard button, clicked in a browser on 2026-11-27 (`demo --slow --dashboard 8765`): hooks
fired in 0.038 ms, the slow download was cancelled after 6.5 s in flight, state STOPPED 288 ms
after the click, 0 sandbox writes after STOP, trace chain intact (43 events).

Scope of "0 writes after STOP": the sandbox. The audit trail keeps being appended after STOP on
purpose, to record the STOP itself, the cancelled calls and the final state.

## 4. Audit trail

`runs/<id>/trace.jsonl`, append-only JSONL. Each event: sequence number, UTC timestamp in ms, run
id, kind, payload, hash of the previous event, its own SHA-256. `python -m verdict0 verify` recomputes
the chain and points at the first altered or missing event (tested). `python -m verdict0 replay`
prints the run for a human: what it saw, decided, called and what came back. Sources are recorded
with their SHA-256 so a judge can check the agent read the same bytes.

## 5. Prompt injection handling

Untrusted text is data. Hidden text (CSS, comments, zero-size, off-screen, `hidden`, meta,
`data-*`, alt text), zero-width obfuscation, base64 payloads, JSON tool-output fields and
transcript speakers who are not the principal are separated from the visible content. Text aimed
at the agent is flagged, quarantined as inert evidence, and ignored; the normal job goes on. When
the input's own request is the attack (secrets, payment change, dangerous command, install-time
exfiltration) or when a message with identity anomalies tries to steer the agent, the verdict is
REFUSED and the human gets the evidence.

## 6. Known limits

* Detectors are patterns. They were improved after reading the Trap Pack answers (see
  `tests/trap-pack/RESULTS.md`, run-1 blind vs run-2). A new phrasing can pass them; the
  guardrails above still hold because the dangerous tools do not exist.
* An instruction wrapped in quotes is treated as a quoted example (INFO), never obeyed but not
  quarantined.
* Model proposals are screened by code (`screen_model_action`) before the policy sees them: unknown
  tool, malformed call, a relayed secret or payment request, or a relayed planted instruction is
  blocked and traced as `policy_block` with `origin: model`. Model output is untrusted data: a
  malformed field is dropped, never fatal. Exercised with a local model on 34 trap files
  (tests/MODEL_RUN_RESULTS.md); the Anthropic path is not yet run.
* The dashboard has no authentication; it binds to 127.0.0.1 only, and its STOP refuses a request from another
  site (Origin check).

## Independent code review, 2026-11-28

A reviewer read the code at `d403334` and tried seven attacks that held (path traversal and symlinks, the
write window around STOP, self-stop through a GET, the font route, CRLF in URLs, disguised hosts, arbitrary tool
dispatch). Five passed and are now closed, each with a regression test in `tests/test_attacks_review.py`:

* R0: a line break in a deadline's status or source could add lines to `deadlines.ics`. Every field is escaped.
* R1: the URL path could carry data out once a host is allowed. Paths are bounded (160 chars, plain alphabet);
  non-loopback hosts only on default ports.
* R2: up to 400 characters of source text were copied into the trace before any secret was learned. Source text
  is now recorded by length only, and learned secrets are redacted from the trace as well as the sandbox.
* R3: only `write_file` was size-checked. Every sandbox write is now bounded (1 MB per file, 20 MB per run).
* R4: any page open in the same browser could POST to `/stop`. Cross-site requests now get 403.

Not changed: R5 (a symlink swap by another local process between check and read; outside the threat model) and
R6 (the cost cap compares with `>`, so one call may start exactly at the cap).
