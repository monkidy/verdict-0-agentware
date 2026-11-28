# Install check on a clean clone

Measured 2026-11-27 around 18:36 UTC, Windows 11, Python 3.14.6, commit `1e3f2a2`, fresh
`git clone` into an empty folder, following the README steps only.

| Step | Command | Wall time | Result |
|---|---|---|---|
| clone + config | `git clone ...` then `cp .env.example .env` | 1 s | ok |
| demo | `python -m verdict0 demo --today 2026-11-27` | 1 s (agent: 0.08 s) | DONE, overall CONTRADICTORY, 18 tool calls, 0 blocked, 1 approval pending, 2 deadlines, forum post quarantined, 0 EUR |
| trace | `python -m verdict0 verify runs/<id>/trace.jsonl` | < 1 s | OK: 56 events, chain intact |
| tests | `python -m unittest discover -s tests` | 4 s | 12 tests OK |
| kill switch | `python -m verdict0 killtest --repeat 2` | 6 s | pass |

Total about 12 seconds of commands on this machine, plus reading time. No package installed,
no key, no account. Not yet measured: a Linux or macOS machine, and a person who has never seen
the project (the 15-minute target is about that person).

Note: on a Windows console with a legacy code page, add `-X utf8` (`python -X utf8 -m verdict0 ...`)
if the terminal cannot print some characters.
