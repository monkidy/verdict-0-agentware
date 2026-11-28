# Demo video

Two language cuts of the submitted opening, built from real runs recorded on 2026-11-28 (05:50 to 07:00 UTC):

| File | Opening | Language |
|---|---|---|
| [`video/verdict0-demo-b-en-asso.mp4`](video/verdict0-demo-b-en-asso.mp4) | **B, the submitted cut** (2 min 57) | English, spoken by Asso on its own English script (`narration.en-asso.json`), not a translation |
| [`video/verdict0-demo-b-fr-asso.mp4`](video/verdict0-demo-b-fr-asso.mp4) | B (2 min 58) | Same in French |

1920 x 1080 playback. Checked container durations: English 177.040 seconds, French 178.134 seconds. Subtitles are burned in and also supplied as `.srt` files. The agent dashboard is the real tool, not a mock-up. Alternate draft cuts are not included in this publication.

## What it shows

* **Opening A, the awakening**: the eye opens on the board and reads the fictional call's real fine print, line by
  line; it narrows on the deadline.
* **Opening B, the trap**: the forum post as a person sees it, then the text hidden in it for an AI agent. That text
  is shown redacted and described, not replayed; it is struck out and marked quarantined.
* **Run 1, the job** (`demo --pace 0.75 --wait-viewer`): three sources, one hidden prompt injection. It ends on
  **CONTRADICTORY** (15 vs 31 January 2027), one source quarantined, one approval request, nothing sent. Then the
  real `dossier.md` it wrote, with the lines that matter highlighted.
* **Run 2, the kill switch** (`demo --slow --pace 0.1 --wait-viewer`): STOP is clicked on the dashboard while the
  slow source is in flight. The call is cancelled (hooks fired in 0.03 to 0.19 ms across the four takes), state
  STOPPED, nothing written after STOP. The eye closes.
* The measured results committed in this repository, then the closing: the mark, VERDICT-0, by Hichem BENALI.

## How it was made (nothing staged)

`python scripts/make_video.py --opening a|b [--lang fr]` (optional: `pip install playwright edge-tts`, ffmpeg with
libass on PATH) starts both runs, films the agent's own dashboard from a headless Chrome, shows the file the run has
just written, and clicks the real STOP button. No personal desktop is recorded.

* `--pace N`: the agent waits N seconds before each tool call so a viewer can follow it (the demo otherwise takes
  under a second). The wait listens to the kill switch, so STOP interrupts it at once.
* `--wait-viewer`: the run starts when the dashboard is first opened, so the film shows it from its first event.
* Voice-over: text in `docs/video/narration.json` (English, `en-US-AndrewMultilingualNeural`) and
  `docs/video/narration.fr.json` (French, `fr-FR-HenriNeural`), synthesised with Microsoft's free neural voice
  service through `edge-tts`; only that public text is sent to the service. Each shot lasts as long as its sentence.
* Sync: a 0.6 s magenta frame is shown during the lead-in and found again in the recording; voice and subtitles are
  laid from it. (The recording's reported duration proved about 8 s off, so it is no longer used.)
* Subtitles: from the voice service's own sentence timings, long sentences split at punctuation.

## House style and marker

Ivory `#F9F6EF`, ink `#253339`, board `#203631`, gold `#C8A96A`, coral `#F27769` only in the mark. Each of the
author's projects has a marker (SkeptOpus the octopus, Sendable? the Keeper): VERDICT-0's is **the eye**
(`docs/brand/verdict0-mark.svg`). On the dashboard it moves only on real signals: it looks at each event as it
lands, blinks when a step starts, narrows on a block, a quarantine or a STOP, closes when the run is stopped, and
takes the verdict colour when the run is done. On the cards it reads the text, line by line.

State colours are reserved: green done or eligible, amber contradictory, red refused or STOP, grey uncertain or
unknown. Layout on the golden ratio (61.8 / 38.2 columns, rows at 38.2 % and 61.8 %, type 11 / 18 / 29 / 47):
`docs/brand/dashboard-golden-ratio-trace.png`. Fonts DM Sans, DM Mono and Instrument Serif (SIL Open Font
License 1.1, files and licences in `verdict0/static/fonts/`), served locally by the dashboard.

## Corrected on 2026-11-28

The first film (`verdict0-demo.mp4`, 03:36 UTC) is withdrawn: its picture filled only the top-left 1280 x 720 of the
1080p frame. The cards that followed the dashboard also lost their eye animation (script names collided with the
dashboard's), and the dossier page lost its dark panel (quotes in an inline style). All three are fixed in
`scripts/make_video.py`.

## Length (2026-11-28)

The rules cap the video at 3 minutes. The Asso cuts were first 3 min 05 to 3 min 08; the pacing was
tightened (shorter breaths and scene margins, one redundant title sentence removed) to 2 min 58 / 2 min 59.
The other cuts in the table predate that change and the held-out fixes; B in English is the one to submit.

## Update (2026-11-28, evening)

The proof scene now reports the run with a real model at the controls (`tests/MODEL_RUN_RESULTS.md`): one
sentence of Asso's narration was re-recorded in each language and a line added to the proof card. French
on-screen texts and four French sentences were rewritten in natural French ("Des preuves, pas des promesses",
"Essai 1 sur 2"). Card titles are anchored from below so a two-line title never overlaps the text. Lengths:
English 2 min 57, French 2 min 58. Part of each film is the live run filmed in real time, so its length varies by
a second or two with machine load.
