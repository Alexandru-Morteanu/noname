# Open Doors · netcheck

### Secure networks, simply explained · R Systems Hackathon 2026

Link demo: **[https://noname-neon-six.vercel.app/](https://noname-neon-six.vercel.app/)**

**Your network is a house and every open service is a door.** Open Doors scans a network **you own**,
shows every device on it, explains each risk in plain Romanian and English, gives 1–5 fix steps in the
order that matters, and keeps a history that **proves** the score went up after a fix. It runs on your
laptop, with no account and no cloud: scan data stays there (the optional assistant, if you switch it on,
receives one finding at a time with device names removed and MAC addresses never).

<p align="center">
  <a href="docs/media/open-doors-home.mp4"><img src="docs/media/open-doors-home.gif" alt="Scrolling down the Open Doors home page: the verdict and the door, the numbers, the router story, the plans" width="760"></a>
  <br><sub>The home page, top to bottom (36 s). <a href="docs/media/open-doors-home.mp4">Full-quality video (MP4)</a></sub>
</p>

## Run it in two minutes

```bash
cd open-doors
npm install            # once (Node 20+, Python 3.9+)
npm run dev            # open http://127.0.0.1:3000
```

The app reads its data from the **netcheck** engine next to it (`../netcheck`, no Python packages to install).
Try it without scanning anything: pick a file from the Validation Set in the scan menu on Home, or drop a Test
Set on **Results**. Live scans need `nmap` and run only on your own network (see [Safety](#scanning-only-on-our-own-hotspot)).

| | What you get |
|---|---|
| **Home** | the verdict in one sentence, the score, a scroll-scrubbed door and router story |
| **Devices** | every device in plain words, a map of the network, problems labelled *Urgent / Important / When you have time* |
| **Doors** | each finding with the evidence, a plain explanation and the fix steps; an *Ask* box for questions |
| **History** | "Your home is safer than at the start", start → now, what changed since last time |
| **Scan** | your network detected, the guardrail checked first, then the live scan (one-time setup on Linux, no terminal) |
| **Results** | upload a Test Set and its answer key, generate `findings.csv` + `scores.csv`, check PASS/FAIL |
| **Report** | a printable A4 report: one-page summary, tick-box steps, a technical appendix for your IT person |

More on every screen, the settings and the optional assistant and payments: [open-doors/README.md](open-doors/README.md).

## How it works

```
nmap XML ──► netcheck (Python, rules only) ──► findings, score, history ──► Open Doors (Next.js UI)
              deterministic: same file → same CSV        each API route runs `python3 -m netcheck … --json`
```

- **Code decides, never a model.** Findings, severities and scores come from the catalog rules; the optional
  assistant only words explanations and is checked in code.
- **Validated:** the Validation Set gives **24/24 rows and 8/8 scores**, byte-identical CSVs, on every push.
- **Private by design:** MAC addresses are masked everywhere, history stays in `~/.netcheck`, the server listens on
  `127.0.0.1` only.

## The engine (netcheck CLI)

```bash
cd netcheck                                              # Python 3.9+, no dependencies, nothing to install
python3 -m netcheck validate tests/fixtures/validation   # Validation Set: 24/24 rows, 8/8 scores
python3 -m netcheck export <folder> -o out/              # findings.csv + scores.csv
python3 -m unittest discover -s tests -t .               # all tests (also run by CI on every push)
# optional `netcheck` command: pip install -e . inside a venv (Ubuntu's system Python refuses a global pip install)
```

**Analyse a scan file** (offline, no network, no admin rights):
```bash
python3 -m netcheck analyze tests/fixtures/validation/V4_legacy.xml --lang ro   # score, most dangerous device, fixes
python3 -m netcheck plan tests/fixtures/lab/lab_before.xml --lang ro            # fix plan with the score after each fix
python3 -m netcheck ask "which device is most dangerous?" <file.xml>           # questions, answered only from the scan
python3 -m netcheck report <file.xml> -o report.html                           # one-page report, print to PDF
```

**Live scan** (needs `nmap`; only on a network you own, e.g. our team hotspot `RSH-NONAME`):
```bash
python3 -m netcheck detect                     # interface, subnet, gateway
python3 -m netcheck scan                       # dry run: shows the exact nmap command, scans nothing
python3 -m netcheck scan --confirm --lang ro   # the real scan (asks for sudo for nmap only), saved to the history
python3 -m netcheck recheck <IP> --confirm     # after a fix: that one device again, what is resolved
python3 -m netcheck history diff --lang ro     # before/after: resolved findings, score trend
python3 -m netcheck history clear --yes        # delete my history
```
All commands: [netcheck/README.md](netcheck/README.md).

**JSON API for the UI** (local only): `python3 -m netcheck api`, then open http://127.0.0.1:8765/api/docs.
Its OpenAPI (Swagger) spec: [docs/api/openapi.json](docs/api/openapi.json).

## Scanning only on our own hotspot

Scanning a network without consent is a crime (Romanian Criminal Code, Art. 360). The live scan refuses, before nmap starts:
- public IPs;
- any network the laptop is not on;
- any Wi-Fi not named exactly `RSH-NONAME` (other teams' `RSH-…` hotspots included);
- any scan without `--confirm`.
- in the UI on Linux, after the one-time setup: anything but a gentle Open Doors scan of a private range is refused
  again as root by the scan helper (see [open-doors/README.md](open-doors/README.md#safety)).

## Who does what (numbered tasks, one owner each: [PLAN.md §0.5](PLAN.md))

| Owner | Owns | Next up |
|---|---|---|
| **Alexandru** (macOS) | **the whole UI** (`web/`, FR-11, accessibility), including the UI of every idea | #27 Home → #28 pages → #29 Standard results + History → #30 accessibility → #31–#36 idea UIs; backend ready: `python3 -m netcheck api` (Swagger at /api/docs) |
| **Daniil** (Windows, backup laptop) | **the LLM**: provider, privacy of what is sent, verification, template fallback | #40 summary's "LLM use" (router, multi-query, composer, judge) → #43 fallback rehearsal → #44 backup drill (#41 privacy ✅) |
| **Vlad** (Linux, scanner + demo laptop) | **quality assurance and everything else**: tests, UI QA, rehearsals, hour-20 run, releases, pitch, all non-UI non-LLM code | #45 venue subnet → #46 organizer questions → #47–#51 QA → #54 hour-20 run → #56 release |

**Innovation ideas** (fix plan with score preview, fix wizard + proof receipt, "Why do we say this?", helper card with QR, "something new", device names): every backend is done (#17–#23); Alexandru builds the UIs (#31–#36). See [PLAN.md §0.6](PLAN.md).

### To avoid doing the same work twice
1. **Check the owner** in PLAN.md §0.5 before you start anything. If it is not yours, ask its owner.
2. **The UI never re-implements** a rule, a score or a text. It calls the Python functions in PLAN.md §6.4 and the idea backends. If something is missing, ask its owner.
3. **Own branch → PR → green CI → merge into `main`**, after bringing the latest `main` into your branch. PRs that touch only docs are merged right away.
4. Write in your PR description which task numbers it closes (e.g. "closes #27").

## Where everything is
| You need | Go to |
|---|---|
| Setup, all commands, how the guardrail works | [netcheck/README.md](netcheck/README.md) |
| Proof for every requirement of the brief | [docs/process/evidence.md](docs/process/evidence.md) |
| Our hotspot lab: score **5 → 65**, a /24 in 153.9 s | [docs/process/lab-log.md](docs/process/lab-log.md) |
| Live demo commands (the 7 checks) | [docs/demo/demo-cheatsheet.md](docs/demo/demo-cheatsheet.md) |
| Pitch script, numbers, jury Q&A | [docs/demo/pitch.md](docs/demo/pitch.md) |
| Hour 20: the whole Test Set run in one command | `tools/testset-run.sh <TESTSET_DIR> rc` |
| Open questions for the organizers | [docs/process/organizer-questions.md](docs/process/organizer-questions.md) |
| The full plan, decisions and rules | [PLAN.md](PLAN.md), [CLAUDE.md](CLAUDE.md) |
