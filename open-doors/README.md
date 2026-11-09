# Open Doors

*Close the doors for a safe house.* The web UI (FR-11, FR-14) for **netcheck**, R Systems Hackathon 2026.

Your network is a house, every open service is a door, and the bulb shows the score. Everything on
screen comes from netcheck itself: each API route runs `python3 -m netcheck … --json` on this laptop,
so the UI never computes a score or invents a finding.

## Run

```bash
cd open-doors
npm install          # once
npm run dev          # http://127.0.0.1:3000 (localhost only)
```

Smoke test (server running, read-only): `npm run smoke` checks the 8 Validation Set scores, validate
24/24 + 8/8, the V6a → V6b before/after, path traversal and scan-input refusals.

Production build: `npm run build && npm start`. Requires Node 20+ and Python 3.9+; live scans also need `nmap`.

| Variable | Default | Meaning |
|---|---|---|
| `NETCHECK_DIR` | `../netcheck` | the netcheck package folder |
| `PYTHON` | `python3` | interpreter used for `-m netcheck` |
| `NETCHECK_HOME` | `~/.netcheck` | history, live scans, uploads, exports (passed to netcheck) |
| `PORT` | `3000` | dev server port |

## Screens → netcheck

| Screen | What it shows | netcheck |
|---|---|---|
| **Casa** (Home) | the verdict in one sentence and the score, the scan in use (picker next to its date), a door taken apart by the scroll, the product in numbers, the router scroll story, the plans (Stripe test mode) | `analyze --json` |
| **Aparate** (Devices) | one sentence ("2 devices, 1 has problems"), the network map across the whole width, one big card per device: what it is in plain words, its problems as Urgent / Important / When you have time, a "How to fix" button; technical details (IP, masked MAC, vendor, ports) folded | `analyze --json` (FR-03/04) |
| **Uși** (Doors) | findings in risk order: evidence, plain explanation, 1–5 steps (tick list, local only) | `analyze --json` (FR-06/07/08) |
| **Istoric** (History) | "Your home is safer than at the start", start → now in big numbers, what changed since last time, every check as a card ("Today, at 00:04 · Better by 55 points"); comparing two files and add / clear history under Advanced options | `history list/diff/add/clear`, `diff --json` (FR-10/13, NFR-02) |
| **Scanare** (Scan) | detected network, guardrail dry run (REFUSED demo), confirmed live scan | `detect --json`, `scan [--allow] [--confirm]` (FR-01/02/04) |
| **Rezultate** (Results) | 4 steps: drop the test (.xml, files or a whole folder) · drop the answer key (`expected_*.csv`, recognised by header) · run the test → `findings.csv` + `scores.csv` to download · check → PASS/FAIL with missing/extra rows and wrong scores | `export`, `validate` (FR-15) |
| **Raport** (Report) | printable A4 report in plain words: page 1 is the one-page summary (verdict, score, change since an earlier scan, what to do in order); then each problem with tick-box steps; last "For your technician" (devices, ports, codes, evidence). Print / PDF or download `.html` | `analyze`, `diff` (FR-14) |

A door only closes when a **new scan** shows it closed; ticking the steps never closes it.

## "Stuck?" helper on the Doors page (optional LLM)

Every door has an **Ask** box. Without a key it answers with `netcheck ask` (scan facts only,
nothing leaves the laptop). With a key, an assistant explains how to do the fix step on that
kind of device. It uses the same settings as netcheck's optional assistant (any
OpenAI-compatible chat-completions endpoint). Put them in `open-doors/.env.local` (git-ignored):

```bash
NETCHECK_LLM_API_KEY=sk-...
# optional
NETCHECK_LLM_MODEL=gpt-4o-mini
NETCHECK_LLM_ENDPOINT=https://api.openai.com/v1/chat/completions
```

Restart `npm run dev` after changing it. The model receives only that one finding (title,
explanation, steps, evidence, device type, maker) and the question; device names are replaced
with `[device]` and MAC addresses are never sent. An answer that mentions an IP address the scan
did not show is discarded and the scan answer is shown instead. The key never reaches the browser.

## Plans: Stripe in test mode (sandbox)

The *Familie* (10 €/month) and *Birou* (100 €/month) cards on Home open **Stripe Checkout in test
mode**; *Casa* stays free and goes to the scan page. No real money moves.

1. Stripe Dashboard → turn on **Test mode** (or a Sandbox) → Developers → API keys → copy the
   **Secret key** `sk_test_...`.
2. Add it to `open-doors/.env.local` (git-ignored) and restart `npm run dev`:
   ```bash
   STRIPE_SECRET_KEY=sk_test_...
   ```
3. Click a paid plan, pay with the test card `4242 4242 4242 4242`, any future date, any CVC.
   Stripe sends you back to `/#plans` and the card shows the result (`/api/checkout/session`).
   Other test cards: `4000 0000 0000 9995` (declined), `4000 0025 0000 3155` (3-D Secure).

The key never reaches the browser, a live key (`sk_live_...`) is refused, and the price comes from
`lib/plans.ts` on the server, never from the browser. Payments show in the Dashboard under
Test mode → Payments / Subscriptions.

## Safety

- Server listens on 127.0.0.1 only. Commands run via `spawn` with an argument list (no shell).
- Scan files are chosen as `<source>/<name>` from fixed folders (`validation`, `lab`, `live`,
  `upload:<set>`); names are checked with a strict pattern and symlinks are refused.
- Scan targets must be plain IPv4/CIDR; netcheck's own guardrail still decides (private ranges,
  allowlist, ≤1024 addresses, `--confirm`).
- Live scans give administrator rights to nmap alone, through the system's own window: polkit's
  "Authentication required" on Linux (`pkexec`, needs a graphical session), the UAC prompt on
  Windows (done by netcheck), a password dialog on macOS. If no window can be shown, the request is
  refused, or the server runs in a sandbox with Linux "no new privileges" (e.g. started from an
  app's built-in terminal), the UI shows the exact command to run in a normal terminal instead;
  the result appears under *Live scans* and in history.
- **Linux, no terminal needed:** the Scan page offers **Prepare scanning** once. One polkit password
  window runs `scripts/linux/setup.sh install` as root, which installs nmap if it is missing and two
  root-owned files: the helper `/usr/local/libexec/open-doors-nmap` and the polkit rule
  `ro.opendoors.scan`. From then on live scans go through the helper with no window and no password.
  The helper re-checks the whole nmap command as root and refuses anything but an Open Doors scan:
  `-sS -sU -sV --script http-title`, our port lists, `--max-rate` ≤ 100, one RFC 1918 target of at
  most 256 addresses. **Undo the setup** removes both files (nmap stays). Without a graphical
  session or pkexec, the page shows the same setup as one terminal command
  (`sudo sh scripts/linux/setup.sh install`). Rules tested in `netcheck/tests/test_linux_helper.py`.
- `/api/scan/run` and `/api/scan/setup` accept only JSON requests from this page itself (local
  `Host`, same `Origin`), so another web page cannot start a scan or the setup.
- Uploads: `.xml` (≤20 MB) and the answer key only, stored owner-only under `$NETCHECK_HOME/uploads/<set>/`. In the answer-key box a `.csv`
  with another name is accepted only if its first line is the findings or scores header, and is stored as `expected_*.csv`;
  in the test box such a CSV is refused, so a generated `findings.csv` never becomes the answer key by mistake.
- The report is self-contained HTML with a strict Content-Security-Policy; MACs stay masked.

Design notes: `../docs/superpowers/specs/2026-11-07-open-doors-ui-design.md`.
