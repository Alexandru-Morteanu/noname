# netcheck UI plan (FR-11) — screens, elements, behaviour

Status: **proposal for approval**, 2026-11-07. Owner of the UI is Alexandru (PLAN.md §0.5);
this is a design proposal Daniil drafted with the `frontend-design` + `better-ui` skills, to be
handed over / agreed before any `web/` code. Target build: **Python + Streamlit** (see §8).

The contract is the brief. The UI never computes a finding, a score or a text — it renders what the
Python backend already returns (`report.analysis_to_dict`, `report.fix_plan`, `qa.answer`,
`history.diff`, `explain.helper_card`, `report.new_things`). One source of truth, so the UI and the
CSV can never disagree (PLAN.md principle 5).

---

## 1. Who it is for, and the one job

Non-technical people: a parent, a grandparent, a small-business owner. They do not know what a port
is. The brief's test (Ease of use, 20%): **a juror, unaided, finds the most dangerous device and the
first thing to do, in under 30 seconds.** Everything below serves that sentence first.

## 1.5 Visual reference (approved direction — the clean version)

The agreed look is the lean home screen rebuilt as a live mockup in `docs/design/ui-mockup.html`
(open in a browser). The earlier, busier draft is kept as
`docs/design/netcheck-home-screen-v1-detailed.pdf` / `ui-mockup-v1.html` for contrast — we moved
**away** from it. The design principle the clean version locks in: **show only the most important
things; cut every panel that isn't essential.** Concretely, compared with the busy draft it drops the
score breakdown list, the "how is this counted?" footnote, the full numbered fix plan on Home, the
points progress bar, and the proof-of-fixes chart on Home. Those still exist — but on their own
screens, one click away — so Home stays a single, calm, scannable page.

> Note: the clean reference PDF the user supplied is not stored in the repo (it was lost before it
> was committed); `ui-mockup.html` is the faithful rebuild of it and is the canonical visual
> reference now, together with the three documented screens below (home, fix, helper card).

Key moves it locks in:
- **Palette:** cool light-grey canvas, white cards with soft shadows (no heavy borders), **royal
  blue** for the one primary action, risk states as **flat tints** — vermilion / amber / green —
  never the cream-terracotta or dark-acid-green AI defaults. Friendly geometric sans (Poppins-like).
- **One bold moment:** the "Fix this first" hero, with the score donut folded into its left side.
  Nothing else on the page competes with it.
- **The house is flat tinted room chips** (name + "Fix today · 2 open doors"), not bordered cards
  with inner door lists. The unknown device is a dashed chip; the safe device is a green chip.
- **Generous whitespace**; every risk state is still icon + word + colour; tabular score numbers.

## 2. Design principles for this UI (what keeps it un-bloated)

1. **One bold element, everything else quiet.** The hero is a single safety-score dial with a plain
   verdict. No second hero, no competing accent.
2. **Plain words, never jargon, as the default surface.** "A camera anyone on your Wi-Fi can watch,"
   not "CAMERA_STREAM_EXPOSED". The code is available on demand, never first.
3. **Progressive disclosure.** Home answers the jury question with no scrolling. Detail (evidence,
   the catalog code, the raw scan line) is at most two clicks away, never on the first screen.
4. **Colour is never the only signal** (NFR-08): every risk state carries an icon + a word as well as
   a colour. Red/amber/green always ship with a lock icon and a label.
5. **No templated tells** (frontend-design): no all-caps eyebrows, no `01 / 02 / 03` markers unless a
   real sequence (the fix wizard is the one real sequence), no middle-dot meta strings, no gradient
   vanity number, no identical-card SaaS grid.
6. **Accessibility is a floor, not a feature** (NFR-08): ≥16px body text, WCAG AA contrast, full
   keyboard use with a visible focus ring, `lang` set to the active language, reduced-motion honoured.

## 3. Global shell (on every screen)

- **Top bar (slim):** product name "netcheck" with a small lock mark · a **source picker** (which scan
  am I looking at — a file, or a live scan) · a **RO / EN** toggle (remembered) · a theme toggle.
- **Left nav (or a top segmented control on mobile):** Home · Devices · History · Report. Icons use
  `currentColor`, outline by default, filled when selected (better-ui). At most four destinations —
  resist adding more.
- **No persistent chrome beyond that.** No breadcrumb bars, no decorative banners.

## 4. Screens

### 4.1 Home — "which device is most dangerous, and what first?"
One calm, scannable page. Only the essentials; everything deeper is one click away. Top to bottom
(see the mockup):
1. **Slim top bar:** logo · scan picker ("Home Wi-Fi · today, 10:42") · EN/RO · a settings icon.
2. **Change-alert banner** (FR-13): one short line — "New device on your Wi-Fi. Is it yours?" with a
   single "Take a look" button. Shown only when the latest diff has a new device or opened port.
   From `history.diff`.
3. **Hero — the one bold moment** (score + "Fix this first" in a single card):
   - **Score** (left): the 0–100 donut with "of 100" under it and the band pill below (At risk /
     Needs attention / Good). Band from `report.score_band`; the "any high finding caps the shown
     band at Needs attention" display rule still applies. No breakdown list, no footnote here.
   - **Fix this first** (right, I1): the blue "FIX THIS FIRST" eyebrow, the one plain-language
     headline ("Anyone on your Wi-Fi can watch your living-room camera."), one sentence that folds in
     the effort **and** the score preview ("About 5 minutes, and your score goes from 30 to 50"), and
     two buttons: **Start the fix** (→ the fix screen, §4.3) and **Ask my helper** (→ the helper
     card, §4.3b). From `report.fix_plan(...)[0]` + `explain_finding`.
4. **"Your home"** — the house of flat room chips (§4.2b), with "6 devices · most dangerous first".
5. **"Then do these"** — only the **next three** fixes (title · time · +points) and a **"See all 7
   fixes"** link to the full plan screen (§4.4b). From `report.fix_plan(...)[1:4]`.
6. **Ask** — a single slim input ("Ask anything, like: is my printer safe?") + Ask button (§5).
7. **One-line footer:** "Everything stays on this computer. Answers use only what the scan found."

That is the whole Home. The score breakdown, the full fix plan with its progress bar, and the
proof-of-fixes trend are **not** on Home — they live on their own screens (§4.4b, §4.5), reachable
from "See all 7 fixes" and the history view.

### 4.2 Devices — one row per device, worst first
A calm list (not a card grid). Each row: device-type icon, friendly name, IP, masked MAC, a risk
badge (dot + word), and the count of findings. Sorted by `risk_points` desc. Clicking a row opens the
device detail. Unknown devices get the "Do you recognise it?" prompt (idea I7, name-your-devices).
Data: `analysis_to_dict.hosts`.

### 4.2b "Your home" — the house of room chips (on Home)
The signature element, kept lean. A drawn roof over a grid of **flat colour-tinted chips**, one per
device, worst-first. Each chip is just an icon, the friendly name, and a one-line status in its risk
colour — "Camera · Fix today · 2 open doors", "Router · Fix this week · 2 open doors", "Ana's laptop
· Safe · no open doors". No borders, no inner door lists, no per-finding rows (that detail lives on
the device/fix screen). The **unknown device** is a dashed chip ("Unknown device · new · Is it
yours?", idea I7). Tapping a chip opens that device's fix screen (§4.3). A **List** alternative is
available from settings for anyone who prefers a plain table. Data: `analysis_to_dict.hosts` +
per-device finding counts; the status line is "urgency · N open doors".


### 4.3 Fix screen — open by "Start the fix" or by tapping a device (reference screen 2)
The main working screen, matching the reference. Top: "← Back to your home · Fix 1 of 7 ·
Living-room camera · 192.168.1.40 · EN/RO". A "Fix today · +20 points" pill, then the plain-language
fix title ("Put a password on the camera's live video"). Three stacked cards plus a side panel:
- **"What's wrong, in plain words"** — the two-sentence explanation (`finding.explanation`) with the
  everyday comparison in a callout (I8, `finding.analogy`) and a **"Read it to me"** button (I6).
- **"Do these N steps"** — the numbered fix steps as a checklist with sub-hints, a "2 of 3 done ·
  about 5 minutes" progress line, and "Stuck? Send this to someone who can help" (→ helper card).
  From `finding.fix_steps`. The one place numbered markers are correct, because it is a real sequence.
- **"Why do we say this? What the scan found"** (I4): plain fields — Device / Door (port) / State /
  Service — then "Rule used: CAMERA_STREAM_EXPOSED … From the official finding catalog, not from AI."
  and the source file. Data: `analysis.why.why(finding, scan)`.
- **Side panel "Prove it's fixed"** (I2): a progress bar, "Step N of M", a line explaining the
  recheck, and a blue **"Check if it's fixed"** button that runs `recheck` on that one device; on a
  closed door it issues the proof receipt. Data: `recheck`, `history.proof_receipt`.

### 4.3b "Ask my helper" card — two layers + QR (reference screen 3, I3)
Opened from "Ask my helper" / "Stuck?". A single printable card:
- Header "Help request" + date, a plain greeting headline, "From: [YOUR NAME]".
- **"IN PLAIN WORDS"** (peach callout): the owner-facing sentence.
- **"FOR THE HELPER"**: Device / Finding / Evidence / Suggested fix / Check after
  (`sudo netcheck recheck 192.168.1.40 --confirm`) / Scan — the technical layer, **MAC masked**.
- A **QR code** holding the text of the card (no web link — drawn client-side from a vendored JS lib,
  no CDN) and "Send it from your phone" instructions.
- Footer "No passwords included. Device addresses are partly hidden." and **Print / Copy text /
  Bigger QR code**. Data: `explain.helper_card` (plain + technical layers, hostnames already
  redacted from anything that leaves the machine).

### 4.4b "See all 7 fixes" — the full ordered plan (its own screen, I1)
Reached from Home's "See all 7 fixes". The whole `fix_plan`, worst-value-first: each row is the
plain-language fix title, device · urgency, the effort ("5 min · camera app"), the running gain
("+20 → 50"), and a **Start** button that opens the fix screen (§4.3). Kept off Home to keep Home
lean. (The busy draft's points progress bar is optional here, not on Home.) Data: `report.fix_plan`.

### 4.5 History — before / after over time (its own screen)
- A simple score-trend (bars or line, with the numbers written as text, not colour-only) — this is
  where the "Proof of your fixes" chart lives, off Home.
- A list of past scans; pick any two to compare.
- The **diff** view: resolved (green, ✓) and new (amber, !) findings, new/removed devices, opened/
  closed ports, and **change alerts** (FR-13) for anything new. Data: `history.load_all`,
  `history.diff`. The **"something new"** plain-language summary (I5) sits at the top: "Your new
  camera opened a video stream anyone on your Wi-Fi can watch." Data: `report.new_things`.
- A **receipt** callout for each proven fix ("old Telnet login closed, checked by a new scan. +20
  points"). Data: `history.proof_receipt`.

### 4.6 Report (FR-14)
The existing one-page HTML report (`report.html_report.render_report`) shown inline, with a
**"Save as PDF"** hint (print CSS). The UI links to it; it is already built.

### 4.7 Import & settings
- **Import a scan file** (drag-drop or picker) with a plain error for a broken file (live check 5):
  "This file isn't a scan we can read" — never a stack trace.
- **RO / EN** switch (also in the top bar).
- **Delete my history** (NFR-02): one button → confirm → `history.clear_history()`. The one-click
  privacy control the brief asks for.

## 5. The question box (FR-12) — present but not the hero
A single, always-reachable **"Ask about your network"** input (bottom of Home, or a small launcher).
Plain questions → `qa.answer` (deterministic, grounded). It shows the answer, the "based on: ip:port"
provenance, and — only if `NETCHECK_LLM_API_KEY` is set — an optional warmer rewording (D4 polish,
hostnames redacted before leaving the machine). When the scan cannot answer, it says so plainly.
Never the first thing on screen; discoverable, not dominant.

## 6. What the UI must NOT do (scope guard)
- Never re-implement a rule, a score, a severity, or an explanation — only render backend output.
- Never show a raw MAC (always `mac_masked`), never a raw hostname off-device (D4 redaction), never a
  stack trace.
- Never let colour be the only signal.
- Never scan from the UI without the same guardrail path the CLI uses (`scan`/`recheck` stay guarded).

## 7. Backend functions the UI calls (already built)
| UI need | Backend |
|---|---|
| Home score, device list, findings, both languages | `report.analysis_to_dict(analysis, gateway)` |
| Most dangerous / first fix | `report.most_dangerous_host`, `report.first_fix` |
| Fix-this-first plan with score preview (I1) | `report.fix_plan(analysis, lang, gateway)` |
| Question box (FR-12) + optional polish (D4) | `qa.answer`, `qa.polish` |
| "Why do we say this?" (I4) | `analysis.why.why(finding, scan)` |
| Helper card + QR text (I3) | `explain.helper_card(finding, host, lang)` |
| History list / diff / alerts (FR-10/13) | `history.load_all`, `history.diff` |
| "Something new" (I5) | `report.new_things(diff, lang)` |
| Proof receipt (I2) | `history.proof_receipt(scan, recheck)` |
| One-page report (FR-14) | `report.html_report.render_report` |
| Delete my history (NFR-02) | `history.clear_history` |
| Live scan / recheck (guarded) | `scan` / `recheck` CLI paths |

## 8. Why Streamlit, and the one caveat
Streamlit fits: pure Python (same language as the whole backend, zero JS build), fast to assemble,
renders server-side on `127.0.0.1`. It calls the functions in §7 directly — no REST layer needed.

**Caveat to decide before building:** PLAN.md §3 names the UI as "Flask or stdlib `http.server`,
server-rendered, with a `Host` check against DNS rebinding and strict autoescaping." Streamlit is a
reasonable substitute but it is a **new third-party dependency** (the CLI is deliberately
zero-dependency) and its hardening model differs from the plan's hand-rolled `Host`-check. Two things
to confirm with the team: (a) Streamlit as the UI dependency is acceptable, pinned, and only for
`web/`; (b) the two bespoke ideas that need client-side JS — the **QR code** (I3) and the browser
**read-aloud** (I6) — ship as small *vendored* assets, no CDN. Accessibility (NFR-08) needs a manual
pass in Streamlit since we don't control all its markup.

## 9. Build order (mirrors PLAN §0.6 priority)
1. Home shell: top bar + the **hero** (score folded in + "Fix this first") + the slim Ask input —
   answers the jury question on its own.
2. **"Your home"** — the flat room chips (worst-first, unknown-device dashed chip), and the **fix
   screen** behind a chip / "Start the fix" (explanation, steps, "why do we say this", prove-it-fixed).
   Covers live checks 3 & 5.
3. "Then do these" (next 3) + "See all 7 fixes" screen (I1); the change-alert banner (FR-13).
4. Import (plain broken-file error), RO/EN, delete-my-history, History + diff + proof.
5. Idea surfaces: I3 helper card + QR (reference screen 3), I5 something-new, I2 prove-it-fixed
   receipt, I7 names.
6. If time: I6 read-aloud.

The live home mockup is `docs/design/ui-mockup.html` (the canonical visual reference for the clean
direction, covering home / fix / helper-card screens). The earlier busier draft is `ui-mockup-v1.html`
/ `netcheck-home-screen-v1-detailed.pdf`, kept only for contrast.
