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

## 1.5 Visual reference (approved direction)

The agreed look is `docs/design/netcheck-home-screen-reference.pdf`, rebuilt as a live mockup in
`docs/design/ui-mockup.html` (open in a browser). Key moves it locks in:
- **Palette:** cool light-grey canvas, white cards, **royal blue** for every action, risk states in
  **vermilion / amber / green**, one dark-navy card for the question box. Friendly geometric sans
  (Poppins-like). Deliberately not the cream-terracotta or dark-acid-green AI defaults.
- **The door/house metaphor is fully built:** a house with a roof and **room cards**, each door shown
  **open (red) or locked (green)**; the unknown device sits "AT THE DOOR" in a dashed card.
- **Home is one long, scannable page** (not a dashboard of equal tiles): change-alert banner → big
  headline → score + fix-first hero → house → fix plan with a points progress bar → proof chart +
  ask box → privacy footer.
- Every risk state carries **icon + word + colour** (never colour alone), tabular numbers on scores.
- The earlier draft is kept as `ui-mockup-v1.html` for comparison.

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
The jury question is answered above the fold; the rest of the page is scrollable detail. The approved
layout (see the mockup) stacks:
1. **Change-alert banner** (FR-13): a calm amber strip — "New since your last check: a device we
   can't name joined your Wi-Fi at 192.168.1.99. Is it yours?" with "Yes, name it" / "No, what do I
   do?". Shown only when the latest diff has a new device or newly opened port. From `history.diff`.
2. **Eyebrow + headline:** date · N devices found, then one confident plain sentence — "Your Wi-Fi
   has 7 open doors. Let's close them one at a time."
3. **Hero, two columns:**
   - **Score card** (left): the 0–100 donut with the plain band word + lock/alert icon, a one-line
     "do the first fix and you'll reach 50", and a small breakdown (Fix today / Fix this week / Good
     to fix counts) with the "how is this counted?" link. Band from `report.score_band`; the "any
     high finding caps the shown band at Needs attention" display rule still applies.
   - **"Fix this first" card** (right, I1): device name + IP + "most dangerous device", the plain
     problem sentence and its everyday analogy, pills for the score preview (30 → 50), the time, and
     what you'll need, then **Start the fix** / **Ask my helper** / **Read it to me**, and a "Why do
     we say this?" link. From `report.fix_plan(...)[0]` + `explain_finding`.
4. **"Your home, room by room"** (the house view, now a primary element — see §4.2b).
5. **"Your fix plan: from 30 to 100"** — the full ordered plan with a points progress bar (see §4.4b).
6. **Proof of your fixes** chart + **Ask about your network** box (see §4.4c and §5).
7. **Privacy footer:** "Everything stays on this computer. Device addresses are partly hidden." plus
   Import / Report / Delete-my-history.

Everything above the house reads top-to-bottom: alert → what's wrong → who → what to do.

### 4.2 Devices — one row per device, worst first
A calm list (not a card grid). Each row: device-type icon, friendly name, IP, masked MAC, a risk
badge (dot + word), and the count of findings. Sorted by `risk_points` desc. Clicking a row opens the
device detail. Unknown devices get the "Do you recognise it?" prompt (idea I7, name-your-devices).
Data: `analysis_to_dict.hosts`.

### 4.2b "Your home, room by room" — the house view (primary, on Home)
The signature element. A drawn house (roof + outline) holding one **room card per device**, ordered
worst-first. Each room shows the friendly name, IP, a risk pill, and its **doors**: an **open door
(red)** per open finding ("Live video, no password", "Settings page, no lock") and a **locked door
(green)** for anything safe ("Secure settings page", "No open doors"). A **House / List** toggle
switches to the plain list of §4.2 for anyone who prefers it. The **unknown device** sits apart in a
dashed **"AT THE DOOR"** card with "Name it" / "Not mine" (idea I7). Data: `analysis_to_dict.hosts`
+ the per-device findings; door labels are the plain finding titles.


### 4.3 Device / finding detail — the explanation surface (live checks 3 & 5)
Opened from a device row or a finding. For each finding on that device:
- **Plain title + two-sentence explanation** in the active language (`finding.explanation`).
- **The everyday comparison** (I8), e.g. "like leaving your front door open" (`finding.analogy`).
- **Numbered fix steps** (`finding.fix_steps`) — the one place numbered markers are correct, because
  it is a real sequence.
- **"Why do we say this?"** (I4): a disclosure that reveals the exact scan line next to the catalog
  rule that fired, plus the OWASP/CIS reference and the masked evidence. Closed by default (glass box
  on demand, not jargon first).
- **"Ask my helper" card** (I3): a button that builds a two-layer card — a plain layer for the owner
  and a technical layer (port, service, version, masked MAC) for an IT person — rendered as text with
  a **QR code** (drawn client-side from a vendored JS lib, no CDN) so grandma can send it on WhatsApp.
  Data: `explain.helper_card`.

### 4.4 Fix wizard + proof receipt (I2) — opened by "Show me how"
- The fix steps as a checklist; the user ticks them off.
- **"Check now"** runs `recheck` on that one device and shows a green tick when the finding is gone.
- On success, a **proof receipt**: before/after score and time, what closed, and a SHA-256 fingerprint
  of both scan files — "proof, not promise" (the brief's 4th pillar). Data: `history.proof_receipt`.
- This is the only multi-step sequence in the product, so it is the only place a numbered stepper is used.

### 4.4b "Your fix plan: from 30 to 100" — the ordered plan (primary, on Home)
The whole `fix_plan` as a list, worst-value-first, above a **points progress bar**: segments sized by
the points each fix adds ("Now 30" → "1 · +20" → 2…7), under a scale marked "50: Needs attention"
and "80: Good". Each row: a number, the plain-language fix title, device · urgency, the effort
("5 min · camera app"), the gain ("+20 → 50"), and a **Start** button (the first filled blue, the
rest outline). Clicking **Start** opens the fix wizard (§4.4). Data: `report.fix_plan`.

### 4.4c "Proof of your fixes" — the trend + receipt (on Home)
A small bar chart of recent scan scores (3 Nov / 6 Nov / Today) with a dashed **projected** bar
("50?") for after the first fix, a green **receipt** callout for the last proven fix ("old Telnet
login closed, checked by a new scan. +20 points. [Receipt]"), a one-line note explaining any drop
("score dropped by 5 because a new unknown device appeared"), and "Compare any two scans" → §4.5.
Data: `history.load_all`, `history.diff`, `history.proof_receipt`.

### 4.5 History — before / after over time
- A simple score-trend line (SVG, with the numbers written as text, not colour-only).
- A list of past scans; pick any two to compare.
- The **diff** view: resolved (green, ✓) and new (amber, !) findings, new/removed devices, opened/
  closed ports, and **change alerts** (FR-13) for anything new. Data: `history.load_all`,
  `history.diff`. The **"something new"** plain-language summary (I5) sits at the top: "Your new
  camera opened a video stream anyone on your Wi-Fi can watch." Data: `report.new_things`.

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
1. Home shell + score card + fix-first hero + source picker — answers the jury question above the fold.
2. The **house view** (room-by-room, open/locked doors) and the plain List toggle — the signature
   screen; device/finding detail behind a room (explanations, live checks 3 & 5).
3. The **fix plan** with the points progress bar (I1), and the change-alert banner (FR-13).
4. Import (with the plain broken-file error), RO/EN, delete-my-history, History + diff, proof chart.
5. Idea surfaces: I4 why, I3 helper card + QR, I5 something-new, I2 wizard + receipt, I7 names.
6. If time: I6 read-aloud.

The house view realises idea I9 as the core layout (not a deferred extra). A visual mockup of the full
Home screen is in `docs/design/ui-mockup.html`; the approved reference is
`docs/design/netcheck-home-screen-reference.pdf`.
