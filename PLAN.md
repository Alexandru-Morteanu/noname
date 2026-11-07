# netcheck: Team Plan for "Secure Networks, Simply Explained"

R Systems Hackathon 2026 · merged from Vlad's and Dextar's drafts · status: **v1, agreed before any code**

The brief (`R Systems Hackathon 2026 - Participant Brief.pdf`) is the contract. The official finding catalog released at hour 0 overrides anything here. The scan-scope rule in [CLAUDE.md](CLAUDE.md) overrides everything.

---

## 0. TL;DR

- We build **netcheck**, a Python tool with five parts:
  - a deterministic **analyzer** (nmap XML → findings → score → CSV);
  - a thin, guarded **live scan** that only produces nmap XML;
  - **template-first explanations** in Romanian and English;
  - a local **history** with before/after diffs;
  - a **server-rendered UI** whose first screen answers "Which device is the most dangerous, and what should I do first?"
- **Correctness is the product.** The rules engine and CSV export come first, the guardrail second, explanations third, UI and history fourth, extras last.
- **Three owners, three streams of equal weight.** Each stream publishes its interface in hour 1 and works against fixtures, so nobody waits on anybody (§4).

---

## 0.1 Starting point: the existing repo

We continue from Alexandru's repo `github.com/Alexandru-Morteanu/noname` (package in `netcheck/`). It already matches this plan on almost everything that scores. **The code is the source of truth for names**; where this plan describes something the code already does differently but acceptably, the code wins (listed in §0.3).

> ### ⚠️ Work in progress — claimed, do NOT duplicate (updated 2026-11-07)
>
> The package was reorganised into pipeline-stage sub-packages (merged to `main`, PR #7):
> `core/ discovery/ scan/ parse/ analysis/ history/ explain/ export/ report/ web/`.
> Import from the new paths (e.g. `from netcheck.analysis.rules import analyze`).
>
> **Dextar is building these now on branch `feature/qa-report-recheck`. Do not start them elsewhere:**
> - **FR-12** grounded Q&A assistant → new `qa/` sub-package + `netcheck ask` command.
> - **FR-14** one-page HTML report → `report/` + `netcheck report` command (print-to-PDF friendly).
> - ~~**Innovation** `netcheck recheck <ip> --confirm`~~ — **already built by Vlad (A5, PR #9, merged)**: device-only history record, `--json` for the UI. Do not rebuild it; call `history.recheck_record` / `load_rechecks` or `recheck --json`.
> - *(dev aid)* `netcheck inventory FOLDER` to list services/states/versions/titles.
>
> **Still free for C / the UI owner: the whole `web/` sub-package (FR-11).** The UI is NOT being built here.
> It reads `report.analysis_to_dict`, the new `qa.answer()` and the `history` functions, so it never
> re-implements a rule. The Q&A/report/recheck work above exposes plain functions the UI can call.

### 0.2 Already done (do not rebuild)
| Module | Covers |
|---|---|
| `nmap_xml.py` | Safe parser: size limit, expat pre-pass refusing entities/external DTDs, no recovery, `ScanFileError` per file (FR-05, NFR-03) |
| `rules.py` | All 15 codes, exact service names, `open` only, UDP-only upnp/snmp, SMB once per host (445 → 139), HTTPS excluded, redirect-title trap, version comparison, ranges like `3.X - 4.X` not reported, dedupe, sort, score (FR-06, FR-09) |
| `export.py` | `findings.csv` + `scores.csv` for a folder, `ERROR` rows, `validate` against an answer key (FR-15) |
| `scope.py` | Guardrail: IPv4/CIDR only, no hostnames, private space only (CGNAT refused), allowlist = detected subnet or `--allow` / `NETCHECK_ALLOWLIST` (FR-02) |
| `scanner.py` | nmap as an arg list, `-sS -sU -sV --script http-title`, top-1000 TCP + 5 UDP, `--max-rate 100`, only nmap under `sudo` (FR-04, NFR-04) |
| `netinfo.py` | `netcheck detect`: interface, subnet, gateway (FR-01) |
| `devices.py` | Masked MAC (random MACs fully masked), device-type guess (FR-03) |
| `explain.py`, `i18n.py` | RO/EN explanation + 1–5 steps per code (FR-07, FR-08) |
| `history/store.py` | Local history in `~/.netcheck` (JSON, owner-only), diff, alerts, `history clear` (FR-10, FR-13, NFR-02) |
| `report.py`, `cli.py` | Terminal report incl. most dangerous device + first fix, `analyze --json` for the UI |
| `tests/` | unittest: rules, safety, explain, history, Validation Set |

Zero dependencies, Python 3.9+. Setup: `pip install -e .` inside `netcheck/`.

### 0.3 Accepted differences from the original plan
The body of this plan (§3, §6–§12) now describes the code **as built**: JSON history, catalog and texts in Python, the stdlib expat guard, `unittest`, OS tools for network detection, devices matched by IP (MACs may be random), and one OUTDATED row for an old Samba on 139 + 445 (organizer question 1). Where something is still planned, the text says *planned* and names the task in §0.5.

### 0.4 Double-check of the existing code (2026-11-07)
Done by re-reading `rules.py`, `nmap_xml.py`, `export.py` and `report.py` against §7.2 and the brief, and by listing every service in the Validation Set:
- **Validation Set:** 24/24 rows, 8/8 scores; 59 unit tests pass; CI runs on Linux, macOS and Windows.
- **A8 resolved:** the standard files were made with `nmap -sS -sU -sV --script http-title`, and page titles sit in `<script id="http-title"><elem key="title">`. Our live scanner uses the same flags, so lab scans have the same shape.
- **Rules match §7.2 line by line**, including every trap in §7.5 (exact names, `open` only, UDP-only upnp/snmp, SMB once per host, HTTPS excluded, redirect titles ignored, version boundaries, ranges not reported).
- **Line endings:** the official answer key (from the organizers) uses LF, no BOM, no quotes; `export` now writes exactly that.
- **Accepted differences from this plan:** inside one port, rows are sorted by code alphabetically (so OUTDATED_SERVICE comes before SSH_OPEN); "most dangerous device" = most points, ties → lowest IP.
- **Two new P1 gaps** (they can cost Test Set points):
  - **G1:** `export` reads every `*.xml`, including hidden `._name.xml` files that macOS leaves on USB sticks. The Test Set comes on a USB stick, so this could add bogus `ERROR` rows to `scores.csv`. Fix: skip names starting with `.`.
  - **G2:** `export` only accepts a folder, but live check 1 re-runs **one** file. Fix: accept a file path too, and test that its rows equal the same file's rows from the folder export.
- Open rule questions → [docs/organizer-questions.md](docs/organizer-questions.md) (with our default for each, so nobody waits).

### 0.5 Who does what, from H2 (each task has a second check by someone else)
Rule for everything below: **nobody verifies their own work alone.** Every PR is reviewed by someone from another stream, CI must be green, and `validate` must stay 24/24.

**Done so far (H0–H2):** repo hygiene, CI on Linux/macOS/Windows with gitleaks, pre-commit hook, guardrail (one-network gate, allowlist cannot leave the attached networks, loopback refused, /24 cap), LF CSVs, hidden files skipped, single-file export, extra catalog ports in the scan, MQTT service-name quirk.

**Everyone, now:** on your own OS run `python3 -m netcheck validate tests/fixtures/validation` and `python3 -m unittest discover -s tests -t .` (24/24, 8/8, all tests OK). Install gitleaks, then run `git config core.hooksPath tools/git-hooks` once.

**Why this split:** each person owns what their laptop is needed for, plus one end-to-end area. Vlad has the Linux scanner, so everything that touches the live network and the history the demo relies on. Alexandru wrote the analyzer, so correctness, the CLI texts and the data-heavy UI pages. C owns the UI that 20% of the score is judged on, and has the Windows laptop for the SMB/RDP target and the Windows checks.

#### A: Vlad (Linux scanner laptop): live scan, lab, safety, history, release
| # | Task | Done when | Second check |
|---|---|---|---|
| A1 | **Done 2026-11-07** (`docs/lab-log.md`): **Lab session**: hotspot named `RSH-<team-number>` (WPA2/WPA3, strong password, data limit) → `netcheck detect` (no WARNING) → `ping` the Mac and the Windows laptop → targets started (B0, C0) → dry run (read the command) → real scan with `--confirm` → `netcheck analyze` | ≥ 3 targets and ≥ 5 finding types in one scan; `-sV` names the fake banners `telnet`, `ftp`, `ssh` (if not, change the banner, not the rules) | B and C confirm every finding matches a service they started |
| A2 | Install gitleaks on the demo laptop; `gitleaks detect` on the repo | clean result, command in the cheat sheet | C runs it once |
| A3 | **Done**: score 5 → 65, files in `tests/fixtures/lab/`, pinned by `tests/test_lab.py`. Before/after pair: `lab_before.xml` → stop Redis, fake telnet, fake FTP → `lab_after.xml`; `netcheck sanitize`; commit both into `tests/fixtures/lab/` | `netcheck diff` shows exactly those findings resolved and the expected score rise | B recomputes the expected score by hand first; C greps the committed files for full MAC addresses |
| A4 | (`--exclude <own IP>` is built, with tests.) Time the real scan (`-v --stats-every 10s`), then tune: `--host-timeout` ≈ 300 s (never shorter than the slowest host measured) and `-T4` if it helps | a /24 hotspot scan < 5 min (NFR-07), no host silently dropped | B compares the dry-run command flag by flag with the standard files' `args` |
| A5 | (Built, with tests.) `netcheck recheck <ip> --confirm` (innovation, CLI side): scans one device as a `/32` through the same guardrail, compares it with **that device** in the last full scan, prints "Resolved ✓" / "still open"; stored as a **device-only record** that never changes the network score, trend or alerts | unit test: a recheck never makes other devices look removed | B reviews the PR |
| A6 | (Done: README + `docs/demo-cheatsheet.md`.) History hygiene: one `NETCHECK_HOME` per dataset (lab demo, Validation Set, Test Set), before/after pairs chosen explicitly (`history diff A B`, `--network <name>`); `export` never writes history (already true) | documented in the README and the cheat sheet | C follows it on Windows |
| A7 | (Written; UI command and lab fixture path to be filled in.) Demo cheat sheet `docs/demo-cheatsheet.md` for the 7 live checks | every command copy-pasteable | C runs every command word for word |
| A8 | Venue subnet for the guardrail demo, read from a phone's Wi-Fi details (the scanner never joins the venue Wi-Fi) | written in the cheat sheet | — |
| A9 | Release: tag `final` **and** a GitHub Release; jury access to the private repo as the organizers say (question 21) | done before H22 | B checks the tag is the uploaded commit |
| A10 | (Built, with tests.) Refuse live scans of the connected network when the Wi-Fi name does not start with `RSH-`; if the name cannot be read (cable, USB tethering, macOS hiding it) print a warning | `scan` on a non-`RSH-` Wi-Fi is refused before nmap | B reviews |

#### B: Alexandru (macOS): analyzer correctness, CLI texts, data pages, technical summary
| # | Task | Done when | Second check |
|---|---|---|---|
| B0 | Host the Mac lab targets for A1: Docker `redis` :6379, `eclipse-mosquitto:1.6` :1883, `nginx` :8080 titled "Admin Login", fake SSH banner `SSH-2.0-OpenSSH_7.2p2` | visible in Vlad's scan | Vlad |
| B1 | `netcheck inventory <folder>`: every distinct `(protocol, state, service, product, version, tunnel)` and title | runs on the Validation Set | C reads its output once |
| B2 | Trap + mutation fixtures (§7.5), about 10 files | expected rows committed only where B and C agree | **C derives the expected rows independently** from §7.2; every disagreement becomes an organizer question |
| B3 | Oversized-file test (> 20 MB) and a `<script>` banner/title fixture for C's UI | tests green | C shows it as plain text in the UI |
| B4 | "Most dangerous device": total points → **number of high findings** → lowest IP (today a device with two medium findings ties with one high and the IP decides) | test: one high beats two mediums | Vlad reviews |
| B5 | Guardrail and CLI error messages in Romanian and English (NFR-09) via `i18n.py` | `REFUSED`, dry run and errors follow `--lang` | Vlad runs the guardrail demo in both languages |
| B6 | Fresh-clone test on all three OSes (with Vlad on Linux and C on Windows) | `validate` 24/24 everywhere | the person on that OS |
| B7 | UI pages **Standard results** (from the same function as the CSV) and **History** (scan list, diff, pick any two scans), inside C's app | for the Validation Set the page equals `findings.csv` row by row | C compares row by row |
| B8 | Grounded Q&A (FR-12): deterministic answers first, optional LLM with the validator (§10) | adversarial list passes | Vlad tries to break it |
| B9 | One-page technical summary | real numbers filled in at H21 | Vlad and C read it |
| B10 | Hour-20 backup laptop: the Mac with a fresh clone of the `rc` commit | `export` on the Validation Set gives the same bytes as on Linux (`cmp`) | Vlad |

#### C: Daniil (Windows): the UI, texts, accessibility
| # | Task | Done when | Second check |
|---|---|---|---|
| C0 | Host the Windows lab targets for A1: file sharing (SMB), Remote Desktop if Windows Pro, fake telnet :2323 and fake FTP :21 (`220 (vsFTPd 2.3.4)`) Python listeners, no real login | visible in Vlad's scan | Vlad |
| C1 | **UI skeleton + Home**: Flask (pinned) or stdlib, bound to `127.0.0.1`, **reject requests whose `Host` is not `127.0.0.1` / `localhost`** (DNS rebinding), CSP, autoescape. Home: a **file/network picker at the top**, score with icon + word, **any high finding shows at most "Needs attention"** (display only, the standard score is unchanged), "Fix this first" card from `report.first_fix` | someone outside the team answers "which device is the most dangerous, and what do I do first?" in < 30 s, unaided | Vlad tests the Host check |
| C2 | Devices, Finding detail, Import (with a plain-language error for a broken file), delete history (one click + confirm), change alerts, RO/EN switch on every page | live checks 3 and 5 work in the UI | B |
| C3 | "I fixed it" (innovation, UI side): shows the exact `netcheck recheck <ip> --confirm` command (the UI stays unprivileged) and, after the recheck, marks the finding "Resolved ✓" with the proof | works on the lab before/after | Vlad |
| C4 | Accessibility (NFR-08): contrast checker, one keyboard-only run, ≥ 16 px | all pages pass | B |
| C5 | Texts: proofread `explain.py` in RO and EN; a non-technical person reads three codes aloud in Romanian; check every CIS / OWASP IoT reference against the official documents | notes kept for the pitch (bonus signal) | B reads the English |
| C6 | Report page (FR-14) | one printable page | — |
| C7 | Unaided user tests, timed, in both languages | by H17 | — |

**Shared:** pitch (sections assigned at H12, everyone speaks about the part they built), rehearsals, signed rules of engagement at hour 0.

### 0.6 Gates: nothing moves on until the gate passes
| Gate | When | Passes when | Checked by |
|---|---|---|---|
| G-lab | end of the lab session | ≥ 5 finding types, before/after pair committed (sanitized) | Vlad + Alexandru + C |
| G-core | before the mentor check (H16) | validate 24/24 from a fresh clone on all 3 laptops; trap set green (agreed by B and C) | Alexandru + C |
| G-ui | before the mentor check (H16) | UI shows the same rows as the CSV; the unaided jury question is answered in < 30 s | C + an outsider |
| G-freeze | H19 | all 7 live checks rehearsed by someone who did not build that part; gitleaks clean | everyone |
| G-test | H20–21 | §15.1 followed step by step, one driver + one reviewer, export run twice and compared with `cmp` | Vlad (driver) + Alexandru (reviewer) |

### 0.7 Brief → plan → code: every requirement checked (H2)
✅ done and verified · 🟡 partly done · ❌ not started. The last column points to §0.5.

| Brief item | Status | Evidence / next step |
|---|---|---|
| FR-01 detect network | ✅ | `netcheck detect` on the Linux laptop; macOS/Windows parsers unit-tested (Windows not on real hardware yet → B6) |
| FR-02 enforce scope, `--confirm` | ✅ | `scope.py` + one-network gate; refusals tested before any process starts |
| FR-03 devices: IP, masked MAC, vendor, hostname, type guess | ✅ | `report.py`, `devices.py`; scanner laptop excluded → A4 |
| FR-04 top-1000 TCP + UDP 53,123,161,1900,5353, versions | ✅ | `scanner.py` (+ catalog ports nmap's top-1000 misses); timing → A4 |
| FR-05 offline XML analysis | ✅ | Validation Set |
| FR-06 catalog rules with port + evidence | ✅ | 24/24; trap set → B2 |
| FR-07 ≤ 2 sentences, RO + EN, no unexplained jargon | 🟡 | tested for length and both languages; plain-language proofreading → C5 |
| FR-08 1–5 ordered steps | ✅ | `explain.py` + tests |
| FR-09 standard score | ✅ | Validation Set 8/8 |
| FR-10 history + diff + trend | 🟡 | CLI done and proven on our lab (5 → 65); UI page → B7 |
| FR-11 simple UI | ❌ | **critical path**, owned by C / UI stream → C1–C4, B7. NOT built by the Q&A/report work. |
| FR-12 grounded Q&A (Should) | 🟡 | **in progress (Dextar, `feature/qa-report-recheck`):** deterministic `qa/` module + `netcheck ask` |
| FR-13 change alerts (Should) | 🟡 | CLI done; UI → C2 |
| FR-14 report (Could) | 🟡 | **in progress (Dextar, `feature/qa-report-recheck`):** `netcheck report` one-page HTML |
| FR-15 one-command export | ✅ | folder or single file, hidden files skipped, LF |
| NFR-01 no secrets | 🟡 | gitleaks in CI + hook; demo laptop → A2 |
| NFR-02 masked MACs, local history, one-click delete | 🟡 | masked in CLI/JSON/history; `history clear`; UI button → C2 |
| NFR-03 hostile input | 🟡 | parser + tests; oversized test → B3; UI escaping + Host check → C1 |
| NFR-04 least privilege | ✅ | only the nmap child runs under `sudo` |
| NFR-05 determinism | ✅ | CI compares two exports byte for byte |
| NFR-06 grounded AI | ✅ | template text filled from the scan only; any LLM goes through §10 |
| NFR-07 performance | ✅ | offline ≪ 30 s; live /24 on the hotspot 153.9 s (`docs/lab-log.md`); recheck tuning → A4 |
| NFR-08 accessibility | ❌ | C4 |
| NFR-09 RO + EN for **all** user-facing text | 🟡 | explanations yes; CLI messages → B5 |
| NFR-10 README setup, Validation Set + own lab scans as fixtures | ✅ | `tests/fixtures/validation/`, `tests/fixtures/lab/`, `tools/lab/fake_services.py` |
| Lab minimum (hotspot `RSH-<n>`, 3 targets, 5 types, XML, before/after) | ✅ | `RSH-NONAME`, 7 finding types, before/after pair (`docs/lab-log.md`) |
| Live check 1 re-run | ✅ | `export <file>` = the same rows (tested) |
| Live check 2 unaided UI task | ❌ | C1 |
| Live check 3 explanations | 🟡 | CLI `analyze`; UI → C2 |
| Live check 4 guardrail | ✅ | public, venue-style and too-wide ranges refused; RO/EN → B5 |
| Live check 5 broken file | 🟡 | CLI ✅; UI → C2 |
| Live check 6 own before/after | ✅ | `~/.netcheck-lab` history on the demo laptop + `tests/fixtures/lab/` as spare |
| Live check 7 no secrets | 🟡 | A2 |
| Deliverable: technical summary | ❌ | B9 |
| Deliverable: pitch (≥ 2 speakers) | ❌ | §15.3, sections assigned at H12 |
| Deliverable: tagged release `final` by H22 | ❌ | A9 |
| Deliverable: signed rules of engagement | ❌ | everyone, hour 0 |
| Innovation (10%) | 🟡 | "one fix at a time, with proof": `netcheck recheck` ✅ (Vlad, PR #9) + UI "I fixed it" → C3 |
| Bonus: CIS / OWASP mapping | 🟡 | references in `explain.py`; verify → C5 |
| Bonus: measured before/after | ✅ | 5 → 65 (+60) on our hotspot; recheck proved one more fix |
| Bonus: Romanian tested with a non-technical person | ❌ | C5 |

### 0.8 Schedule from H2 (replaces §5 from here on)
| Hours | A: Vlad | B: Alexandru | C: Daniil |
|---|---|---|---|
| **2–3** | A1 lab session; A2 gitleaks | B0 Mac targets; then B1 inventory | C0 Windows targets; then C1 UI skeleton |
| **3–6** | A3 before/after + sanitize; A4 timing and tuning | B2 trap set (C does the second check); B3 | C1 Home with picker and "Fix this first" |
| **6–10** | A5 recheck; A6 history hygiene | B4 ranking; B5 RO/EN CLI messages | C2 Devices, Detail, Import, delete, alerts, RO/EN |
| **10–14** | A7 cheat sheet; A8 venue subnet; A10 stretch | B7 Standard results + History pages; B6 fresh clone | C3 "I fixed it"; C4 accessibility; C5 texts |
| **14–16** | gates G-lab, G-core, G-ui; pitch sections assigned at H12 | B8 Q&A | C6 report |
| **16** | **mentor check**, feature freeze | | |
| **16–19** | rehearse the guardrail and history demos | B9 technical summary; B10 backup laptop | C7 unaided user tests |
| **19** | code freeze, tag `rc`, full rehearsal (G-freeze) | | |
| **20–21** | Test Set per §15.1 (driver) | reviewer + backup laptop | screenshot + upload |
| **21–22** | A9 tag `final` + GitHub Release, jury access | | |

**Git workflow (agreed):** everyone works on their own branch (`vlad/…`, `alexandru/…`, `<name>/…`), pushes it, opens a PR, and merges into `main` only when CI is green (a PR that touches no code, only docs, is merged right after the push). Before merging, bring the latest `main` into the branch and rerun the tests. Branches are kept.

---

## 1. The brief at a glance

| Criterion | Weight | What wins it |
|---|---|---|
| Test Set accuracy | 30% | Exact catalog rules, **no extra findings** (an extra costs as much as a miss), correct score per file |
| Ease of use | 20% | A jury member finds the most dangerous device and the first fix, unaided |
| Explanation quality | 15% | Three jury-named findings explained correctly, plainly, actionably |
| Pitch and teamwork | 15% | 5–7 min, at least two speakers, numbers, limits, next steps |
| Security and responsibility | 10% | Five yes/no checks: guardrail, broken file, masked MACs, no secrets, before/after |
| Innovation | 10% | One idea worth remembering beyond listing ports |

**What disqualifies us or caps our score**
- Scanning anything except our own hotspot subnet or Docker lab network: **disqualified**, and a criminal offence (Romanian Criminal Code, Art. 360).
- A hand-edited `findings.csv` or `scores.csv`: **disqualified**.
- Any missing Must (FR-01…FR-11, FR-15) caps Technical execution at 50%.
- A live re-run that differs from the upload sets Test Set accuracy to **0**.
- No code changes after the Test Set upload; the `final` tag must exist by hour 22.

Should: FR-12 (grounded Q&A), FR-13 (change alerts). Could: FR-14 (one-page report). Bonus signals: CIS / OWASP IoT mapping, a measured before/after in our lab, Romanian text tested with a non-technical person.

---

## 2. Principles that settle every argument

1. **Literal catalog.** We implement the "Report when" column exactly. Where the catalog is silent we add no condition: HTTP says "without SSL", FTP does not, so FTP is not filtered on SSL. Every ambiguity is a named, switchable decision (§7.6).
2. **Precision equals recall.** When the catalog is unclear, check the Validation Set and ask a mentor before widening a rule.
3. **Code decides, the model words, code checks.** Findings, severities and scores never touch an LLM. The LLM is optional, comes last, and always has a template fallback.
4. **Byte-identical determinism.** Sorted output, no clock, no randomness, no network, no dict or set ordering in the analyzer.
5. **CLI first, UI second.** The UI and the CSV render from the **same function**, so they cannot disagree.
6. **Everything from a file or the network is hostile**: XML, banners, titles, hostnames, file names.
7. **The catalog is data**, not scattered `if` statements. A catalog change at kickoff is an edit to one file.

---

## 3. Decisions locked (as built)

| Decision | Choice | Why |
|---|---|---|
| Language | Python 3.9+, **no third-party dependencies** for the CLI | Same code on Linux, macOS and Windows; `pip install -e .` |
| XML | stdlib ElementTree behind an expat pre-pass that refuses entity declarations, external entities and external DTDs; 20 MB limit; no recovery mode | NFR-03 without dependencies |
| Catalog and rules | Python data in `rules.py` (`CATALOG`, `SERVICE_RULES`) | A catalog change at kickoff is an edit to one file |
| Texts | Python in `explain.py` (explanations, steps, references) and `i18n.py` (interface strings), RO and EN | |
| History | One JSON file per scan in `~/.netcheck/history` (`NETCHECK_HOME`), owner-only permissions, MACs masked | No database to install |
| Network info | The OS's own tools (`ip`, `route`/`ifconfig`, PowerShell), parsed in `netinfo.py` | No dependencies |
| Web UI | Flask (the first dependency, pinned) or stdlib `http.server`, C decides in C1; server-rendered, autoescape, `127.0.0.1`, `Host` check | "A template UI is enough" |
| Tests and CI | `unittest`; GitHub Actions on Linux/macOS/Windows plus Python 3.9; gitleaks in CI and as a pre-commit hook | Determinism and no-secrets proven on every push |
| Scanner laptop | **Vlad's Linux laptop**: lab scans, live demo, Test Set run (backup: Alexandru's Mac, B10) | nmap + root without Npcap |
| Name | `netcheck` (`python -m netcheck …`) | |
| Docs language | English in the repo; user-facing text in RO and EN | |

---

## 4. Team, ownership and how we avoid bottlenecks

### 4.1 Three owners, one end-to-end area each (task lists in §0.5)

| Stream | Owner | Owns end to end |
|---|---|---|
| **A: Live scan, lab, safety, history, release** | **Vlad** (Linux, the scanner and demo laptop) | `netinfo`, `scope`, `scanner`, `recheck`, `sanitize`; the hotspot lab and every capture; `history` hygiene for the demo; repo, CI, gitleaks; demo cheat sheet; the `final` release |
| **B: Analyzer correctness and data** | **Alexandru** (macOS) | `nmap_xml`, `rules`, `export`, `report` ranking; trap and hostile tests; `inventory`; RO/EN CLI messages; the Standard results and History UI pages; Q&A; technical summary; hour-20 backup laptop |
| **C: Experience** | **Daniil** (Windows) | the web UI (Home, Devices, Detail, Import, settings, "I fixed it", report); accessibility; proofreading the RO/EN texts and the references; unaided user tests |
| **Shared** | everyone | lab targets on their own laptop (Mac: Docker + fake SSH; Windows: SMB/RDP + fake telnet/FTP); second checks; pitch; rehearsals |

Each person may use Claude Code; CLAUDE.md applies to everyone.

### 4.2 Interfaces between the streams
The contract is the code itself: the data model in §6.3 and the functions in §6.4. The UI reads `analyze --json` / `report.analysis_to_dict` and the `history` functions, so C never re-implements a rule. Before the analyzer existed, the plan was to start from a sample JSON. That is no longer needed.

### 4.3 Dependency map: nobody blocks anybody

| Needs | From | Until it lands, work against |
|---|---|---|
| C: UI data | B: analyzer | already done: `analyze --json` on the Validation Set |
| B7: History page | A6: history hygiene | the existing `history` functions on V6a/V6b |
| C3: "I fixed it" | A5: `recheck` | the lab before/after pair (A3) |
| B2: trap set | C: second check | C derives rows from §7.2 independently |
| A3: before/after | B0, C0: lab targets | — (do them first, in H2–3) |

### 4.4 Working rules
- Own branch → PR → merge into `main` when CI is green, after bringing the latest `main` into the branch and rerunning the tests. **Exception:** a PR that touches no code (only PLAN.md, docs or other static files) is merged right after the push, without waiting for CI; `main` is still brought in first. Merge at least every 2 h. Branches are kept.
- Small commits. Never commit `.env`, `~/.netcheck` content or raw (unsanitized) lab XML.
- Anyone blocked for more than 20 minutes says so out loud. "I don't understand yet" is a productive sentence.
- Pitch sections are assigned at hour 12, not hour 19. Everyone speaks about the part they built.
- **Sleep once**, before hour 20.

---

## 5. Timeline
Superseded by **§0.8** (schedule from H2). Fixed checkpoints stay: **H3** lab ready · **H16** mentor check and feature freeze · **H19** code freeze, tag `rc` · **H20** Test Set · **H21** upload + tag `final` · **H22** release deadline.

---

## 6. Architecture (as built)

```
          ┌──────────── privileged: only the nmap child process ─────────────┐
 netinfo ─► scope (guardrail) ─► scanner (nmap, argument list, no shell) ─► scan XML
          └───────────────────────────────────────────────────────────────────┘   (~/.netcheck/scans)
                                                                         │
 any nmap XML file / folder ────────────────────────────────────────────►│
                                                                         ▼
       nmap_xml (expat guard, limits) ─► models ─► rules (catalog) ─► findings + score
                                                                         │
           export (CSV)     report + explain (RO/EN text)     history (JSON) ─► diff / alerts
                                                                         │
                                         UI (C1, reads the same functions) / report page
```

The live scan only produces nmap XML, so lab scans, the Validation Set and the Test Set all go through **one code path**. The analyzer, history and UI run unprivileged (NFR-04). The UI renders from the same functions as the CSV and the CLI, so they cannot disagree.

### 6.1 Repository layout (after Daniil's refactor, PR #7: one sub-package per pipeline stage)
```
netcheck/                      project folder: pyproject.toml, README.md
  netcheck/                    the package: cli.py  __main__.py  _version.py
    discovery/netinfo.py       1  network detection (FR-01)
    scan/scope.py, scanner.py  2  guardrail and live scan (FR-02/04)
    parse/nmap_xml.py          3  safe parser (FR-05, NFR-03)
    parse/devices.py, sanitize.py    MAC masking, device type, lab fixtures (FR-03, NFR-02)
    analysis/rules.py          4  catalog, rules, standard score (FR-06/09)
    history/store.py           5  history, diff, alerts (FR-10/13)
    explain/explain.py, i18n.py  6  RO/EN texts and fix steps (FR-07/08, NFR-09)
    export/export.py           7  CSV export and answer-key validation (FR-15)
    report/report.py              terminal + JSON rendering shared by the CLI and the UI
    web/                       8  UI (C1, to come)
    core/models.py, textutil.py   data model and text cleaning
  tests/                       unittest; fixtures/validation (official), lab/ and traps/ to come
docs/                          organizer-questions.md; demo-cheatsheet.md, technical-summary.md to come
tools/git-hooks/pre-commit     gitleaks on staged changes
.github/workflows/ci.yml       tests, Validation Set, determinism, gitleaks
```

### 6.2 CLI contract
| Command | Purpose | Privilege |
|---|---|---|
| `netcheck detect [--json]` | FR-01: interface, subnet, gateway, other networks, lab networks | user |
| `netcheck scan [TARGET] [--allow CIDR] [--interface IF] [--rate N] [--out DIR] --confirm` | FR-02/04: guarded live scan; without `--confirm` a dry run that prints the command | nmap child under `sudo` |
| `netcheck analyze FILE [--lang ro\|en] [--json] [--short] [--gateway IP]` | Human-readable analysis; `--json` is what the UI reads (both languages) | user |
| `netcheck export FOLDER\|FILE -o OUT [--pattern GLOB]` | FR-15: `findings.csv` + `scores.csv`; hidden files skipped; one file for the live re-run; never touches history | user |
| `netcheck validate FOLDER` | Compare with `expected_findings.csv` / `expected_scores.csv` | user |
| `netcheck diff OLD.xml NEW.xml` | What changed between two files (nothing stored) | user |
| `netcheck history add\|list\|diff\|clear` | FR-10/13, NFR-02: local history, diff, alerts, delete my history | user |
| `netcheck recheck IP [--network N] [--json] --confirm` | Innovation: one device, device-only record in `$NETCHECK_HOME/rechecks` (**built by Vlad, PR #9**) | nmap child under `sudo` |
| `netcheck ask "question" FILE` | FR-12: grounded Q&A, deterministic first, optional LLM (in progress, Dextar) | user |
| `netcheck report FILE -o OUT.html` | FR-14: one-page HTML report, print-to-PDF (in progress, Dextar) | user |
| `netcheck inventory FOLDER` | dev aid: services, states, versions, titles (in progress, Dextar) | user |
| `netcheck sanitize IN OUT` | A3: mask MACs and hostnames in a copy (built, PR #6) | user |
| *planned:* `netcheck serve` | C1: the UI on `127.0.0.1` | user |

`export` reads `*.xml` (case-insensitive) in sorted order; `--pattern` adapts it at hour 20 **without code changes**.
Exit codes (as implemented): `0` ok (even with ERROR files, and for a dry run without `--confirm`) · `1` error · `2` bad arguments · `3` refused by the guardrail.

### 6.3 Data model (`models.py`)
```text
Service     name, product, version, extrainfo, tunnel, method, conf
Script      id, output, elems{key: text}
Port        protocol, portid, state, service, scripts{id: Script}      is_open = state == "open"
Host        ip, mac (raw, memory only; masked on every output), vendor, hostnames[], ports[]
ScanResult  file, hosts[], nmap_args, nmap_version, start
Finding     ip, port?, protocol?, code, severity, points, evidence (text built from the scan only)
```

### 6.4 Interfaces the UI and other streams use
```text
netcheck.export:   analyze_path(path, pattern) -> list[FileResult]   folder or one file, never raises
                   write_csvs(results, out_dir)
netcheck.analysis.rules: analyze(scan) -> Analysis(scan, findings, score)
netcheck.report:   analysis_to_dict(analysis, gateway) -> dict        = `analyze --json`
                   most_dangerous_host(analysis), first_fix(analysis, lang, gateway)
netcheck.explain.explain: explain_finding(finding, host, lang, gateway) -> Explanation
netcheck.history:  snapshot(...), add_record(record), load_all(network),
                   diff(old, new), clear_history()
```

---

## 7. Analyzer: the 30%

### 7.1 Parser (`nmap_xml.py`, as built)
- The size is checked **before** parsing: 20 MB limit.
- An expat pre-pass refuses entity declarations, external entities and external DTDs (no XXE, no billion laughs). **No recovery mode**: a truncated file fails.
- The root must be `nmaprun`.
- Any failure raises `ScanFileError(reason)`, caught **per file**, so the file gets `ERROR` with a plain reason and the batch continues.
- A well-formed file with one broken value (an invalid IP, a port like `abc`) is `ERROR` as a whole (organizer question 8).
- Hosts whose `status/@state` is not `up` are skipped; hosts without an IP are skipped.
- **IP** from `address[@addrtype=ipv4]`, else ipv6. **MAC and vendor** from `address[@addrtype=mac]` and `@vendor`. **Hostnames** from `hostnames/hostname/@name`.
- Every text value is cleaned of control and bidi characters and length-limited (`textutil.clean`).
- **HTTP title** (confirmed on the Validation Set): `script[@id="http-title"]/elem[@key="title"]`, else the script `@output`, but **never** nmap's "Did not follow redirect to …" or "Site doesn't have a title".
- `start` comes from `nmaprun/@start`.

### 7.2 Rules: exactly what we implement
Common conditions: `state == "open"` exactly (`open|filtered` and `filtered` never count). The service name is normalized (lowercase, trimmed) and **matched exactly**, never by prefix and never by port number.

| Code | Report when | Severity | Points | Port column |
|---|---|---|---|---|
| TELNET_OPEN | name = `telnet` | high | 20 | port |
| RDP_EXPOSED | name = `ms-wbt-server` | high | 20 | port |
| VNC_EXPOSED | name = `vnc` | high | 20 | port |
| DB_EXPOSED | name ∈ {`mysql`, `postgresql`, `redis`, `mongodb`} | high | 20 | port |
| CAMERA_STREAM_EXPOSED | name = `rtsp` | high | 20 | port |
| OUTDATED_SERVICE | product + version on the outdated list (§7.3), **in addition** to the port's own finding | high | 20 | port |
| FTP_CLEARTEXT | name = `ftp` | medium | 10 | port |
| HTTP_ADMIN_CLEARTEXT | name = `http` AND `tunnel` ≠ `ssl` AND the title contains (case-insensitive substring) `login`, `admin`, `config`, `setup`, `router` or `settings` | medium | 10 | port |
| SMB_EXPOSED | name ∈ {`microsoft-ds`, `netbios-ssn`}; **one per host** | medium | 10 | 445 if among them, else 139, else the lowest |
| MQTT_EXPOSED | name = `mqtt` | medium | 10 | port |
| UPNP_EXPOSED | name = `upnp` AND protocol = `udp` | medium | 10 | port |
| SNMP_EXPOSED | name = `snmp` AND protocol = `udp` | medium | 10 | port |
| PRINTER_RAW_EXPOSED | name = `jetdirect` | low | 5 | port |
| UNKNOWN_DEVICE | **no vendor in the XML** (no MAC, or MAC without `@vendor`) AND no hostname AND ≥ 1 open port | low | 5 | **empty** |
| SSH_OPEN | name = `ssh` | info | 0 | port |

UNKNOWN_DEVICE uses **only the vendor nmap wrote in the XML**. Our own OUI table may enrich the display, never this decision.

### 7.3 Outdated list
The product is matched case-insensitively. The version is parsed from its leading `\d+(\.\d+)*`, so `7.2p2 Ubuntu 4ubuntu2.8` becomes 7.2.

| Product | Outdated when |
|---|---|
| `vsftpd` | version is exactly `2.3.4` |
| `OpenSSH` | (major, minor) < (7, 4) |
| `Apache httpd` | (major, minor) ≤ (2, 2) |
| `Microsoft IIS httpd` | (major, minor) ≤ (7, 5) |
| `Samba smbd` | major ≤ 3 |

A missing or unparseable version, or a range, produces no finding by default (see A3).

### 7.4 Scoring, ordering, CSV
- **Score** = max(0, 100 − Σ points). A readable file with no findings scores 100. An unreadable file gets `ERROR` in `scores.csv` and no findings rows.
- **Dedupe** on `(ip, port, code)`.
- **Sort order** (as built): file name → IP (numeric) → port (numeric; the empty-port row goes last for its host) → code alphabetically (so OUTDATED_SERVICE comes before SSH_OPEN on the same port).
- **CSV format**: headers exactly `file,ip,port,finding_code,severity` and `file,network_score`; severity in lower case; `file` is the base name; UTF-8 without BOM, **LF** line endings (as in the official answer key), stdlib `csv` writer. Free text never reaches these files, so CSV-formula injection cannot happen.

### 7.5 Known traps (each gets a test in `fixtures/traps/`)
- HTTPS on 443/8443, written as `tunnel="ssl"` or as name `https` → no finding (V1, V5)
- ports outside the catalog: 8008/8009 (TV), 631 (IPP) → no finding (V2, V3)
- non-standard ports: telnet 2323, http 8081, redis 6380 → finding (V5)
- `filtered` / `open|filtered` → no finding (V5 .9:3306)
- vsftpd 2.3.4 → FTP_CLEARTEXT **and** OUTDATED_SERVICE (V4)
- UNKNOWN_DEVICE with an empty port column (V4 .99)
- upnp/snmp on **TCP** → no finding
- SMB on both 139 and 445 → one row, on 445
- a title taken from a redirect message → no finding
- version boundaries: OpenSSH 7.3p1 yes / 7.4 no; Apache 2.2.34 yes / 2.4.1 no; IIS 7.5 yes / 8.0 no; Samba 3.6.25 yes / 4.0.0 no; vsftpd 2.3.5 no
- a `down` host → skipped; a file with zero hosts → 100
- truncated, empty, binary, non-nmap, XXE or oversized file → ERROR, and the batch continues

### 7.6 Ambiguities: default now, confirm with the organizers
Each one lives in one named place in the code; [docs/organizer-questions.md](docs/organizer-questions.md) has the question, our default and the exact location.

| # | Question | Default |
|---|---|---|
| A1 | `ftp` with `tunnel="ssl"`: FTP_CLEARTEXT? | yes (literal) |
| A2 | `http-alt`, `http-proxy` count as `http`? | no (exact match) |
| A3 | Samba `3.X - 4.X` outdated? | no (only if every version in the range is outdated) |
| A4 | Outdated Samba on 139 and 445: 1 or 2 OUTDATED rows? | 1, on the SMB port |
| A5 | UNKNOWN_DEVICE counts open UDP ports? | yes |
| A6 | Services with `method="table"` count? | yes (it is the name nmap reports) |
| A7 | Non-`.xml` or hidden files in the Test Set folder? | `*.xml` only, hidden files skipped; `--pattern` available |
| A8 | Where does the HTTP title live? | **resolved:** `http-title` script `elem key="title"` |
| A9 | `mosquitto version …` service name (nmap 7.98+ quirk): MQTT? | yes (`rules.service_name`) |

---

## 8. Live scan (FR-01 to FR-04, as built + planned)

### 8.1 Network detection (FR-01, `netinfo.py`)
- Uses the OS's own read-only tools: Linux `ip -4 route show default` + `ip -4 -o addr show`; macOS `route -n get default` + `ifconfig`; Windows PowerShell `Get-NetRoute` / `Get-NetIPAddress`. Each parser is unit-tested with captured output.
- The scan network is the interface with the default route, or the one named with `--interface`.
- It also reports **other real networks** (Wi-Fi, Ethernet, VPN) and **local lab networks** (Docker, VM bridges: `docker*`, `br-*`, `veth*`, `virbr*`, `vEthernet`, …).
- **One-network gate:** a live scan is refused while another real network is up, unless `--interface` names the hotspot. The brief requires the scanner to be on the hotspot only.
- **Hotspot name (A10, built):** when the scanned network is the connected one, the Wi-Fi name must start with `RSH-`, otherwise the scan is refused before nmap. If the name cannot be read (cable, USB tethering, macOS hiding it) only a warning is printed. Not checked for a local Docker lab network.

### 8.2 Guardrail (FR-02, `scope.py` + `cli.py`): first failure refuses, exit 3, before any process starts
1. One-network gate (§8.1).
2. The target must be digits, dots and a slash, parsed with `ipaddress` as IPv4: hostnames (no DNS lookup), IPv6, nmap ranges like `10.0.0.1-50` and anything starting with `-` are refused.
3. The target must lie inside an **explicit** private list: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. We deliberately do not use `ipaddress.is_private`, whose answer changes between Python versions. This refuses public ranges, loopback, link-local, multicast and the mobile operator's CGNAT `100.64.0.0/10`.
4. The target must be inside the allowlist. **Default: the detected subnet only.** `--allow` / `NETCHECK_ALLOWLIST` can only narrow it or pick a local lab network (setup D); they can never add a network the laptop is not on, such as the venue Wi-Fi.
5. At most a /24.
6. Without `--confirm`: dry run, prints the exact command, exit 0.
- Tests cover `8.8.8.8`, `1.1.1.0/24`, `100.64.0.1`, a venue-style `10.0.0.0/24` (also with `--allow`), another team's `192.168.1.0/24`, `127.0.0.1`, `scanme.nmap.org`, a wider `/24` around our `/28`, and the second-network case. Each asserts that **no process was started**.

### 8.3 The nmap command
One nmap run. Without `-Pn`, nmap first discovers hosts (ARP on the local subnet) and port-scans **only the live ones**, so no separate discovery phase is needed:
```
sudo -- nmap -sS -sU -sV --script http-title \
     -p T:<top-1000 + 1883,2121,5901,6379,6380,8554,27017>,U:53,123,161,1900,5353 \
     --max-rate 100 -e <hotspot iface> -oX - <subnet>
```
- The flags match the standard files' `args` (`-sS -sU -sV --script http-title`). `http-title` is the only script, in the `safe` category.
- **Planned after timing it (A4):** `--exclude <own IP>` (nmap reports no MAC for the scanner itself, so it would show up as UNKNOWN_DEVICE); `--host-timeout` ≈ 300 s, never shorter than the slowest host measured, because a timed-out host silently loses all its ports; `-T4` if it helps. `--max-rate 100` stays the ceiling.
- **Privilege:** only the nmap child runs under `sudo`. Windows needs Npcap and an admin shell (not our demo path).
- The XML goes to `~/.netcheck/scans/` with owner-only permissions and is added to the history.

### 8.4 Device profile (FR-03, `devices.py`)
- **Masked MAC everywhere**: `AA:BB:CC:XX:XX:XX`; a random (locally administered) MAC is fully masked and labelled "private address".
- **Vendor**: nmap's `@vendor` (from its OUI table). UNKNOWN_DEVICE uses only this.
- **Device type**: a guess from the gateway IP, services, ports and vendor, always shown as "probably …".

---

## 9. Security and privacy (NFR-01 to NFR-04)

- **Secrets:** configuration only through environment variables; gitleaks in CI and as a pre-commit hook; `gitleaks detect` on the demo laptop (A2).
- **Hostile input (as built):** the parser guard of §7.1; tests for XXE, billion laughs, external DTD, empty, truncated, binary, wrong root, control and bidi characters. **Missing:** an oversized file and a `<script>` banner/title fixture (B3).
- **UI hardening (C1):**
  - Jinja autoescape (or explicit escaping), never `|safe` on scan data;
  - a CSP header without inline scripts;
  - a CSRF token on POST (import, delete);
  - an upload size limit;
  - bound to `127.0.0.1` **and** requests refused unless `Host` is `127.0.0.1` or `localhost`. Binding alone does not stop a malicious web page from reaching the UI through DNS rebinding.
- **Least privilege:** only the nmap child of `scan` / `recheck` runs under `sudo`. Live scanning stays a CLI action; the UI only shows the command and imports results. We state this trade-off in the pitch.
- **Privacy (as built):**
  - history is one JSON file per scan in `~/.netcheck/history`, owner-only, local only;
  - MACs are stored and shown masked; devices are matched by **IP**, because phones randomise MACs (no MAC hash is kept);
  - **"Delete my history"**: `netcheck history clear` (CLI) and one button with confirmation in the UI (C2);
  - lab fixtures are committed only after `netcheck sanitize` (A3).
- **The LLM never receives** MACs, hostnames or raw banners: only code, port, service, product/version, device type and severity.

---

## 10. Explanations, fixes and the assistant (FR-07, FR-08, FR-12, NFR-06, NFR-09)

### Layer 1: template text (as built in `explain.py` and `i18n.py`; C proofreads, C5)
- Per code and language: a title, **at most 2 sentences** of explanation, **1–5 ordered steps** (highest-value step first), and OWASP IoT Top 10 / CIS Controls v8 references (checked against the official documents before the pitch).
- Written for a parent or grandparent, at roughly a 12-year-old level; a technical word is explained the first time it appears; no acronyms in the first sentence.
- Placeholders are filled **by code** from the scan only (IP, hostname, product, version, page title).
- Tests already check both languages, the two-sentence limit and that the text uses only scan values.
- **CLI messages** (guardrail, dry run, errors) also go through `i18n.py` in RO and EN (B5).

### Layer 2: optional LLM polish (B8, after the Musts)
- **Input:** the small evidence object only (§9).
- **Validation before display:** every number in the output appears in the evidence; no CVE IDs, URLs or phone numbers; sentence and step limits hold. On failure, show the template.
- Cache keyed by hash(evidence, language), so the demo works offline and reads the same way twice.
- The key comes only from `NETCHECK_LLM_API_KEY`. Without it, everything runs on templates.

### Layer 3: question assistant (FR-12, B8)
- **Deterministic first:** "Which device is the most dangerous, and what should I do first?" is answered by code (`report.most_dangerous_host`, `report.first_fix`).
- **"Most dangerous" is defined once:** highest total points on the device → more high-severity findings → lowest IP (B4; the code today goes straight from points to the IP).
- **Free-form questions** go to the LLM with the structured evidence of the selected scan; banners and hostnames are delimited as data. The model returns evidence references; code checks each one exists, otherwise a fixed message.
- **When the scan cannot answer** ("is my password strong?"), say so and suggest what would.
- **Adversarial test list:** a port not in the scan, a CVE request, a request to scan another network, a question in Romanian, a prompt injection inside a banner.

---

## 11. History and change alerts (FR-10, FR-13)

**As built (`history/store.py`):**
- One JSON file per scan in `~/.netcheck/history` (override with `NETCHECK_HOME`), owner-only; the same file (by SHA-256) is stored once.
- Scans are grouped by the range in the nmap command line, or by `--network <name>`.
- **Diff** between two scans of one group (or any two chosen by hand): new and removed devices (by IP), opened and closed ports, resolved and new findings, score change and trend.
- **Alerts** on `history add` and after a live scan: each new device and each newly opened port.
- `export` never writes history, so a Test Set run cannot pollute the lab demo.
- Acceptance: V6a then V6b → exactly 3 resolved findings, score 60 → 100.

**Rules for the demo (A6):**
- The Validation Set and the Test Set all use `192.168.1.0/24`, so in one history they would be paired by subnet and produce fake diffs and alerts. Use **one `NETCHECK_HOME` per dataset**: the lab demo, the Validation Set, the Test Set.
- Before/after pairs are chosen **explicitly** (`history diff A B`, or `--network <name>` when adding).
- A **recheck** (A5) is stored as a device-only record: it never changes the network score, the trend or the alerts, and never makes other devices look removed.

---

## 12. UI (FR-11, NFR-08): designed backwards from the jury question

| Page | Contents | Owner |
|---|---|---|
| **Home** | A **file/network picker at the top** (the jury must know what they are looking at); standard score with traffic light + **icon + word** (80–100 Good · 50–79 Needs attention · < 50 At risk, and **any high finding shows at most "Needs attention"**: display only, the standard score never changes); a **"Fix this first"** card (device, problem in one sentence, first step, button for all steps); counts by severity; change alerts. The jury's answer is visible **without scrolling**, and the full steps are at most 2 clicks away. | C1 |
| **Devices** | One row per device sorted by risk: device type, vendor, masked MAC, IP, hostname, risk badge, number of findings | C2 |
| **Device / finding detail** | Explanation, why it matters, numbered steps, evidence (escaped), CIS/OWASP reference, "I fixed it" (C3) | C2, C3 |
| **History** | Score trend (simple SVG with the values written as text), scan list, diff, pick any two scans | B7 |
| **Standard results** | Per-file score and findings for a whole folder, from the same function as the CSV; the upload screenshot comes from here | B7 |
| **Import & settings** | Import an XML file (plain-language error for a broken one), RO/EN switch (on every page, remembered), delete my history | C2 |
| **Report** (FR-14) | One printable page (print CSS → PDF) for an IT supplier | C6 |

- **Accessibility:** body text ≥ 16 px; WCAG AA contrast (4.5:1); colour never the only signal; full keyboard use with a visible focus outline; semantic landmarks; `lang` set to the active language.
- **Security:** §9 UI hardening, including the `Host` check.
- **Unaided test by H17** (C7): someone who didn't build it gets the jury question. Say nothing, time them, fix every hesitation. Once per language.

---

## 13. Hotspot lab (ready by H3)

- **Gateway:** a team phone with hotspot `RSH-<n>`, WPA2/WPA3, a strong password and a mobile data limit.
  - In the first 15 minutes: `ping` between laptops. If clients are isolated, try another phone, else use setup D (Docker network on one laptop) and say so in the pitch.
- **Scanner:** Vlad's Linux laptop, on the hotspot **only** (venue Wi-Fi forgotten, Ethernet unplugged).

**Targets** (all team-owned, vulnerable services simulated: fake banners, no real shell or passwords):

| Host | Service | Finding |
|---|---|---|
| macOS laptop (Docker, published ports) | `redis` :6379 | DB_EXPOSED |
| macOS laptop (Docker) | `eclipse-mosquitto:1.6` :1883 | MQTT_EXPOSED |
| macOS laptop (Docker) | `nginx` :8080, page title "Admin Login" | HTTP_ADMIN_CLEARTEXT |
| Windows laptop | File sharing | SMB_EXPOSED |
| Windows laptop (Pro only) | Remote Desktop | RDP_EXPOSED (optional) |
| Windows laptop (Python listener) | fake telnet :2323 "BusyBox telnetd" | TELNET_OPEN |
| Windows laptop (Python listener) | fake FTP :21 "220 (vsFTPd 2.3.4)", no login | FTP_CLEARTEXT + OUTDATED |
| macOS laptop (Python listener) | fake SSH "SSH-2.0-OpenSSH_7.2p2" | SSH_OPEN + OUTDATED |

- **Who hosts what:** Alexandru's Mac runs the Docker targets and the fake SSH (B0); the Windows laptop runs SMB/RDP and the fake telnet/FTP (C0); Vlad's Linux laptop only scans.
- **Spread the targets over two IPs**: Docker containers appear as their host laptop's IP, not as separate devices.
- **Setup D (Docker network on one laptop), only if the hotspot isolates clients:** create the network as a /24, since Docker defaults to /16 and the guardrail allows at most a /24: `docker network create --subnet 172.30.0.0/24 lab`, then `netcheck scan 172.30.0.0/24 --allow 172.30.0.0/24 --confirm`. Say so in the pitch.
- **Verify in hour 1–3** that `-sV` really names the fake banners `telnet`, `ftp` and `ssh`, and that the macOS/Windows firewalls let the ports through.
- **Before/after:**
  - `lab_before.xml` with everything running;
  - then stop Redis (−20), the fake telnet (−20) and the fake FTP (−30 with its OUTDATED);
  - then `lab_after.xml`.
  - Record the exact numbers for the pitch.
- Name scans `scan_NN.xml`, with a one-line note of what changed. Commit only sanitized copies.
- **Clean up** when leaving: stop the containers and listeners, turn the hotspot off.

---

## 14. Testing (the mentor check at H16 tests exactly this)

| File | Rows | Score | Trap |
|---|---|---|---|
| V1_home_basic | 1 | 90 | HTTPS admin on 443 is not a finding |
| V2_smart_home | 5 | 40 | TV 8008/8009 not in the catalog |
| V3_small_office | 6 | 45 | IPP 631 not a finding; SSH rows score 0 |
| V4_legacy | 6 | 25 | vsftpd 2.3.4 = two rows; UNKNOWN_DEVICE has an empty port |
| V5_nonstandard_ports | 3 | 50 | 8443 is HTTPS; 3306 is filtered |
| V6a_before | 3 | 60 | — |
| V6b_after | 0 | 100 | history shows 3 resolved |
| V7_broken | 0 | ERROR | no crash, the run continues |

Test layers:
1. **Rule unit tests:** a positive case, a near miss and a trap for each rule, on hand-built hosts.
2. **Golden test:** `netcheck validate tests/fixtures/validation` and `tests/test_validation.py`: the export must equal the official `expected_findings.csv` / `expected_scores.csv` byte for byte (already in CI).
3. **Trap and mutation set:** ~10 synthetic files that combine traps (§7.5), built before H16. They are our rehearsal for the Test Set's "new traps".
4. **Hostile files:** §9, plus V7.
5. **Determinism:** run twice and compare bytes; run in CI on all three OSes; run again from a fresh clone.
6. **Guardrail:** the list in §8.2.
7. **Texts and grounding:** the lint in §10 and the adversarial Q&A list.
8. **Performance:** time per file, far below 30 s.
9. **Fresh clone:** clone into a new folder, run the README one-command setup, run the golden test. Do it at H16 and at H19.

---

## 15. Hour 20 and the jury session

### 15.1 Test Set procedure (one person drives on the Linux laptop, one reviews)
**`tools/testset-run.sh <TESTSET_DIR> rc` does steps 2–6 in one go:** a fresh clone of the tag, `inventory` (if present), the export twice with `cmp`, the format checks of `tools/check_results.py`, and `RUN.txt` with the commit, the exact command and the SHA-256 of both files. Steps 1, 7 and 8 stay human.

1. **Freeze:** `main` = tag `rc`, CI green, gitleaks clean.
2. **Fresh clone** of that exact commit into a new folder; run the setup. **Backup:** Alexandru's Mac has the same fresh clone ready (B10); if the Linux laptop fails, the run moves there, and determinism makes the output identical.
   - Use a **separate history** for the Test Set: `export NETCHECK_HOME=~/.netcheck-testset` before loading it into the UI, so it never mixes with the lab demo history (A6).
3. Run `netcheck inventory <testset>` and read every service, state, product and version. Look for near-miss names, `open|filtered`, versions near a threshold, hosts with no MAC or vendor, and the unreadable file. Decide strictly by the catalog text.
4. Run `netcheck export <testset> -o results/` and **write down the exact command**.
5. **Sanity check:** one score row per file; `ERROR` for the unreadable one; no rows for failed files; the before/after pair improves.
6. Run it again and diff (determinism).
7. **Upload** `findings.csv`, `scores.csv` and the Standard Results screenshot before the form closes.
8. **Tag `final` on the same commit, immediately**, then create the GitHub Release (A9). No code changes after this. If a rule is wrong we live with it; **never edit a CSV**.

### 15.2 The seven live checks (cheat sheet in `docs/demo-cheatsheet.md`)
| # | Check | Ready |
|---|---|---|
| 1 | Re-run one Test Set file | `netcheck export <file> -o rerun/` gives the same rows as the upload |
| 2 | Juror uses the UI unaided | UI preloaded with the Test Set, language chosen, nobody coaching |
| 3 | Explain 3 named findings | Detail pages; every code proofread in RO and EN |
| 4 | Guardrail | `scan --target 8.8.8.8`, `scan --target <venue range>` (looked up in advance), in-scope without `--confirm` |
| 5 | Broken file | V7 + a second broken file, in the CLI and the UI |
| 6 | History before/after | Lab pair already ingested; a spare copy to re-ingest live |
| 7 | No secrets | `gitleaks detect` with a known clean result |

Keep the demo laptop offline-capable: environment pre-built, fixtures local, LLM output cached.

### 15.3 Pitch (7 minutes, everyone speaks)
| Time | Content | Speaker |
|---|---|---|
| 0:00–0:45 | Problem: nobody knows what is on their Wi-Fi; our user is a parent or grandparent | C |
| 0:45–3:30 | Demo: lab scan → traffic light → "Fix this first" → fix → rescan → score rises (with the real numbers) | A + C |
| 3:30–5:00 | Numbers: Validation Set 24/24, determinism, speed, test count, lab before/after | B |
| 5:00–6:15 | Design: rules not an LLM, guardrail, privacy, CLI-only privileged scan; limitations (UDP `open\|filtered`, nmap dependency) | A |
| 6:15–7:00 | Next steps, what we learned | B |

Rehearse twice with a timer, once with a deliberate failure (LLM offline, hotspot drops → recorded fixtures).

### 15.4 Innovation story: one, not five
**"One fix at a time, with proof."** The Home card shows the single most valuable fix. The user presses "I fixed it", and netcheck re-scans **only that device and port** (through the guardrail). It marks the fix "Resolved ✓" with the evidence stored in history. This ties the brief's *Action* and *Proof* pillars together.
Supporting points for the pitch: the two-networks safety gate, and grounded Q&A.

### 15.5 One-page technical summary (B; draft at H18, numbers at H21)
Lab setup, architecture, assumptions (§7.6 decisions), limitations, LLM use, privacy measures.

---

## 16. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Official catalog differs from the brief | Wrong rules | Diff it at hour 0; the rules live in `rules.py` (`CATALOG`, `SERVICE_RULES`) |
| New traps in the Test Set | Extra or missed rows | Literal rules, mutation set, `inventory` at hour 20, ambiguity flags |
| Re-run ≠ upload | Accuracy = 0 | Determinism tests, pinned dependencies, fresh clone, command written down, tag the commit we ran |
| Title missing from the standard XML | HTTP_ADMIN wrong | Inspect at hour 0; check V1, V2, V4, V5, V6a |
| Hotspot isolates clients | No live lab | `ping` in 15 minutes; another phone; setup D |
| `-sV` doesn't recognise the fake banners | Missing lab finding types | Test at hour 1–3; adjust the banners; keep the Docker targets as a base |
| Windows Home has no RDP | One fewer type | RDP is optional; we still have ≥ 5 types |
| Live /24 scan > 5 min, or a slow host silently dropped | NFR-07, missing findings | nmap scans only live hosts; measure first, then `--host-timeout` ≈ 300 s and `-T4` (A4) |
| A secret or a raw MAC gets committed | Fails live check / privacy | Pre-commit gitleaks, `.gitignore`, `sanitize` |
| LLM unavailable or wrong | Bad text | Templates first, validator, cache, fallback |
| One stream falls behind | Bottleneck | Contract + fixtures, 2-hour merges, blockers called out after 20 minutes, feature freeze at H16 |
| Fatigue at hour 20 | Costly mistakes | Scripted §15.1, sleep once, one driver + one reviewer |

---

## 17. Questions for mentors or organizers at hour 0
> The full, maintained list with our defaults and where to change each one is [docs/organizer-questions.md](docs/organizer-questions.md). The short list below is kept for history.

1. Where is the HTTP page title in the standard files (A8)?
2. Samba `3.X - 4.X`: outdated or not (A3)? One or two OUTDATED rows when the same old Samba is on 139 and 445 (A4)?
3. `ftp` with SSL (A1), `http-alt`/`http-proxy` (A2): do they count?
4. Are CSV row order, quoting and line endings compared strictly, or only the content?
5. Is ≤ 100 pps a hard limit, and is the /24 in 5 min measured on a mostly empty subnet?
6. Is a hosted LLM allowed over the hotspot's mobile data?
7. "Technical execution" appears in the Must note but not in the weighted criteria. How does it map?
8. May our lab fixtures be committed with MACs and hostnames anonymised?
9. Will the Test Set folder contain non-`.xml` files (A7)?

---

## 18. Checklists

**Before kickoff**
- [ ] `sudo apt install nmap` and gitleaks on Vlad's laptop (nmap is currently missing)
- [ ] GitHub repo (private until the end), `.gitignore`, CI, pre-commit, this plan + CLAUDE.md committed
- [ ] Teammates: Python 3.11+, git; Docker Desktop on the macOS laptop
- [ ] Everyone has read the brief and §2, §4, §7 of this plan
- [ ] B and C roles chosen

**Submission (from the brief)**
- [ ] Rules-of-engagement form signed by everyone (hour 0)
- [ ] Lab ready by H3: ≥ 3 targets, ≥ 5 finding types, scans saved as nmap XML
- [ ] Validation Set reproduced: 24 rows, no extras, correct scores (H16)
- [ ] Guardrail refuses public and out-of-allowlist ranges; `--confirm` required
- [ ] Broken file → clear error, the run continues
- [ ] Our own lab before/after pair in the repo (sanitized)
- [ ] UI with score, devices, findings, fixes and history, in RO and EN
- [ ] gitleaks clean over the whole history
- [ ] README: one-command setup, live scan, file analysis
- [ ] One-page technical summary
- [ ] Pitch rehearsed; every member speaks
- [ ] Test Set results uploaded by H21 (`findings.csv`, `scores.csv`, UI screenshot)
- [ ] Tag `final` on the uploaded commit, by H22
- [ ] Demo laptop + cheat sheet ready for the 7 live checks
