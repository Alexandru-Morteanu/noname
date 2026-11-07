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
| `history.py` | Local history in `~/.netcheck` (JSON, owner-only), diff, alerts, `history clear` (FR-10, FR-13, NFR-02) |
| `report.py`, `cli.py` | Terminal report incl. most dangerous device + first fix, `analyze --json` for the UI |
| `tests/` | unittest: rules, safety, explain, history, Validation Set |

Zero dependencies, Python 3.9+. Setup: `pip install -e .` inside `netcheck/`.

### 0.3 Accepted differences from the original plan
- History is JSON files in `~/.netcheck`, not SQLite; device identity is by IP (MACs may be random), MACs stored masked. Fine for the brief.
- Catalog and texts live in Python (`rules.py`, `explain.py`), not YAML. Keep it; a catalog change is still one file.
- Tests use `unittest` (no pytest dependency).
- `defusedxml` replaced by the stdlib expat guard. Keep, but add the hostile fixture tests from §9 to prove it.
- A4 (old Samba on 139 and 445): the code reports **one** OUTDATED row on the SMB anchor port. Confirm at hour 0; it is one line to change.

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

### 0.5 Next steps by stream, each with a second check
Rule for everything below: **nobody verifies their own work alone.** Every PR is reviewed by someone from another stream, CI must be green, and `validate` must stay 24/24.

**Everyone, now:** on your own OS run `python3 -m netcheck validate tests/fixtures/validation` and `python3 -m unittest discover -s tests -t .` (24/24, 8/8, all tests OK). Then install gitleaks and run `git config core.hooksPath tools/git-hooks` once.

**A: Vlad (Linux, scanner, safety, repo)**
1. ~~Repo hygiene: delete `.DS_Store` and the duplicate Validation files at the repo root, add `.DS_Store` to `.gitignore`, add PLAN.md + CLAUDE.md.~~ Done.
2. ~~CI (GitHub Actions, Linux/macOS/Windows: unittest + validate) and gitleaks (pre-commit + CI).~~ Done: `.github/workflows/ci.yml` (also a determinism check), `tools/git-hooks/pre-commit`.
3. ~~Guardrail tightening: refuse loopback (`127/8`), cap at /24 instead of 1024 addresses, two-networks gate (§8.1), test that `subprocess` is never called on refusal.~~ Done, plus two holes found in review: (a) Linux detection took the first default route, so on venue Wi-Fi + hotspot the default allowlist could be the venue network; now any second real network refuses the scan unless `--interface` names the hotspot, and nmap is pinned with `-e`. (b) `--allow` / `NETCHECK_ALLOWLIST` could add any private range (e.g. the venue's 10.x); now they can only narrow the detected subnet or pick a local Docker lab network.
4. **Lab session (in progress: Linux scanner + Mac target on the hotspot).** Steps, in order:
   0. The hotspot is named **`RSH-<team-number>`**, uses WPA2/WPA3 with a strong password, and has a mobile data limit (brief, minimum lab 1).
   1. `netcheck detect`: only the hotspot interface, no WARNING line.
   2. `ping` the Mac from the Linux laptop (client isolation check).
   3. Start the Mac targets (§13) and the fake banners.
   4. `netcheck scan` **without** `--confirm` → read the dry-run command: hotspot subnet, `-e <hotspot iface>`, `--max-rate 100`, only `http-title`.
   5. Real scan with `--confirm`, then `netcheck analyze` on the saved XML.
   - **Done when:** ≥ 3 targets and ≥ 5 different finding types in one scan, and `-sV` names the fake banners `telnet`, `ftp` and `ssh` (if not, adjust the banner, not the rules).
   - **Second check:** the Mac owner reads the findings and confirms each one matches a service they really started (no extra, no missing).
5. **Before/after pair:** `lab_before.xml` → stop Redis, the fake telnet and the fake FTP → `lab_after.xml`.
   - **Done when:** `netcheck diff lab_before.xml lab_after.xml` shows exactly the findings we turned off as resolved, and the score goes up by the expected points.
   - **Second check:** B recomputes the expected score by hand from §7.2 before looking at the tool's number.
6. **`netcheck sanitize`** (masks MACs and hostnames in a copy), then commit both lab files into `tests/fixtures/lab/`.
   - **Second check:** someone else greps the committed files for any full MAC address before the PR is merged.
7. **Time a real hotspot scan (NFR-07, < 5 min) and add `--host-timeout`.** No separate discovery phase is needed: without `-Pn`, nmap already discovers hosts first (ARP on the local subnet) and port-scans only the live ones.
   - **Second check:** the dry-run command is compared flag by flag with the `args` of the standard files (`-sS -sU -sV --script http-title`).
8. **Install gitleaks on the demo laptop now** (live check 7 runs there; it is missing today) and run `gitleaks detect` once on the repo.
9. **Guardrail and error messages in Romanian and English** (NFR-09: *all* user-facing text). Today `REFUSED: …` and the CLI errors are English only, and the jury watches the guardrail live.
10. **Innovation, CLI part: `netcheck recheck <ip> --confirm`.** Scans one device (a `/32`, through the same guardrail) and shows its diff against that device in the last scan: "Resolved ✓" or "still open". C shows it in the UI (§15.4).
11. **Demo cheat sheet** `docs/demo-cheatsheet.md` for the 7 live checks.
   - **Second check:** someone other than Vlad runs every command in it once, word for word.
12. **Venue subnet for the guardrail demo:** read it from a phone's Wi-Fi details at the venue. The scanner laptop never joins the venue Wi-Fi.
13. **Release at the end:** tag `final` **and** create a GitHub Release from it ("one tagged Git release"). The repo is **private** today; ask the organizers how the jury gets access (§17 / organizer question 21) and do it before H22.
14. *Stretch:* refuse live scans when the Wi-Fi name does not start with `RSH-` (§8.1).

**B: Analyzer and quality**
1. ~~CSV line endings: write with `lineterminator="\n"` (today `\r\n`)~~ Done in PR #1; the official answer key uses LF.
2. ~~**G1 + G2 first** (small, P1): skip hidden files in `export`; accept a single file in `export`.~~ Done in PR #1, with tests.
   - **Done when:** tests prove both, and `export V3_small_office.xml` gives exactly the V3 rows of the folder export.
3. `netcheck inventory <folder>` (§6.2) for hour 0 and hour 20.
4. **Trap + mutation fixtures** (§7.5), about 10 files.
   - **Second check:** B writes the expected rows; A or C derives them **independently** from §7.2 without looking. Only rows both agree on get committed; every disagreement becomes a question in `docs/organizer-questions.md`.
5. **Hostile fixtures** (§9): XXE, billion laughs, external DTD, empty, truncated, binary, wrong root and control characters are already tested in `tests/test_safety.py`. Still missing: an **oversized** file (> 20 MB limit) test, and a `<script>` banner/title fixture that C's UI must show as plain text.
6. **Fresh-clone test:** clone into a new folder, follow the README, run `validate`. Done on all three OSes.
7. Grounded Q&A (FR-12): deterministic answers first, optional LLM with the validator (§10).
8. Technical summary.
- **B's list is the lightest.** After step 5, B takes the **Standard results** and **History** UI pages from C.

**C: Experience (biggest gap: FR-11 is a Must, and without it the technical score is capped at 50%)**
1. **Home page first**, reading `analyze --json`: score with icon + word, and the "Fix this first" card using `report.first_fix`.
   - **Done when:** someone outside the team answers "which device is the most dangerous, and what do I do first?" in under 30 seconds, unaided.
2. Devices, Finding detail, Import + delete history, RO/EN switch. Standard results and History go to B (see above).
   - **Must be visible in the UI too:** change alerts on Home (FR-13); a plain-language error when an unreadable file is imported, without crashing (live check 5); a one-click "delete my history" (NFR-02); banners and titles escaped, shown as text (NFR-03).
   - **Second check:** for the Validation Set, the Standard results page shows exactly the rows of `findings.csv`, compared row by row by someone else.
2b. **Innovation, UI part:** an "I fixed it" button on a finding shows the exact `netcheck recheck <ip> --confirm` command (the UI stays unprivileged, NFR-04) and, after the recheck is imported, marks the finding "Resolved ✓" with the proof from history.
3. Accessibility pass (NFR-08): a contrast checker, one full keyboard-only run, and a 16 px minimum.
4. Proofread the RO/EN texts in `explain.py`; a non-technical person reads three codes aloud in Romanian and says what they would do. Check each CIS / OWASP IoT reference in `explain.py` against the official documents before the pitch (bonus signal: only claim what is right).
5. Report page (FR-14).
6. Unaided user test (timed) in both languages by H17.

### 0.6 Gates: nothing moves on until the gate passes
| Gate | When | Passes when | Checked by |
|---|---|---|---|
| G-lab | end of the lab session | ≥ 5 finding types, before/after pair committed (sanitized) | Vlad + Mac owner |
| G-core | before the mentor check (H16) | validate 24/24 from a fresh clone on all 3 laptops; trap set green; G1 and G2 merged | B + one other |
| G-ui | before the mentor check (H16) | UI shows the same rows as the CSV; the unaided jury question is answered in < 30 s | C + an outsider |
| G-freeze | H19 | all 7 live checks rehearsed by someone who did not build that part; gitleaks clean | everyone |
| G-test | H20–21 | §15.1 followed step by step, one driver + one reviewer, export run twice and compared with `cmp` | Vlad + B |

### 0.7 Brief → plan → code: every requirement checked (H2)
✅ done and verified · 🟡 partly done · ❌ not started. The "next step" column points to §0.5.

| Brief item | Status | Evidence / next step |
|---|---|---|
| FR-01 detect network | ✅ | `netcheck detect` on the Linux laptop; macOS/Windows parsers unit-tested (Windows not on real hardware yet) |
| FR-02 enforce scope, `--confirm` | ✅ | `scope.py` + one-network gate; refusals tested before any process starts |
| FR-03 devices: IP, masked MAC, vendor, hostname, type guess | ✅ | `report.py`, `devices.py` |
| FR-04 top-1000 TCP + UDP 53,123,161,1900,5353, versions | ✅ | `scanner.py` (+ catalog ports nmap's top-1000 misses); timing not measured yet → A7 |
| FR-05 offline XML analysis | ✅ | Validation Set |
| FR-06 catalog rules with port + evidence | ✅ | 24/24; trap set still to grow → B4 |
| FR-07 ≤ 2 sentences, RO + EN, no unexplained jargon | 🟡 | tested for length and both languages; plain-language proofreading → C4 |
| FR-08 1–5 ordered steps | ✅ | `explain.py` + tests |
| FR-09 standard score | ✅ | Validation Set 8/8 |
| FR-10 history + diff + trend | 🟡 | CLI done; our own lab before/after → A5; UI page → B |
| FR-11 simple UI | ❌ | **critical path** → C1–C6, B |
| FR-12 grounded Q&A (Should) | ❌ | B7 |
| FR-13 change alerts (Should) | 🟡 | CLI done; UI → C2 |
| FR-14 report (Could) | ❌ | C5 |
| FR-15 one-command export | ✅ | folder or single file, hidden files skipped, LF |
| NFR-01 no secrets | 🟡 | gitleaks in CI + hook; **not installed on the demo laptop** → A8 |
| NFR-02 masked MACs, local history, one-click delete | 🟡 | masked in CLI/JSON/history; `history clear` exists; UI button → C2 |
| NFR-03 hostile input | 🟡 | parser + tests; oversized test and UI escaping → B5, C2 |
| NFR-04 least privilege | ✅ | only the nmap child runs under `sudo` |
| NFR-05 determinism | ✅ | CI compares two exports byte for byte |
| NFR-06 grounded AI | ✅ | template text filled from the scan only; any LLM later goes through §10 |
| NFR-07 performance | 🟡 | offline ≪ 30 s; live /24 not measured → A7 |
| NFR-08 accessibility | ❌ | C3 |
| NFR-09 RO + EN for **all** user-facing text | 🟡 | explanations yes; CLI guardrail/errors English only → A9 |
| NFR-10 README one-command setup, Validation Set + own lab scans as fixtures | 🟡 | lab scans → A5–A6 |
| Lab minimum (hotspot `RSH-<n>`, 3 targets, 5 types, XML, before/after) | 🟡 | in progress → A4–A6 |
| Live check 1 re-run | ✅ | `export <file>` = the same rows (tested) |
| Live check 2 unaided UI task | ❌ | C1 |
| Live check 3 explanations | 🟡 | CLI `analyze`; UI → C2 |
| Live check 4 guardrail | ✅ | public, venue-style and too-wide ranges refused; messages RO/EN → A9 |
| Live check 5 broken file | 🟡 | CLI ✅; UI → C2 |
| Live check 6 own before/after | ❌ | A5 |
| Live check 7 no secrets | 🟡 | A8 |
| Deliverable: technical summary | ❌ | B8 |
| Deliverable: pitch (≥ 2 speakers) | ❌ | §15.3, sections assigned at H12 |
| Deliverable: tagged release `final` by H22 | ❌ | A13 (tag **and** GitHub Release; jury access to the private repo) |
| Deliverable: signed rules of engagement | ❌ | everyone, hour 0 |
| Innovation (10%) | ❌ | "one fix at a time, with proof" → A10 + C2b |
| Bonus: CIS / OWASP mapping | 🟡 | references in `explain.py`; verify → C4 |
| Bonus: measured before/after | ❌ | A5 numbers into the pitch |
| Bonus: Romanian tested with a non-technical person | ❌ | C4 |

### 0.8 Schedule from H2 (replaces §5 from here on)
| Hours | A: Vlad | B | C |
|---|---|---|---|
| **2–3** | lab session A4 (hotspot name, ping, targets, dry run, scan); install gitleaks (A8) | `inventory` (B3); start the trap set (B4) | Home page on `analyze --json` (C1) |
| **3–6** | before/after pair + `sanitize` + fixtures (A5–A6); time the scan (A7) | trap set with the independent second check; oversized test (B4–B5) | Devices + Finding detail; RO/EN switch (C2) |
| **6–10** | RO/EN guardrail and errors (A9); `recheck` (A10) | Standard results + History UI pages | Import, broken-file error, delete history, alerts (C2); "I fixed it" (C2b) |
| **10–14** | demo cheat sheet (A11); stretch SSID check (A14) | deterministic Q&A (B7); fresh clone on 3 OSes (B6) | accessibility (C3); texts + references + non-technical test (C4); report (C5) |
| **14–16** | gates G-lab, G-core, G-ui; pitch sections assigned at H12 | | |
| **16** | **mentor check**, feature freeze | | |
| **16–19** | rehearse the guardrail and history demos | technical summary (B8) | unaided user tests (C6) |
| **19** | code freeze, tag `rc`, full rehearsal (G-freeze) | | |
| **20–21** | Test Set per §15.1 (driver) | reviewer | screenshot + upload |
| **21–22** | tag `final` + GitHub Release, jury access to the repo | | |

**Git workflow (agreed):** everyone works on their own branch (`vlad/…`, `alexandru/…`), pushes it, opens a PR, and merges into `main` only when CI is green; before merging, bring the latest `main` into the branch and rerun the tests. Branches are kept.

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

## 3. Decisions locked

> Updated by §0.3: the existing code uses no dependencies (stdlib XML guard, JSON history, unittest, catalog in Python). Where this table says otherwise, §0.3 wins. Flask remains the planned choice for the UI.

| Decision | Choice | Why |
|---|---|---|
| Language | Python 3.11+ | Same code on Linux, macOS and Windows; `ipaddress` in the stdlib |
| XML | `defusedxml` | No XXE, no entity bombs |
| Web | Flask + Jinja2 (autoescape), server-rendered, minimal JS, bound to `127.0.0.1` | No build step, accessible, safe by default |
| Storage | SQLite (stdlib), local file in `data/` (git-ignored) | Zero install, parameterised queries |
| Catalog and texts | YAML (`catalog/catalog.yaml`, `catalog/texts.yaml`) via `yaml.safe_load` | Data, not code; comfortable to edit for RO/EN text |
| Network info | `psutil` + per-OS gateway parsers | Cross-platform, no compiler |
| Tests and CI | `pytest`, GitHub Actions on Linux/macOS/Windows, `gitleaks` pre-commit + CI | Determinism and no-secrets proven continuously |
| Dependencies | `defusedxml`, `flask`, `psutil`, `pyyaml`, `pytest`, pinned in `requirements.txt` | Fresh clone gives identical results |
| Scanner laptop | **Vlad's Linux laptop**: lab scans, live demo, Test Set run | nmap + root without Npcap; one machine for upload and re-run |
| Name | `netcheck` (`python -m netcheck …`) | |
| Docs language | English in the repo; user-facing text in RO and EN | Jury-readable repo, brief requires both UI languages |

---

## 4. Team, ownership and how we avoid bottlenecks

### 4.1 Three streams of roughly equal effort (~14 h of focused work each)

| Stream | Owner | Owns end to end |
|---|---|---|
| **A: Live scan, safety and history** | **Vlad (Linux, scanner laptop)** | Repo, CI, gitleaks; hotspot lab operations and every capture; `netinfo` (FR-01); `guardrail` (FR-02); `scanner` (FR-04); `sanitize`; history store, ingest, diff, alerts, delete-history (FR-10, FR-13, NFR-02); demo cheat sheet |
| **B: Analyzer core** | Member B (choose at kickoff) | `parser`, `rules`, `versions`, `scoring`, `export` (FR-05, FR-06, FR-09, FR-15); golden and trap tests; `inventory` tool; device-type guess and "most dangerous" ranking (FR-03); deterministic Q&A + optional LLM layer (FR-12); one-page technical summary |
| **C: Experience** | Member C (choose at kickoff) | `catalog/texts.yaml` in RO and EN for all 15 codes, plus device variants and text lint (FR-07, FR-08, NFR-09); every UI page (FR-11); accessibility (NFR-08); report (FR-14); unaided user tests; RO test with a non-technical person |
| **Shared** | everyone | Hosting lab targets on own laptop (whoever has macOS runs the Docker targets, whoever has Windows runs SMB/RDP); pitch; rehearsals |

B and C are pure Python on any OS, so the two teammates pick by preference. Each person may use Claude Code; CLAUDE.md applies to everyone.

### 4.2 Contract first (hour 0–1), so all three streams start at once

Written into the repo before anyone codes. Owner: B, reviewed by all.
1. `netcheck/model.py`: frozen dataclasses (§6.3).
2. `fixtures/contract/sample_result.json`: a realistic `FileResult` (taken from the brief's V2 expected rows). C builds the UI and A builds the history against it until B's analyzer lands.
3. Function signatures: `analyze_file`, `analyze_folder`, `explain`, `store.ingest`, `store.diff`, `rank_devices` (§6.4).
4. `expected/findings.csv` and `expected/scores.csv`: the 24 Validation Set rows transcribed by B, reviewed by all, then read-only.
5. `catalog/texts.yaml` keys for every code (C fills in the text).

### 4.3 Dependency map: nobody blocks anybody

| Needs | From | Until it lands, work against |
|---|---|---|
| C: UI data | B: analyzer | `sample_result.json` |
| C: history page | A: store/diff | a stub `Diff` in the sample JSON |
| A: history ingest | B: analyzer | `sample_result.json`; A's first 8 h (netinfo, guardrail, scanner, lab) need nothing from B |
| B: lab scans for tests | A: captures | the Validation Set |
| UI explanations | C: texts | C owns both, so no wait |

### 4.4 Working rules
- One branch per stream, PR into `main`, **merge at least every 2 h**. `main` is protected by CI: pytest, the golden test and gitleaks.
- Small commits. Never commit `data/`, `.env` or raw (unsanitized) lab XML.
- Anyone blocked for more than 20 minutes says so out loud. "I don't understand yet" is a productive sentence.
- Pitch sections are assigned at hour 12, not hour 19. Everyone speaks about the part they built.
- **Sleep once**, before hour 20.

---

## 5. Timeline (hackathon hours, not clock time)

Fixed checkpoints: **H3** lab ready · **H8** Validation Set 24/24 · **H16** mentor check, **feature freeze** · **H19** code freeze (bug fixes with tests only), tag `rc` · **H20** Test Set · **H21** upload + tag `final`.

| Hours | A: Vlad (Linux) | B: Analyzer | C: Experience |
|---|---|---|---|
| **Before kickoff** | install `nmap` and `gitleaks`; repo, CI, pre-commit, skeleton | Python env, read §7 | Python env, Docker if on macOS, sketch the home screen |
| **0–1 (all)** | sign rules of engagement; open the Validation Set XML in an editor and confirm §7 (title location, service names, version strings); write the contract (§4.2); split roles | | |
| **1–3** | hotspot `RSH-<n>`, `ping` isolation test, write the fake-banner listeners, **3 lab scans saved** | host a lab target (30 min), then `parser` + hostile tests | host a lab target (30 min), then UI skeleton on `sample_result.json`; start texts |
| **3–8** | `guardrail` + exhaustive tests; `netinfo` (Linux, then macOS/Windows parsers from captured output); `scanner` command builder | `rules`, `versions`, `scoring`, `export` → **golden 24/24 by H8** | texts for all 15 codes, EN + RO generic variants; Home + Devices pages |
| **8–12** | history store, idempotent ingest, diff, alerts; **V6a→V6b shows 3 resolved** | trap fixtures + mutation set; `inventory`; `rank_devices`; device-type guess | Device detail, Findings, Standard Results pages; text lint; device-specific fix variants |
| **12–16** | end-to-end live scan on the hotspot, timed; lab **before/after** captured and sanitized into fixtures; `delete-history` | deterministic Q&A; optional LLM layer with grounding validator; fresh-clone test | History page + alerts on A's store; accessibility pass; report page; RO text tested with a non-technical person |
| **16** | **Mentor check**: the Validation Set is reproduced and both CSVs are written. **Feature freeze.** | | |
| **16–19** | guardrail demo rehearsal; demo cheat sheet; gitleaks over the whole history | technical summary with real numbers; extra trap tests | unaided user test (timed, both languages); UI fixes |
| **19** | **Code freeze, tag `rc`.** Rehearse the pitch + 7 live checks twice, once with a deliberate failure. | | |
| **20–21** | drives the run on the Linux laptop from a clean clone (§15.1) | reads the inventory, sanity-checks rows | UI screenshot, upload form |
| **21** | **tag `final` on the exact commit that produced the upload** | | |
| **21–24** | jury session: 7 min pitch, 8 min live checks | | |

---

## 6. Architecture

```
          ┌───────────── privileged, this step only ──────────────┐
 netinfo ─► guardrail ─► scanner (nmap, arg list, no shell) ─► scan.xml
          └────────────────────────────────────────────────────────┘
                                                                │
 any nmap XML file / folder ───────────────────────────────────►│
                                                                ▼
        parser (defusedxml, limits) ─► model ─► rules (catalog.yaml) ─► findings
                                                                │
              scoring ─► export (CSV)        explain (texts.yaml, optional LLM)
                                                                │
        store (SQLite, opt-in ingest) ─► diff / alerts ─► Flask UI / report
```

The live scan only produces nmap XML, so lab scans, the Validation Set and the Test Set all go through **one code path**. The analyzer, store and UI run unprivileged (NFR-04).

> The actual module names and CLI are those of the existing repo (§0.2, `netcheck/README.md`): e.g. `nmap_xml.py`, `scope.py`, `explain.py`, `netcheck detect`, `netcheck validate`, `netcheck history add|list|diff|clear`. The layout and contract below describe the target shape; new modules follow the existing naming.

### 6.1 Repository layout
```
netcheck/          __main__ (CLI), model, parser, rules, versions, scoring, export,
                   netinfo, guardrail, scanner, privacy, profile (device type, ranking),
                   explain, assistant, store, web/ (app, templates, static)
catalog/           catalog.yaml, texts.yaml
expected/          findings.csv, scores.csv (Validation Set oracle, read-only)
fixtures/          validation/, lab/ (sanitized), hostile/, traps/, contract/
tools/             gen_top_ports.py (top-1000 TCP list from nmap-services)
tests/             unit, golden, determinism, hostile, guardrail, texts
docs/              technical-summary.md, demo-cheatsheet.md, pitch.md
README.md  .env.example  .gitignore  requirements.txt
```

### 6.2 CLI contract
| Command | Purpose | Privilege |
|---|---|---|
| `netcheck export <folder\|file> --out <dir> [--all-files]` | **FR-15.** Writes `findings.csv` + `scores.csv`. Does **not** touch history. Works on one file for live re-run check #1 | user |
| `netcheck analyze <file> [--lang ro\|en]` | Human-readable findings, explanations, score | user |
| `netcheck ingest <file…>` | Adds scans to history (idempotent by file hash) | user |
| `netcheck history [--diff A B]` | List scans, show a diff | user |
| `netcheck delete-history --yes` | Wipes the DB, stored XML and HMAC key | user |
| `netcheck serve` | UI on `127.0.0.1` | user |
| `netcheck inventory <folder>` | Lists every distinct `(protocol, state, service, product, version, tunnel)` and title, for hour-0 and hour-20 review | user |
| `netcheck sanitize <in> <out>` | Masks MACs and hostnames in a copy, for committing lab fixtures | user |
| `netcheck scan [--target CIDR] [--allow CIDR] [--interface IF] --confirm [--ingest]` | Detect, guard, scan with nmap, save XML | root/admin (nmap only) |

`export` reads `*.xml` (case-insensitive) in sorted order by default. `--all-files` reads every regular, non-hidden file, so we can adapt at hour 20 **without code changes**.
Exit codes (as implemented): `0` ok (even with ERROR files, and for a dry run without `--confirm`) · `1` error · `2` bad arguments · `3` refused by the guardrail.

### 6.3 Data model (frozen dataclasses, agreed at hour 1)
```text
Service     name, product, version, extrainfo, tunnel, method
Port        protocol, number, state, service?, http_title?
Host        ip, mac_raw? (memory only, never output), mac_masked?, vendor?, hostnames[], status, ports[]
ScanFile    file_name, started_at?, hosts[]
Finding     file_name, ip, port?, protocol?, code, severity, points,
            evidence{service, product, version, title?}
FileResult  file_name, ok, error_reason?, scan?, findings[], score?
```
The `evidence` object is the only thing the explanation layer and the assistant may quote.

### 6.4 Interfaces
```text
analyze_file(path, opts) -> FileResult            # B
analyze_folder(path, opts) -> list[FileResult]    # B, sorted, never raises
write_csvs(results, out_dir)                      # B
rank_devices(result) -> list[DeviceRisk]          # B
explain(finding, host, lang) -> Explanation       # C: title, text, why, steps[1..5], ref
store.ingest(result) -> scan_id                   # A
store.diff(scan_a, scan_b) -> Diff                # A
```

---

## 7. Analyzer: the 30%

### 7.1 Parser
- Check the size **before** parsing (limit 10 MB). Also cap hosts (≤ 4096), ports per host, and string fields (titles/banners ≤ 4 KB for matching, shorter for display).
- Use `defusedxml.ElementTree` with DTDs and entities forbidden. **No recovery mode**: a truncated file must fail, not return partial results.
- The root must be `nmaprun`.
- Any failure raises one `ScanFileError(reason)`, caught **per file**. The result is an `ERROR` row with a plain-language reason (truncated, not an nmap scan, contains external entities, too large).
- Hosts whose `status/@state` is not `up` are skipped.
- **IP** comes from `address[@addrtype=ipv4]`, else ipv6. **MAC and vendor** come from `address[@addrtype=mac]` and `@vendor`. **Hostname** is the first non-empty `hostnames/hostname/@name`.
- **Port** fields: `@protocol`, `@portid`, `state/@state`, `service/@name|@product|@version|@extrainfo|@tunnel|@method`.
- **HTTP title**, verified on the Validation Set at hour 0:
  - take `script[@id="http-title"]/elem[@key="title"]`, else the script `@output`;
  - **never** use nmap's messages "Did not follow redirect to …" or "Site doesn't have a title". The redirect URL often contains `login`, which would create a false finding.
- `started_at` comes from `nmaprun/@start`.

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
- **Sort order**: file name → IP (numeric) → port (numeric; the empty-port row goes last for its host) → a port's own finding before OUTDATED_SERVICE.
- **CSV format**:
  - headers exactly `file,ip,port,finding_code,severity` and `file,network_score`;
  - severity in lower case; `file` is the base name;
  - UTF-8 without BOM, `\n` line endings, the stdlib `csv` writer;
  - free text never reaches these CSVs (codes only), so CSV-formula injection cannot happen.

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

### 7.6 Ambiguities: default now, confirm at hour 0
All of these are named flags in `catalog.yaml` and covered by tests.

| # | Question | Default |
|---|---|---|
| A1 | `ftp` with `tunnel="ssl"`: FTP_CLEARTEXT? | yes (literal) |
| A2 | `http-alt`, `http-proxy` count as `http`? | no (exact match) |
| A3 | Samba `3.X - 4.X` outdated? | no (cannot prove ≤ 3) |
| A4 | Outdated Samba on 139 and 445: 1 or 2 OUTDATED rows? | 1, on the SMB anchor port (as the existing code does) |
| A5 | UNKNOWN_DEVICE counts open UDP ports? | yes |
| A6 | Services with `method="table"` (guessed from port) count? | yes (it is the name nmap reports) |
| A7 | Non-`.xml` files in the Test Set folder? | `*.xml` only; `--all-files` available |
| A8 | Where does the HTTP title live in the standard files? | `http-title` script; confirm at hour 0 |

---

## 8. Live scan (FR-01 to FR-04)

### 8.1 Network detection (FR-01)
1. Find the local IPv4 used for the default route. A connected UDP socket does this without sending any packet.
2. Get the interface and netmask for that IP with `psutil.net_if_addrs()`, which gives the subnet.
3. Get the gateway per OS:
   - Linux: `ip route show default`
   - macOS: `route -n get default`
   - Windows: PowerShell `Get-NetRoute -DestinationPrefix 0.0.0.0/0`
   - fallback everywhere: `nmap --iflist`
   - Each parser is unit-tested with captured sample output.
4. **Two-networks gate:** if more than one physical interface (Wi-Fi/Ethernet; `docker*`, `br-*`, `veth*`, `virbr*`, `lo` are ignored) has an IPv4 address and a route, refuse until `--interface` is given. The brief requires the scanner to be on the hotspot only.
5. **Stretch:** read the Wi-Fi SSID and require the `RSH-` prefix.

### 8.2 Guardrail (FR-02): checks in order, first failure refuses
Every refusal prints a plain RO/EN message and exits with code 3.
1. Parse the target strictly as an IPv4 address or CIDR with `ipaddress`. Refuse hostnames (no DNS lookup, since DNS can resolve to a public IP), IPv6, nmap shorthand (`10.0.0.1-50`), and anything starting with `-` (option injection).
2. Refuse anything that is not `is_private`. This also catches the mobile operator's CGNAT range `100.64.0.0/10`.
3. Refuse loopback, link-local (`169.254/16`), multicast, `0.0.0.0/8` and broadcast.
4. The target must be `subnet_of` an allowlist entry. **The default allowlist is only the detected subnet.** Extra ranges come from `--allow` or `NETCHECK_ALLOWLIST` (for the setup-D Docker network) and must pass checks 1–3 themselves.
5. The largest prefix allowed is /24.
6. Without `--confirm`: dry run. Print the interface, subnet, gateway and the exact nmap command, then exit 4.
- Tests: `8.8.8.8`, `1.1.1.0/24`, `0.0.0.0/0`, `100.64.1.1`, `10.0.0.0/8` while we are on `172.20.10.0/28`, the venue range, `scanme.nmap.org`, `172.20.10.1 -p-`, `--script=vuln`, `::1`, `169.254.1.1`, `/16` of our own network. Every refusal asserts that `subprocess` was **never called**.

### 8.3 The nmap command
Two phases. Both use `--max-rate 100`, `-e <iface>`, `-oX -` (we read XML from stdout, so no root-owned file is created), and are run as an argument list, never through a shell.
1. **Discovery**: `nmap -sn -PR -n <subnet>`. ARP on a /24 takes about 3 s.
2. **Ports**, on live hosts only: `nmap -sS -sU -sV --script http-title -p T:<top1000>,U:53,123,161,1900,5353 --host-timeout 120s <hosts>`
   - `<top1000>` is generated once from `nmap-services` by `tools/gen_top_ports.py` and committed as a constant, with a test.
   - `http-title` is in the `safe` category and is needed for HTTP_ADMIN on our own scans. **No other scripts are allowed.**
   - Budget: ~5 hosts × 1005 ports ≈ 5k probes ÷ 100 pps ≈ 1 min, plus `-sV`. That fits NFR-07's 5 minutes because we scan only live hosts.
- **Privilege:** on Linux and macOS, only the nmap child runs under `sudo`. On Windows the scan needs Npcap and an admin shell (not our demo path).
- Raw XML goes to `data/scans/` (git-ignored). `--ingest` adds it to history through the same pipeline as any file.

### 8.4 Device profile (FR-03)
- **Masked MAC everywhere** (CLI, UI, logs, report, LLM): `AA:BB:CC:XX:XX:XX`. If the locally-administered bit is set, show "private (random) address".
- **Vendor**: from nmap's `@vendor`.
- **Device type**, always shown as "probably …". Rules apply in this order:
  1. gateway IP → router
  2. jetdirect / 9100 / ipp → printer
  3. rtsp → camera
  4. 8008/8009 → TV / media
  5. mqtt → smart-home hub
  6. ms-wbt-server or microsoft-ds → Windows PC
  7. ssh + Samba → NAS / Linux server
  8. vendor keywords → phone / laptop / camera / router
  9. otherwise → "unknown device"

---

## 9. Security and privacy (NFR-01 to NFR-04)

- **Secrets:**
  - configuration comes only from environment variables; `.env.example` is committed, `.env` is ignored;
  - gitleaks runs as a pre-commit hook and in CI;
  - the whole history is scanned before `rc` and `final`.
- **Hostile input:**
  - fuzz set in `fixtures/hostile/`: XXE pointing at a local file, billion laughs, empty, binary garbage, wrong root, oversized, and a `<script>` tag in a banner and a title;
  - every case ends in a clear error or safe rendering, with no traceback.
- **UI hardening:**
  - Jinja autoescape everywhere, never `|safe` on scan data;
  - a CSP header with no inline script;
  - a CSRF token on POST (import, delete);
  - a size limit on uploads;
  - bound to `127.0.0.1`.
- **Least privilege:** only `scan` needs root, and only for the nmap child. Live scanning stays a CLI action; the UI imports the resulting XML. We state this trade-off in the pitch.
- **Privacy:**
  - device identity in history = HMAC-SHA256(MAC, a random local key in `data/`), never the raw MAC;
  - hostnames and history stay local;
  - **"Delete my history"** is one button (with confirmation) plus a CLI command; it wipes all tables, vacuums the database, deletes stored XML and the key;
  - lab fixtures are committed only after `netcheck sanitize`.
- **The LLM never receives** MACs, hostnames or raw banners. It gets only code, port, service, product/version, device type and severity.

---

## 10. Explanations, fixes and the assistant (FR-07, FR-08, FR-12, NFR-06, NFR-09)

### Layer 1: template library (C, built first; this is what the jury reads)
- `catalog/texts.yaml` holds, per code and per language:
  - `title`;
  - `what_it_means`: **at most 2 sentences**;
  - `why_it_matters`: one concrete risk;
  - `steps`: **1–5 ordered actions**, highest-value step first;
  - `ref`: CIS Control / OWASP IoT Top 10, verified against the official documents before the pitch.
- Write for a parent or grandparent, at roughly a 12-year-old level. Gloss every technical word the first time it appears ("Telnet, an old way to control a device from far away, sends passwords as plain text."). No acronyms in the first sentence.
- Placeholders (`{device}`, `{ip}`, `{port}`, `{product}`) are filled **by code** from `evidence`.
- **Variants:**
  - a generic variant for every code first;
  - then device-specific variants for HTTP_ADMIN_CLEARTEXT, UPNP_EXPOSED, TELNET_OPEN, SMB_EXPOSED and RDP_EXPOSED (router, camera, Windows PC, printer, NAS).
- **Text lint** (a test): both languages present for every code; ≤ 2 sentences; 1–5 steps; every placeholder resolvable; jargon words only with a gloss; no URLs, phone numbers or CVE IDs.

### Layer 2: optional LLM polish (B, after hour 12)
- **Input:** the small evidence object only (§9).
- **Validation before display:**
  - every number in the output must appear in the evidence;
  - no CVE IDs, URLs or phone numbers;
  - the sentence and step limits hold;
  - on failure, show the template.
- Cache keyed by hash(evidence, language), so the demo works offline and reads the same way twice.
- The key comes only from `NETCHECK_LLM_API_KEY`. Without it, everything runs on templates.

### Layer 3: question assistant (FR-12)
- **Deterministic first:** "Which device is the most dangerous, and what should I do first?" is answered by code via `rank_devices`.
- **"Most dangerous" is defined once:** highest total points on the device → more high-severity findings → lowest IP.
- **Free-form questions** go to the LLM with the structured evidence of the selected scan. The prompt treats banners and hostnames as delimited data. The model returns evidence references; code checks that each one exists, otherwise a fixed message is shown.
- **When the scan cannot answer** ("is my password strong?"), say so and suggest what would answer it.
- **Adversarial test list:** a port not in the scan, a CVE request, a request to scan another network, a question in Romanian, a prompt injection inside a banner.

---

## 11. History and change alerts (FR-10, FR-13)

| Table | Holds |
|---|---|
| `scans` | id, `started_at` from the XML (falls back to file order), file name, file hash (unique, so ingest is idempotent), subnet, gateway, standard score |
| `hosts` | scan id, device key (HMAC of MAC, else IP), masked MAC, vendor, hostname, device type |
| `ports` | scan id, device key, protocol, port, state, service, product, version (capped length) |
| `findings` | scan id, device key, port, code, severity, points |

- **Diff** between two scans of the same subnet. The user can also pick any two scans by hand.
  - new and removed devices, by device key;
  - opened and closed ports: `(device key, protocol, port)`;
  - resolved and new findings: `(device key, port, code)`;
  - score change and trend.
- **Acceptance test:** ingest V6a, then V6b → **exactly 3 resolved findings**, score 60 → 100.
- **Export stays separate from history.** `export` never writes to the DB, so a Test Set run can't pollute the lab demo.
- **Alerts:** on ingest, compare with the previous scan of the same subnet. Show a banner (icon + text, RO/EN) for each new device and each newly opened port.

---

## 12. UI (FR-11, NFR-08): designed backwards from the jury question

| Page | Contents |
|---|---|
| **Home** | Standard score with traffic light + **icon + word** (80–100 Good · 50–79 Needs attention · < 50 At risk); a **"Fix this first"** card (device, problem in one sentence, first step, button for all steps); counts by severity; change alerts. The answer to the jury question is visible **without scrolling**; the full steps are at most 2 clicks away. |
| **Devices** | One row per device sorted by risk: device type, vendor, masked MAC, IP, hostname, risk badge, number of findings |
| **Device / finding detail** | Explanation, why it matters, numbered steps, evidence (escaped), CIS/OWASP reference |
| **History** | Score trend (simple SVG with the values written as text), scan list, diff, pick any two |
| **Standard results** | Per-file score and findings for a whole folder, rendered from the same function as the CSV. The upload screenshot comes from here. |
| **Ask & settings** | Question box, RO/EN switch (on every page, remembered), import XML, delete my history |
| **Report** (FR-14) | One printable page (print CSS → PDF) for an IT supplier |

- **Broken file:** a plain-language error saying what happened and what to do next.
- **If we show our own extra score**, it is labelled clearly next to the standard one.
- **Accessibility:**
  - body text ≥ 16 px; WCAG AA contrast (4.5:1);
  - colour never the only signal;
  - full keyboard use with a visible focus outline;
  - semantic landmarks; `lang` set to the active language.
- **Unaided test by H17**: someone who didn't build it gets the jury question. Say nothing, time them, fix every hesitation. Once per language.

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

- **Spread the targets over two IPs**: Docker containers appear as their host laptop's IP, not as separate devices.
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
2. **Golden test:** `export fixtures/validation` must equal `expected/` byte for byte, printing the missing and extra rows.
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
1. **Freeze:** `main` = tag `rc`, CI green, gitleaks clean.
2. **Fresh clone** of that exact commit into a new folder; run the setup.
3. Run `netcheck inventory <testset>` and read every service, state, product and version. Look for near-miss names, `open|filtered`, versions near a threshold, hosts with no MAC or vendor, and the unreadable file. Decide strictly by the catalog text.
4. Run `netcheck export <testset> --out results/` and **write down the exact command**.
5. **Sanity check:** one score row per file; `ERROR` for the unreadable one; no rows for failed files; the before/after pair improves.
6. Run it again and diff (determinism).
7. **Upload** `findings.csv`, `scores.csv` and the Standard Results screenshot before the form closes.
8. **Tag `final` on the same commit, immediately.** No code changes after this. If a rule is wrong we live with it; **never edit a CSV**.

### 15.2 The seven live checks (cheat sheet in `docs/demo-cheatsheet.md`)
| # | Check | Ready |
|---|---|---|
| 1 | Re-run one Test Set file | `netcheck export <file> --out rerun/` gives the same rows as the upload |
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
| Official catalog differs from the brief | Wrong rules | Diff it at hour 0; the rules live in `catalog.yaml` |
| New traps in the Test Set | Extra or missed rows | Literal rules, mutation set, `inventory` at hour 20, ambiguity flags |
| Re-run ≠ upload | Accuracy = 0 | Determinism tests, pinned dependencies, fresh clone, command written down, tag the commit we ran |
| Title missing from the standard XML | HTTP_ADMIN wrong | Inspect at hour 0; check V1, V2, V4, V5, V6a |
| Hotspot isolates clients | No live lab | `ping` in 15 minutes; another phone; setup D |
| `-sV` doesn't recognise the fake banners | Missing lab finding types | Test at hour 1–3; adjust the banners; keep the Docker targets as a base |
| Windows Home has no RDP | One fewer type | RDP is optional; we still have ≥ 5 types |
| Live /24 scan > 5 min | NFR-07 | Two-phase scan, live hosts only |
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
