# netcheck: Team Plan for "Secure Networks, Simply Explained"

R Systems Hackathon 2026 · merged from Vlad's and Daniil's (Dextar) drafts · status: **v1, agreed before any code**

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
- **Three owners: Alexandru the UI, Vlad scan/safety/history/quality, Daniil explanations/answers.** One owner per task, nobody duplicates (§0.5, §4).

---

## 0.1 Starting point: the existing repo

We continue from Alexandru's repo `github.com/Alexandru-Morteanu/noname` (package in `netcheck/`). It already matches this plan on almost everything that scores. **The code is the source of truth for names**; where this plan describes something the code already does differently but acceptably, the code wins (listed in §0.3).

> ### Status (updated after the lab, 2026-11-07)
> The package is organised in pipeline-stage sub-packages (PR #7): `core/ discovery/ scan/ parse/ analysis/ history/ explain/ export/ report/ qa/ web/`.
> Built and merged: Q&A `ask`, HTML `report`, `inventory` (Daniil, PR #11); `recheck` (Vlad, PR #9).
> Idea backends built (Daniil, branch `daniil/ideas-backend`): I8 everyday comparisons, I1-b `report.fix_plan` (+ `netcheck plan`), I3-b `explain.helper_card`, I5-b `report.new_things`, and the D2 most-dangerous tie-break (points → #high → lowest IP). The UI halves (U5) are Alexandru's.
> **The UI (`web/`, FR-11) belongs to Alexandru only.** Vlad and Daniil own everything else. The task lists are in §0.5 and the ideas in §0.6.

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

### 0.5 Who does what (updated after the lab: Alexandru = the whole UI, Vlad + Daniil = everything else)
**Rule: one owner per task, nobody builds the same thing twice.** If you want to touch something on someone else's list, ask them first. Every task has a second check by someone else. Every PR goes through CI (docs-only PRs are merged right away, §4.4).

**Already done (do not rebuild):**

| Area | What exists | Who |
|---|---|---|
| Analyzer and CSV | parser, rules, score, `export` (LF, single file, hidden files skipped), Validation Set 24/24 | Alexandru, Vlad |
| Live scan and safety | `detect`, guardrail (one network, allowlist, `RSH-` Wi-Fi, /24, `--exclude`), `scan`, `sanitize` | Vlad |
| History and proof | `history`, `diff`, alerts, one `NETCHECK_HOME` per dataset, **`recheck`** (device-only) | Alexandru, Vlad |
| Explanations and answers | RO/EN texts and fix steps, **`ask`** (Q&A), **`report`** (HTML), **`inventory`** | Alexandru, Daniil, Vlad |
| Lab | before/after on `RSH-NONAME` (5 → 65), fixtures + `test_lab.py`, `docs/lab-log.md` | Vlad, Daniil |
| Hour 20 and demo | `tools/testset-run.sh`, `tools/check_results.py`, `docs/demo-cheatsheet.md`, `docs/evidence.md` | Vlad |

#### U: Alexandru (macOS): the whole UI (FR-11, NFR-08), and only the UI
Alexandru reads data only through the functions in §6.4 and the new ones below, and **never re-implements a rule or a text**. If the UI needs data that doesn't exist yet, he asks its owner (V or D) instead of computing it in the UI.

| # | Task | Done when | Second check |
|---|---|---|---|
| U1 | `netcheck serve` + Home:<br>• stdlib or pinned Flask on `127.0.0.1`, `Host` check against DNS rebinding, escaping, CSP<br>• file/network picker at the top<br>• score with icon + word; any high finding shows at most "Needs attention"<br>• "Fix this first" card | someone outside the team answers "most dangerous device, what first?" in < 30 s, unaided | Vlad tests the `Host` check; Daniil times the outsider |
| U2 | Devices, Finding detail (explanation, steps, evidence), Import with a plain error for a broken file, delete my history, change alerts, RO/EN switch | live checks 3 and 5 work in the UI | Daniil |
| U3 | Standard results page (same rows as `findings.csv`) and History page (list, diff, pick two scans) | for the Validation Set the page equals the CSV row by row | Vlad compares row by row |
| U4 | Accessibility (NFR-08): ≥ 16 px, WCAG AA contrast, icon + word (never colour alone), full keyboard use | all pages pass a contrast checker and a keyboard-only run | Daniil |
| U5 | UI side of the ideas (§0.6): I1 fix plan, I2 wizard + receipt, I3 helper card with QR, I4 "Why do we say this?", I5 "something new", I7 name devices | each idea works on the lab fixtures | the backend owner of each idea |
| U6 | *If time:* I6 read aloud (browser speech, check a Romanian voice exists on the demo laptop), I9 house map | — | — |
| U7 | Screenshot for the upload (from Standard results); unaided user tests in both languages by H17 | done | Daniil |

#### V: Vlad (Linux, scanner and demo laptop): scan, safety, history, quality tools, release (keeps the A numbers)
| # | Task | Done when | Second check |
|---|---|---|---|
| A2 | **Done**: gitleaks on the demo laptop, `gitleaks detect` → no leaks found; pre-commit hook enabled and proven to block a fake key | command in the cheat sheet | Daniil runs it |
| A11 | **Done**: RO/EN for the CLI refusal and error messages (NFR-09, was B5): errors carry a message key (`core/errors.py`), text in `i18n.py`; `scan`, `recheck`, `detect`, `analyze`, `export`, `ask`, `report`, `diff`, `history` follow `--lang` | `REFUSED`, the dry run and the errors follow `--lang` | Daniil reads the Romanian |
| A12 | **Done** (1410 variants, all as expected; also a CI step; 5 bugs planted on purpose were all caught). **Mutation fuzzer** `tools/mutate_check.py`: hundreds of variants of the Validation files (state open/filtered, renamed service, service moved to another port, TCP↔UDP, versions at the limits, SMB 139/445, titles with and without keywords). **Expected rows are derived from the mutation itself, never by running our rules**, so it is not a tautology | e.g. "500 mutated files, all as expected" for the pitch; every surprise becomes a test or an organizer question | Daniil reviews the expected-result logic |
| A4 | **Done**: NFR-07 met. A /24 took 153.9 s on the real hotspot (`docs/lab-log.md`). The scan command stays as tested: no `-T4` or `--host-timeout` added untested. The 137 s one-device recheck is accepted | — | — |
| I2-b | **Done**: `history/receipt.py`; `history.verify_receipt(receipt)` re-hashes the saved scans; CLI `netcheck history receipt [ID] [--json]`; text via `report.render_receipt(receipt, lang, check)`. **Proof receipt** backend: `history.proof_receipt(scan_record, recheck_record)` → before/after times, what closed, what is still open, SHA-256 of both scan files | test on `tests/fixtures/lab/` | Alexandru uses it in U5 |
| I4-b | **Done**: `analysis/why.py` `why(finding, scan, lang)` → {rule, entries, checks (each `ok` + text), device}; CLI `netcheck why FILE [IP] [--code] [--json]`; text via `report.render_why`; checked on all 10,654 findings of the fuzzer variants. **"Why do we say this?"** backend: `analysis.rules.why(finding, scan)` → the exact scan entry (port, state, service, product, version, title) and the catalog rule that fired, in plain words | test on the Validation Set | Daniil reads the wording |
| I7-b | **Done**: `history/names.py` `set_name / get_name / forget_name / all_names / names_for(ips, network)`; optional per-network names; cleaned, max 40 chars, file 0600; CLI `netcheck history name [IP] [NAME] [--forget] [--network]`. **Device names** backend: `history.names` (set / get / forget, keyed by IP, local in `$NETCHECK_HOME`, deleted by "delete my history") | test | Alexandru |
| A8 | Venue subnet for live check 4, read from a phone (the scanner never joins the venue Wi-Fi) | in the cheat sheet | — |
| A9 | Tag `final` + GitHub Release on the uploaded commit; jury access to the private repo (organizer question 21) | before H22 | Daniil |
| A13 | Hour-20 run (§15.1), the driver | `tools/testset-run.sh` output and `RUN.txt` kept | Daniil reviews |
| A14 | Ask the organizers the questions in `docs/organizer-questions.md` and write the answers in | answered rows filled in | — |

#### D: Daniil (Windows): explanations, answers, ranking, technical summary
| # | Task | Done when | Second check |
|---|---|---|---|
| D1 | Lab second check: confirm that every finding on .43 was a service he started (PowerShell history: `Get-Content (Get-PSReadLineOption).HistorySavePath`) ✅ done 2026-11-07 — every .43 finding traced to `fake_services.py` / W3 SMB / W5 HTTP page, banners match the scan, nothing spurious ([docs/lab-log.md](docs/lab-log.md) "Second check") | box ticked in `docs/lab-log.md` | — |
| D2 | **"Most dangerous device" tie-break**: total points → number of high findings → lowest IP (`report.most_dangerous_host`); today two medium findings tie with one high | test: one high beats two medium | Vlad |
| D3 | **Text quality** (explanations are 15%):<br>• proofread every code in RO and EN, at a 12-year-old level ✅;<br>• device-specific first steps (no "for a router" on a PC) ✅ (device type only ever a parenthetical example);<br>• check every CIS / OWASP reference against the official documents ✅ (CIS v8.1 + OWASP IoT 2018, verified and pinned by `ReferenceAccuracyTest`, see [docs/text-quality.md](docs/text-quality.md));<br>• a non-technical person reads three codes in Romanian (bonus) — open | notes for the pitch | Vlad reads the English |
| I8 | **Everyday comparisons**: one line per code, RO + EN ("Telnet is like shouting your password across the room") in `explain` | every code has one; text tests pass | Vlad |
| I1-b | **Best next fix** backend: `report.fix_plan(analysis, lang)` → per fix: the findings it closes, points gained, **score after**, effort ("about 2 min, no tools"), ordered by gain for least effort | test on the lab and the Validation Set | Alexandru uses it in U5 |
| I3-b | **"Ask my helper" card** backend: `explain.helper_card(finding, host, lang)` → a plain layer (for grandma) + a technical layer (port, service, version, masked MAC), text only; the QR is drawn by the UI | test: no raw MAC, both languages | Vlad |
| I5-b | **"Something new"** backend: plain sentences for the new devices and newly opened ports of a `history.diff` ("Your new camera opened a video stream anyone on your Wi-Fi can watch") | test on V6a/V6b and a crafted diff | Alexandru |
| D4 | Optional LLM polish for `ask` (§10 Layer 2), only after the above; the template answer stays the fallback ✅ built: `qa/polish.py` + `ask --polish`; off unless `NETCHECK_LLM_API_KEY` is set, output verified (no invented number/IP/CVE/URL/phone, length capped), disk-cached, template fallback on any failure | — | Vlad |
| D5 | One-page technical summary (draft at H18, numbers at H21) ✅ built: [docs/technical-summary.md](docs/technical-summary.md) (what/how/why-trust/measured/limits, all numbers verified) | in `docs/` | Vlad |
| D6 | Hour-20: reviewer of the run, and the **backup laptop** (Windows, fresh clone of the `rc` commit, `export` on the Validation Set compared with `cmp`) ✅ runbook [docs/backup-laptop-runbook.md](docs/backup-laptop-runbook.md) + Windows mirror `tools/testset-run.ps1`; drilled on the Windows laptop (export twice byte-identical, LF/no-BOM, check_results PASS). Re-run the readiness drill at H19 | ready by H19 | Vlad |

**Shared:** pitch (sections assigned at H12, everyone speaks about what they built), rehearsals, signed rules of engagement.

### 0.6 The ideas (from Daniil's review), and who builds which half
Each idea has **one backend owner** (data, in Python, tested) and the **UI part by Alexandru**. Ordered by value for the jury.

| # | Idea | What the user sees | Backend | UI | Effort |
|---|---|---|---|---|---|
| I1 | Best next fix + score preview | "Close this → score 45 → 65 · about 2 min, no tools"; biggest gain for least effort first | Daniil (I1-b) ✅ `report.fix_plan` | Alexandru | ~2 h |
| I2 | Fix wizard + proof receipt | checkboxes → "Check now" (`recheck`) → green tick → a receipt with times, what closed and SHA-256 of both scans | Vlad (I2-b) | Alexandru | ~3 h |
| I4 | "Why do we say this?" (glass box) | the exact scan entry next to the rule that fired | Vlad (I4-b) | Alexandru | ~2 h |
| I8 | Everyday comparisons | one memorable line per finding | Daniil (I8) ✅ `explain.ANALOGIES` | shown in detail | ~1 h |
| I3 | "Ask my helper" card | two layers (grandma / IT person) + a QR to send on WhatsApp, no internet | Daniil (I3-b) ✅ `explain.helper_card` | Alexandru (QR from a **vendored** JS library, no CDN) | ~2 h |
| I5 | "I just plugged in something new" | only the new devices and what they opened, in plain words | Daniil (I5-b) ✅ `report.new_things` | Alexandru | ~2 h |
| I7 | Name your devices | "Do you recognise it?" → name it → names in every later scan | Vlad (I7-b) | Alexandru | ~1–2 h |
| I6 | Read aloud in Romanian | a speaker button (browser speech, offline) | — | Alexandru, if time | ~1 h |
| I9 | House map | each device a room, each open port a door | — | Alexandru, if time | ~4 h |
| F | Mutation fuzzer (quality) | pitch line: "N mutated files, all as expected" | Vlad (A12) | — | ~2 h |

**Order:** the Musts first (U1–U4, A11, D2, D3). Then I1, I2, I4, I8, which are the strongest for innovation and explanation quality. Then I3, I5, I7. I6 and I9 only if time is left. Everything must be merged by **H16 (feature freeze)**.

### 0.7 Gates: nothing moves on until the gate passes
| Gate | When | Passes when | Checked by |
|---|---|---|---|
| G-lab | done ✅ | ≥ 5 finding types, before/after committed (sanitized) | Vlad + Daniil |
| G-core | before H16 | validate 24/24 from a fresh clone on all 3 laptops; mutation fuzzer green | Vlad + Daniil |
| G-ui | before H16 | UI shows the same rows as the CSV; the unaided jury question is answered in < 30 s | Alexandru + an outsider |
| G-freeze | H19 | all 7 live checks rehearsed by someone who did not build that part; gitleaks clean | everyone |
| G-test | H20–21 | §15.1 step by step, `tools/testset-run.sh`, driver + reviewer | Vlad (driver) + Daniil (reviewer) |

### 0.8 Brief → status → owner (full proof per requirement: [docs/evidence.md](docs/evidence.md))
| Brief item | Status | Next step → owner |
|---|---|---|
| FR-01 … FR-10, FR-15 | ✅ | — |
| FR-11 simple UI | ❌ | **critical path** → Alexandru U1–U3 |
| FR-12 Q&A, FR-13 alerts (CLI), FR-14 report | ✅ | UI for alerts → U2 |
| NFR-01 no secrets | ✅ | CI + demo laptop (A2 done) |
| NFR-02 one-click delete | 🟡 | UI button → U2 |
| NFR-03 hostile input | 🟡 | oversized, truncated, XXE, `<script>` title/hostname: done in the fuzzer (A12); UI escaping + `Host` check → U1 |
| NFR-07 performance | ✅ | a /24 in 153.9 s; command left as tested (A4 done) |
| NFR-08 accessibility | ❌ | U4 |
| NFR-09 RO + EN everywhere | ✅ / 🟡 | CLI messages done (A11); text quality → D3 |
| Live check 2 (unaided UI) | ❌ | U1 |
| Live checks 3, 5 in the UI | 🟡 | U2 (CLI already works) |
| Live check 4 venue range | 🟡 | A8 |
| Live check 7 on the laptop | ✅ | A2 done |
| Technical summary | ✅ draft | [docs/technical-summary.md](docs/technical-summary.md) (D5); refresh numbers at H21 |
| Release `final` + jury access | ❌ | A9 |
| Innovation (10%) | 🟡 | `recheck` ✅; I1–I5 (§0.6) |
| Bonus: CIS / OWASP mapping, Romanian tested with a non-technical person | 🟡 | CIS v8.1 + OWASP IoT 2018 refs verified & pinned (D3, [docs/text-quality.md](docs/text-quality.md)); RO read-aloud test still open |
| Bonus: measured before/after | ✅ | 5 → 65 on our hotspot |

**Fixed checkpoints:** H16 mentor check + **feature freeze** · H19 code freeze, tag `rc` · H20 Test Set · H21 upload + tag `final` · H22 release deadline.

**Git workflow (agreed):** everyone works on their own branch (`vlad/…`, `alexandru/…`, `daniil/…`), pushes it, opens a PR and merges into `main` only when CI is green (a PR that touches no code, only docs, is merged right after the push). Before merging, bring the latest `main` into the branch and rerun the tests. Branches are kept.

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
| Web UI | Flask (the first dependency, pinned) or stdlib `http.server`, Alexandru decides in U1; server-rendered, autoescape, `127.0.0.1`, `Host` check | "A template UI is enough" |
| Tests and CI | `unittest`; GitHub Actions on Linux/macOS/Windows plus Python 3.9; gitleaks in CI and as a pre-commit hook | Determinism and no-secrets proven on every push |
| Scanner laptop | **Vlad's Linux laptop**: lab scans, live demo, Test Set run (backup: Daniil's Windows laptop, D6) | nmap + root without Npcap |
| Name | `netcheck` (`python -m netcheck …`) | |
| Docs language | English in the repo; user-facing text in RO and EN | |

---

## 4. Team, ownership and how we avoid bottlenecks

### 4.1 Three owners (task lists in §0.5)

| Stream | Owner | Owns |
|---|---|---|
| **U: UI** | **Alexandru** (macOS) | everything in `web/`: pages, accessibility, the UI half of every idea, the upload screenshot |
| **V: scan, safety, history, quality, release** | **Vlad** (Linux, the scanner and demo laptop) | `discovery/`, `scan/`, `history/`, `parse/sanitize`, CLI messages, mutation fuzzer, speed, `tools/`, cheat sheet, hour-20 run, `final` release |
| **D: explanations, answers, ranking** | **Daniil** (Windows) | `explain/` texts and comparisons, `qa/`, `report/` (ranking, fix plan, HTML report), helper card, technical summary, hour-20 backup laptop |
| **Shared** | everyone | second checks, pitch, rehearsals |

Each person may use Claude Code; CLAUDE.md applies to everyone.

### 4.2 Interfaces between the streams
The contract is the code itself: the data model in §6.3 and the functions in §6.4, plus the backend functions of §0.5 (I1-b … I7-b). The UI calls them and never re-implements a rule or a text.

### 4.3 Dependency map: nobody blocks anybody

| Needs | From | Until it lands, work against |
|---|---|---|
| U1–U3: UI data | done | `analyze --json`, `report.analysis_to_dict`, `history`, `ask`, `recheck --json` |
| U5: idea pages | I1-b, I2-b, I3-b, I4-b, I5-b, I7-b | a stub with the agreed return shape; the backend owner posts the shape in their PR first |
| D3 / I8: texts | — | — |
| A12: fuzzer | — | the Validation Set |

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
                                         UI (U1, reads the same functions) / report page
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
    web/                       8  UI (Alexandru, U1, to come)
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
| `netcheck plan FILE [--lang ro\|en] [--json] [--gateway IP]` | I1: best next fix - ordered fix plan with a score preview per step (built, Daniil) | user |
| `netcheck export FOLDER\|FILE -o OUT [--pattern GLOB]` | FR-15: `findings.csv` + `scores.csv`; hidden files skipped; one file for the live re-run; never touches history | user |
| `netcheck validate FOLDER` | Compare with `expected_findings.csv` / `expected_scores.csv` | user |
| `netcheck diff OLD.xml NEW.xml` | What changed between two files (nothing stored) | user |
| `netcheck history add\|list\|diff\|clear` | FR-10/13, NFR-02: local history, diff, alerts, delete my history | user |
| `netcheck recheck IP [--network N] [--json] --confirm` | Innovation: one device, device-only record in `$NETCHECK_HOME/rechecks` (**built by Vlad, PR #9**) | nmap child under `sudo` |
| `netcheck ask "question" FILE [--polish]` | FR-12: grounded Q&A, deterministic, never invents (built, Daniil, PR #11); `--polish` adds the optional LLM rewording (D4, off without `NETCHECK_LLM_API_KEY`, template fallback) | user |
| `netcheck report FILE -o OUT.html` | FR-14: one-page HTML report, print-to-PDF (built, Daniil, PR #11) | user |
| `netcheck inventory FOLDER` | services, states, versions, titles for hour 0/20 review (built, Daniil, PR #11) | user |
| `netcheck sanitize IN OUT` | A3: mask MACs and hostnames in a copy (built, PR #6) | user |
| *planned:* `netcheck serve` | U1 (Alexandru): the UI on `127.0.0.1` | user |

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
                   fix_plan(analysis, lang, gateway) -> list[dict]     I1-b, = `plan --json`
                   new_things(diff, lang, gateway) -> dict             I5-b
netcheck.explain.explain: explain_finding(finding, host, lang, gateway) -> Explanation
                   helper_card(finding, host, lang, gateway) -> dict   I3-b
netcheck.history:  snapshot(...), add_record(record), load_all(network),
                   diff(old, new), clear_history()
```

**Idea-backend return shapes (for Alexandru's U5; posted here so the UI can stub against them):**
```text
fix_plan -> [ {ip, port, protocol, code, severity, where, title, first_step,
               effort, points_gained, score_before, score_after}, ... ]
            ordered: biggest point gain first, then least effort; score_before/after
            is the running standard score as the fixes above are applied (last = 100).
helper_card -> {ip, port, code, severity,
                plain:     {heading, title, text, first_step},
                technical: {heading, where, protocol, port, service, product, version,
                            http_title, mac_masked, code},    # mac is ALWAYS masked
                share_text}   # plain-text block the UI turns into a QR, no internet
new_things -> {nothing_new, summary,
               new_devices: [{ip, sentence, detail, open_ports:[{protocol,port,service,what,risk}]}],
               new_ports:   [{ip, protocol, port, service, sentence, risk, detail}]}
Explanation now also carries: .analogy (I8 everyday comparison) and .effort (I1 effort text).
analysis_to_dict findings now include "analogy": {en, ro}.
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

### 7.5 Known traps (each has a test in `tests/test_rules.py`; the mutation fuzzer A12 multiplies them)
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
- **Hostile input (as built):** the parser guard of §7.1; tests for XXE, billion laughs, external DTD, empty, truncated, binary, wrong root, control and bidi characters. The fuzzer (A12) adds an oversized file, truncation at 10 points of every file, junk after the root, CRLF/BOM, and `<script>` in titles and hostnames.
- **UI hardening (U1, Alexandru):**
  - Jinja autoescape (or explicit escaping), never `|safe` on scan data;
  - a CSP header without inline scripts;
  - a CSRF token on POST (import, delete);
  - an upload size limit;
  - bound to `127.0.0.1` **and** requests refused unless `Host` is `127.0.0.1` or `localhost`. Binding alone does not stop a malicious web page from reaching the UI through DNS rebinding.
- **Least privilege:** only the nmap child of `scan` / `recheck` runs under `sudo`. Live scanning stays a CLI action; the UI only shows the command and imports results. We state this trade-off in the pitch.
- **Privacy (as built):**
  - history is one JSON file per scan in `~/.netcheck/history`, owner-only, local only;
  - MACs are stored and shown masked; devices are matched by **IP**, because phones randomise MACs (no MAC hash is kept);
  - **"Delete my history"**: `netcheck history clear` (CLI) and one button with confirmation in the UI (U2);
  - lab fixtures are committed only after `netcheck sanitize` (A3).
- **The LLM never receives** MACs, hostnames or raw banners: only code, port, service, product/version, device type and severity.

---

## 10. Explanations, fixes and the assistant (FR-07, FR-08, FR-12, NFR-06, NFR-09)

### Layer 1: template text (as built in `explain.py` and `i18n.py`; Daniil proofreads, D3)
- Per code and language: a title, **at most 2 sentences** of explanation, **1–5 ordered steps** (highest-value step first), and OWASP IoT Top 10 / CIS Controls v8 references (checked against the official documents before the pitch).
- Written for a parent or grandparent, at roughly a 12-year-old level; a technical word is explained the first time it appears; no acronyms in the first sentence.
- Placeholders are filled **by code** from the scan only (IP, hostname, product, version, page title).
- Tests already check both languages, the two-sentence limit and that the text uses only scan values.
- **CLI messages** (guardrail, dry run, errors) also go through `i18n.py` in RO and EN (A11, Vlad).

### Layer 2: optional LLM polish (Daniil, D4 — **built** in `qa/polish.py`, exposed as `ask --polish`)
- **Off by default.** Runs only when `NETCHECK_LLM_API_KEY` is set (organizer question 19). Without a key the CLI prints a short notice and shows the built-in answer; `analyze`/`report`/the Validation and Test runs never touch it.
- **Input:** only the deterministic `Answer` (its text, evidence and references) — never the raw scan. The reword prompt is temperature 0 and asks for ≤ 3 short sentences, plain language, no new facts.
- **Validation before display (`validate_polish`):** every number in the reworded text must already appear in the answer/evidence; any new IP, or any CVE id, URL, email or phone number at all, is refused; length and sentence caps hold. On failure — or any client/network/parse error — the original template answer is returned (NFR-06).
- **Never polished:** the "the scan cannot answer that" and "I can only answer from what the scan shows" messages stay exact (facts and the "I don't know" decision live in `qa.py`).
- **Deterministic demo:** results are cached on disk under `$NETCHECK_HOME/llm-cache`, keyed by hash(answer text + evidence + language), and re-validated on read, so a question reads the same way twice and works offline once cached.
- **No new dependency:** the default client uses the stdlib (`urllib`) against any OpenAI-compatible endpoint (`NETCHECK_LLM_ENDPOINT`); a different client can be injected for tests. `tests/test_polish.py` covers off-by-default, the validator (invented number / new IP / CVE / URL / email / phone / length / sentences), the valid-reply path, error and invalid-reply fallback, the cache hit, and a tampered-cache rejection — all with a fake client, so no test hits the network.

### Layer 3: question assistant (FR-12, built: `netcheck ask`, Daniil)
- **Deterministic first:** "Which device is the most dangerous, and what should I do first?" is answered by code (`report.most_dangerous_host`, `report.first_fix`).
- **"Most dangerous" is defined once:** highest total points on the device → more high-severity findings → lowest IP (D2, Daniil; the code today goes straight from points to the IP).
- **Free-form questions** are answered by the deterministic matcher from the scan; the optional polish (Layer 2) may only reword that answer, never change its facts or its references. Prompt-injection text inside a banner or hostname is treated as data and cannot introduce a new number, IP or link (the polish output is validated).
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
| **Home** | A **file/network picker at the top** (the jury must know what they are looking at); standard score with traffic light + **icon + word** (80–100 Good · 50–79 Needs attention · < 50 At risk, and **any high finding shows at most "Needs attention"**: display only, the standard score never changes); a **"Fix this first"** card (device, problem in one sentence, first step, button for all steps); counts by severity; change alerts. The jury's answer is visible **without scrolling**, and the full steps are at most 2 clicks away. | U1 |
| **Devices** | One row per device sorted by risk: device type, vendor, masked MAC, IP, hostname, risk badge, number of findings | U2 |
| **Device / finding detail** | Explanation, why it matters, numbered steps, evidence (escaped), CIS/OWASP reference, "Why do we say this?" (I4), "I fixed it" (I2) | U2, U5 |
| **History** | Score trend (simple SVG with the values written as text), scan list, diff, pick any two scans | U3 |
| **Standard results** | Per-file score and findings for a whole folder, from the same function as the CSV; the upload screenshot comes from here | U3 |
| **Import & settings** | Import an XML file (plain-language error for a broken one), RO/EN switch (on every page, remembered), delete my history | U2 |
| **Report** (FR-14) | One printable page (print CSS → PDF) for an IT supplier: **built** as `netcheck report` (Daniil); the UI links to it | U2 |

- **Accessibility:** body text ≥ 16 px; WCAG AA contrast (4.5:1); colour never the only signal; full keyboard use with a visible focus outline; semantic landmarks; `lang` set to the active language.
- **Security:** §9 UI hardening, including the `Host` check.
- **Unaided test by H17** (U7): someone who didn't build it gets the jury question. Say nothing, time them, fix every hesitation. Once per language.

---

## 13. Hotspot lab: done ✅ (2026-11-07, full record in [docs/lab-log.md](docs/lab-log.md))

- **Hotspot** `RSH-NONAME`, WPA2, `192.168.43.0/24`; Vlad's Linux laptop only scanned (on the hotspot only, `--exclude` itself).
- **Target:** Daniil's Windows laptop with simulated services: SMB, fake FTP/SSH/Telnet from `tools/lab/fake_services.py`, a static "Admin Login" page. No real login, shell or data.
- **Result:** 7 finding types; **score 5 → 65** after four fixes; `recheck` proved one more fix. A /24 took **153.9 s**.
- **Proof:** `netcheck/tests/fixtures/lab/` (sanitized) and `netcheck/tests/test_lab.py` (CI).
- **To rebuild it** (e.g. for a rehearsal): the same target steps (W1–W8 summary in `docs/lab-log.md`), then `scan --confirm` twice with `NETCHECK_HOME=~/.netcheck-lab`. A Mac with Docker can host extra targets: `redis` :6379, `eclipse-mosquitto:1.6` :1883.
- **Setup D (one laptop), only if a hotspot isolates clients:** `docker network create --subnet 172.30.0.0/24 lab`, then `netcheck scan 172.30.0.0/24 --allow 172.30.0.0/24 --confirm`. Say so in the pitch.
- **Clean up** after any lab: stop the listeners and containers, turn file sharing off.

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
3. **Mutation fuzzer (A12, Vlad):** hundreds of variants of the Validation files, with the expected result derived from each mutation (not from our rules), built before H16. It is our rehearsal for the Test Set's "new traps".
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
2. **Fresh clone** of that exact commit into a new folder; run the setup. **Backup:** Daniil's Windows laptop has the same fresh clone ready (D6, runbook in [docs/backup-laptop-runbook.md](docs/backup-laptop-runbook.md), Windows mirror `tools/testset-run.ps1`); if the Linux laptop fails, the run moves there, and determinism (LF-only, no-BOM CSVs) makes the output byte-identical.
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

### 15.3 Pitch (7 minutes, everyone speaks: brief "at least two", R Systems "everyone presents")
Proposal; it is confirmed when the sections are assigned at H12.

| Time | Content | Speaker |
|---|---|---|
| 0:00–0:45 | Problem: nobody knows what is on their Wi-Fi; our user is a parent or grandparent | Daniil |
| 0:45–3:30 | Demo on the UI: traffic light → "Fix this first" (score preview) → fix → "Check now" (`recheck`) → receipt, score rises | Alexandru (UI) + Vlad (live scan) |
| 3:30–5:00 | Numbers: Validation Set 24/24, mutation fuzzer 1410/1410, lab 5 → 65, a /24 in 153.9 s, the test count | Daniil |
| 5:00–6:15 | Design and trade-offs: rules not an LLM, the guardrail (one network, `RSH-`, refusals before nmap), privacy, CLI-only privileged scan; limitations (UDP `open\|filtered`, nmap dependency) | Vlad |
| 6:15–7:00 | Next steps, what we learned | Alexandru |

Rehearse twice with a timer, once with a deliberate failure (the hotspot drops → recorded fixtures; the UI fails → `analyze --short`).

### 15.4 Innovation story: one, not five
**"One fix at a time, with proof."**
1. Home shows the single most valuable fix and what the score becomes after it (I1).
2. The user follows the steps and presses "Check now".
3. netcheck re-scans **only that device**, through the same guardrail (`recheck`, built and proven in the lab).
4. The finding is marked "Resolved ✓", with a receipt: times, what closed, and the SHA-256 of both scans (I2).

This ties the brief's *Action* and *Proof* pillars together. Supporting points: "Why do we say this?" (every claim traced to the scan, I4), the helper card (I3), and the one-network / `RSH-` safety gates.

### 15.5 One-page technical summary (Daniil, D5; draft at H18, numbers at H21)
Lab setup, architecture, assumptions (§7.6 decisions), limitations, LLM use, privacy measures.

---

## 16. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Official catalog differs from the brief | Wrong rules | The Validation Set is reproduced 24/24 with the brief's catalog; any official update is an edit to `rules.py` (`CATALOG`, `SERVICE_RULES`) + the organizer questions |
| New traps in the Test Set | Extra or missed rows | Literal rules, mutation set, `inventory` at hour 20, ambiguity flags |
| Re-run ≠ upload | Accuracy = 0 | Determinism tests, pinned dependencies, fresh clone, command written down, tag the commit we ran |
| Title missing from the standard XML | HTTP_ADMIN wrong | Resolved ✅: titles are in `http-title` `elem key="title"` |
| Hotspot isolates clients | No live lab | Resolved ✅ in the lab; setup D stays the fallback |
| `-sV` doesn't recognise the fake banners | Missing lab finding types | Resolved ✅: telnet, ftp and ssh were recognised on the hotspot |
| Windows Home has no RDP | One fewer type | RDP is optional; we still have ≥ 5 types |
| Live /24 scan > 5 min, or a slow host silently dropped | NFR-07, missing findings | nmap scans only live hosts; measure first, then `--host-timeout` ≈ 300 s and `-T4` (A4) |
| A secret or a raw MAC gets committed | Fails live check / privacy | Pre-commit gitleaks, `.gitignore`, `sanitize` |
| LLM unavailable or wrong | Bad text | Templates first, validator, cache, fallback |
| **The UI is late** (one person, critical path: FR-11, live check 2, 20% ease of use) | Capped technical score, weak demo | Alexandru does **only** the UI, the Musts (U1–U4) before any idea; backends ship with stable shapes; G-ui gate before H16; fallback `analyze --short` in the demo |
| One stream falls behind | Bottleneck | One owner per task, 2-hour merges, blockers called out after 20 minutes, feature freeze at H16 |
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

**Setup (done unless marked)**
- [x] nmap on Vlad's laptop; repo, `.gitignore`, CI, pre-commit hook, PLAN.md + CLAUDE.md committed
- [x] gitleaks on the demo laptop (A2, Vlad)
- [x] Roles: Alexandru UI, Vlad scan/safety/history/quality/release, Daniil texts/answers/summary (§0.5)
- [ ] Everyone has read the brief and §0.5–§0.6 of this plan

**Submission (from the brief)**
- [ ] Rules-of-engagement form signed by everyone (hour 0)
- [x] Lab: ≥ 3 targets, ≥ 5 finding types, scans saved as nmap XML (`docs/lab-log.md`)
- [x] Validation Set reproduced: 24 rows, no extras, correct scores (CI)
- [x] Guardrail refuses public and out-of-allowlist ranges; `--confirm` required
- [x] Broken file → clear error, the run continues (CLI; UI → U2)
- [x] Our own lab before/after pair in the repo (sanitized)
- [ ] UI with score, devices, findings, fixes and history, in RO and EN
- [ ] gitleaks clean over the whole history
- [x] README: one-command setup, live scan, file analysis (`README.md`, `netcheck/README.md`)
- [ ] One-page technical summary
- [ ] Pitch rehearsed; every member speaks
- [ ] Test Set results uploaded by H21 (`findings.csv`, `scores.csv`, UI screenshot)
- [ ] Tag `final` on the uploaded commit, by H22
- [ ] Demo laptop + cheat sheet ready for the 7 live checks
