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
- **Three owners: Alexandru the UI, Daniil the LLM, Vlad quality assurance and everything else.** Tasks are numbered (#1…), one owner each, nobody duplicates (§0.5, §4).

---

## 0.1 Starting point: the existing repo

We continue from Alexandru's repo `github.com/Alexandru-Morteanu/noname` (package in `netcheck/`). It already matches this plan on almost everything that scores. **The code is the source of truth for names**; where this plan describes something the code already does differently but acceptably, the code wins (listed in §0.3).

> ### Where we stopped (2026-11-07, 22:45, before the break; `main` at PR #50)
> - **Done and merged:** tasks #1–#26 and #57–#70 (§0.5). Every idea backend (#17–#23), the UI backend
>   `netcheck.api` (#61) and its HTTP server with Swagger (#62).
> - **Checks on `main`:**
>   - CI is green on Linux, macOS, Windows and Python 3.9;
>   - 289 tests pass;
>   - Validation Set 24/24 rows and 8/8 scores;
>   - mutation fuzzer 1410/1410;
>   - gitleaks clean;
>   - the hour-20 script was rehearsed on the Validation Set and its output equals the answer key;
>   - 0 hostnames or MACs reach the LLM (`test_llm_privacy`).
> - **The only big gap is the UI (#27–#39).** `web/` is still empty and no UI branch is pushed.
>   - Its backend is ready: `python3 -m netcheck api`, then Swagger at http://127.0.0.1:8765/api/docs.
>   - Everything else in the brief that is not UI is covered (§0.8).
> - **Next, by owner:**
>   - **Alexandru:** the UI, #27–#30 first.
>   - **Daniil:** #40 (rewrite the summary's "LLM use"), #43, #44.
>   - **Vlad:** #45 and #46 at the venue, then #47–#49 once the UI exists, #50 on Mac/Windows, then #51–#56 on the clock.
> - **Layout:** pipeline-stage sub-packages `core/ discovery/ scan/ parse/ analysis/ history/ explain/ export/ report/ qa/ server/ web/`.
>   Docs: `docs/demo/` (cheat sheet, pitch, summary, backup runbook), `docs/process/` (evidence, lab log, organizer questions),
>   `docs/design/`, `docs/api/openapi.json`.
> - **Owners:** the UI (`web/`, FR-11) belongs to Alexandru only, the LLM to Daniil, everything else to Vlad.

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
The body of this plan (§3, §6–§12) now describes the code **as built**: JSON history, catalog and texts in Python, the stdlib expat guard, `unittest`, OS tools for network detection, devices matched by IP (MACs may be random), and one OUTDATED row for an old Samba on 139 + 445 (organizer question 1). Where something is still planned, the text says *planned* and names its task number in §0.5.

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
- Open rule questions → [docs/process/organizer-questions.md](docs/process/organizer-questions.md) (with our default for each, so nobody waits).

### 0.5 Who does what: Alexandru = UI, Daniil = LLM, Vlad = quality assurance and everything else
**Rules:**
- **One owner per task.** Nobody builds the same thing twice. To change something in someone else's task, ask its owner first.
- **Task IDs are plain numbers** (`#27`). Write the number in your PR description, e.g. "closes #33".
- **The "Was" column** keeps the old IDs (U…, A…, D…, I…-b) so older commits, docs and code comments still resolve. Idea names I1–I9 stay as feature names (§0.6). A1–A9 in §7.6 are rule ambiguities, not tasks.
- **Who does what:**
  - **Alexandru** builds the whole UI, and only the UI.
  - **Daniil** owns the LLM.
  - **Vlad** owns quality assurance (tests, checks, rehearsals, the hour-20 run) and everything else that is not UI or LLM.
- **Review:** every PR goes through CI (docs-only PRs are merged right away, §4.4), and QA (Vlad) checks finished features (#49–#51).

#### Done
| # | Task | Owner | Was |
|---|---|---|---|
| 1 | First version of the repo: parser, rules, score, CSV export, RO/EN explanations, history | Alexandru | — |
| 2 | Package split into pipeline-stage sub-packages (PR #7) | Daniil | — |
| 3 | Live scan and guardrail: `detect`, one network, allowlist, /24 limit, `--confirm`, `--exclude`, `sanitize` | Vlad | — |
| 4 | Wi-Fi name must be exactly `RSH-NONAME` before a scan of the connected network (was: starts with `RSH-`; other teams' hotspots share the prefix) | Vlad | A10 |
| 5 | `export`: LF line endings, one file or a folder, hidden `._` files skipped | Vlad | G1, G2 |
| 6 | `recheck`: one device again after a fix (PR #9) | Vlad | A5 |
| 7 | `ask` (Q&A), `report` (HTML), `inventory` (PR #11) | Daniil | — |
| 8 | Hotspot lab: before/after on `RSH-NONAME`, score 5 → 65, fixtures + `test_lab.py`, [docs/process/lab-log.md](docs/process/lab-log.md) | Vlad | A1, A3 |
| 9 | Lab second check: every finding on .43 traced to a service he started | Daniil | D1 |
| 10 | Hour-20 tools and demo docs: `tools/testset-run.sh`, `tools/check_results.py`, [docs/demo/demo-cheatsheet.md](docs/demo/demo-cheatsheet.md), [docs/process/evidence.md](docs/process/evidence.md), one history per dataset | Vlad | A6, A7 |
| 11 | gitleaks on the demo laptop (no leaks) and a pre-commit hook proven to block a fake key | Vlad | A2 |
| 12 | Scan speed: a /24 in 153.9 s (NFR-07); the scan command left as tested | Vlad | A4 |
| 13 | RO/EN for every CLI refusal, warning and error (NFR-09) | Vlad | A11 (B5) |
| 14 | Mutation fuzzer `tools/mutate_check.py`: 1410 variants, expected rows derived from each mutation, never from our rules; a CI step | Vlad | A12, F |
| 15 | "Most dangerous device" tie-break: points → number of high findings → lowest IP | Daniil | D2 |
| 16 | Text quality: every code proofread in RO and EN; CIS v8.1 / OWASP IoT references checked and pinned ([docs/design/text-quality.md](docs/design/text-quality.md)) | Daniil | D3 |
| 17 | Everyday comparisons, one line per code (`explain.ANALOGIES`) | Daniil | I8 |
| 18 | Best next fix backend: `report.fix_plan` + `netcheck plan` | Daniil | I1-b |
| 19 | "Ask my helper" card backend: `explain.helper_card` | Daniil | I3-b |
| 20 | "Something new" backend: `report.new_things` | Daniil | I5-b |
| 21 | Proof receipt backend: `history.proof_receipt` / `verify_receipt` + `netcheck history receipt` | Vlad | I2-b |
| 22 | "Why do we say this?" backend: `analysis.why.why` + `netcheck why` | Vlad | I4-b |
| 23 | Device names backend: `history.set_name / get_name / forget_name / names_for` + `netcheck history name` | Vlad | I7-b |
| 24 | Optional LLM polish for `ask` (`qa/polish.py`, `ask --polish`): off without `NETCHECK_LLM_API_KEY`, output verified, template fallback | Daniil | D4 |
| 25 | One-page technical summary, first version ([docs/demo/technical-summary.md](docs/demo/technical-summary.md)) | Daniil | D5 |
| 26 | Backup laptop runbook ([docs/demo/backup-laptop-runbook.md](docs/demo/backup-laptop-runbook.md)) + Windows `tools/testset-run.ps1`, drilled once | Daniil | D6 |

#### Done since the renumbering (numbers continue after the open tasks)
| # | Task | Owner | PR |
|---|---|---|---|
| 57 | QA sweep: every command on every file, broken and hostile files, both languages, 1344 runs, no crash. Fixed: `history add` kept the lab subnet (nmap args were cut at 300 chars); `history`, `detect` and `ask` notes now in RO | Vlad | #35, #39 |
| 58 | Root README: setup without pip (Ubuntu's Python refuses it), file analysis and live scan commands; cheat sheet with `why` and `history receipt` | Vlad | #33, #39 |
| 59 | Live scan progress ("Scanez... 1:05 · identific serviciile 45%") from nmap's `--stats-every`; Ctrl+C / timeout stop nmap through sudo | Vlad | #41 |
| 60 | Guardrail: the Wi-Fi must be exactly `RSH-NONAME` (other teams' `RSH-…` hotspots refused); CLAUDE.md rule #1 updated | Vlad | #42 |
| 61 | UI backend `netcheck.api`: one call per screen (home, device, finding, history, receipt), same answers as the CLI and the CSV | Vlad | #44 |
| 62 | `netcheck api`: local JSON API (127.0.0.1, Host check, files by id, CSRF-safe writes), OpenAPI spec `docs/api/openapi.json`, classic Swagger UI at `/api/docs` (vendored, no CDN), grouped by tag | Vlad | #45, #46, #48 |
| 63 | QA test: no hostname or MAC ever reaches the LLM, through every LLM layer (`tests/test_llm_privacy.py`) | Vlad | #50 |
| 64 | Stdlib `.env` loader for the optional LLM key (`.env` is git-ignored) | Daniil | #32 |
| 65 | UTF-8 console output, so Romanian prints on any console (Windows) | Daniil | #34 |
| 66 | LLM polish: optional one retry with feedback when the check rejects a rewording | Daniil | #36 |
| 67 | Hostnames redacted before anything is sent to the LLM (fixes #41) | Daniil | #37 |
| 68 | Agentic LLM layer: intent router + semantic judge (facts still decided by code) | Daniil | #43 |
| 69 | Multi-query expansion and the composer (several grounded answers into one paragraph), both verified, template fallback | Daniil | #47, #49 |
| 70 | Docs reorganised (`docs/demo`, `docs/process`, `docs/design`); UI design references | Daniil | #38, #40 |

#### Open: UI (Alexandru)
Alexandru reads data only through the functions in §6.4 and the backends above (#18–#23). **The backend is ready:** in Python, `netcheck.api` (#61); over HTTP, `python3 -m netcheck api` with Swagger at `/api/docs` (#62). He **never re-implements a rule or a text**. If the UI needs data that doesn't exist yet, he asks its owner instead of computing it in the UI.

| # | Task | Owner | Done when | Was |
|---|---|---|---|---|
| 27 | `netcheck serve` + Home:<br>• stdlib or pinned Flask on `127.0.0.1`, `Host` check against DNS rebinding, escaping, CSP<br>• file/network picker at the top<br>• score with icon + word; any high finding shows at most "Needs attention"<br>• "Fix this first" card | Alexandru | someone outside the team answers "most dangerous device, what first?" in < 30 s, unaided | U1 |
| 28 | Devices, Finding detail (explanation, steps, evidence), Import with a plain error for a broken file, delete my history, change alerts, RO/EN switch | Alexandru | live checks 3 and 5 work in the UI | U2 |
| 29 | Standard results page (same rows as `findings.csv`) and History page (list, diff, pick two scans) | Alexandru | for the Validation Set the page equals the CSV row by row | U3 |
| 30 | Accessibility (NFR-08): ≥ 16 px, WCAG AA contrast, icon + word (never colour alone), full keyboard use | Alexandru | all pages pass a contrast checker and a keyboard-only run | U4 |
| 31 | UI for I1 best next fix + score preview (uses #18) | Alexandru | works on the lab fixtures | U5 |
| 32 | UI for I2 fix wizard: checkboxes → "Check now" (`recheck`) → receipt (uses #21) | Alexandru | works on the lab fixtures | U5 |
| 33 | UI for I4 "Why do we say this?" (uses #22) | Alexandru | works on the lab fixtures | U5 |
| 34 | UI for I3 helper card with a QR from a **vendored** JS library, no CDN (uses #19) | Alexandru | works on the lab fixtures | U5 |
| 35 | UI for I5 "something new" (uses #20) | Alexandru | works on the lab fixtures | U5 |
| 36 | UI for I7 device names: "Do you recognise it?" → name it (uses #23) | Alexandru | works on the lab fixtures | U5 |
| 37 | *If time:* I6 read aloud (browser speech; check a Romanian voice exists on the demo laptop) | Alexandru | — | U6 |
| 38 | *If time:* I9 house map | Alexandru | — | U6 |
| 39 | Screenshot for the upload, taken from Standard results | Alexandru | in the upload folder | U7 |

#### Open: LLM (Daniil)
| # | Task | Owner | Done when | Was |
|---|---|---|---|---|
| 40 | Choose the LLM: a cloud API key or a local model (any OpenAI-compatible endpoint through `NETCHECK_LLM_ENDPOINT`, e.g. Ollama). The key lives only in the environment. Write the choice in the technical summary's "LLM use" **Now:** OpenAI-compatible endpoint with `NETCHECK_LLM_API_KEY` (`.env.example`). The summary still describes only the rewording; it must also cover the router, multi-query, composer and judge (#66–#69) and the privacy test (#63). | Daniil | choice written down; works on the demo laptop | — |
| 41 | Privacy test: what is sent to the LLM never contains a MAC, hostname, raw banner or device name (#23). **✅ Fixed by Daniil (PR #37, hostnames redacted) and verified by QA:** `tests/test_llm_privacy.py` runs `ask --polish` with a key and a recording fake client through every LLM layer (router, multi-query, composer, polish, judge); no hostname or MAC is sent, even when the user types one; the test fails if the redaction is removed | Daniil | a unit test checks the exact request body | — |
| 42 | *If time:* the same verified, optional polish for explanations and fix steps (the brief allows it), template text as the fallback | Daniil | off by default; tests show the fallback | — |
| 43 | Fallback rehearsal: with the network or the key gone, every answer is template text and the demo still works | Daniil | rehearsed on the demo laptop | — |
| 44 | Backup laptop readiness drill at H19 (his Windows laptop) | Daniil | runbook re-run, `cmp` identical | D6 |

#### Open: quality assurance and everything else (Vlad)
| # | Task | Owner | Done when | Was |
|---|---|---|---|---|
| 45 | Venue subnet for live check 4, read from a phone (the scanner never joins the venue Wi-Fi) **Candidate:** the venue Wi-Fi `UnivBuc` is `10.11.0.0/16` (seen when the laptop joined it by mistake; the guardrail refused the scan). Confirm it is the venue network, then write it in the cheat sheet. | Vlad | in the cheat sheet | A8 |
| 46 | Ask the organizers the questions in [docs/process/organizer-questions.md](docs/process/organizer-questions.md) and write the answers in; question 19 (hosted LLM allowed?) goes to Daniil for #40 | Vlad | answered rows filled in | A14 |
| 47 | Unaided user tests by H17, once in each language: someone who didn't build it gets the jury question Waits for the UI. | Vlad | every hesitation reported to Alexandru | U7 |
| 48 | Bonus: a non-technical person reads three codes in Romanian | Vlad | notes for the pitch | D3 |
| 49 | UI QA: the Standard results page equals the CSV row by row; `Host` check and escaping tested; keyboard and contrast run **Done 2026-11-08 (static + runtime), report [docs/process/ui-qa.md](docs/process/ui-qa.md):** results byte-identical to the answer key, same answers as the CLI, escaping, keyboard and contrast pass. Open for Alexandru: Q2 (high: a cross-site POST cleared the history), Q9 (high: 69 of 78 texts under 16 px), Q3 (lab files 404), Q4 (band rule), Q8 (English error text in the RO UI). Recheck after the fixes. Data is already pinned: `tests/test_api.py` and `tests/test_server.py` check every screen against the CLI and the CSV. | Vlad | findings reported to Alexandru, fixed | — |
| 50 | G-core: validate 24/24 from a fresh clone on all 3 laptops; mutation fuzzer green. **Linux ✅ 2026-11-07** (fresh clone of `677f82a`, no install: 193 tests, 24/24, fuzzer 1410/1410, CSVs byte-identical to the answer key); macOS and Windows: ask Alexandru and Daniil to run the same 4 commands | Vlad | before H16 | — |
| 51 | G-freeze: rehearse all 7 live checks; gitleaks clean | Vlad | H19 | — |
| 52 | Pitch: assign the sections at H12, collect the numbers; everyone speaks about what they built. Draft ✅ [docs/demo/pitch.md](docs/demo/pitch.md) (script, checked numbers, demo path without the UI, jury Q&A) | Vlad | rehearsed twice | — |
| 53 | Tag `rc` at the H19 code freeze | Vlad | tag pushed | — |
| 54 | Hour-20 run (§15.1), the driver | Vlad | `tools/testset-run.sh` output and `RUN.txt` kept | A13 |
| 55 | Technical summary: refresh the numbers at H21 | Vlad | numbers match the run | D5 |
| 56 | Tag `final` + GitHub Release on the uploaded commit; jury access to the private repo (organizer question 21) | Vlad | before H22 | A9 |

### 0.6 The ideas, and the tasks that build them
Each idea has one backend task and one UI task, each with one owner (§0.5). Ordered by value for the jury.

| Idea | What the user sees | Backend | UI | Effort |
|---|---|---|---|---|
| I1 Best next fix + score preview | "Close this → score 45 → 65 · about 2 min, no tools"; biggest gain for least effort first | #18 ✅ | #31 | ~2 h |
| I2 Fix wizard + proof receipt | checkboxes → "Check now" (`recheck`) → green tick → a receipt with times, what closed and SHA-256 of both scans | #21 ✅ | #32 | ~3 h |
| I4 "Why do we say this?" (glass box) | the exact scan entry next to the rule that fired | #22 ✅ | #33 | ~2 h |
| I8 Everyday comparisons | one memorable line per finding | #17 ✅ | shown in #28 | ~1 h |
| I3 "Ask my helper" card | two layers (grandma / IT person) + a QR to send on WhatsApp, no internet | #19 ✅ | #34 | ~2 h |
| I5 "I just plugged in something new" | only the new devices and what they opened, in plain words | #20 ✅ | #35 | ~2 h |
| I7 Name your devices | "Do you recognise it?" → name it → names in every later scan | #23 ✅ | #36 | ~1–2 h |
| I6 Read aloud in Romanian | a speaker button (browser speech, offline) | — | #37, if time | ~1 h |
| I9 House map | each device a room, each open port a door | — | #38, if time | ~4 h |

**Order:** the Musts first (#27–#30), then the idea UIs #31–#33, then #34–#36. #37 and #38 only if time is left. Everything must be merged by **H16 (feature freeze)**.

### 0.7 Gates: nothing moves on until the gate passes
| Gate | When | Passes when | Task |
|---|---|---|---|
| G-lab | done ✅ | ≥ 5 finding types, before/after committed (sanitized) | #8 |
| G-core | before H16 | validate 24/24 from a fresh clone on all 3 laptops; mutation fuzzer green | #50 |
| G-ui | before H16 | UI shows the same rows as the CSV; the unaided jury question is answered in < 30 s | #27–#29, checked by #47 and #49 |
| G-freeze | H19 | all 7 live checks rehearsed; gitleaks clean | #51 |
| G-test | H20–21 | §15.1 step by step, `tools/testset-run.sh` | #54 |

### 0.8 Brief → status → task (full proof per requirement: [docs/process/evidence.md](docs/process/evidence.md))
| Brief item | Status | Next task |
|---|---|---|
| FR-01 … FR-10, FR-15 | ✅ | — |
| FR-11 simple UI | ❌ | **critical path** → #27–#29; backend ready (`netcheck.api` #61, HTTP + Swagger #62) |
| FR-12 Q&A, FR-13 alerts (CLI), FR-14 report | ✅ | UI for alerts → #28 |
| NFR-01 no secrets | ✅ | CI + demo laptop (#11) |
| NFR-02 one-click delete | 🟡 | UI button → #28 |
| NFR-03 hostile input | 🟡 | oversized, truncated, XXE, `<script>` title/hostname: done in the fuzzer (#14); UI escaping + `Host` check → #27, tested by #49 |
| NFR-06 grounded AI | ✅ | LLM output verified and judged (#24, #66–#69); no hostname or MAC sent (#67, test #63) |
| NFR-07 performance | ✅ | a /24 in 153.9 s (#12) |
| NFR-08 accessibility | ❌ | #30 |
| NFR-09 RO + EN everywhere | ✅ / 🟡 | CLI messages (#13, #57), texts (#16), UTF-8 consoles (#65); UI → #28 |
| Live check 2 (unaided UI) | ❌ | #27, tested by #47 |
| Live checks 3, 5 in the UI | 🟡 | #28 (the CLI already works) |
| Live check 4 venue range | 🟡 | #45 (candidate `10.11.0.0/16`, to confirm); only `RSH-NONAME` may be scanned (#60) |
| Live check 7 on the laptop | ✅ | #11 |
| Technical summary | 🟡 | [docs/demo/technical-summary.md](docs/demo/technical-summary.md) (#25); **LLM section out of date** → #40; numbers at H21 → #55 |
| Release `final` + jury access | ❌ | #56 |
| Innovation (10%) | 🟡 | all idea backends ✅ (#17–#23), live scan progress (#59); UIs → #31–#36 |
| Bonus: CIS / OWASP mapping, Romanian tested with a non-technical person | 🟡 | references verified (#16); non-technical reader → #48 |
| Bonus: measured before/after | ✅ | 5 → 65 on our hotspot (#8) |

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
| Web UI | Flask (the first dependency, pinned) or stdlib `http.server`, Alexandru decides in #27; server-rendered, autoescape, `127.0.0.1`, `Host` check | "A template UI is enough" |
| Tests and CI | `unittest`; GitHub Actions on Linux/macOS/Windows plus Python 3.9; gitleaks in CI and as a pre-commit hook | Determinism and no-secrets proven on every push |
| Scanner laptop | **Vlad's Linux laptop**: lab scans, live demo, Test Set run (backup: Daniil's Windows laptop, #26 and #44) | nmap + root without Npcap |
| Name | `netcheck` (`python -m netcheck …`) | |
| Docs language | English in the repo; user-facing text in RO and EN | |

---

## 4. Team, ownership and how we avoid bottlenecks

### 4.1 Three owners (task list in §0.5)

| Stream | Owner | Owns |
|---|---|---|
| **UI** | **Alexandru** (macOS) | everything in `web/`: pages, accessibility, the UI of every idea, the upload screenshot |
| **LLM** | **Daniil** (Windows, the backup laptop) | `qa/polish.py` and every other LLM use: provider choice, privacy of what is sent, verification, template fallback |
| **Quality assurance and everything else** | **Vlad** (Linux, the scanner and demo laptop) | tests, fuzzer, UI QA, rehearsals, the hour-20 run, releases, the pitch; and the code: `discovery/`, `scan/`, `parse/`, `analysis/`, `history/`, `explain/`, `report/`, `export/`, `tools/`, docs |
| **Everyone** | — | speaks in the pitch about what they built |

Each person may use Claude Code; CLAUDE.md applies to everyone.

### 4.2 Interfaces between the streams
The contract is the code itself: the data model in §6.3 and the functions in §6.4, plus the idea backends of §0.5 (#17–#23). The UI calls them and never re-implements a rule or a text.

### 4.3 Dependency map: nobody blocks anybody

| Needs | From | Until it lands, work against |
|---|---|---|
| #27–#30: UI data | done | `analyze --json`, `report.analysis_to_dict`, `history`, `ask`, `recheck --json` |
| #31–#36: idea UIs | #17–#23, all done | the return shapes in §6.4 and in each backend's PR |
| #40–#43: LLM | #24, done | `qa/polish.py` |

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
                                         UI (#27, reads the same functions) / report page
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
    web/                       8  UI (Alexandru, #27, to come)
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
| `netcheck ask "question" FILE [--polish]` | FR-12: grounded Q&A, deterministic, never invents (built, Daniil, PR #11); `--polish` adds the optional LLM rewording (#24, off without `NETCHECK_LLM_API_KEY`, template fallback) | user |
| `netcheck report FILE -o OUT.html` | FR-14: one-page HTML report, print-to-PDF (built, Daniil, PR #11) | user |
| `netcheck inventory FOLDER` | services, states, versions, titles for hour 0/20 review (built, Daniil, PR #11) | user |
| `netcheck sanitize IN OUT` | A3: mask MACs and hostnames in a copy (built, PR #6) | user |
| *planned:* `netcheck serve` | #27 (Alexandru): the UI on `127.0.0.1` | user |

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

**Start here (UI): `netcheck.api`, one call per screen.** Plain JSON-safe dicts; nothing raises for a bad
file (`{"ok": False, "error": {"en", "ro"}}`, the same sentence as the CLI). Every number, order and text
comes from the functions below, so the UI, the CLI and the CSV cannot disagree (`tests/test_api.py` checks it).
```text
api.home(path, lang, gateway=None, network=None) ->
    {ok, file, scanned_at, score, band: {level: good|medium|high, label: {en, ro}},
     most_dangerous_ip, fix_first, next_fixes: [3 rows of fix_plan], total_fixes,
     devices: [{ip, name, named_by_user, device_type, device_type_label, vendor, hostname, mac_masked,
                risk_points, worst_severity, findings, open_ports, unknown}]   # worst first
     alert: new_things(...) | None}                                         # FR-13, if the file is in the history
    fix_first = the CLI's "what first" (worst problem on the most dangerous device):
                {ip, port, protocol, code, severity, points, title, explanation, steps, analogy, effort,
                 references, where, first_step, score_before, score_after, points_gained}
    band: any high finding shows at most "medium" (needs attention), never "good"
api.device(path, ip, lang) -> {ok, <device row as above>, ports: [...], finding_list: [finding texts]}
api.finding(path, ip, code, port, lang) -> {ok, <finding text>, why: why(...), helper_card: helper_card(...)}
api.history(network=None, lang) -> {ok, network, scans: [{id, file, scanned_at, score, findings, change}],
                                    trend: [scores], last_change: diff + new_things | None, rechecks}
api.receipt(ref=None, lang) -> {ok, receipt, check, verdict: {en, ro}}
names: history.set_name / get_name / forget_name (the device "name" above uses them)
scan progress: scanner.run_scan(..., on_progress=cb) + report.progress_text(p, lang)
```
Live scans stay in the CLI (guardrail + sudo); the UI shows their results.

**Over HTTP, for a browser UI: `netcheck api`** (127.0.0.1:8765, stdlib only). The same five screens as
`GET /api/home|device|finding|history|receipt` (+ `/api/files`, `/api/names` GET/POST/DELETE, `/api/health`).
The OpenAPI 3 (Swagger) spec is served at `/api/openapi.json`, a readable list at `/api/docs`, and committed
as [docs/api/openapi.json](docs/api/openapi.json). Load it in any Swagger viewer. `tests/test_server.py` calls
every documented operation and checks each answer against the spec. Files are picked by id from `/api/files`
(never a path); the Host header must be 127.0.0.1/localhost; writes need JSON from a localhost page.

Lower-level functions, used by `netcheck.api`:
```text
netcheck.export:   analyze_path(path, pattern) -> list[FileResult]   folder or one file, never raises
                   write_csvs(results, out_dir)
netcheck.analysis.rules: analyze(scan) -> Analysis(scan, findings, score)
netcheck.report:   analysis_to_dict(analysis, gateway) -> dict        = `analyze --json`
                   most_dangerous_host(analysis), first_fix(analysis, lang, gateway)
                   fix_plan(analysis, lang, gateway) -> list[dict]     #18, = `plan --json`
                   new_things(diff, lang, gateway) -> dict             #20
netcheck.explain.explain: explain_finding(finding, host, lang, gateway) -> Explanation
                   helper_card(finding, host, lang, gateway) -> dict   #19
netcheck.history:  snapshot(...), add_record(record), load_all(network),
                   diff(old, new), clear_history()
```

**Idea-backend return shapes (for Alexandru's #31–#36; posted here so the UI can stub against them):**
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

### 7.5 Known traps (each has a test in `tests/test_rules.py`; the mutation fuzzer #14 multiplies them)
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
Each one lives in one named place in the code; [docs/process/organizer-questions.md](docs/process/organizer-questions.md) has the question, our default and the exact location.

| # | Question | Default |
|---|---|---|
| A1 | `ftp` with `tunnel="ssl"`: FTP_CLEARTEXT? | yes (literal) |
| A2 | `http-alt`, `http-proxy` count as `http`? | no (exact match) |
| A3 | Samba `3.X - 4.X` outdated? | no (only if every version in the range is outdated) |
| A4 | Outdated Samba on 139 and 445: 1 or 2 OUTDATED rows? | 1, on the SMB port |
| A5 | UNKNOWN_DEVICE counts open UDP ports? | yes |
| A6 | Services with `method="table"` count? | yes (it is the name nmap reports) |
| A7 | Non-`.xml` or hidden files in the Test Set folder? | `*.xml` only (any case, e.g. `.XML`), hidden files skipped; `--pattern` available. `.xml` files in **subfolders** are not read, but `export`, `validate` and `tools/check_results.py` warn loudly (a PROBLEM before upload). The UI upload accepts the same names as the CLI (spaces, diacritics, `.XML`) |
| A8 | Where does the HTTP title live? | **resolved:** `http-title` script `elem key="title"` |
| A9 | `mosquitto version …` service name (nmap 7.98+ quirk): MQTT? | yes (`rules.service_name`) |

---

## 8. Live scan (FR-01 to FR-04, as built + planned)

### 8.1 Network detection (FR-01, `netinfo.py`)
- Uses the OS's own read-only tools: Linux `ip -4 route show default` + `ip -4 -o addr show`; macOS `route -n get default` + `ifconfig`; Windows PowerShell `Get-NetRoute` / `Get-NetIPAddress`. Each parser is unit-tested with captured output.
- The scan network is the interface with the default route, or the one named with `--interface`.
- It also reports **other real networks** (Wi-Fi, Ethernet, VPN) and **local lab networks** (Docker, VM bridges: `docker*`, `br-*`, `veth*`, `virbr*`, `vEthernet`, …).
- **One-network gate:** a live scan is refused while another real network is up, unless `--interface` names the hotspot. The brief requires the scanner to be on the hotspot only.
- **Hotspot name (#4, built):** when the scanned network is the connected one, the Wi-Fi name must be exactly `RSH-NONAME` (`NETCHECK_HOTSPOT` may name another `RSH-…` hotspot), otherwise the scan is refused before nmap. If the name cannot be read (cable, USB tethering, macOS hiding it) only a warning is printed. Not checked for a local Docker lab network.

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
- **Planned after timing it (#12):** `--exclude <own IP>` (nmap reports no MAC for the scanner itself, so it would show up as UNKNOWN_DEVICE); `--host-timeout` ≈ 300 s, never shorter than the slowest host measured, because a timed-out host silently loses all its ports; `-T4` if it helps. `--max-rate 100` stays the ceiling.
- **Privilege:** only the nmap child runs under `sudo`. Windows needs Npcap and an admin shell (not our demo path).
- The XML goes to `~/.netcheck/scans/` with owner-only permissions and is added to the history.

### 8.4 Device profile (FR-03, `devices.py`)
- **Masked MAC everywhere**: `AA:BB:CC:XX:XX:XX`; a random (locally administered) MAC is fully masked and labelled "private address".
- **Vendor**: nmap's `@vendor` (from its OUI table). UNKNOWN_DEVICE uses only this.
- **Device type**: a guess from the gateway IP, services, ports and vendor, always shown as "probably …".

---

## 9. Security and privacy (NFR-01 to NFR-04)

- **Secrets:** configuration only through environment variables; gitleaks in CI and as a pre-commit hook; `gitleaks detect` on the demo laptop (#11).
- **Hostile input (as built):** the parser guard of §7.1; tests for XXE, billion laughs, external DTD, empty, truncated, binary, wrong root, control and bidi characters. The fuzzer (#14) adds an oversized file, truncation at 10 points of every file, junk after the root, CRLF/BOM, and `<script>` in titles and hostnames.
- **UI hardening (#27, Alexandru; tested by #49):**
  - Jinja autoescape (or explicit escaping), never `|safe` on scan data;
  - a CSP header without inline scripts;
  - a CSRF token on POST (import, delete);
  - an upload size limit;
  - bound to `127.0.0.1` **and** requests refused unless `Host` is `127.0.0.1` or `localhost`. Binding alone does not stop a malicious web page from reaching the UI through DNS rebinding.
- **Least privilege:** only the nmap child of `scan` / `recheck` runs under `sudo`. Live scanning stays a CLI action; the UI only shows the command and imports results. We state this trade-off in the pitch.
- **Linux without a terminal (Open Doors, as built 2026-11-08):** a one-time "Prepare scanning" button on the Scan page runs `open-doors/scripts/linux/setup.sh` through `pkexec` (one polkit password window). It installs nmap if missing (apt / dnf / yum / pacman / zypper) and two root-owned files:
  - `/usr/local/libexec/open-doors-nmap`, a small helper (Python stdlib only, `-I`) that **re-checks the whole nmap argument list** before it execs nmap: exactly `-sS -sU -sV --script http-title`, our TCP list + the fixed UDP list, `--max-rate` 1–100, optional `-e IFACE` and `--exclude IP`, `-oX -`, and one RFC 1918 target of at most 256 addresses. Anything else is refused before nmap starts. nmap is taken from fixed paths, never from `PATH`; the environment is replaced.
  - the polkit action `ro.opendoors.scan` (`/usr/share/polkit-1/actions/`): the active local user may run **only that helper** without a password (`allow_active=yes`); remote and inactive sessions still need the admin password.

  After setup the UI's live scan goes `sudo` shim → `pkexec open-doors-nmap …` with no window. The guardrail of §8.2 still runs first in netcheck; the helper is a second, root-side check, so a password-less path can only ever run a gentle scan of a private range. Root time outside nmap is only the helper's validation. "Undo" removes both files (nmap stays). Without setup, the previous behaviour stays: a polkit window per scan, or the terminal command.
- **Privacy (as built):**
  - history is one JSON file per scan in `~/.netcheck/history`, owner-only, local only;
  - MACs are stored and shown masked; devices are matched by **IP**, because phones randomise MACs (no MAC hash is kept);
  - **"Delete my history"**: `netcheck history clear` (CLI) and one button with confirmation in the UI (#28);
  - lab fixtures are committed only after `netcheck sanitize` (A3).
- **The LLM never receives** MACs, hostnames or raw banners: only code, port, service, product/version, device type and severity.

---

## 10. Explanations, fixes and the assistant (FR-07, FR-08, FR-12, NFR-06, NFR-09)

### Layer 1: template text (as built in `explain.py` and `i18n.py`; proofread in #16)
- Per code and language: a title, **at most 2 sentences** of explanation, **1–5 ordered steps** (highest-value step first), and OWASP IoT Top 10 / CIS Controls v8 references (checked against the official documents before the pitch).
- Written for a parent or grandparent, at roughly a 12-year-old level; a technical word is explained the first time it appears; no acronyms in the first sentence.
- Placeholders are filled **by code** from the scan only (IP, hostname, product, version, page title).
- Tests already check both languages, the two-sentence limit and that the text uses only scan values.
- **CLI messages** (guardrail, dry run, errors) also go through `i18n.py` in RO and EN (#13, Vlad).

### Layer 2: optional LLM polish (Daniil, #24 — **built**; next: #40–#43 in `qa/polish.py`, exposed as `ask --polish`)
- **Off by default.** Runs only when `NETCHECK_LLM_API_KEY` is set (organizer question 19). Without a key the CLI prints a short notice and shows the built-in answer; `analyze`/`report`/the Validation and Test runs never touch it.
- **Input:** only the deterministic `Answer` (its text, evidence and references) — never the raw scan. The reword prompt is temperature 0 and asks for ≤ 3 short sentences, plain language, no new facts.
- **Validation before display (`validate_polish`):** every number in the reworded text must already appear in the answer/evidence; any new IP, or any CVE id, URL, email or phone number at all, is refused; length and sentence caps hold. On failure — or any client/network/parse error — the original template answer is returned (NFR-06).
- **Never polished:** the "the scan cannot answer that" and "I can only answer from what the scan shows" messages stay exact (facts and the "I don't know" decision live in `qa.py`).
- **Deterministic demo:** results are cached on disk under `$NETCHECK_HOME/llm-cache`, keyed by hash(answer text + evidence + language), and re-validated on read, so a question reads the same way twice and works offline once cached.
- **No new dependency:** the default client uses the stdlib (`urllib`) against any OpenAI-compatible endpoint (`NETCHECK_LLM_ENDPOINT`); a different client can be injected for tests. `tests/test_polish.py` covers off-by-default, the validator (invented number / new IP / CVE / URL / email / phone / length / sentences), the valid-reply path, error and invalid-reply fallback, the cache hit, and a tampered-cache rejection — all with a fake client, so no test hits the network.

### Layer 3: question assistant (FR-12, built: `netcheck ask`, Daniil)
- **Deterministic first:** "Which device is the most dangerous, and what should I do first?" is answered by code (`report.most_dangerous_host`, `report.first_fix`).
- **"Most dangerous" is defined once:** highest total points on the device → more high-severity findings → lowest IP (#15, Daniil, built).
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
| **Home** | A **file/network picker at the top** (the jury must know what they are looking at); standard score with traffic light + **icon + word** (80–100 Good · 50–79 Needs attention · < 50 At risk, and **any high finding shows at most "Needs attention"**: display only, the standard score never changes); a **"Fix this first"** card (device, problem in one sentence, first step, button for all steps); counts by severity; change alerts. The jury's answer is visible **without scrolling**, and the full steps are at most 2 clicks away. | #27 |
| **Devices** | One row per device sorted by risk: device type, vendor, masked MAC, IP, hostname, risk badge, number of findings | #28 |
| **Device / finding detail** | Explanation, why it matters, numbered steps, evidence (escaped), CIS/OWASP reference, "Why do we say this?" (I4), "I fixed it" (I2) | #28, #32, #33 |
| **History** | Score trend (simple SVG with the values written as text), scan list, diff, pick any two scans | #29 |
| **Standard results** | Per-file score and findings for a whole folder, from the same function as the CSV; the upload screenshot comes from here | #29 |
| **Import & settings** | Import an XML file (plain-language error for a broken one), RO/EN switch (on every page, remembered), delete my history | #28 |
| **Report** (FR-14) | One printable page (print CSS → PDF) for an IT supplier: **built** as `netcheck report` (Daniil); the UI links to it | #28 |

- **Accessibility:** body text ≥ 16 px; WCAG AA contrast (4.5:1); colour never the only signal; full keyboard use with a visible focus outline; semantic landmarks; `lang` set to the active language.
- **Security:** §9 UI hardening, including the `Host` check.
- **Unaided test by H17** (#47, Vlad): someone who didn't build it gets the jury question. Say nothing, time them, fix every hesitation. Once per language.

---

## 13. Hotspot lab: done ✅ (2026-11-07, full record in [docs/process/lab-log.md](docs/process/lab-log.md))

- **Hotspot** `RSH-NONAME`, WPA2, `192.168.43.0/24`; Vlad's Linux laptop only scanned (on the hotspot only, `--exclude` itself).
- **Target:** Daniil's Windows laptop with simulated services: SMB, fake FTP/SSH/Telnet from `tools/lab/fake_services.py`, a static "Admin Login" page. No real login, shell or data.
- **Result:** 7 finding types; **score 5 → 65** after four fixes; `recheck` proved one more fix. A /24 took **153.9 s**.
- **Proof:** `netcheck/tests/fixtures/lab/` (sanitized) and `netcheck/tests/test_lab.py` (CI).
- **To rebuild it** (e.g. for a rehearsal): the same target steps (W1–W8 summary in `docs/process/lab-log.md`), then `scan --confirm` twice with `NETCHECK_HOME=~/.netcheck-lab`. A Mac with Docker can host extra targets: `redis` :6379, `eclipse-mosquitto:1.6` :1883.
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
3. **Mutation fuzzer (#14, Vlad, done):** hundreds of variants of the Validation files, with the expected result derived from each mutation (not from our rules), built before H16. It is our rehearsal for the Test Set's "new traps".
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
2. **Fresh clone** of that exact commit into a new folder; run the setup. **Backup:** Daniil's Windows laptop has the same fresh clone ready (#26 / #44, runbook in [docs/demo/backup-laptop-runbook.md](docs/demo/backup-laptop-runbook.md), Windows mirror `tools/testset-run.ps1`); if the Linux laptop fails, the run moves there, and determinism (LF-only, no-BOM CSVs) makes the output byte-identical.
   - Use a **separate history** for the Test Set: `export NETCHECK_HOME=~/.netcheck-testset` before loading it into the UI, so it never mixes with the lab demo history (A6).
3. Run `netcheck inventory <testset>` and read every service, state, product and version. Look for near-miss names, `open|filtered`, versions near a threshold, hosts with no MAC or vendor, and the unreadable file. Decide strictly by the catalog text.
4. Run `netcheck export <testset> -o results/` and **write down the exact command**.
5. **Sanity check:** one score row per file; `ERROR` for the unreadable one; no rows for failed files; the before/after pair improves.
6. Run it again and diff (determinism).
7. **Upload** `findings.csv`, `scores.csv` and the Standard Results screenshot before the form closes.
8. **Tag `final` on the same commit, immediately**, then create the GitHub Release (#56). No code changes after this. If a rule is wrong we live with it; **never edit a CSV**.

### 15.2 The seven live checks (cheat sheet in `docs/demo/demo-cheatsheet.md`)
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
| 5:00–6:15 | Design and trade-offs: rules not an LLM, the guardrail (one network, only `RSH-NONAME`, refusals before nmap), privacy, CLI-only privileged scan; limitations (UDP `open\|filtered`, nmap dependency) | Vlad |
| 6:15–7:00 | Next steps, what we learned | Alexandru |

Rehearse twice with a timer, once with a deliberate failure (the hotspot drops → recorded fixtures; the UI fails → `analyze --short`).

### 15.4 Innovation story: one, not five
**"One fix at a time, with proof."**
1. Home shows the single most valuable fix and what the score becomes after it (I1).
2. The user follows the steps and presses "Check now".
3. netcheck re-scans **only that device**, through the same guardrail (`recheck`, built and proven in the lab).
4. The finding is marked "Resolved ✓", with a receipt: times, what closed, and the SHA-256 of both scans (I2).

This ties the brief's *Action* and *Proof* pillars together. Supporting points: "Why do we say this?" (every claim traced to the scan, I4), the helper card (I3), and the one-network / `RSH-NONAME` safety gates.

### 15.5 One-page technical summary (first version #25 by Daniil; LLM section #40; numbers at H21 #55, Vlad)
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
| Live /24 scan > 5 min, or a slow host silently dropped | NFR-07, missing findings | nmap scans only live hosts; measure first, then `--host-timeout` ≈ 300 s and `-T4` (#12: measured 153.9 s, command left as tested) |
| A secret or a raw MAC gets committed | Fails live check / privacy | Pre-commit gitleaks, `.gitignore`, `sanitize` |
| LLM unavailable or wrong | Bad text | Templates first, validator, cache, fallback |
| **The UI is late** (one person, critical path: FR-11, live check 2, 20% ease of use) | Capped technical score, weak demo | Alexandru does **only** the UI, the Musts (#27–#30) before any idea; backends ship with stable shapes; G-ui gate before H16; fallback `analyze --short` in the demo |
| One stream falls behind | Bottleneck | One owner per task, 2-hour merges, blockers called out after 20 minutes, feature freeze at H16 |
| Fatigue at hour 20 | Costly mistakes | Scripted §15.1, sleep once, one driver + one reviewer |

---

## 17. Questions for mentors or organizers at hour 0
> The full, maintained list with our defaults and where to change each one is [docs/process/organizer-questions.md](docs/process/organizer-questions.md). The short list below is kept for history.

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
- [x] gitleaks on the demo laptop (#11, Vlad)
- [x] Roles: Alexandru UI, Vlad scan/safety/history/quality/release, Daniil texts/answers/summary (§0.5)
- [ ] Everyone has read the brief and §0.5–§0.6 of this plan

**Submission (from the brief)**
- [x] Rules-of-engagement form signed by everyone (hour 0)
- [x] Lab: ≥ 3 targets, ≥ 5 finding types, scans saved as nmap XML (`docs/process/lab-log.md`)
- [x] Validation Set reproduced: 24 rows, no extras, correct scores (CI)
- [x] Guardrail refuses public and out-of-allowlist ranges; `--confirm` required
- [x] Broken file → clear error, the run continues (CLI; UI → #28)
- [x] Our own lab before/after pair in the repo (sanitized)
- [ ] UI with score, devices, findings, fixes and history, in RO and EN
- [ ] gitleaks clean over the whole history
- [x] README: one-command setup, live scan, file analysis (`README.md`, `netcheck/README.md`)
- [ ] One-page technical summary
- [ ] Pitch rehearsed; every member speaks
- [ ] Test Set results uploaded by H21 (`findings.csv`, `scores.csv`, UI screenshot)
- [ ] Tag `final` on the uploaded commit, by H22
- [ ] Demo laptop + cheat sheet ready for the 7 live checks
