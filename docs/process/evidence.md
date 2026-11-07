# Evidence: every requirement of the brief, where it is proven, how to show it

Use this page to answer "how do you know it works?" for any requirement, in the jury session or in the technical summary. Status as of 2026-11-07, `main` at `e5a40ef`.

## The three kinds of proof

| Kind | What it is | How to show it |
|---|---|---|
| **1. Automated tests (CI)** | 145 unit tests, the Validation Set check, the mutation fuzzer (1410 changed copies of the Validation files, each with a known answer), a determinism check (two exports byte-identical) and a gitleaks secret scan, run by GitHub Actions on **every push** on Linux, macOS and Windows (+ Python 3.9) | GitHub → **Actions** tab → latest run on `main`, all green. Locally: `cd netcheck && python3 -m unittest discover -s tests -t .` (145 OK) and `python3 -m netcheck validate tests/fixtures/validation` (24/24, 8/8) |
| **2. Real artifacts** | The official Validation Set + answer key, and **our own hotspot lab scans** (before / after / recheck), committed after `netcheck sanitize`, plus the lab log | `netcheck/tests/fixtures/validation/`, `netcheck/tests/fixtures/lab/`, [lab-log.md](lab-log.md) |
| **3. Live commands** | The same commands run in front of the jury, in the order of the 7 live checks | [../demo/demo-cheatsheet.md](../demo/demo-cheatsheet.md) |

A test name below like `test_lab.LabBeforeAfterTest.test_after` lives in `netcheck/tests/test_lab.py`. Any single test runs with `cd netcheck && python3 -m unittest tests.test_lab -v`.

---

## Functional requirements

| Req | Status | Proof in the repo (tests / files) | Show it live |
|---|---|---|---|
| **FR-01** detect interface, subnet, gateway | ✅ | `test_netinfo.ParserTest` (Linux, macOS, Windows output); used for real in the lab | `python3 -m netcheck detect` |
| **FR-02** scope: allowlist, no public IPs, `--confirm` | ✅ | `test_safety.GuardrailTest` (10 tests), `test_netinfo.ScanRefusedBeforeNmapTest` + `HotspotNameTest` (every refusal happens **before** any process starts), `test_recheck.test_refused_before_any_scan` | cheat sheet check 4: `scan 8.8.8.8 --confirm` → `REFUSED` |
| **FR-03** devices: IP, masked MAC, vendor, hostname, type guess | ✅ | `test_safety.PrivacyTest.test_mac_masking`, `test_lab` (real devices), `test_history.test_files_are_private_and_macs_masked` | `python3 -m netcheck analyze <file>` → DEVICES table |
| **FR-04** top-1000 TCP + UDP 53,123,161,1900,5353, versions | ✅ | `test_scanner` (port list + catalog extras, rate capped at 100); `test_lab.test_scans_were_made_by_the_guarded_scan_command` checks the flags of the **real** lab scans | `python3 -m netcheck scan` (dry run prints the nmap command) |
| **FR-05** read nmap XML offline | ✅ | `test_validation`, `test_safety.HostileXmlTest` | `python3 -m netcheck analyze <file>` |
| **FR-06** catalog rules exactly, with port and evidence | ✅ | `test_validation.test_matches_answer_key_exactly` (**24/24 rows, no extra**), `test_rules.RuleTrapsTest` (13 traps: open only, name not port, HTTPS, redirect title, UDP-only, one SMB row, version boundaries…), `test_lab.test_before` (real network), `tools/mutate_check.py` (**1410 mutated files, all as expected**) | `validate tests/fixtures/validation`; `python3 -I tools/mutate_check.py` |
| **FR-07** explanation ≤ 2 sentences, RO + EN, plain words | ✅ (proofreading open) | `test_explain.CatalogTextTest` (both languages, ≤ 2 sentences, filled only from the scan) | `analyze <file> --lang ro` |
| **FR-08** 1–5 ordered fix steps | ✅ | `test_explain`, `explain/explain.py` | same output, "Cum rezolvi" |
| **FR-09** standard score | ✅ | `test_validation` (8/8 scores), `test_rules.test_score_never_below_zero`, `test_lab` (5 and 65) | `analyze` / `export` |
| **FR-10** history + diff + trend | ✅ | `test_history.test_v6_before_after_shows_three_resolved`, `test_lab.test_history_shows_the_fix` (**our lab: 5 → 65**) | cheat sheet check 6: `history list`, `history diff` |
| **FR-11** simple UI | ❌ **in progress (Alexandru)** | — | — |
| **FR-12** grounded Q&A (Should) | ✅ | `test_qa` (17 tests: never invents ports, says when the scan cannot answer, the brief's "printer port 9100" example, Romanian) | `python3 -m netcheck ask "is it safe that my printer has port 9100 open?" <file>` |
| **FR-13** change alerts (Should) | ✅ CLI | `test_history.test_alerts_for_new_device_and_new_port` | `history add` / second `scan` prints ALERTS |
| **FR-14** one-page report (Could) | ✅ | `test_report_inventory.HtmlReportTest` (self-contained, RO, **escapes scan text**) | `python3 -m netcheck report <file> -o report.html` |
| **FR-15** one-command export | ✅ | `test_validation` (byte-identical to the official key, hidden `._*.xml` skipped, single-file re-run = same rows, broken file does not stop the others); CI determinism step | `export <folder> -o out/`; hour 20: `tools/testset-run.sh` |

## Non-functional requirements

| Req | Status | Proof | Show it live |
|---|---|---|---|
| **NFR-01** no secrets, config by env vars | ✅ | gitleaks job in CI on every push (whole history); `tools/git-hooks/pre-commit`; settings only via `NETCHECK_HOME`, `NETCHECK_LANG`, `NETCHECK_ALLOWLIST` | `gitleaks detect --source . --redact --no-banner` → `no leaks found`; the pre-commit hook blocks a staged key (tested) |
| **NFR-02** masked MACs, local history, one-click delete | ✅ CLI | `test_safety.test_mac_masking`, `test_history.test_files_are_private_and_macs_masked`, `test_history.test_clear_deletes_only_netcheck_files`, `test_recheck.test_delete_my_history_also_deletes_rechecks`, `test_lab.test_no_full_mac_address_is_committed`, `test_sanitize` | `history clear` (UI button: FR-11) |
| **NFR-03** hostile input | ✅ | `test_safety.HostileXmlTest` (XXE, billion laughs, external DTD, empty, truncated, binary, control chars), `test_report_inventory.test_report_escapes_scan_text`, `tools/mutate_check.py` (over 20 MB, truncated, XXE, `<script>` titles) | cheat sheet check 5: broken file → clear error |
| **NFR-04** least privilege | ✅ | only the nmap child runs under `sudo` (`scan/scanner.py`); the analyzer never needs root | the `sudo --` prefix in the dry run |
| **NFR-05** determinism | ✅ | `test_validation.test_deterministic`, `test_qa.test_deterministic`, CI step "two exports are byte-identical" | `tools/testset-run.sh` compares two runs with `cmp` |
| **NFR-06** grounded AI | ✅ | `test_qa.test_answer_never_invents_ports`, `test_explain.test_real_findings_are_filled_from_the_scan_only` (no LLM is used; all text comes from the scan) | `ask` shows "based on: ip:port" |
| **NFR-07** performance | ✅ | offline: the whole Validation Set in < 1 s; live: **a /24 in 153.9 s** on our hotspot ([lab-log.md](lab-log.md)) | `time python3 -m netcheck export …` |
| **NFR-08** accessibility | ❌ with the UI (Alexandru) | — | — |
| **NFR-09** RO + EN, simple words | ✅ | explanations, Q&A, recheck, and every refusal / warning / error (`test_messages`: each message in both languages, guardrail refusals checked in Romanian) | `scan 8.8.8.8 --confirm --lang ro` → `REFUZAT: …` |
| **NFR-10** one-command setup, fixtures | ✅ | `netcheck/README.md` (`pip install -e .`), `tests/fixtures/validation/`, `tests/fixtures/lab/`, `tools/lab/fake_services.py` | fresh clone + `validate` |

## Hotspot lab (brief "Minimum lab")

| Brief asks | Proof |
|---|---|
| hotspot `RSH-<team>`, WPA2/3 | `RSH-NONAME`, WPA2; the scan refuses any other Wi-Fi name, other teams' `RSH-…` included (`test_netinfo.HotspotNameTest`) |
| scanner not on another network | one-network gate (`test_netinfo.test_second_network_refused_even_in_scope`); `detect` showed no warning |
| ≥ 3 team-owned targets or services | 5 services on Daniil's laptop + the hotspot phone ([lab-log.md](lab-log.md)) |
| ≥ 5 finding types | **7** (`test_lab.test_before`) |
| scans saved as nmap XML | `tests/fixtures/lab/*.xml` (real nmap 7.98 output, sanitized) |
| fix ≥ 2 findings, rescan, keep both | **4 fixed, score 5 → 65** (`test_lab.test_history_shows_the_fix`) |
| (our innovation) one device rechecked after a fix | `lab_recheck_43.xml`, `test_lab.test_recheck_after_the_admin_page_was_closed` |

## The 7 live checks

| # | Check | Ready? | Proof / command |
|---|---|---|---|
| 1 | Re-run one Test Set file = upload | ✅ | `test_validation.test_single_file_export_matches_the_folder_export`; cheat sheet check 1 prints `RE-RUN MATCHES THE UPLOAD` |
| 2 | Juror uses the UI unaided | ❌ UI in progress | fallback: `analyze <file> --short` |
| 3 | Explain 3 findings | ✅ (CLI) | `analyze <file> --lang ro` |
| 4 | Guardrail refuses public IP + venue | ✅ | cheat sheet check 4; venue subnet to note at the venue (#45) |
| 5 | Broken file: clear error, no crash | ✅ (CLI) | `analyze V7_broken.xml` |
| 6 | Own lab before/after | ✅ | `history diff` in `~/.netcheck-lab`; spare: `tests/fixtures/lab/` |
| 7 | No secrets | ✅ | CI gitleaks job + `gitleaks detect` on the demo laptop → no leaks found |

## Still open: who closes what (task numbers from PLAN.md §0.5)
| Open item | Task | Owner |
|---|---|---|
| FR-11 UI, NFR-08 accessibility, live check 2, UI for alerts / delete / broken file | #27–#30 | Alexandru |
| Innovation idea UIs (all backends done) | #31–#36 | Alexandru |
| LLM: provider, privacy test, fallback rehearsal | #40–#43 | Daniil |
| Backup laptop drill at H19 | #44 | Daniil |
| Venue subnet, organizer questions | #45, #46 | Vlad |
| Unaided user tests, non-technical reader, UI QA | #47–#49 | Vlad |
| Fresh-clone gate, live-check rehearsal, `rc`, hour-20 run, summary numbers, `final` release | #50–#56 | Vlad |
