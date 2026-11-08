# netcheck — Secure Networks, Simply Explained

R Systems Hackathon 2026. CLI-first local network checker: reads nmap XML (or runs a guarded live
scan), applies the official finding catalog, computes the standard score and exports the standard
`findings.csv` / `scores.csv`.

Pure Python 3.9+, **no dependencies**. Live scans additionally need `nmap`.

## Setup (one command)

```bash
pip install -e .          # gives you the `netcheck` command
# or, without installing:  python3 -m netcheck ...
```

Live scans: `brew install nmap` (macOS) · `sudo apt install nmap` (Linux) · nmap.org installer (Windows).

Secrets check before every commit (NFR-01): install [gitleaks](https://github.com/gitleaks/gitleaks), then
run once per clone, from the repository root: `git config core.hooksPath tools/git-hooks`.

## Commands

| Command | Requirement | What it does |
|---|---|---|
| `netcheck detect` | FR-01 | Active interface, own IP, subnet, gateway — no input needed |
| `netcheck scan [TARGET] [--allow CIDR] --confirm` | FR-02, FR-03, FR-04 | Guarded live scan; without `--confirm` it is a dry run |
| `netcheck recheck IP --confirm [--json]` | innovation | "I fixed it": scans **one** device again through the same guardrail and compares it with that device in the last full scan: resolved / still open / new. Stored apart (`$NETCHECK_HOME/rechecks`), so the network score, trend and alerts never change. A device that does not answer is never marked resolved. |
| `netcheck analyze FILE [--lang ro] [--json]` | FR-03, FR-05–FR-09 | Offline analysis: score, most dangerous device + what to do first, devices (masked MAC, vendor, hostname, type guess), ports, findings with evidence, plain explanation and 1–5 fix steps |
| `netcheck export FOLDER\|FILE -o OUT` | FR-15 | `findings.csv` + `scores.csv` for every `*.xml` in the folder (hidden files skipped), or for one file (live re-run) |
| `netcheck validate FOLDER` | — | Compares the folder with its `expected_findings.csv` / `expected_scores.csv` |
| `netcheck diff OLD.xml NEW.xml` | FR-10, FR-13 | Resolved / new findings, new / removed devices, opened / closed ports, score change, alerts |
| `netcheck history add FILE...` | FR-10, FR-13 | Stores scans locally and shows what changed since the previous scan of that network |
| `netcheck history list` / `history diff [A B]` | FR-10 | All stored scans with the score trend / compare two of them (default: last two) |
| `netcheck history clear --yes` | NFR-02 | Delete my history: all records and saved live scans |
| `netcheck sanitize RAW.xml CLEAN.xml` | NFR-02, NFR-10 | Copy of a lab scan with MACs (only the manufacturer part kept) and hostnames (device-1, …) masked; checks the findings and score are unchanged; never overwrites |
| `netcheck ask "QUESTION" FILE [--lang ro] [--json]` | FR-12 | Grounded Q&A over one scan: answers from the scan only (most dangerous device, first fix, score, a device or port, the findings) and says plainly when the scan cannot answer. Deterministic, no LLM needed |
| `netcheck report FILE [-o OUT.html] [--lang ro]` | FR-14 | One-page, self-contained HTML report (score, devices, findings, fixes) a user can open and Print → Save as PDF for their IT supplier |
| `netcheck inventory FOLDER\|FILE` | dev aid | Lists every distinct service / state / product / version / page title across the scan files (used to spot new services before writing a rule) |

`--lang ro` (or `NETCHECK_LANG=ro`) switches explanations, fixes and labels to Romanian. `analyze --json`
contains both languages, ready for the UI.

Before/after demo:

```bash
netcheck diff tests/fixtures/validation/V6a_before.xml tests/fixtures/validation/V6b_after.xml --lang ro
```

Hour 20 (Test Set) - `tools/testset-run.sh <TESTSET_DIR> rc` does the whole run and its checks; by hand:

```bash
netcheck export path/to/test_set -o results/
```

Check against the Validation Set at any time:

```bash
netcheck validate tests/fixtures/validation     # -> 24/24 rows, 8/8 scores, PASS
python3 -m unittest discover -s tests -t .
```

## Guardrail (FR-02)

A live scan target must pass **all** of these, otherwise the tool prints `REFUSED` and exits with code 3:

1. The laptop is on **the team hotspot**: if its Wi-Fi name can be read and is not exactly `RSH-NONAME` (another team's `RSH-…` hotspot included;
   `NETCHECK_HOTSPOT` may name a different `RSH-…` hotspot),
   the scan is refused (a cable or USB tethering only prints a warning).
2. The laptop is on **one real network only**. If it is also on the venue Wi-Fi, Ethernet or a VPN,
   the scan is refused until that network is disconnected or the hotspot is named with
   `--interface IF` (nmap is then pinned to it with `-e`). Docker/VM networks do not count.
3. IPv4 address or CIDR only — hostnames are refused (DNS could point anywhere).
4. Completely inside private space (10/8, 172.16/12, 192.168/16). Public IPs, loopback and the mobile
   operator's carrier-grade NAT range (100.64/10) are refused **even if put on the allowlist**.
5. Completely inside the allowlist. The default is the subnet this laptop is connected to.
   `--allow CIDR` (repeatable) or `NETCHECK_ALLOWLIST` can only narrow it or pick a local Docker lab
   network (setup D); they can never add a network the laptop is not on.
6. At most a /24 (256 addresses).
7. `--confirm` is required to actually scan. Rate is capped at 100 packets/s.

The scanner laptop itself is left out with `--exclude <own IP>` (nmap reports no MAC for it, so it would look like an unknown device). Only the `nmap` process gets administrator rights (NFR-04): `sudo` on Linux and macOS, the UAC prompt on Windows (nmap then writes its XML to a file that netcheck reads as it grows, because an elevated process cannot write into netcheck's pipe). Scan files are written with owner-only
permissions to `~/.netcheck/scans/` (override: `--out` or `NETCHECK_HOME`). Every live scan is
added to the history automatically and prints alerts for new devices and newly opened ports.

## Explanations and fixes (FR-07, FR-08)

Built-in text for every catalog code in English and Romanian (`netcheck/explain/explain.py`): a title, at
most 2 sentences of explanation, 1–5 ordered steps, and OWASP IoT Top 10 / CIS Controls v8
references. Placeholders are filled only from the scan (IP, hostname, product, version, page
title), so the text never mentions a port, version or device that the scan did not show. No LLM is
needed; if one is added later, this text stays the fallback.

### Optional LLM polish for `ask` (off by default)

`netcheck ask --polish` can reword an answer to be warmer with an LLM. It is **off** unless
`NETCHECK_LLM_API_KEY` is set; the facts never change and the built-in answer is always the
fallback (on a bad key, timeout or any invented number/IP/link, you simply get the deterministic
answer). The reworded text is cached on disk, so a question reads the same way twice and works
offline after the first time.

Settings come from environment variables, or from a local `.env` file (git-ignored, loaded
automatically; a real environment variable always wins over `.env`):

```bash
cp .env.example .env         # then put your key in .env
# .env:  NETCHECK_LLM_API_KEY=sk-...   (optional: NETCHECK_LLM_MODEL, _ENDPOINT, _TIMEOUT)
python3 -m netcheck ask "which device is most dangerous?" scan.xml --polish
```

`gpt-4o-mini` (the default) is more than enough — each call is a few hundred tokens, about
one-hundredth of a cent. Never commit `.env`; only `.env.example` is committed.


## History (FR-10) and privacy (NFR-02)

Stored only in `~/.netcheck/history/` as one JSON file per scan, owner-only permissions, MACs
masked, the same file is stored once. Scans are grouped by the range in the nmap command line
(`--network` to override) and devices are matched by IP address, because phones randomise MACs.

**One history per dataset.** The Validation Set and the Test Set all use `192.168.1.0/24`, so in
one shared history they would be paired by subnet and show fake differences and alerts. Give each
dataset its own folder and pick before/after pairs explicitly:

```bash
export NETCHECK_HOME=~/.netcheck-lab          # our hotspot lab (scan, recheck, history)
NETCHECK_HOME=~/.netcheck-validation python3 -m netcheck history add V6a_before.xml V6b_after.xml --network validation-home
NETCHECK_HOME=~/.netcheck-validation python3 -m netcheck history diff 1 2 --network validation-home
```

`netcheck export` never writes any history, so a Test Set run cannot change the lab demo.
`netcheck recheck` results are stored apart (`$NETCHECK_HOME/rechecks`) and never change a
network's score, trend or alerts. The live demo commands are in `docs/demo/demo-cheatsheet.md`.

## Safety of scan files (NFR-03)

Size limit (20 MB), entity declarations / external entities / external DTDs refused (no XXE, no
billion laughs), every text value from the file is stripped of control characters and bidi
overrides and length-limited. An unreadable file becomes `ERROR` in `scores.csv`; the other files
are still processed.

## How we read the catalog (assumptions)

* Only state `open` counts (`filtered`, `open|filtered` do not).
* Decision by nmap's service **name**, whatever port it is on.
* `HTTP_ADMIN_CLEARTEXT`: service `http`, no `tunnel="ssl"`, keyword in the real page title
  (`<elem key="title">`). A "Did not follow redirect to …/login" message is not a title.
* `UPNP_EXPOSED` / `SNMP_EXPOSED`: UDP only.
* `SMB_EXPOSED`: one per device, on 445 if open, else 139.
* `OUTDATED_SERVICE`: added on the same port as the service's own finding (for Samba: the single SMB
  port). Version ranges such as `3.X - 4.X` count only if **every** version in the range is outdated.
* `UNKNOWN_DEVICE`: no MAC vendor **and** no hostname **and** at least one open port; port column empty.
* Rows are de-duplicated on (file, ip, port, code).

## Layout

The package mirrors the analysis pipeline — one sub-package per stage:

```
netcheck/
  cli.py  __main__.py          command wiring + entry point
  core/      models.py  textutil.py      shared data model + text helpers
  discovery/ netinfo.py                  stage 1: FR-01 interface/subnet/gateway
  scan/      scope.py  scanner.py        stage 2: FR-02 guardrail + nmap wrapper
  parse/     nmap_xml.py  devices.py  sanitize.py  inventory.py   stage 3: safe parser, MAC masking / type guess, fixture sanitizer, dev inventory
  analysis/  rules.py                    stage 4: catalog rules + standard score
  history/   store.py                    stage 5: history, before/after diff, alerts, recheck
  explain/   explain.py  i18n.py         stage 6: RO/EN explanations + fixes
  export/    export.py                   stage 7: findings.csv / scores.csv + validation
  qa/        qa.py                        FR-12: grounded question-and-answer assistant
  report/    report.py  html_report.py   shared terminal + JSON rendering; FR-14 one-page HTML report
  web/                                   stage 8: UI (not built yet)
tests/fixtures/validation/   public Validation Set + answer key
```

Not done yet: UI (FR-11, owned by the UI stream). The Q&A assistant (FR-12) and HTML report (FR-14)
are built here as CLI commands and plain functions the UI can call (`qa.answer`, `report.html_report.render_report`).
