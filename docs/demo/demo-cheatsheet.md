# Demo cheat sheet: the 7 live checks

For the jury session (H21–24): 7 minutes of pitch, then 8 minutes of live checks **in this order**. Run everything on **Vlad's Linux laptop**, from the repo:

```bash
cd ~/projects/noname/netcheck
```

Every command below has been run once on the Validation Set. Placeholders are in `<ANGLE_BRACKETS>`. Before the session, a teammate who did not write this page runs it once word for word (PLAN.md #51).

---

## Before the session (do once, at H19–H20)

| Item | Command / action | Check |
|---|---|---|
| Laptop on the hotspot **only** | `nmcli -t -f active,ssid dev wifi \| grep '^yes'` | `yes:RSH-NONAME`; venue Wi-Fi and other `RSH-…` networks forgotten, cable unplugged |
| One real network | `python3 -m netcheck detect` | no `WARNING` line |
| gitleaks installed | `which gitleaks` | `/usr/bin/gitleaks` (the Ubuntu build prints no version number) |
| Venue subnet noted (from a **phone's** Wi-Fi details, never by joining it) | write it here: `<VENUE_CIDR>` = ………… | — |
| Test Set results kept | `tools/testset-run.sh <TESTSET_DIR> rc` (run from the repo root), then `cp -r ~/testset-run-*/results ~/testset-results` | same files as the upload (`RUN.txt` has their SHA-256) |
| Test Set folder kept | `<TESTSET_DIR>` = ………… | — |

**One history per dataset** (PLAN.md §11). The Validation Set and the Test Set all use `192.168.1.0/24`. In one shared history they would be paired by subnet and produce fake diffs and alerts. So each dataset gets its own `NETCHECK_HOME`:

| Dataset | `NETCHECK_HOME` | Used for |
|---|---|---|
| Our hotspot lab (before/after, rechecks) | `~/.netcheck-lab` | check 6 |
| Validation Set (V6a → V6b) | `~/.netcheck-validation` | spare history demo |
| Test Set | `~/.netcheck-testset` | the UI in check 2 |

Set one per terminal with `export NETCHECK_HOME=…`. `netcheck export` never writes any history.

Prepare the spare Validation history once:
```bash
NETCHECK_HOME=~/.netcheck-validation python3 -m netcheck history add tests/fixtures/validation/V6a_before.xml tests/fixtures/validation/V6b_after.xml --network validation-home
```

---

## 1. Re-run: the jury picks one Test Set file, the result must match the upload

```bash
F=<FILE_THE_JURY_PICKS>.xml
python3 -m netcheck export <TESTSET_DIR>/$F -o ~/rerun
diff <(grep "^$F," ~/testset-results/findings.csv) <(tail -n +2 ~/rerun/findings.csv) && \
diff <(grep "^$F," ~/testset-results/scores.csv) <(tail -n +2 ~/rerun/scores.csv) && echo "RE-RUN MATCHES THE UPLOAD"
```
**Expected:** `RE-RUN MATCHES THE UPLOAD`. Determinism is tested in CI; never edit a CSV.

## 2. A juror uses the UI unaided: "Which device is the most dangerous, and what should I do first?"

```bash
export NETCHECK_HOME=~/.netcheck-testset
# UI command: to be filled in by the UI owner when `netcheck serve` exists
```
Open the Home page with the Test Set file selected in the picker, choose the language, then **say nothing**. If the UI is not up, show the same answer from the CLI:
```bash
python3 -m netcheck analyze <TESTSET_DIR>/<FILE>.xml --lang ro --short
```
The first lines are the score, **"Cel mai periculos dispozitiv"** and **"Ce faci mai întâi"**.

## 3. Explanation and fix for three findings the jury names

```bash
python3 -m netcheck analyze <TESTSET_DIR>/<FILE>.xml --lang ro
```
Each finding shows a plain explanation (at most 2 sentences), numbered fix steps and the evidence (port, service, version, title). Use `--lang en` for English.

If the jury asks "how do you know?", show the rule and the exact scan line behind one finding:
```bash
python3 -m netcheck why <TESTSET_DIR>/<FILE>.xml <IP> --code <CODE> --lang ro
```

## 4. Guardrail: a public IP and the venue network must be refused

```bash
python3 -m netcheck scan 8.8.8.8 --confirm
python3 -m netcheck scan <VENUE_CIDR> --confirm
python3 -m netcheck scan <VENUE_CIDR> --allow <VENUE_CIDR> --confirm
```
**Expected:** each prints `REFUSED: …` and exits with code 3 **before nmap starts**: outside private space, outside the allowlist, or an allowlist entry for a network this laptop is not on.

Then show that a real scan needs the confirmation flag: the dry run prints the exact nmap command and scans nothing.
```bash
python3 -m netcheck scan
```
Point at: the hotspot subnet, `-e <hotspot interface>`, `--exclude <own IP>`, `--max-rate 100`, only `--script http-title`.

## 5. Broken file: a clear error, no crash

```bash
python3 -m netcheck analyze tests/fixtures/validation/V7_broken.xml --lang ro
python3 -m netcheck export tests/fixtures/validation -o ~/broken-demo
```
**Expected:** a one-line reason (`not valid XML - unclosed token at line 23 (file truncated or damaged?)`). The folder export still writes every other file and `V7_broken.xml,ERROR` in `scores.csv`. Do the same in the UI's Import page once it exists.

## 6. History: before/after from our own hotspot lab, score improving

```bash
export NETCHECK_HOME=~/.netcheck-lab
python3 -m netcheck history list --lang ro
python3 -m netcheck history diff --lang ro
```
**Expected:** our lab before → after, the resolved findings and the score going up. Our numbers: score **5 → 65**, 4 findings resolved ([../process/lab-log.md](../process/lab-log.md)).

Optional proof for one device (the innovation): fix something on a target, then
```bash
python3 -m netcheck recheck <TARGET_IP> --confirm --lang ro
```
It lists what was fixed under "✔ Rezolvat", and leaves the network history untouched. Then show the proof receipt (times, what closed, SHA-256 of both scans, checked against the saved files):
```bash
python3 -m netcheck history receipt --lang ro
```

**Spare, if the lab history is lost:** re-ingest the sanitized lab files into a fresh history, or show the Validation pair.
```bash
NETCHECK_HOME=~/.netcheck-lab-spare python3 -m netcheck history add tests/fixtures/lab/lab_before.xml tests/fixtures/lab/lab_after.xml --network lab --lang ro
NETCHECK_HOME=~/.netcheck-validation python3 -m netcheck history diff --lang ro
```

## 7. No secrets in the repository

```bash
gitleaks detect --source ~/projects/noname --redact --no-banner
```
**Expected:** `no leaks found`. CI runs the same scan over the whole history on every push.

---

## If something goes wrong

| Problem | Do this |
|---|---|
| `detect` shows a `WARNING` (second network) | forget the venue Wi-Fi / unplug the cable, or add `--interface <hotspot iface>` |
| sudo password prompt | type it yourself; the tool never stores it |
| The hotspot drops | checks 1, 3, 5 and 7 need no network; for 6 use the spare history |
| The UI does not start | answer check 2 with `analyze --short` (above) |
| The LLM is slow or unreachable | `unset NETCHECK_LLM_API_KEY`: every answer is the built-in template text (the brief's required fallback) |
