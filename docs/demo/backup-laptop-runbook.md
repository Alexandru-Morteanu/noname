# Backup laptop runbook (D6)

**Who:** Daniil (Windows laptop). **Why:** if Vlad's Linux laptop fails at the Test Set run,
the hour-20 export moves here. Because the analyzer is deterministic and the CSVs are written
**LF-only, no BOM** on every OS, this laptop produces **byte-identical** `findings.csv` /
`scores.csv` to the Linux laptop — so switching laptops never changes the result.

This laptop is **analysis only**. It never scans, so no nmap, no hotspot, no root needed. The
primary driver is still Vlad; see the full procedure in [PLAN.md §15.1](../PLAN.md) and the normal
tool `tools/testset-run.sh`. On Windows the equivalent is `tools/testset-run.ps1` (used below).

---

## A. Readiness — do this by H19, before anything can go wrong

Run once and keep the terminal output. If every line is green, the laptop is a valid backup.

```powershell
# from a fresh clone of the repo, in the repo root
cd <repo>\netcheck
python --version            # 3.9+  (if 'python' opens the Store, use 'py' everywhere)
git --version               # any recent git
pip install -e .            # installs the 'netcheck' command; zero third-party deps

# 1) the analyzer matches the official answer key here too
python -m netcheck validate tests/fixtures/validation
#    -> Findings: 24/24 ... Scores: 8/8 ... PASS

# 2) full test suite passes on this machine
python -m unittest discover -s tests -t .
#    -> OK  (163 tests)

# 3) determinism dry-run of the real procedure, against a throwaway tag
cd ..
git tag d6-check HEAD
.\tools\testset-run.ps1 netcheck\tests\fixtures\validation d6-check
git tag -d d6-check
#    -> "two runs are byte-identical" and "CHECKS PASSED"
```

If step 3 printed the `== DONE` block with two file paths and `CHECKS PASSED`, this laptop is
ready. Delete the `testset-run-*` folder it created under your home directory.

**Have ready before H20:** the repo cloned and `pip install -e .` done; the GitHub login settled
(so you can pull the `rc` tag); a USB port free for the Test Set stick; this file open.

---

## B. The run — only if the Linux laptop is the one that failed

> Say it out loud to Vlad first: "switching to the backup laptop". One driver at a time.

1. **Get the Test Set onto this laptop** (USB stick or the agreed share). Extract it to a folder,
   e.g. `C:\testset`. Do **not** rename the files.

2. **Make sure the `rc` tag is here** (the exact commit frozen at H19):

   ```powershell
   cd <repo>
   git fetch --tags origin
   git rev-parse --verify "rc^{commit}"      # prints the commit; if it errors, ask Vlad for the SHA
   ```

3. **Run the whole thing with one command** (clones the tag fresh, exports twice, checks, records):

   ```powershell
   .\tools\testset-run.ps1 C:\testset rc
   ```

   It prints the two files to upload, a `RUN.txt`, and must end with
   `two runs are byte-identical` **and** `CHECKS PASSED`. If it does not, **stop and read the
   PROBLEM lines** — do not upload a file with a problem.

4. **Read the inventory** it printed (`== 2. inventory`): look for near-miss service names,
   `open|filtered`, a version near a threshold, a host with no MAC/vendor, and the unreadable file.
   Decide strictly by the catalog text. This is the same judgement call as on the Linux laptop.

5. **Upload** — the human steps, never automated:
   - `...\results\findings.csv`
   - `...\results\scores.csv`
   - one UI screenshot (from the Standard Results page). If the UI is down, a terminal screenshot
     of `python -m netcheck analyze <one file>` is the fallback (live check 2 note).

6. **Tag and release immediately after uploading** (PLAN.md §15.1 step 8):

   ```powershell
   git tag final <the SHA from RUN.txt>
   git push origin final
   ```
   Then create the GitHub Release on that tag (A9, with Vlad). **No code changes after this.**

7. **Keep the proof for the live re-run** (live check 1): copy the results aside so you can show
   that re-running one file gives the same rows as the upload.

   ```powershell
   Copy-Item -Recurse <...>\results $HOME\testset-results
   ```

---

## C. If the one-command script won't run (fall back to manual)

Same five effective steps, by hand, from the fresh clone's `netcheck` folder:

```powershell
cd <fresh-clone>\netcheck
python -m netcheck inventory C:\testset                       # read every service
python -m netcheck export    C:\testset -o $env:TEMP\results
python -m netcheck export    C:\testset -o $env:TEMP\results2
# determinism: these two must be identical
(Get-FileHash $env:TEMP\results\findings.csv).Hash -eq (Get-FileHash $env:TEMP\results2\findings.csv).Hash
(Get-FileHash $env:TEMP\results\scores.csv).Hash   -eq (Get-FileHash $env:TEMP\results2\scores.csv).Hash
# sanity checks
python -I ..\tools\check_results.py $env:TEMP\results C:\testset --code (Resolve-Path .).Path
```
Upload `$env:TEMP\results\findings.csv` and `scores.csv` as in B5, then tag `final` as in B6.

---

## D. Rules that do not change on the backup laptop
- **Never edit a CSV by hand** — a hand-edited `findings.csv`/`scores.csv` is a disqualification.
- **Scan nothing from this laptop.** It is the analyzer/backup only; the guardrail and nmap live on
  the Linux laptop.
- **One `NETCHECK_HOME` per dataset.** The Test Set uses `192.168.1.0/24` like the Validation Set;
  `export` writes no history so it cannot mix, but if you load anything into history use
  `$env:NETCHECK_HOME = "$HOME\.netcheck-testset"` first.
- **If a rule turns out wrong, we live with it.** Never change code after the `final` tag.

## Verified
The readiness drill (A, steps 1–3) and the full run (B3 against a throwaway tag) were executed on
this Windows laptop on 2026-11-07: export twice byte-identical, LF-only / no-BOM CSVs, `check_results`
passed, `RUN.txt` written with the `sha256sum`-style hashes. `tools\testset-run.ps1` is the Windows
mirror of `tools/testset-run.sh` and does the same steps.
