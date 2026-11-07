# netcheck — Technical Summary

**R Systems Hackathon 2026 · "Secure Networks, Simply Explained"**
One-page overview for the jury. Full per-requirement proof: [../process/evidence.md](../process/evidence.md). Plan: [../../PLAN.md](../../PLAN.md).
Draft at H18; the measured numbers are from our hotspot lab and are final.

## What it does
`netcheck` turns a home-network scan into a short, plain-language answer to one question:
**"Which device is the most dangerous, and what should I do first?"** It reads an nmap XML scan
(or runs a guarded live scan), applies the official finding catalog, computes the standard 0–100
score, and exports the standard `findings.csv` / `scores.csv`. For a person it adds a ranked device
list, an explanation of every problem in English or Romanian, step-by-step fixes, a before/after
history, and a grounded question-and-answer assistant.

## How it is built
- **Python 3.9+, zero third-party dependencies** for the CLI (only `nmap` is needed for a live scan).
  One `pip install -e .`; runs the same on Linux, macOS and Windows.
- **Pipeline of small, single-purpose stages** (one sub-package each): detect → guardrail → safe
  parse → catalog rules + score → history/diff → explanations → CSV export → shared rendering →
  Q&A. The UI and the CSV render from the **same functions**, so they can never disagree.
- **The catalog is data, not scattered code** (`analysis/rules.py`): all 15 codes, exact service
  names, `open`-only, UDP-only UPnP/SNMP, one SMB row per device, HTTPS excluded, version ranges
  handled. A kickoff change to the catalog is an edit to one file.

## Why it can be trusted
- **Correctness is measured, not claimed.** The analyzer matches the official answer key **24/24
  findings and 8/8 scores, byte for byte**. A **mutation fuzzer** generates **1410 altered copies**
  of the Validation files — each with an answer derived from the mutation itself, not from our
  rules — and every one gives the expected result, which is our rehearsal for the Test Set's new
  traps.
- **Deterministic.** No clock, randomness, network or dictionary-ordering in the analyzer; two
  exports are byte-identical (checked in CI). A live re-run reproduces the upload exactly.
- **Safe by design.** The guardrail refuses anything but our own hotspot subnet (team Wi-Fi name
  check, one-network gate, private IPv4/CIDR only, ≤ /24, explicit `--confirm`) and prints `REFUSED`
  **before any process starts**. Only the `nmap` child runs with elevated rights. Scan files are
  parsed with XXE / billion-laughs / oversize defenses; every value from a file is treated as
  hostile. MAC addresses are masked (only the manufacturer part kept), history is local and
  owner-only, and one command deletes it all.
- **The assistant never invents.** Findings, severities and scores are pure code. Explanations are
  built-in templates filled only from the scan. An **optional** LLM may *reword* an answer, but its
  output is verified (no number, IP, CVE, link or phone it was not given) and the built-in text is
  always the fallback — so the product is identical with or without it, and works offline.
- **Every finding maps to a standard**: OWASP IoT Top 10 (2018) and a specific CIS Controls v8.1
  safeguard, with the titles verified against the official sources and pinned by a test.
- **Proven on every push** by GitHub Actions on Linux, macOS and Windows (+ Python 3.9):
  **163 unit tests**, the Validation Set, the mutation fuzzer, a byte-identical determinism check
  and a `gitleaks` secret scan.

## Measured results (our own hotspot `RSH-NONAME`, nmap 7.98)
- A real before/after: **network score 5 → 65 (+60)** after four fixes; a one-device `recheck`
  then proved a fifth fix without disturbing the network score or history.
- **7 finding types** seen on a self-built target (all simulated — no real logins, shells or data).
- **Performance:** a full `/24` scan in **153.9 s** (well under the 5-minute target); the whole
  offline Validation Set analyzes in **under 1 second**.
- Real-network traps handled correctly: Windows' own `http` on 5357 (no admin title → no finding),
  Hyper-V `vmrdp` (not `ms-wbt-server` → no RDP finding), UDP `open|filtered` ignored.

## Beyond listing ports (innovation)
Verified fixes (`recheck`), a **best-next-fix plan** with a score preview ("close this → 45 → 65 ·
about 2 min"), an **"ask my helper" card** (a plain layer for the owner, a technical layer for an IT
person), a **"something new"** view that names only what changed since last time, everyday
comparisons for each finding ("Telnet is like shouting your password across a crowded room"), and a
grounded assistant — all deterministic and offline.

## Limits and next steps
- **Honest by design:** the scan sees open ports and service banners, not passwords, Wi-Fi
  encryption, malware or traffic from the internet; the assistant says so plainly when asked.
- A banner or page title is what the device reports; version-based findings trust nmap's detection.
- **Next:** the browser UI (FR-11) and accessibility pass are in progress (owned by the UI stream);
  the LLM polish and the "house map" / read-aloud ideas are optional extras.

*Team: Alexandru (UI), Vlad (scan / safety / history / quality / release), Daniil (explanations /
answers / ranking). CLI-first so correctness could be proven before the UI existed.*
