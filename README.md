# netcheck — Secure Networks, Simply Explained

R Systems Hackathon 2026. netcheck finds the devices on a network **you own**, explains each risk in plain Romanian and English, gives 1–5 fix steps and the standard score, and keeps a history that **proves** the score went up after a fix.

```bash
cd netcheck && pip install -e .                          # Python 3.9+, no other dependencies
python3 -m netcheck validate tests/fixtures/validation   # Validation Set: 24/24 rows, 8/8 scores
python3 -m netcheck export <folder> -o out/              # findings.csv + scores.csv
python3 -m unittest discover -s tests -t .               # all tests (also run by CI on every push)
```

**Scanning only on our own hotspot.** The live scan refuses, before nmap starts:
- public IPs;
- any network the laptop is not on;
- any Wi-Fi not named `RSH-…`;
- any scan without `--confirm`.

## Who does what (one owner per task, details and task IDs in [PLAN.md §0.5](PLAN.md))

| Owner | Owns | Next up |
|---|---|---|
| **Alexandru** (macOS) | **the whole UI** (`web/`, FR-11, accessibility), and the UI half of every idea | U1 `netcheck serve` + Home → U2 pages → U3 Standard results + History → U4 accessibility → U5 ideas |
| **Vlad** (Linux, scanner + demo laptop) | scan, guardrail, history, `recheck`, `sanitize`, quality tools, hour-20 run, release | A11 RO/EN CLI messages → A12 mutation fuzzer → A4 speed → I2/I4/I7 backends → A2 / A8 / A9 |
| **Daniil** (Windows) | explanations and texts, `ask`, `report`, ranking, technical summary, backup laptop | D1 lab check → D2 ranking → D3 texts + I8 comparisons → I1/I3/I5 backends → D5 summary |

**Innovation ideas** (fix plan with score preview, fix wizard + proof receipt, "Why do we say this?", helper card with QR, "something new", device names): each has **one backend owner (Vlad or Daniil)**, and Alexandru builds the UI on top. See [PLAN.md §0.6](PLAN.md).

### To avoid doing the same work twice
1. **Check the owner** in PLAN.md §0.5 before you start anything. If it is not yours, ask its owner.
2. **The UI never re-implements** a rule, a score or a text. It calls the Python functions in PLAN.md §6.4 and the idea backends. If something is missing, ask its owner.
3. **Own branch → PR → green CI → merge into `main`**, after bringing the latest `main` into your branch. PRs that touch only docs are merged right away.
4. Write in your PR description which task IDs it closes (e.g. "closes A11").

## Where everything is
| You need | Go to |
|---|---|
| Setup, all commands, how the guardrail works | [netcheck/README.md](netcheck/README.md) |
| Proof for every requirement of the brief | [docs/evidence.md](docs/evidence.md) |
| Our hotspot lab: score **5 → 65**, a /24 in 153.9 s | [docs/lab-log.md](docs/lab-log.md) |
| Live demo commands (the 7 checks) | [docs/demo-cheatsheet.md](docs/demo-cheatsheet.md) |
| Hour 20: the whole Test Set run in one command | `tools/testset-run.sh <TESTSET_DIR> rc` |
| Open questions for the organizers | [docs/organizer-questions.md](docs/organizer-questions.md) |
| The full plan, decisions and rules | [PLAN.md](PLAN.md), [CLAUDE.md](CLAUDE.md) |
