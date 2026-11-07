# netcheck — Secure Networks, Simply Explained

R Systems Hackathon 2026. netcheck finds the devices on a network **you own**, explains each risk in plain Romanian and English, gives 1–5 fix steps and the standard score, and keeps a history that proves the score went up after a fix.

- **Setup, commands, guardrail:** [netcheck/README.md](netcheck/README.md) (pure Python 3.9+, `pip install -e .` inside `netcheck/`)
- **What is proven, and where:** [docs/evidence.md](docs/evidence.md): every requirement of the brief, mapped to its tests, files and live command
- **Our own hotspot lab:** [docs/lab-log.md](docs/lab-log.md): score **5 → 65** after four fixes, a /24 scanned in 153.9 s
- **Live demo commands:** [docs/demo-cheatsheet.md](docs/demo-cheatsheet.md)
- **Team plan and decisions:** [PLAN.md](PLAN.md); open rule questions: [docs/organizer-questions.md](docs/organizer-questions.md)

```bash
cd netcheck
python3 -m netcheck validate tests/fixtures/validation   # Validation Set: 24/24 rows, 8/8 scores
python3 -m unittest discover -s tests -t .               # all unit tests
python3 -m netcheck export <folder> -o out/              # findings.csv + scores.csv (FR-15)
```

**Scanning is only allowed on our own hotspot.** The tool refuses:
- public IPs;
- any network it is not connected to;
- any Wi-Fi not named `RSH-…`;
- any live scan without `--confirm`.

It refuses all of these before nmap starts.
