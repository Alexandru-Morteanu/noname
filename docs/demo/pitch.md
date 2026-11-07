# Pitch: 7 minutes, then 8 minutes of live checks

The working script for PLAN.md #52. Sections and speakers are confirmed at H12; everyone speaks about what they built. Rehearse twice with a timer, once with a deliberate failure (see the end). Every number below is checked; refresh the ones marked *(H21)* after the Test Set run.

## Numbers to say (exact, with where each comes from)

| Number | Say | Source |
|---|---|---|
| **24/24, 8/8** | "On the official Validation Set we match the answer key exactly: all 24 findings, all 8 scores, byte for byte." | `python3 -m netcheck validate tests/fixtures/validation` |
| **1410/1410** | "We changed the Validation files one thing at a time, 1410 times, and every result was what the change predicts. Not by asking our own rules: by changing the answer key." | `python3 -I tools/mutate_check.py` |
| **5 → 65** | "On our own hotspot, a laptop with a Telnet, an old FTP and file sharing scored 5. Four fixes later, 65." | [../process/lab-log.md](../process/lab-log.md) |
| **153.9 s** | "A whole /24 in two and a half minutes, at most 100 packets a second." | [../process/lab-log.md](../process/lab-log.md) |
| **193 tests** *(H21)* | "193 automated tests on Linux, macOS and Windows on every push, plus a secret scan." | `python3 -m unittest discover -s tests -t .` |
| **0 secrets** | "gitleaks over the whole history: no leaks." | live check 7 |
| Test Set *(H21)* | "Today's Test Set: N files, uploaded at H21, re-run live on demand." | `RUN.txt` |

## Script

| Time | Who | What to say / show |
|---|---|---|
| 0:00–0:45 | Daniil | **Problem.** Nobody knows what is on their Wi-Fi. Our user is a parent or a grandparent: they will never read a port number. They need one answer: *which device is the most dangerous, and what do I do first?* |
| 0:45–3:30 | Alexandru (UI) + Vlad (scan) | **Demo, "one fix at a time, with proof":**<br>1. Home: the traffic light and **"Fix this first"**, with the score after the fix ("close this → 5 → 25").<br>2. Open the finding: plain words, numbered steps, and **"Why do we say this?"**, which shows the rule and the exact scan line.<br>3. "I fixed it" → **"Check now"** re-scans *only that device*, through the same guardrail.<br>4. **Resolved ✓** and the **receipt**: both times, what closed, the SHA-256 of both scans.<br>5. History: 5 → 65. |
| 3:30–5:00 | Daniil | **Numbers** (table above). Then the AI: "Findings and scores never touch an LLM, so they are identical on every run. The LLM only rewords answers, every output is checked for invented ports, IPs or CVEs, and without it you get the same answer in template text." |
| 5:00–6:15 | Vlad | **Safety and trade-offs.** The scanner refuses before nmap starts: public IPs, any network the laptop is not on, any Wi-Fi other than our hotspot `RSH-NONAME` (even another team's `RSH-…`), anything without `--confirm`. MACs are masked, history stays on the laptop, one command deletes it. **Limitations:** UDP ports nmap marks `open\|filtered` are never reported (the catalog says "open"); we need nmap; the score preview assumes nothing else changes until the next full scan. |
| 6:15–7:00 | Alexandru | **Next steps and what we learned:** a scheduled weekly scan with an alert for new devices; router-specific guides; what we learned working as three people on one repo (one owner per task, CI on every PR). |

## Demo path without the UI (if it is not ready or fails)

Same story from the terminal, on our sanitized lab scans (no network needed):
```bash
cd ~/projects/noname/netcheck
python3 -m netcheck analyze tests/fixtures/lab/lab_before.xml --lang ro --short   # score 5, most dangerous, fix first
python3 -m netcheck plan tests/fixtures/lab/lab_before.xml --lang ro              # 5 -> 25 -> 45 -> 65
python3 -m netcheck why tests/fixtures/lab/lab_before.xml 192.168.43.43 --code TELNET_OPEN --lang ro
export NETCHECK_HOME=~/.netcheck-lab
python3 -m netcheck history diff --lang ro                                         # 5 -> 65, what was resolved
python3 -m netcheck history receipt --lang ro                                      # the recheck receipt
```

## Questions the jury may ask

| Question | Answer (short) |
|---|---|
| Can it scan my neighbour's network? | No. It refuses any network the laptop is not connected to, any public IP, any Wi-Fi other than our `RSH-NONAME`, before nmap starts. Live check 4 shows it. |
| Why not let the AI find the problems? | An extra finding costs as much as a missed one, and the result must be identical on every run. Rules decide, the model only words. |
| How do you know your rules are right beyond the 24 rows? | The mutation fuzzer: 1410 changed files, the expected result taken from the change, not from our rules. Five bugs planted on purpose were all caught. |
| What if the scan file is hostile? | No XXE or entity expansion, a 20 MB limit, no recovery mode, text cleaned of control characters, escaped in the UI. The fuzzer feeds truncated, oversized and `<script>` files. |
| What leaves the laptop? | Nothing, unless the optional LLM is on; then only the text of one answer and its evidence (IPs, ports, services). Never MACs or hostnames: they are replaced before sending, even if the user types one, and a test records every request to prove it (`test_llm_privacy`). |
| Does the score preview promise the new score? | It is the score if nothing else changes; the official score always comes from a new full scan. |
| Why is SSH on the list if it is safe? | The catalog lists it as info, 0 points: it is shown for awareness and never lowers the score. |

## Deliberate-failure rehearsal

| Failure | What the speaker does |
|---|---|
| The hotspot drops | Live checks 1, 3, 5, 7 need no network; for 6 use the spare history ([demo-cheatsheet.md](demo-cheatsheet.md)). |
| The UI does not start | The demo path above, from the terminal. |
| The LLM is slow or unreachable | `unset NETCHECK_LLM_API_KEY`; answers come from templates. |
