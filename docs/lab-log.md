# Hotspot lab log

The brief's "Minimum lab": our own hotspot, at least 3 team-owned targets or services, at least 5 finding types, nmap XML captures, and one before/after pair with fixes. PLAN.md tasks A1, A3, A4 and A5 (live).

**Result in one line:** network score **5 → 65 (+60)** after four fixes, measured on our own hotspot. Then `recheck` proved one more fix on a single device.

| Item | Value |
|---|---|
| Date | 2026-11-07, 17:29–17:45 (local time) |
| Hotspot | `RSH-NONAME`, WPA2, Android phone, `192.168.43.0/24`, gateway `192.168.43.1` |
| Scanner | Vlad's Linux laptop (`wlp62s0`, `192.168.43.33`), connected to the hotspot only, left out of the scan with `--exclude` |
| Target | Daniil's Windows laptop (`192.168.43.43`) running simulated services |
| Tool | `netcheck scan --confirm` / `netcheck recheck --confirm`, nmap 7.98, `--max-rate 100` |
| Files in the repo | `netcheck/tests/fixtures/lab/lab_before.xml`, `lab_after.xml`, `lab_recheck_43.xml` (after `netcheck sanitize`) |
| Pinned by | `netcheck/tests/test_lab.py` (runs in CI on Linux, macOS and Windows) |
| Raw scans | kept only on the scanner laptop (`~/netcheck-lab-raw/`, `~/.netcheck-lab/`), never committed: they contain real MAC addresses |

## Setup: everything simulated ("simulate, do not expose")

| Service on 192.168.43.43 | How | Expected finding |
|---|---|---|
| Windows file sharing (139, 445) | Windows setting "File and printer sharing" on, private network profile | SMB_EXPOSED |
| Fake FTP on 2121, banner `220 (vsFTPd 2.3.4)` | `tools/lab/fake_services.py` (no login, no files) | FTP_CLEARTEXT + OUTDATED_SERVICE |
| Fake SSH on 2222, banner `OpenSSH_7.2p2` | same script (no login, no shell) | SSH_OPEN + OUTDATED_SERVICE |
| Fake Telnet on 2323 (Telnet negotiation bytes only) | same script | TELNET_OPEN |
| Page titled "Admin Login" on 8080 (static file, no real login) | `python -m http.server 8080` | HTTP_ADMIN_CLEARTEXT |

Windows target, in PowerShell:
- **W1–W2:** join `RSH-…` with the profile set to **Private**, note the IP.
- **W3:** turn on file sharing.
- **W4–W6:**
  - `python -m http.server 8080 --directory <folder with the Admin Login page>`;
  - `python tools/lab/fake_services.py`;
  - allow Python through the firewall for private networks.
- **W7 (after):** file sharing off; restart only `fake_services.py ssh`.
- **W8:** stop everything.

## Commands (Linux scanner)

```bash
cd ~/projects/noname/netcheck
python3 -m netcheck detect                      # one real network, no WARNING
ping -c 3 192.168.43.43 && curl -s http://192.168.43.43:8080 | grep -i '<title>'
export NETCHECK_HOME=~/.netcheck-lab            # one history per dataset (A6)
python3 -m netcheck scan                        # dry run: read the nmap command first
python3 -m netcheck scan --confirm              # "before"
#   target: file sharing off, Ctrl+C the fake services, restart only `fake_services.py ssh`
python3 -m netcheck scan --confirm              # "after" (prints the diff)
#   target: Ctrl+C the http.server on 8080
python3 -m netcheck recheck 192.168.43.43 --confirm --lang ro
```

Dry-run command, as executed (port list shortened):
`sudo -- nmap -sS -sU -sV --script http-title -p T:<top-1000>+1883,2121,5901,6379,6380,8554,27017,U:53,123,161,1900,5353 --max-rate 100 -e wlp62s0 --exclude 192.168.43.33 -oX - 192.168.43.0/24`

## Results

### Before (17:29), score 5/100, 7 finding types
| Device | Port | Finding |
|---|---|---|
| 192.168.43.1 (phone, private MAC, no name) | | UNKNOWN_DEVICE (5) |
| 192.168.43.43 | 445 | SMB_EXPOSED (10), one row for 139 + 445 |
| 192.168.43.43 | 2121 | FTP_CLEARTEXT (10), OUTDATED_SERVICE (20) |
| 192.168.43.43 | 2222 | SSH_OPEN (0), OUTDATED_SERVICE (20) |
| 192.168.43.43 | 2323 | TELNET_OPEN (20) |
| 192.168.43.43 | 8080 | HTTP_ADMIN_CLEARTEXT (10) |

### After (17:36), score 65/100
Resolved: SMB_EXPOSED 445, FTP_CLEARTEXT 2121, OUTDATED_SERVICE 2121, TELNET_OPEN 2323. Still open: HTTP_ADMIN_CLEARTEXT 8080, SSH_OPEN and OUTDATED_SERVICE 2222, UNKNOWN_DEVICE .1. No new findings, no new devices, no alerts. **Score 5 → 65 (+60).**

### Recheck of 192.168.43.43 (17:43), after closing the admin page
✔ Resolved: HTTP_ADMIN_CLEARTEXT 8080. ✖ Still open: OUTDATED_SERVICE and SSH_OPEN 2222. Only `192.168.43.43/32` was scanned; the network score and history stayed unchanged (stored in `~/.netcheck-lab/rechecks`).

### Timing (NFR-07: a /24 under 5 minutes)
| Scan | nmap `elapsed` |
|---|---|
| Before, whole `/24` (2 hosts up of 255) | **153.9 s** ✅ |
| After, whole `/24` | **153.9 s** ✅ |
| Recheck, one device | 137.1 s (mostly version detection and UDP retries; accepted, no tuning) |

## What the real network taught us (traps handled correctly)
- **5357/tcp** is Windows' own `http` service, titled "Service Unavailable": no admin keyword, so no finding.
- **2179/tcp `vmrdp`** is Hyper-V, not Remote Desktop: the name is not `ms-wbt-server`, so no RDP finding.
- **UDP `open|filtered`** ports (53, 123, 161, 1900, 5353) are ignored, as the catalog says.
- **The phone (gateway)** has a private MAC and no hostname but answers DNS. It is literally an UNKNOWN_DEVICE by the catalog rule, and reported as such.
- **The device-type guess** changed from "Windows computer" to "Computer / laptop" after SMB was closed, because the guess is based on visible services.
- **Text to improve (D3, Daniil):** the first Telnet fix step mentions "for a router: type http://…" also on a PC; a device-specific variant would read better.

## Second check
- [ ] Daniil confirms that every finding on 192.168.43.43 is a service he started, and nothing he started is missing.
- [x] Expected score recomputed by hand before the "after" scan: 95 points → 5; minus 60 → 65. Matches the tool.
