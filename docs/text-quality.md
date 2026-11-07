# Explanation quality (D3) — proofread + reference audit

Explanation quality is 15% of the score. This note records the D3 pass over the
built-in RO/EN texts in `netcheck/netcheck/explain/explain.py`: a readability
proofread, the device-specific wording check, and a full verification of every
OWASP / CIS reference against the official sources.

Owner: Daniil. Second check: Vlad reads the English, a non-technical person reads
three codes in Romanian (bonus signal).

## 1. Readability (12-year-old level)
- Every explanation is at most two sentences (pinned by `test_explain.py`).
- Each fix is 1–5 numbered steps, RO and EN with the same number of steps.
- Every technical word is explained in brackets the first time it appears
  (e.g. "firmware (the device's own software)", "HTTPS (the padlock in your browser)").
- Placeholders (`{ip}`, `{service}`, `{version}`, `{title}`) are filled **only**
  from the scan; a missing value collapses to nothing rather than inventing data.
- Each code also carries a one-line everyday comparison (idea I8), e.g. Telnet =
  "like shouting your password across a crowded room".

## 2. Device-specific first steps
Steps never assert a device type that contradicts where the finding lands:
- RDP_EXPOSED and SMB_EXPOSED are Windows/NAS-specific (that is where those
  services live), so Windows/NAS wording is correct.
- UPNP_EXPOSED speaks about "your router", because UPnP is a router feature.
- TELNET_OPEN, CAMERA_STREAM_EXPOSED, HTTP_ADMIN_CLEARTEXT, SNMP_EXPOSED,
  PRINTER_RAW_EXPOSED and the rest stay device-neutral and give the device type
  only as a parenthetical example ("for a router: type http://{ip}"), so a PC or
  camera never reads router-only instructions as a command.

## 3. Reference audit — OWASP IoT Top 10 (2018) and CIS Controls v8.1
Verified 2026-11-07 against the official sources. The exact titles are pinned by
`ReferenceAccuracyTest` in `test_explain.py`, so a wrong title fails CI.

Sources:
- OWASP IoT Top 10 2018 — https://owasp.org/projects/Internet-of-things (the 2018
  list; **not** the older 2014 list, whose item names differ).
- CIS Critical Security Controls v8.1 — https://csf.tools/reference/critical-security-controls/v8-1/

### Corrections made in this pass
| Where | Was | Now (official) |
|---|---|---|
| TELNET, FTP, HTTP_ADMIN | OWASP I7 "Insecure Data Transfer" | **I7 Insecure Data Transfer and Storage** |
| OUTDATED_SERVICE | OWASP I5 "Insecure or Outdated Components" | **I5 Use of Insecure or Outdated Components** |
| OUTDATED_SERVICE | "CIS 7 Vulnerability Management" | **CIS Control 7 Continuous Vulnerability Management** |
| RDP_EXPOSED | "CIS 6 Access Control" | **CIS Control 6 Access Control Management** |
| UPNP_EXPOSED | "CIS 12 Network Infrastructure" | **CIS Control 12 Network Infrastructure Management** |
| TELNET, HTTP_ADMIN | (added) | **CIS 4.6 Securely Manage Enterprise Assets and Software** — "Do not use insecure management protocols, such as Telnet and HTTP" |
| SNMP_EXPOSED | (added) | **CIS 4.7 Manage Default Accounts** — matches the "public" default community |

### Verified safeguard titles (CIS v8.1)
- 1.1 Establish and Maintain Detailed Enterprise Asset Inventory · 1.2 Address Unauthorized Assets
- 2.2 Ensure Authorized Software is Currently Supported
- 3.3 Configure Data Access Control Lists · 3.10 Encrypt Sensitive Data in Transit
- 4.6 Securely Manage Enterprise Assets and Software · 4.7 Manage Default Accounts
- 4.8 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software
- 5.2 Use Unique Passwords

### Verified OWASP IoT 2018 item names
- I2 Insecure Network Services · I3 Insecure Ecosystem Interfaces
- I5 Use of Insecure or Outdated Components · I6 Insufficient Privacy Protection
- I7 Insecure Data Transfer and Storage · I8 Lack of Device Management
- I9 Insecure Default Settings

## 4. Per-code mapping (code → OWASP / CIS)
| Code | OWASP IoT 2018 | CIS v8.1 |
|---|---|---|
| TELNET_OPEN | I2, I7 | 4.6, 4.8 |
| RDP_EXPOSED | I2 | 4.8, Control 6 |
| VNC_EXPOSED | I2 | 4.8 |
| DB_EXPOSED | I2 | 3.3, 4.8 |
| CAMERA_STREAM_EXPOSED | I6, I9 | 4.8 |
| OUTDATED_SERVICE | I5 | 2.2, Control 7 |
| FTP_CLEARTEXT | I7 | 3.10 |
| HTTP_ADMIN_CLEARTEXT | I3, I7 | 3.10, 4.6 |
| SMB_EXPOSED | I2 | 4.8 |
| MQTT_EXPOSED | I2, I3 | 4.8 |
| UPNP_EXPOSED | I9 | 4.8, Control 12 |
| SNMP_EXPOSED | I9 | 4.7, 4.8 |
| PRINTER_RAW_EXPOSED | I2 | 4.8 |
| UNKNOWN_DEVICE | I8 | 1.1, 1.2 |
| SSH_OPEN | — | 4.8, 5.2 |

## 5. Pitch line
"Every finding maps to the OWASP IoT Top 10 (2018) and a specific CIS Controls
v8.1 safeguard — the titles are verified against the official sources and pinned
by a test, so they can't drift."
