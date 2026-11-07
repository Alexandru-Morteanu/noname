# Questions for the organizers and mentors

Ask these at hour 0 (or as early as possible). Write the answer and who gave it next to each question, then change the code **only through the named switch** and rerun `netcheck validate tests/fixtures/validation`.

Every question below has a current default, so we never wait on an answer to keep working.

Priority: **P1** can change rows in `findings.csv` / `scores.csv` (30% of the score). **P2** changes how we run or demo. **P3** is nice to know.

---

## A. Catalog rules (P1)

| # | Question | Why it matters | Our default today | Where to change it | Answer |
|---|---|---|---|---|---|
| 1 | An outdated Samba (3.x) is open on **both** 139 and 445. Is that **one** OUTDATED_SERVICE row (on the SMB port, 445) or **two** (one per port)? | SMB_EXPOSED is one per device; the catalog does not say whether OUTDATED follows that. One row is ±20 points and ±1 finding. | One row, on the same port as SMB_EXPOSED | `rules.py`, `anchor = smb_anchor …` (one line) | |
| 2 | nmap often prints a Samba version as a **range**, `3.X - 4.X`. Is that "3.x or older"? | Could be an extra or a missing finding. | Not reported (we can't prove every version in the range is old) | `rules.outdated_reason` | |
| 3 | Do `http-alt`, `http-proxy` or `https-alt` count as service `http` for HTTP_ADMIN_CLEARTEXT? | The catalog says "Service http"; nmap uses these names too. | No, the name must be exactly `http` (without SSL) | `rules.classify_host`, the `name == "http"` check | |
| 4 | `ftp` with `tunnel="ssl"` (FTPS): is it FTP_CLEARTEXT? | The catalog says "Service ftp" with no SSL exception (unlike HTTP). | Yes, reported (literal reading) | `rules.SERVICE_RULES` | |
| 5 | OUTDATED_SERVICE on a port whose service has **no** finding of its own (for example old Apache on HTTPS 443, or on http without an admin title): reported? | "Reported in addition to the service's own finding" can be read as "only when there is one". | Yes, reported whenever the version is on the list | `rules.classify_host`, the `outdated_reason` block | |
| 6 | UNKNOWN_DEVICE: does a host with **no MAC element at all** count as "no MAC vendor"? (The scanning laptop itself and routed hosts have no MAC in nmap XML.) Do open **UDP** ports count? | Can add or remove a 5-point row per host. | Yes and yes | `rules.classify_host`, the last `if` | |
| 7 | A port whose service name nmap only **guessed from the port number** (`method="table"`): does it count? | The rule is "by the service name nmap reports". | Yes, the reported name is used regardless of method | `rules.classify_host` | |
| 7b | nmap 7.98+ sometimes reports an MQTT broker with the service name `mosquitto version 1.6.15` (its `mqtt-subscribe` script overwrites the name). Is that MQTT_EXPOSED? | The catalog says "Service mqtt"; our real lab scans hit this quirk. The standard files use `name="mqtt"`. | Yes: a name starting with `mosquitto`, or the `mqtt-subscribe` script, counts as `mqtt` (added by Alexandru in PR #2) | `rules.service_name` | |
| 8 | A file that is valid XML but has one broken value (an IP like `999.1.1.1`, a port like `abc`): is the whole file `ERROR`, or do we skip that host and keep the rest? | Whole file ERROR loses every row and the score of that file. | Whole file is `ERROR` | `nmap_xml._build_host`, `_build_port` | |

## B. Results files (P1)

| # | Question | Why it matters | Our default today | Answer |
|---|---|---|---|---|
| 9 | Are `findings.csv` / `scores.csv` compared **by content** (parsed rows) or **byte for byte**? Do line endings (LF / CRLF), quoting and row order matter? | Decides whether formatting can cost points. | LF (`\n`), no BOM, no quotes unless needed, sorted by file → IP → port → code | |
| 10 | Is the answer key we practise with (`expected_findings.csv`) the official file, or our own transcription of the brief's table? | If official, it also tells us their exact format. | Treated as official | **Official** (from the organizers, confirmed by Vlad). It uses LF line endings, no BOM, no quotes, so we write exactly that. |
| 11 | For UNKNOWN_DEVICE, is the `port` column **empty** (`…,192.168.1.99,,UNKNOWN_DEVICE,low`)? | The brief says "port column left empty"; confirm they don't expect `0` or `-`. | Empty | |
| 12 | Will the Test Set folder contain anything besides the scan files (a README, a nested folder, hidden `._*.xml` files a Mac leaves on USB sticks)? Do the unreadable files always end in `.xml`? | Extra or missing rows in `scores.csv`. | Every `*.xml` in the folder (case-insensitive) | |
| 13 | Must `file` be the exact file name as given (same upper/lower case)? | Row matching by file name. | Exact base name | |

## C. Process and live checks (P2)

| # | Question | Our plan today | Answer |
|---|---|---|---|
| 14 | How is the Test Set delivered (zip, folder, USB)? Exactly which files go in the upload form (`findings.csv`, `scores.csv`, one screenshot)? | One export command over the extracted folder | |
| 15 | Live re-run (check 1): is it enough to run our export on the one file the jury picks and show that its rows equal those rows in our upload? | `netcheck export <that file> -o rerun/` | |
| 16 | Guardrail demo (check 4): what is the venue Wi-Fi subnet we should show being refused? Our scanner laptop must **not** be connected to the venue Wi-Fi at that moment; is that what they expect? | Type the venue range as a target; laptop on the hotspot only | |
| 17 | Is ≤ 100 packets/second a hard limit? Is "/24 in under 5 minutes" measured on a mostly empty subnet? | `--max-rate 100`, scan only hosts that answer | |
| 18 | "Technical execution" appears in the Must note but not in the six weighted criteria. Which criterion does the 50% cap apply to? | Treat every Must as mandatory | |

| 21 | Our GitHub repository is private. How should the jury access the `final` release: make it public, add their accounts, or upload an archive? Is a Git tag enough, or do they expect a GitHub Release? | Tag `final` + GitHub Release; access as they say | |

## D. Nice to know (P3)

| # | Question | Our plan today | Answer |
|---|---|---|---|
| 19 | May the UI or assistant use a hosted LLM over the hotspot's mobile data? | Template text by default; `ask --polish` adds optional LLM rewording (off without `NETCHECK_LLM_API_KEY`, output verified, disk-cached, template fallback) | |
| 20 | Are our own lab scans acceptable in the repo with MAC addresses and hostnames masked? | Commit only sanitized copies | |
