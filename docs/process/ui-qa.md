# UI QA (PLAN.md #49): Open Doors

Reviewer: Vlad (QA). UI owner: Alexandru. Code at `main` 7b2569d (`open-doors/`).
Status: **static review and runtime checks done** (2026-11-08, production build `npm run build && next start`, a throwaway `NETCHECK_HOME`).

## Findings

| # | Severity | Finding | Where | Suggested fix |
|---|---|---|---|---|
| Q1 | ~~Blocker (demo)~~ **fixed** | Node.js was not installed on the demo laptop. Now Node 22 via nvm (no sudo); `npm ci` and `npm run build` pass | — | Rehearse `npm run build && npm start` at H19 |
| Q2 | **High (security)** | No `Host` check and no `Origin` check on the API routes. `readBody` parses JSON whatever the `Content-Type`, so any web page open in the same browser can send a "simple" cross-site POST (e.g. `text/plain` with `{"confirm":true}`) to `http://127.0.0.1:3000/api/history/clear` and **delete the history** (**reproduced:** a `text/plain` POST with `Origin: https://evil.example` and `Sec-Fetch-Site: cross-site` deleted 2 of 2 history records; a request with `Host: evil.example` got 200), or to `/api/scan/run` and start a live scan (on macOS this pops the sudo password dialog). DNS rebinding also reaches the API without a `Host` check. | `lib/server/http.ts`, every `app/api/*/route.ts` | One Next.js `proxy.ts` (middleware) for `/api/*`: refuse when `Host` is not `127.0.0.1:<port>` / `localhost:<port>` (421); for non-GET, require `Content-Type: application/json` and `Sec-Fetch-Site: same-origin` (or an `Origin` equal to the page's) (403) |
| Q3 | Medium (**confirmed**: the 3 lab files give 404) | The `lab` source points to `netcheck/lab_scans`, which does not exist; our lab scans are in `netcheck/tests/fixtures/lab/`. The Lab list is empty, so live check 6 (our before/after) is not available from files | `lib/server/sources.ts` (`FIXED.lab`) | `path.join(NETCHECK_DIR, "tests", "fixtures", "lab")` |
| Q4 | Medium | The traffic light is computed in the UI from the score only (`bandOf`). PLAN.md #27: any high finding shows at most "needs attention" (e.g. the lab recheck scores 80 with an old SSH open, but would show "safe") | `lib/score.ts` | Use `band.level` from `netcheck.api.home` / `GET /api/home`, or apply the same rule |
| Q5 | Medium | The UI parses English CLI lines (`REFUSED:`, `In scope:`, `Dry run`, `Saved scan:`). They match today (`NETCHECK_LANG=en`), but any wording change in the CLI silently breaks the Scan screen | `lib/server/scan.ts`, `app/api/scan/run/route.ts` | Prefer exit codes plus `--json` output; a CLI test now pins these four prefixes until then |
| Q6 | Low | CI builds and tests only Python; the UI (`npm run build`, `npm run smoke`) is not checked on push | `.github/workflows/ci.yml` | Add a Node job (build + lint) |
| Q8 | Low | The reason of a broken file is shown in English inside the Romanian UI ("not valid XML - unclosed token…"), because the CLI is called with `NETCHECK_LANG=en` | `lib/server/analyze.ts` | Pass `--lang ro` / `--lang en` for text shown to people (the four parsed lines stay English) |
| Q9 | **High (NFR-08)** | Text below 16 px: 69 of 78 visible texts on Home are 11-13 px (nav, labels, captions). The brief asks for at least 16 px | `globals.css`, components | Raise the base size to 16 px; keep 11-13 px only for decorative numbers, if at all |
| Q10 | UX | Home opens with the lights off ("Lumini stinse. Trage de șnur ca să aprinzi."): a juror who does not pull the cord may not see the answer at first glance (live check 2, < 30 s unaided) | Home | Check it in the unaided test (#47); consider lights on by default |
| Q7 | Process | The UI went straight to `main` (3 commits), not through a PR with green CI | — | Next changes through `alexandru/…` → PR |

## Good

- Commands run with `spawn` and an argument list, no shell; scan targets checked as plain IPv4/CIDR, and netcheck's own guardrail still decides (only `RSH-NONAME`, `--confirm`).
- Files are chosen as `<source>/<name>` from fixed folders, with strict name patterns, and symlinks are refused.
- No `dangerouslySetInnerHTML`; the HTML report escapes every value (`esc`) and has a strict CSP.
- Linux: no terminal, so sudo fails fast and the UI shows the exact command to run, instead of handling a password.

## Runtime checks (2026-11-08)

- [x] **Results = answer key:** `/api/export` on the Validation Set gives 24/24 rows and 8/8 scores, and the downloaded `findings.csv` / `scores.csv` are **byte-identical** to the official ones.
- [x] **Same answers as the CLI:** for each Validation file the UI's score, findings, most dangerous device and first fix equal `netcheck analyze --json`. Home on V4: "cea mai periculoasă cameră: gateway 192.168.1.1", "repară mai întâi: 192.168.1.1:23" (same as the CLI).
- [x] **Broken file (V7):** no crash; "Scanarea nu poate fi citită … Celelalte scanări merg în continuare" (reason in English, see Q8).
- [x] **Hostile text:** a scan with `<img onerror>` in a title and `<script>` as a hostname, opened on Home, Devices and Doors: shown as text, nothing ran (`window.__xss` stayed unset).
- [x] **Keyboard:** all 29 controls on Home reachable, every one with a visible focus outline; no button without a label; `lang="ro"` set.
- [x] **Contrast:** 0 of 78 texts below WCAG AA.
- [ ] **Text ≥ 16 px:** fails (Q9).
- [x] **Q2 reproduced** (see above); confirm again after the fix.
- [ ] **Lab files** (Q3) and the band rule (Q4): recheck after the fixes.
