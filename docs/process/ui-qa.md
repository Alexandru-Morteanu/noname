# UI QA (PLAN.md #49): Open Doors

Reviewer: Vlad (QA). UI owner: Alexandru. Code at `main` 7b2569d (`open-doors/`).
Status: **static review done**; the runtime checks wait until Node 20+ is installed on the demo laptop.

## Findings

| # | Severity | Finding | Where | Suggested fix |
|---|---|---|---|---|
| Q1 | **Blocker (demo)** | Node.js is not installed on the demo laptop (Vlad's Linux), so the UI cannot run there | — | Install Node 20+ on the demo laptop; rehearse `npm install && npm run build && npm start` there |
| Q2 | **High (security)** | No `Host` check and no `Origin` check on the API routes. `readBody` parses JSON whatever the `Content-Type`, so any web page open in the same browser can send a "simple" cross-site POST (e.g. `text/plain` with `{"confirm":true}`) to `http://127.0.0.1:3000/api/history/clear` and **delete the history**, or to `/api/scan/run` and start a live scan (on macOS this pops the sudo password dialog). DNS rebinding also reaches the API without a `Host` check. | `lib/server/http.ts`, every `app/api/*/route.ts` | One Next.js `proxy.ts` (middleware) for `/api/*`: refuse when `Host` is not `127.0.0.1:<port>` / `localhost:<port>` (421); for non-GET, require `Content-Type: application/json` and `Sec-Fetch-Site: same-origin` (or an `Origin` equal to the page's) (403) |
| Q3 | Medium | The `lab` source points to `netcheck/lab_scans`, which does not exist; our lab scans are in `netcheck/tests/fixtures/lab/`. The Lab list is empty, so live check 6 (our before/after) is not available from files | `lib/server/sources.ts` (`FIXED.lab`) | `path.join(NETCHECK_DIR, "tests", "fixtures", "lab")` |
| Q4 | Medium | The traffic light is computed in the UI from the score only (`bandOf`). PLAN.md #27: any high finding shows at most "needs attention" (e.g. the lab recheck scores 80 with an old SSH open, but would show "safe") | `lib/score.ts` | Use `band.level` from `netcheck.api.home` / `GET /api/home`, or apply the same rule |
| Q5 | Medium | The UI parses English CLI lines (`REFUSED:`, `In scope:`, `Dry run`, `Saved scan:`). They match today (`NETCHECK_LANG=en`), but any wording change in the CLI silently breaks the Scan screen | `lib/server/scan.ts`, `app/api/scan/run/route.ts` | Prefer exit codes plus `--json` output; a CLI test now pins these four prefixes until then |
| Q6 | Low | CI builds and tests only Python; the UI (`npm run build`, `npm run smoke`) is not checked on push | `.github/workflows/ci.yml` | Add a Node job (build + lint) |
| Q7 | Process | The UI went straight to `main` (3 commits), not through a PR with green CI | — | Next changes through `alexandru/…` → PR |

## Good

- Commands run with `spawn` and an argument list, no shell; scan targets checked as plain IPv4/CIDR, and netcheck's own guardrail still decides (only `RSH-NONAME`, `--confirm`).
- Files are chosen as `<source>/<name>` from fixed folders, with strict name patterns, and symlinks are refused.
- No `dangerouslySetInnerHTML`; the HTML report escapes every value (`esc`) and has a strict CSP.
- Linux: no terminal, so sudo fails fast and the UI shows the exact command to run, instead of handling a password.

## Still to check (needs the UI running)

- [ ] Results page equals `findings.csv` / `scores.csv` row by row for the Validation Set (24/24, 8/8).
- [ ] Home answers "most dangerous device, what first?" the same way as `analyze` / `netcheck.api.home`.
- [ ] Broken file (V7) shows the plain error in RO and EN, and the batch continues.
- [ ] Hostile titles and hostnames (`<script>`, `<img onerror>`) render as text.
- [ ] Keyboard only: every screen and button reachable, visible focus.
- [ ] Contrast WCAG AA, text ≥ 16 px, icon + word for every state (NFR-08).
- [ ] Q2 reproduced and then confirmed fixed.
