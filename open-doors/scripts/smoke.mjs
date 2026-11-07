// Smoke test against a running Open Doors server. Read-only: nothing is scanned, stored or uploaded.
//   npm run dev            (in another terminal)
//   npm run smoke          (BASE=http://127.0.0.1:3000 by default)
import assert from "node:assert/strict";
import { test } from "node:test";

const BASE = process.env.BASE ?? "http://127.0.0.1:3000";
const get = (p) => fetch(BASE + p).then(async (r) => ({ status: r.status, body: await r.json() }));
const post = (p, body) =>
  fetch(BASE + p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(
    async (r) => ({ status: r.status, body: await r.json() }),
  );

const EXPECTED = {
  "V1_home_basic.xml": 90,
  "V2_smart_home.xml": 40,
  "V3_small_office.xml": 45,
  "V4_legacy.xml": 25,
  "V5_nonstandard_ports.xml": 50,
  "V6a_before.xml": 60,
  "V6b_after.xml": 100,
  "V7_broken.xml": "ERROR",
};

test("every Validation Set score shown by the UI matches the answer key", async () => {
  for (const [file, score] of Object.entries(EXPECTED)) {
    const { status, body } = await get(`/api/analyze?file=validation/${file}`);
    assert.equal(status, 200, file);
    assert.equal(body.network_score, score, file);
  }
});

test("validate passes 24/24 rows and 8/8 scores", async () => {
  const { body } = await post("/api/validate", { source: "validation" });
  assert.equal(body.pass, true);
  assert.deepEqual(body.rows, { matched: 24, expected: 24, missing: 0, extra: 0 });
  assert.deepEqual(body.scores, { matched: 8, expected: 8 });
});

test("before/after shows 3 doors closed and +40", async () => {
  const { body } = await get("/api/diff?old=validation/V6a_before.xml&new=validation/V6b_after.xml");
  assert.equal(body.diff.resolved_findings.length, 3);
  assert.equal(body.diff.score_delta, 40);
});

test("file references cannot leave their folder", async () => {
  for (const ref of [
    "validation/../../pyproject.toml",
    "validation/..%2F..%2Fx.xml",
    "/etc/passwd",
    "upload:../x/a.xml",
    "nowhere/V1_home_basic.xml",
    "validation/.hidden.xml",
  ]) {
    const { status } = await get(`/api/analyze?file=${encodeURIComponent(ref)}`);
    assert.equal(status, 404, ref);
  }
});

test("scan inputs: flags and hostnames are rejected, public IPs are REFUSED by netcheck", async () => {
  assert.equal((await post("/api/scan/check", { target: "--confirm" })).status, 400);
  assert.equal((await post("/api/scan/check", { target: "example.com" })).status, 400);
  assert.equal((await post("/api/scan/check", { target: "10.0.0.0/8", allow: ["-x"] })).status, 400);
  const pub = await post("/api/scan/check", { target: "8.8.8.8" });
  assert.equal(pub.body.status, "refused");
  assert.equal((await post("/api/scan/run", { target: "8.8.8.8" })).status, 400, "run needs confirm");
});

test("history clear needs an explicit confirmation", async () => {
  assert.equal((await post("/api/history/clear", {})).status, 400);
});
