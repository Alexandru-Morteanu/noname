import { bad, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { resolveSourceDir } from "@/lib/server/sources";

/** `netcheck validate FOLDER`: PASS/FAIL comes from the exit code, the rest from its summary lines. */
export async function POST(request: Request) {
  const body = await readBody(request);
  const src = await resolveSourceDir(body.source);
  if (!src) return bad("unknown source", 404);

  const r = await runNetcheck(["validate", src.dir], { timeoutMs: 120_000 });
  if (r.spawnError) return bad(failureText(r), 500);
  const output = [r.stdout, r.stderr].filter(Boolean).join("\n").trim();
  const rows = /Findings: (\d+)\/(\d+) expected rows matched, (\d+) missing, (\d+) extra/.exec(output);
  const scores = /Scores\s*: (\d+)\/(\d+) files correct/.exec(output);
  const problems = output
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => /^(MISSING|EXTRA|SCORE)\b/.test(l));

  return json({
    pass: r.code === 0 && Boolean(rows && scores),
    rows: rows ? { matched: +rows[1], expected: +rows[2], missing: +rows[3], extra: +rows[4] } : null,
    scores: scores ? { matched: +scores[1], expected: +scores[2] } : null,
    problems,
    output,
  });
}
