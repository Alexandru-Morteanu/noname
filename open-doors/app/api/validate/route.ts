import fs from "node:fs/promises";
import path from "node:path";
import { parseCsvRows } from "@/lib/server/csv";
import { bad, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { resolveSourceDir } from "@/lib/server/sources";

/** The answer key's scores, read the way netcheck reads them (BOM, trimmed cells, header skipped). */
async function expectedScores(dir: string): Promise<Record<string, string>> {
  try {
    const text = (await fs.readFile(path.join(dir, "expected_scores.csv"), "utf8")).replace(/^﻿/, "");
    const rows = parseCsvRows(text).filter((r) => r.some((c) => c.trim()));
    return Object.fromEntries(rows.slice(1).filter((r) => r.length >= 2).map((r) => [r[0].trim(), r[1].trim()]));
  } catch {
    return {};
  }
}

/**
 * `netcheck validate FOLDER`: PASS/FAIL comes from the exit code, the counts and the
 * MISSING / EXTRA / SCORE lines from its summary. The answer key's scores are returned only
 * so the UI can show them next to the generated ones.
 */
export async function POST(request: Request) {
  const body = await readBody(request);
  const src = await resolveSourceDir(body.source);
  if (!src) return bad("unknown source", 404);

  const r = await runNetcheck(["validate", src.dir], { timeoutMs: 120_000 });
  if (r.spawnError) return bad(failureText(r), 500);
  const output = [r.stdout, r.stderr].filter(Boolean).join("\n").trim();
  const rows = /Findings: (\d+)\/(\d+) expected rows matched, (\d+) missing, (\d+) extra/.exec(output);
  const scores = /Scores\s*: (\d+)\/(\d+) files correct/.exec(output);
  const lines = output.split("\n").map((l) => l.trim());
  const problems = lines.filter((l) => /^(MISSING|EXTRA|SCORE)\b/.test(l));
  const rowsOf = (tag: string) =>
    lines.filter((l) => l.startsWith(`${tag} `)).map((l) => l.slice(tag.length).trim().split(","));
  const scoreMismatch = lines
    .map((l) => /^SCORE\s+(.+?): expected (.*?), got (.*)$/.exec(l))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => ({ file: m[1], expected: m[2], got: m[3] }));

  return json({
    pass: r.code === 0 && Boolean(rows && scores),
    rows: rows ? { matched: +rows[1], expected: +rows[2], missing: +rows[3], extra: +rows[4] } : null,
    scores: scores ? { matched: +scores[1], expected: +scores[2] } : null,
    problems,
    missing: rowsOf("MISSING"),
    extra: rowsOf("EXTRA"),
    scoreMismatch,
    expectedScores: await expectedScores(src.dir),
    output,
  });
}
