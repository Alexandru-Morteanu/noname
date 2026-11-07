import fs from "node:fs/promises";
import path from "node:path";
import { parseCsv } from "@/lib/server/csv";
import { EXPORT_FILES, exportDir } from "@/lib/server/export";
import { bad, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { resolveSourceDir } from "@/lib/server/sources";

/** FR-15: `netcheck export FOLDER -o OUT`, then the two CSVs exactly as written. */
export async function POST(request: Request) {
  const body = await readBody(request);
  const src = await resolveSourceDir(body.source);
  if (!src) return bad("unknown source", 404);

  const out = exportDir(src.id);
  await fs.mkdir(out, { recursive: true, mode: 0o700 });
  await Promise.all(Object.values(EXPORT_FILES).map((f) => fs.rm(path.join(out, f), { force: true })));

  const r = await runNetcheck(["export", src.dir, "-o", out], { timeoutMs: 120_000 });
  const output = [r.stdout, r.stderr].filter(Boolean).join("\n").trim();
  if (r.code !== 0) return json({ ok: false, error: failureText(r), output }, 422);

  const [findings, scores] = await Promise.all(
    [EXPORT_FILES.findings, EXPORT_FILES.scores].map(async (f) => parseCsv(await fs.readFile(path.join(out, f), "utf8"))),
  );
  return json({ ok: true, source: src.id, findings, scores, output });
}
