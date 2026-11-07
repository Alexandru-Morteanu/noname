import fs from "node:fs/promises";
import path from "node:path";
import { bad, json, langOf, readBody } from "@/lib/server/http";
import { runNetcheck } from "@/lib/server/netcheck";
import { resolveFileRef, resolveSourceDir, XML_NAME_RE } from "@/lib/server/sources";

/** `netcheck history add FILE...` for one scan file or a whole source folder. */
export async function POST(request: Request) {
  const body = await readBody(request);
  const lang = langOf(body.lang);
  const paths: string[] = [];

  if (Array.isArray(body.files)) {
    for (const ref of body.files.slice(0, 200)) {
      const f = await resolveFileRef(ref);
      if (!f) return bad(`unknown scan file: ${String(ref).slice(0, 80)}`, 404);
      paths.push(f.path);
    }
  } else if (body.source !== undefined) {
    const src = await resolveSourceDir(body.source);
    if (!src) return bad("unknown source", 404);
    const names = (await fs.readdir(src.dir)).filter((n) => XML_NAME_RE.test(n)).sort();
    paths.push(...names.map((n) => path.join(src.dir, n)));
  }
  if (!paths.length) return bad("nothing to add");

  const r = await runNetcheck(["history", "add", ...paths, "--lang", lang], { timeoutMs: 120_000 });
  return json({ code: r.code, output: [r.stdout, r.stderr].filter(Boolean).join("\n").trim() });
}
