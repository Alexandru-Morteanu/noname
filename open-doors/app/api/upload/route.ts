import fs from "node:fs/promises";
import path from "node:path";
import { MAX_UPLOAD_BYTES, UPLOADS_DIR } from "@/lib/server/config";
import { bad, json } from "@/lib/server/http";
import { EXPECTED_FILES, SET_RE, XML_NAME_RE } from "@/lib/server/sources";

function defaultSetName(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `set-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

/**
 * Saves uploaded scan files (and optionally the two answer-key CSVs) into a new or existing
 * set under $NETCHECK_HOME/uploads/<set>/, readable by the owner only.
 */
export async function POST(request: Request) {
  let form: FormData;
  try {
    form = await request.formData();
  } catch {
    return bad("expected a multipart form");
  }
  const setField = form.get("set");
  const set = typeof setField === "string" && setField.trim() ? setField.trim() : defaultSetName();
  if (!SET_RE.test(set)) return bad("set name: letters, digits, - and _ only (max 64)");

  const files = form.getAll("files").filter((f): f is File => typeof f === "object" && f !== null && "arrayBuffer" in f);
  if (!files.length) return bad("no files");
  if (files.length > 100) return bad("at most 100 files per upload");

  const dir = path.join(UPLOADS_DIR, set);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });

  const saved: string[] = [];
  const rejected: { name: string; reason: string }[] = [];
  for (const file of files) {
    const name = path.basename(file.name);
    const allowed = XML_NAME_RE.test(name) || (EXPECTED_FILES as readonly string[]).includes(name);
    if (!allowed) {
      rejected.push({ name: name.slice(0, 80), reason: "only .xml scan files and expected_*.csv" });
      continue;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      rejected.push({ name, reason: "larger than 20 MB" });
      continue;
    }
    const target = path.join(dir, name);
    try {
      const st = await fs.lstat(target);
      if (!st.isFile()) {
        rejected.push({ name, reason: "name is taken" });
        continue;
      }
    } catch {
      /* new file */
    }
    await fs.writeFile(target, Buffer.from(await file.arrayBuffer()), { mode: 0o600 });
    await fs.chmod(target, 0o600);
    saved.push(name);
  }
  return json({ set, sourceId: `upload:${set}`, saved, rejected });
}
