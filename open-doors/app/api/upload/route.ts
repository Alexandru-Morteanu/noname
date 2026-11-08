import fs from "node:fs/promises";
import path from "node:path";
import { MAX_UPLOAD_BYTES, UPLOADS_DIR } from "@/lib/server/config";
import { parseCsvRows } from "@/lib/server/csv";
import { bad, json } from "@/lib/server/http";
import { SET_RE, XML_NAME_RE } from "@/lib/server/sources";

function defaultSetName(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `set-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

type Kind = "scan" | "findings" | "scores";
/** Why a file was refused; the UI translates the code. */
type Why = "type" | "size" | "taken" | "notKey" | "keyInTest" | "twice";

/** The answer key is stored under the names `netcheck validate FOLDER` looks for. */
const KEY_FILE: Record<Exclude<Kind, "scan">, string> = {
  findings: "expected_findings.csv",
  scores: "expected_scores.csv",
};
/** Same headers netcheck writes (netcheck/export/export.py); extra columns after them are fine. */
const KEY_HEADER: Record<Exclude<Kind, "scan">, string[]> = {
  findings: ["file", "ip", "port", "finding_code", "severity"],
  scores: ["file", "network_score"],
};

/** Which half of the answer key a CSV is, from its first line. */
function keyKindOf(text: string): Exclude<Kind, "scan"> | null {
  const firstLine = text.replace(/^﻿/, "").split(/\r?\n/, 1)[0] ?? "";
  const header = (parseCsvRows(firstLine)[0] ?? []).map((c) => c.trim().toLowerCase());
  for (const kind of ["findings", "scores"] as const) {
    const want = KEY_HEADER[kind];
    if (header.length >= want.length && want.every((h, i) => header[i] === h)) return kind;
  }
  return null;
}

/**
 * Saves uploaded files into a new or existing set under $NETCHECK_HOME/uploads/<set>/,
 * readable by the owner only.
 *
 * - `.xml` files are the test (scan files), whatever box they were dropped in.
 * - `expected_findings.csv` / `expected_scores.csv` are the answer key, whatever box.
 * - With `role=answers`, any other `.csv` is recognised by its header and stored under the
 *   answer-key name. In the test box such a CSV is refused, so a generated findings.csv
 *   dropped there by mistake never becomes the answer key.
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
  const role = form.get("role") === "answers" ? "answers" : "test";

  const files = form.getAll("files").filter((f): f is File => typeof f === "object" && f !== null && "arrayBuffer" in f);
  if (!files.length) return bad("no files");
  if (files.length > 100) return bad("at most 100 files per upload");

  const dir = path.join(UPLOADS_DIR, set);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });

  const saved: { name: string; stored: string; kind: Kind }[] = [];
  const rejected: { name: string; reason: string; code: Why }[] = [];
  const keyTaken = new Set<Kind>();
  const refuse = (name: string, code: Why, reason: string) => rejected.push({ name: name.slice(0, 80), reason, code });

  for (const file of files) {
    const name = path.basename(file.name);
    if (file.size > MAX_UPLOAD_BYTES) {
      refuse(name, "size", "larger than 20 MB");
      continue;
    }
    let kind: Kind;
    if (XML_NAME_RE.test(name)) kind = "scan";
    else if (name === KEY_FILE.findings) kind = "findings";
    else if (name === KEY_FILE.scores) kind = "scores";
    else if (/\.csv$/i.test(name) && role === "answers") {
      const found = keyKindOf(await file.slice(0, 4096).text());
      if (!found) {
        refuse(name, "notKey", "not an answer key: the first line must be file,ip,port,finding_code,severity or file,network_score");
        continue;
      }
      kind = found;
    } else if (/\.csv$/i.test(name)) {
      refuse(name, "keyInTest", "answer-key CSVs go in the answer key box");
      continue;
    } else {
      refuse(name, "type", "only .xml scan files and the answer-key .csv files");
      continue;
    }
    if (kind !== "scan") {
      if (keyTaken.has(kind)) {
        refuse(name, "twice", `two ${KEY_FILE[kind]} files in one upload`);
        continue;
      }
      keyTaken.add(kind);
    }

    const stored = kind === "scan" ? name : KEY_FILE[kind];
    const target = path.join(dir, stored);
    try {
      const st = await fs.lstat(target);
      if (!st.isFile()) {
        refuse(name, "taken", "name is taken");
        continue;
      }
    } catch {
      /* new file */
    }
    await fs.writeFile(target, Buffer.from(await file.arrayBuffer()), { mode: 0o600 });
    await fs.chmod(target, 0o600);
    saved.push({ name, stored, kind });
  }
  return json({ set, sourceId: `upload:${set}`, saved, rejected });
}
