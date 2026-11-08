import fs from "node:fs/promises";
import path from "node:path";
import type { FileInfo, SourceInfo, SourceKind } from "../types";
import { LIVE_SCANS_DIR, NETCHECK_DIR, UPLOADS_DIR } from "./config";

/**
 * The UI never accepts a file path typed by hand. A scan file is always
 * "<source>/<name>", and each source maps to one fixed folder.
 */
export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
/**
 * A scan file name as the jury may hand it over: spaces, diacritics, ".XML" and a leading "_" are
 * fine, because the name must reach findings.csv / scores.csv exactly as given (no renaming) and
 * netcheck export reads the same files. Still refused: "/" and "\\" (no paths), a leading "." (no
 * hidden files, no "..") or "-" (never mistaken for an option), control characters and the
 * characters Windows forbids in names.
 */
export const XML_NAME_RE = /^(?![.-])[^/\\\p{Cc}<>:"|?*]{1,123}\.xml$/iu;
export const SET_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
export const EXPECTED_FILES = ["expected_findings.csv", "expected_scores.csv"] as const;

const FIXED: Record<Exclude<SourceKind, "upload">, string> = {
  validation: path.join(NETCHECK_DIR, "tests", "fixtures", "validation"),
  lab: path.join(NETCHECK_DIR, "lab_scans"),
  live: LIVE_SCANS_DIR,
};

export function parseSourceId(id: string): { kind: SourceKind; set?: string } | null {
  if (id === "validation" || id === "lab" || id === "live") return { kind: id };
  const m = /^upload:(.+)$/.exec(id);
  if (m && SET_RE.test(m[1])) return { kind: "upload", set: m[1] };
  return null;
}

export function sourceDir(id: string): string | null {
  const parsed = parseSourceId(id);
  if (!parsed) return null;
  if (parsed.kind === "upload") return path.join(/*turbopackIgnore: true*/ UPLOADS_DIR, parsed.set!);
  return FIXED[parsed.kind];
}

async function isRegularFile(p: string): Promise<boolean> {
  try {
    // lstat: a symlink is not a regular file, so links out of the folder are refused.
    return (await fs.lstat(p)).isFile();
  } catch {
    return false;
  }
}

export interface ResolvedFile {
  ref: string;
  sourceId: string;
  name: string;
  path: string;
}

/** "validation/V6a_before.xml" -> absolute path, or null when anything is off. */
export async function resolveFileRef(ref: unknown): Promise<ResolvedFile | null> {
  if (typeof ref !== "string" || ref.length > 220) return null;
  const i = ref.lastIndexOf("/");
  if (i <= 0) return null;
  const sourceId = ref.slice(0, i);
  const name = ref.slice(i + 1);
  if (!XML_NAME_RE.test(name)) return null;
  const dir = sourceDir(sourceId);
  if (!dir) return null;
  const p = path.join(/*turbopackIgnore: true*/ dir, name);
  if (path.dirname(p) !== dir) return null;
  if (!(await isRegularFile(p))) return null;
  return { ref, sourceId, name, path: p };
}

export async function resolveSourceDir(id: unknown): Promise<{ id: string; dir: string } | null> {
  if (typeof id !== "string") return null;
  const dir = sourceDir(id);
  if (!dir) return null;
  try {
    if (!(await fs.lstat(dir)).isDirectory()) return null;
  } catch {
    return null;
  }
  return { id, dir };
}

async function listXml(id: string, dir: string): Promise<FileInfo[]> {
  let names: string[];
  try {
    names = await fs.readdir(dir);
  } catch {
    return [];
  }
  const out: FileInfo[] = [];
  for (const name of names) {
    if (!XML_NAME_RE.test(name)) continue;
    try {
      const st = await fs.lstat(path.join(dir, name));
      if (!st.isFile()) continue;
      out.push({ ref: `${id}/${name}`, name, size: st.size, mtime: st.mtimeMs });
    } catch {
      /* vanished meanwhile */
    }
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

async function expectedIn(dir: string): Promise<{ findings: boolean; scores: boolean }> {
  const [findings, scores] = await Promise.all(
    EXPECTED_FILES.map((f) => isRegularFile(path.join(/*turbopackIgnore: true*/ dir, f))),
  );
  return { findings, scores };
}

async function describe(id: string, kind: SourceKind, dir: string, set?: string): Promise<SourceInfo> {
  const [files, expected] = await Promise.all([listXml(id, dir), expectedIn(dir)]);
  return { id, kind, set, files, expected, hasExpected: expected.findings && expected.scores };
}

export async function listSources(): Promise<SourceInfo[]> {
  const fixed = await Promise.all(
    (Object.keys(FIXED) as Array<keyof typeof FIXED>).map((k) => describe(k, k, FIXED[k])),
  );
  let sets: string[] = [];
  try {
    const entries = await fs.readdir(UPLOADS_DIR, { withFileTypes: true });
    sets = entries.filter((e) => e.isDirectory() && SET_RE.test(e.name)).map((e) => e.name).sort();
  } catch {
    /* no uploads yet */
  }
  const uploads = await Promise.all(
    sets.map((s) => describe(`upload:${s}`, "upload", path.join(UPLOADS_DIR, s), s)),
  );
  return [...fixed, ...uploads];
}
