import type { Analysis, AnalysisError, AnalyzeResult, Catalog, Diff } from "../types";
import { EXIT_OK, failureText, parseJson, runNetcheck, runPython } from "./netcheck";
import { resolveFileRef } from "./sources";

export type Outcome<T> = { ok: true; data: T } | { ok: false; status: number; error: string };

/** `netcheck analyze FILE --json`. A broken scan file is a normal result (score ERROR). */
export async function analyzeRef(ref: unknown): Promise<Outcome<AnalyzeResult>> {
  const file = await resolveFileRef(ref);
  if (!file) return { ok: false, status: 404, error: "unknown scan file" };
  const r = await runNetcheck(["analyze", file.path, "--json"]);
  const data = parseJson<Analysis | AnalysisError>(r.stdout);
  if (data && (r.code === EXIT_OK || (data as AnalysisError).network_score === "ERROR")) {
    return { ok: true, data: { ...data, ref: file.ref } };
  }
  return { ok: false, status: 500, error: failureText(r) };
}

/** `netcheck diff OLD NEW --json`. */
export async function diffRefs(oldRef: unknown, newRef: unknown): Promise<Outcome<Diff>> {
  const [a, b] = await Promise.all([resolveFileRef(oldRef), resolveFileRef(newRef)]);
  if (!a || !b) return { ok: false, status: 404, error: "unknown scan file" };
  const r = await runNetcheck(["diff", a.path, b.path, "--json"]);
  const data = r.code === EXIT_OK ? parseJson<Diff>(r.stdout) : null;
  if (data) return { ok: true, data };
  return { ok: false, status: 422, error: failureText(r) };
}

let catalogCache: Catalog | null = null;

/**
 * Finding titles and device labels straight from netcheck's own text tables, so that
 * history views (which only store codes) can show the same plain titles.
 */
export async function loadCatalog(): Promise<Outcome<Catalog>> {
  if (catalogCache) return { ok: true, data: catalogCache };
  const script = [
    "import json",
    // netcheck moved these modules once already; accept both layouts.
    "try:\n    from netcheck.explain.explain import TEXTS\nexcept ImportError:\n    from netcheck.explain import TEXTS",
    "try:\n    from netcheck.parse.devices import DEVICE_TYPES\nexcept ImportError:\n    from netcheck.devices import DEVICE_TYPES",
    "titles = {c: {l: v[l]['title'] for l in ('en', 'ro')} for c, v in TEXTS.items()}",
    "print(json.dumps({'titles': titles, 'devices': DEVICE_TYPES}, ensure_ascii=False))",
  ].join("\n");
  const r = await runPython(["-c", script]);
  const data = r.code === EXIT_OK ? parseJson<Catalog>(r.stdout) : null;
  if (!data) return { ok: false, status: 500, error: failureText(r) };
  catalogCache = data;
  return { ok: true, data };
}
