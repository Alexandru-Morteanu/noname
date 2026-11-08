import { connection } from "next/server";
import { analyzeRef } from "@/lib/server/analyze";
import { askHelper, findingContext, llmConfig } from "@/lib/server/assist";
import { bad, json, langOf, readBody } from "@/lib/server/http";
import { EXIT_OK, parseJson, runNetcheck } from "@/lib/server/netcheck";
import { resolveFileRef } from "@/lib/server/sources";
import { findingKey, isAnalysisError } from "@/lib/types";

interface NetcheckAnswer {
  text: string;
  display_text?: string;
  grounded: boolean;
  evidence: string[];
  references: string[];
}

/** Whether the LLM step helper is configured (the key itself never leaves the server). */
export async function GET() {
  await connection();
  const cfg = llmConfig();
  return json({ llm: Boolean(cfg), model: cfg?.model ?? null });
}

/**
 * "I'm stuck on this door." The finding is re-read from netcheck (never taken from the
 * browser). With an LLM configured, the step helper answers; otherwise, or if the helper
 * fails, `netcheck ask` gives its scan-grounded answer.
 */
export async function POST(request: Request) {
  const body = await readBody(request);
  const lang = langOf(body.lang);
  const question = typeof body.question === "string" ? body.question.trim().slice(0, 500) : "";
  if (!question) return bad("empty question");

  const file = await resolveFileRef(body.file);
  if (!file) return bad("unknown scan file", 404);
  const analysis = await analyzeRef(body.file);
  if (!analysis.ok) return bad(analysis.error, analysis.status);
  if (isAnalysisError(analysis.data)) return bad("this scan file cannot be read", 422);
  const a = analysis.data;
  const f = a.findings.find((x) => findingKey(x) === body.door);
  if (!f) return bad("unknown door", 404);

  const cfg = llmConfig();
  let helperError: string | null = null;
  if (cfg) {
    const names = a.hosts.map((h) => h.hostname ?? "").filter(Boolean);
    const out = await askHelper(cfg, findingContext(a, f, lang), question, names, lang);
    if (out.ok) return json({ source: "llm", text: out.text, model: cfg.model });
    helperError = out.reason;
  }

  // Scan-grounded fallback: netcheck's own Q&A, pointed at this door.
  const where = f.port == null ? f.ip : `${f.ip}:${f.port}`;
  const r = await runNetcheck(["ask", "--lang", lang, "--json", "--", `${question} (${where})`, file.path], { timeoutMs: 30_000 });
  const ans = r.code === EXIT_OK ? parseJson<NetcheckAnswer>(r.stdout) : null;
  if (!ans) return bad(helperError ?? "netcheck ask failed", 502);
  return json({
    source: "netcheck",
    text: ans.display_text || ans.text,
    grounded: ans.grounded,
    evidence: ans.evidence,
    helperError,
  });
}
