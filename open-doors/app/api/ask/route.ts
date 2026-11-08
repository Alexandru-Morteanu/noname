import { connection } from "next/server";
import { analyzeRef } from "@/lib/server/analyze";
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
  // set by netcheck's own LLM pipeline (router -> multi-query -> deterministic grounding
  // -> LLM-as-judge -> 1-feedback-retry circuit breaker -> composer)
  polished?: boolean;
  composed?: boolean;
  multiquery?: boolean;
}

/**
 * Whether netcheck's optional LLM layer is configured. netcheck reads the key itself (its
 * own .env / environment when the CLI runs); it never reaches the browser or this process.
 * We expose the flag so the UI can label whether answers may be LLM-reworded.
 */
export async function GET() {
  await connection();
  const on = Boolean(process.env.NETCHECK_LLM_API_KEY);
  return json({ llm: on, model: on ? process.env.NETCHECK_LLM_MODEL || "gpt-4o-mini" : null });
}

/**
 * Answer a question about ONE door (finding).
 *
 * The answer always comes from netcheck's own Q&A pipeline (`netcheck ask --polish`): the
 * LLM decides the answer from the MEANING of the question (router + multi-query), every
 * claim is grounded in the scan, an LLM-as-judge verifies the wording is faithful, and a
 * one-feedback-retry circuit breaker re-asks on a bad answer - all inside the CLI. There is
 * no second, UI-side LLM path: one pipeline, used always, offline-safe without a key. The
 * finding is re-read from netcheck (never taken from the browser); the question is pointed
 * at this finding's address so the pipeline answers about this door.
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

  const where = f.port == null ? f.ip : `${f.ip}:${f.port}`;
  const r = await runNetcheck(
    ["ask", "--polish", "--lang", lang, "--json", "--", `${question} (${where})`, file.path],
    { timeoutMs: 60_000 },
  );
  const ans = r.code === EXIT_OK ? parseJson<NetcheckAnswer>(r.stdout) : null;
  if (!ans) return bad("netcheck ask failed", 502);
  return json({
    source: "netcheck",
    text: ans.display_text || ans.text,
    grounded: ans.grounded,
    evidence: ans.evidence,
    references: ans.references,
    polished: ans.polished ?? false,
    composed: ans.composed ?? false,
    multiquery: ans.multiquery ?? false,
  });
}
