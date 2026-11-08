import type { Analysis, Finding, Lang } from "../types";

/**
 * Step helper for one door. When someone is stuck on a fix step, an LLM explains how to do
 * that step on their kind of device. Same settings as netcheck's optional assistant
 * (OpenAI-compatible chat completions): NETCHECK_LLM_API_KEY, NETCHECK_LLM_MODEL,
 * NETCHECK_LLM_ENDPOINT, NETCHECK_LLM_TIMEOUT.
 *
 * Guardrails:
 *  - The model only gets this one finding as produced by netcheck (title, explanation, steps,
 *    evidence, device type, maker, product). Hostnames are replaced, MAC addresses never sent.
 *  - It is told to help with the fix only, never to add findings, never to ask for passwords.
 *  - An answer that mentions an IP address not in the finding is discarded (fail closed).
 *  - The key stays on the server; the browser only learns whether the helper is on.
 */

export interface LlmConfig {
  apiKey: string;
  model: string;
  endpoint: string;
  timeoutMs: number;
}

export function llmConfig(): LlmConfig | null {
  const apiKey = process.env.NETCHECK_LLM_API_KEY;
  if (!apiKey) return null;
  const t = Number(process.env.NETCHECK_LLM_TIMEOUT);
  return {
    apiKey,
    model: process.env.NETCHECK_LLM_MODEL || "gpt-4o-mini",
    endpoint: process.env.NETCHECK_LLM_ENDPOINT || "https://api.openai.com/v1/chat/completions",
    // netcheck's 8 s default is for one-line rewording; a how-to answer needs longer.
    timeoutMs: Math.max(5, Number.isFinite(t) && t > 0 ? t : 25) * 1000,
  };
}

const SYSTEM: Record<Lang, string> = {
  en: [
    "You help a non-technical person finish fixing ONE security problem that a scan found on their own home network.",
    "Facts about their network come only from the FINDING below. Never claim any other device, port, version or vulnerability.",
    "Explain how to do the step they are stuck on, in plain words: where the setting usually is, what it may be called, what to do if it is missing.",
    "If you do not know the exact menu for their model, say so and give the usual places to look and the maker's support site as a hint (no invented URLs).",
    "Never ask for or repeat passwords. Never suggest scanning, attacking or logging in to devices that are not theirs.",
    "If the question is not about fixing this problem, say briefly that you can only help with this door.",
    "Answer in English, at most 7 short sentences or a short numbered list. No markdown headings.",
  ].join("\n"),
  ro: [
    "Ajuți o persoană fără cunoștințe tehnice să termine de reparat O SINGURĂ problemă de securitate găsită de o scanare în propria rețea de acasă.",
    "Faptele despre rețeaua ei vin doar din CONSTATAREA de mai jos. Nu pretinde niciodată alte dispozitive, porturi, versiuni sau vulnerabilități.",
    "Explică pe înțeles cum se face pasul la care s-a blocat: unde e de obicei setarea, cum se poate numi, ce face dacă lipsește.",
    "Dacă nu știi meniul exact pentru modelul ei, spune asta și dă locurile obișnuite în care să caute și site-ul de suport al producătorului ca idee (fără URL-uri inventate).",
    "Nu cere și nu repeta niciodată parole. Nu sugera scanarea, atacarea sau logarea pe dispozitive care nu sunt ale ei.",
    "Dacă întrebarea nu e despre repararea acestei probleme, spune scurt că poți ajuta doar cu această ușă.",
    "Răspunde în română, cu diacritice, în cel mult 7 propoziții scurte sau o listă numerotată scurtă. Fără titluri markdown.",
  ].join("\n"),
};

const IP_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;

function scrub(text: string, names: string[]): string {
  let out = text;
  for (const n of names) if (n && n.length > 1) out = out.split(n).join("[device]");
  return out;
}

export function findingContext(a: Analysis, f: Finding, lang: Lang): { text: string; allowedIps: Set<string> } {
  const host = a.hosts.find((h) => h.ip === f.ip);
  const port = host?.ports.find((p) => p.port === f.port);
  const names = a.hosts.map((h) => h.hostname ?? "").filter(Boolean);
  const lines = [
    `code: ${f.code} (severity ${f.severity})`,
    `title: ${f.title[lang]}`,
    `where: ${f.port == null ? f.ip : `${f.ip} ${f.protocol ?? ""}/${f.port}`}`,
    `device type: ${host?.device_type_label[lang] ?? "unknown"}`,
    `maker (from the network card): ${host?.vendor ?? "unknown"}`,
    port ? `service seen: ${[port.service, port.product, port.version].filter(Boolean).join(" ")}` : "",
    `evidence: ${f.evidence}`,
    `explanation: ${f.explanation[lang]}`,
    `fix steps:\n${f.fix_steps[lang].map((s, i) => `${i + 1}. ${s}`).join("\n")}`,
  ].filter(Boolean);
  const text = scrub(lines.join("\n"), names);
  return { text, allowedIps: new Set(text.match(IP_RE) ?? []) };
}

export async function askHelper(
  cfg: LlmConfig,
  context: { text: string; allowedIps: Set<string> },
  question: string,
  names: string[],
  lang: Lang,
): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
  const user = `${lang === "ro" ? "CONSTATAREA" : "FINDING"}:\n${context.text}\n\n${lang === "ro" ? "ÎNTREBAREA" : "QUESTION"}: ${scrub(question, names)}`;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), cfg.timeoutMs);
  try {
    const r = await fetch(cfg.endpoint, {
      method: "POST",
      signal: ac.signal,
      headers: { Authorization: `Bearer ${cfg.apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: cfg.model,
        temperature: 0.2,
        max_tokens: 500,
        messages: [
          { role: "system", content: SYSTEM[lang] },
          { role: "user", content: user },
        ],
      }),
    });
    if (!r.ok) return { ok: false, reason: `LLM HTTP ${r.status}` };
    const data = (await r.json()) as { choices?: { message?: { content?: string } }[] };
    const text = (data.choices?.[0]?.message?.content ?? "").trim();
    if (!text) return { ok: false, reason: "empty answer" };
    // Fail closed: no IP address that the finding did not contain.
    const extra = (text.match(IP_RE) ?? []).filter((ip) => !context.allowedIps.has(ip));
    if (extra.length) return { ok: false, reason: "answer mentioned an address the scan did not show" };
    return { ok: true, text: text.slice(0, 2000) };
  } catch (e) {
    return { ok: false, reason: (e as Error).name === "AbortError" ? "LLM timed out" : (e as Error).message };
  } finally {
    clearTimeout(timer);
  }
}
