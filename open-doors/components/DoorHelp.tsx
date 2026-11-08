"use client";

import { useState } from "react";
import { postJson } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { Button } from "./ui";

interface Reply {
  source: "llm" | "netcheck";
  text: string;
  model?: string;
  grounded?: boolean;
  evidence?: string[];
  helperError?: string | null;
}

interface Turn {
  q: string;
  a?: Reply;
  error?: string;
}

/** "Stuck?" box under a door's steps: ask the step helper (LLM) or, without one, netcheck ask. */
export function DoorHelp({ file, door, steps, llm }: { file: string; door: string; steps: string[]; llm: boolean }) {
  const { t, lang } = useApp();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [turns, setTurns] = useState<Turn[]>([]);

  const ask = async (question: string) => {
    const text = question.trim();
    if (!text || busy) return;
    setBusy(true);
    setQ("");
    setTurns((ts) => [...ts, { q: text }]);
    try {
      const a = await postJson<Reply>("/api/ask", { file, door, question: text, lang });
      setTurns((ts) => ts.map((x, i) => (i === ts.length - 1 ? { ...x, a } : x)));
    } catch (e) {
      setTurns((ts) => ts.map((x, i) => (i === ts.length - 1 ? { ...x, error: (e as Error).message } : x)));
    } finally {
      setBusy(false);
    }
  };

  if (!open) {
    return (
      <div className="mt-5 flex flex-wrap items-center gap-3 rounded-2xl border border-dashed border-line-2 px-4 py-3">
        <span className="flex-1 text-sm text-muted">{t("help.stuck")}</span>
        <Button onClick={() => setOpen(true)}>
          <SparkIcon /> {t("help.open")}
        </Button>
      </div>
    );
  }

  return (
    <section className="mt-5 rounded-2xl border border-line-2 bg-surface-2/60 p-4 sm:p-5" aria-label={t("help.title")}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-2 text-sm font-semibold">
          <SparkIcon /> {t("help.title")}
        </p>
        <span className="od-eyebrow">{llm ? t("help.modeLlm") : t("help.modeScan")}</span>
      </div>

      {turns.length === 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {steps.slice(0, 5).map((_, i) => (
            <button
              key={i}
              type="button"
              onClick={() => ask(t("help.chipStep", { n: i + 1 }))}
              className="od-btn h-8 rounded-full border border-line-2 px-3 text-xs font-medium text-muted hover:text-ink"
            >
              {t("help.chipStep", { n: i + 1 })}
            </button>
          ))}
          <button
            type="button"
            onClick={() => ask(t("help.chipMissing"))}
            className="od-btn h-8 rounded-full border border-line-2 px-3 text-xs font-medium text-muted hover:text-ink"
          >
            {t("help.chipMissing")}
          </button>
        </div>
      )}

      <ol className="mt-3 space-y-3" aria-live="polite">
        {turns.map((turn, i) => (
          <li key={i} className="space-y-2">
            <p className="ml-auto w-fit max-w-[85%] rounded-2xl rounded-br-md bg-ink px-3.5 py-2 text-sm text-night">{turn.q}</p>
            {!turn.a && !turn.error && <p className="text-sm text-muted">{t("help.thinking")}</p>}
            {turn.error && <p className="text-sm text-coral">{turn.error}</p>}
            {turn.a && (
              <div className="max-w-[92%] rounded-2xl rounded-bl-md border border-line bg-surface px-4 py-3">
                <p className="whitespace-pre-line text-[15px] leading-relaxed">{turn.a.text}</p>
                <p className="mt-2 font-mono text-[11px] text-faint">
                  {turn.a.source === "llm"
                    ? t("help.fromLlm", { model: turn.a.model ?? "LLM" })
                    : `${t("help.fromScan")}${turn.a.evidence?.length ? ` · ${turn.a.evidence.join(", ")}` : ""}`}
                </p>
                {turn.a.helperError && <p className="mt-1 text-[11px] text-faint">{t("help.fellBack", { why: turn.a.helperError })}</p>}
              </div>
            )}
          </li>
        ))}
      </ol>

      <form
        className="mt-3 flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          ask(q);
        }}
      >
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          maxLength={500}
          placeholder={t("help.placeholder")}
          aria-label={t("help.title")}
          className="h-11 min-w-0 flex-1 rounded-full border border-line-2 bg-surface px-4 text-sm outline-none focus:border-accent"
        />
        <Button type="submit" kind="primary" disabled={busy || !q.trim()}>
          {t("help.send")}
        </Button>
      </form>
      <p className="mt-2 text-xs text-faint">{llm ? t("help.privacyLlm") : t("help.privacyScan")}</p>
    </section>
  );
}

function SparkIcon() {
  return (
    <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className="text-accent-text">
      <path d="M12 3v4M12 17v4M3 12h4M17 12h4M6.3 6.3l2.5 2.5M15.2 15.2l2.5 2.5M6.3 17.7l2.5-2.5M15.2 8.8l2.5-2.5" />
    </svg>
  );
}
