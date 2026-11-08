"use client";

import Link from "next/link";
import { DeviceIcon } from "@/components/DeviceIcon";
import { DoorHelp } from "@/components/DoorHelp";
import { buttonClass, Empty, PageHeader, SeverityBadge } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { where } from "@/lib/client/doors";
import { useApi } from "@/lib/client/api";
import { useStored } from "@/lib/client/storage";
import { useAnalysis } from "@/lib/client/useAnalysis";
import { useHashScroll } from "@/lib/client/useHashScroll";
import { findingKey, type Finding, type Host } from "@/lib/types";

export default function DoorsPage() {
  const { t } = useApp();
  const { analysis: a, fallback } = useAnalysis();
  const helper = useApi<{ llm: boolean }>("/api/ask");
  useHashScroll(Boolean(a));

  return (
    <div>
      <PageHeader eyebrow={`03 — ${t("nav.doors")}`} title={t("doors.title")} accent={t("doors.accent")} subtitle={t("doors.subtitle")} />
      {fallback}
      {a && a.findings.length === 0 && <Empty title={t("doors.none")} text={t("band.safe")} />}
      {a && a.findings.length > 0 && (
        <ol className="space-y-5">
          {a.findings.map((f, i) => (
            <li key={findingKey(f)}>
              <DoorCard n={i + 1} f={f} host={a.hosts.find((h) => h.ip === f.ip)} file={a.file} llm={Boolean(helper.data?.llm)} />
            </li>
          ))}
        </ol>
      )}
      {a && a.findings.length > 0 && <p className="mt-6 text-sm text-muted">{t("doors.stepsLocal")}</p>}
    </div>
  );
}

function parseDone(raw: string | null): boolean[] {
  try {
    const v = JSON.parse(raw ?? "[]");
    return Array.isArray(v) ? v.map(Boolean) : [];
  } catch {
    return [];
  }
}

function DoorCard({ n, f, host, file, llm }: { n: number; f: Finding; host?: Host; file: string; llm: boolean }) {
  const { t, lang, href, fileRef } = useApp();
  const key = findingKey(f);
  const steps = f.fix_steps[lang];
  const [raw, store] = useStored(`od:steps:${file}:${key}`);
  const done = parseDone(raw);
  const toggle = (i: number) => store(JSON.stringify(steps.map((_, j) => (j === i ? !done[j] : Boolean(done[j])))));
  const allDone = steps.length > 0 && steps.every((_, i) => done[i]);
  const high = f.severity === "high";

  return (
    <article
      id={`door-${key}`}
      className={`scroll-mt-40 rounded-3xl border bg-surface p-5 transition-shadow sm:p-7 ${high ? "border-accent/60" : "border-line"}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="font-mono text-xs text-faint">{String(n).padStart(2, "0")}</span>
          <SeverityBadge severity={f.severity} extra={`${f.points} ${t("common.points")}`} />
        </div>
        <span className="font-mono text-xs text-muted">
          {host ? `${host.device_type_label[lang]} · ` : ""}
          {where(f)}
          {f.protocol ? ` · ${f.protocol}` : ""}
        </span>
      </div>

      <h2 className="mt-5 text-[clamp(22px,2.4vw,30px)] font-semibold leading-tight tracking-[-0.03em]">{f.title[lang]}</h2>
      <p className="mt-3 max-w-3xl text-[15.5px] leading-relaxed text-muted">{f.explanation[lang]}</p>
      {f.analogy?.[lang] && (
        <blockquote className="mt-4 max-w-3xl rounded-2xl bg-surface-2 px-5 py-4 font-serif text-[19px] italic leading-snug text-ink">
          “{f.analogy[lang]}”
        </blockquote>
      )}

      {host && (
        <Link href={href("/devices", `#dev-${host.ip}`)} className="mt-4 inline-flex items-center gap-2 text-sm text-muted hover:text-ink">
          <DeviceIcon type={host.device_type} className="h-4 w-4" />
          {t("doors.device")}: {host.hostname ?? host.ip}
          {f.port == null && ` (${t("doors.wholeDevice")})`}
        </Link>
      )}

      <div className="mt-6 border-t border-line pt-5">
        <p className="od-eyebrow">{t("doors.steps")}</p>
        <ol className="mt-3 space-y-1.5">
          {steps.map((s, i) => (
            <li key={i}>
              <label className="flex cursor-pointer items-start gap-3 rounded-xl px-1.5 py-1.5 hover:bg-surface-2">
                <input type="checkbox" checked={Boolean(done[i])} onChange={() => toggle(i)} className="peer sr-only" />
                <span
                  aria-hidden
                  className={`mt-0.5 flex h-6 w-6 flex-none items-center justify-center rounded-full border text-xs font-semibold ${
                    done[i] ? "border-safe bg-safe text-surface" : "border-line-2 text-ink"
                  } peer-focus-visible:outline-2 peer-focus-visible:outline-accent`}
                >
                  {done[i] ? "✓" : i + 1}
                </span>
                <span className={`text-[15px] leading-relaxed ${done[i] ? "text-muted line-through" : "text-ink"}`}>{s}</span>
              </label>
            </li>
          ))}
        </ol>
      </div>

      {fileRef && <DoorHelp file={fileRef} door={key} steps={steps} llm={llm} />}

      <details className="mt-4 border-t border-line pt-4">
        <summary className="flex items-center gap-2 text-sm font-semibold">
          <span className="od-chev inline-block">›</span>
          {t("doors.why")}
        </summary>
        <div className="mt-3 space-y-2 text-sm">
          <p className="text-muted">
            {t("common.seenInScan")} <code className="break-all font-mono text-ink">{f.evidence}</code>
          </p>
          <p className="text-muted">
            {t("doors.rule")} <code className="font-mono text-ink">{f.code}</code>
          </p>
          {f.references.length > 0 && (
            <p className="text-muted">
              {t("doors.refs")}: {f.references.join(" · ")}
            </p>
          )}
        </div>
      </details>

      {allDone && (
        <div className="mt-5 flex flex-wrap items-center gap-3 rounded-2xl border border-safe/40 bg-safe/10 p-4 text-sm">
          <span className="flex-1">{t("doors.allDone")}</span>
          <Link href={href("/scan")} className={buttonClass("accent")}>
            ↻ {t("doors.rescan")}
          </Link>
        </div>
      )}
    </article>
  );
}
