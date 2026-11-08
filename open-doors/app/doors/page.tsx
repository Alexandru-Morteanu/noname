"use client";

import Link from "next/link";
import { DeviceIcon } from "@/components/DeviceIcon";
import { DoorHelp } from "@/components/DoorHelp";
import { MacSettings } from "@/components/MacSettings";
import { buttonClass, Empty, PageHeader, SeverityBadge } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { where } from "@/lib/client/doors";
import { useApi } from "@/lib/client/api";
import { STEP_VISUALS, type StepVisual } from "@/lib/client/visuals";
import { useStored } from "@/lib/client/storage";
import { useAnalysis } from "@/lib/client/useAnalysis";
import { useHashScroll } from "@/lib/client/useHashScroll";
import type { TKey } from "@/lib/i18n";
import { findingKey, type DetectInfo, type Finding, type Host } from "@/lib/types";

export default function DoorsPage() {
  const { t, sources, fileRef } = useApp();
  const { analysis: a, fallback } = useAnalysis();
  const helper = useApi<{ llm: boolean }>("/api/ask");
  // on your own live scan, the gateway the laptop uses is your router (see app/devices/page.tsx)
  const live = sources?.find((s) => s.files.some((f) => f.ref === fileRef))?.kind === "live";
  const detect = useApi<DetectInfo>(live ? "/api/detect" : null);
  const gateway = live ? detect.data?.gateway ?? null : null;
  useHashScroll(Boolean(a));

  return (
    <div>
      <PageHeader eyebrow={t("nav.doors")} title={t("doors.title")} accent={t("doors.accent")} subtitle={t("doors.subtitle")} />
      {fallback}
      {a && a.findings.length === 0 && <Empty title={t("doors.none")} text={t("band.safe")} />}
      {a && a.findings.length > 0 && (
        <ol className="space-y-5">
          {a.findings.map((f, i) => (
            <li key={findingKey(f)}>
              <DoorCard n={i + 1} f={f} host={a.hosts.find((h) => h.ip === f.ip)} file={a.file} llm={Boolean(helper.data?.llm)} isGateway={f.ip === gateway} />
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

function DoorCard({ n, f, host, file, llm, isGateway = false }: { n: number; f: Finding; host?: Host; file: string; llm: boolean; isGateway?: boolean }) {
  const { t, lang, href, fileRef } = useApp();
  const key = findingKey(f);
  const steps = f.fix_steps[lang];
  const [raw, store] = useStored(`od:steps:${file}:${key}`);
  const done = parseDone(raw);
  const toggle = (i: number) => store(JSON.stringify(steps.map((_, j) => (j === i ? !done[j] : Boolean(done[j])))));
  const allDone = steps.length > 0 && steps.every((_, i) => done[i]);
  const high = f.severity === "high";
  const visual = STEP_VISUALS[f.code];
  // FR-08 / NFR-09: 1-2 steps anyone can follow first (lib/i18n.ts "simple.*", per finding code, with an
  // Apple variant); the catalog's detailed steps stay word for word underneath, for whoever helps.
  const apple = host?.device_type === "apple";
  const has = (k: string) => t(k as TKey) !== k;
  const simple = isGateway && f.code === "UNKNOWN_DEVICE"
    ? []
    : [1, 2]
        .map((i) => (apple && has(`simple.${f.code}.apple.${i}`) ? `simple.${f.code}.apple.${i}` : `simple.${f.code}.${i}`))
        .filter(has)
        .map((k) => t(k as TKey));
  const mac = apple ? (f.code === "CAMERA_STREAM_EXPOSED" ? "airplay" : f.code === "SMB_EXPOSED" ? "sharing" : null) : null;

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

      <h2 className="mt-5 text-[clamp(22px,2.4vw,30px)] font-semibold leading-tight tracking-[-0.03em]">
        {f.title[lang]}
        {f.port != null && (
          <span className="ml-2 align-middle rounded-md bg-surface-2 px-2 py-0.5 font-mono text-[0.55em] font-medium text-muted">
            {f.protocol ? `${f.protocol}/` : ""}
            {f.port}
          </span>
        )}
      </h2>
      <p className="mt-3 max-w-3xl text-[15.5px] leading-relaxed text-muted">{f.explanation[lang]}</p>
      {isGateway && f.code === "UNKNOWN_DEVICE" && (
        <p className="mt-4 max-w-3xl rounded-2xl border border-safe/40 bg-safe/10 px-5 py-4 text-[16px] leading-relaxed text-ink">✓ {t("devices.gw.note")}</p>
      )}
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

      {(simple.length > 0 || mac || visual) && (
        <div className="mt-6 rounded-2xl border border-accent/40 bg-accent/[0.06] p-5 sm:p-6">
          <p className="text-[21px] font-semibold tracking-[-0.02em] text-ink">{t("doors.simpleTitle")}</p>
          <ol className="mt-3 space-y-3">
            {simple.map((s, i) => (
              <li key={i} className="flex items-start gap-3 text-[17px] leading-relaxed text-ink">
                <span className="mt-0.5 flex h-7 w-7 flex-none items-center justify-center rounded-full bg-accent text-[15px] font-bold text-accent-ink">{i + 1}</span>
                <span>{s}</span>
              </li>
            ))}
          </ol>
          {mac && <MacSettings kind={mac} />}
          {visual && <ClipInline visual={visual} />}
        </div>
      )}

      <details className="mt-6 border-t border-line pt-5" open={simple.length === 0 && !mac && !isGateway}>
        <summary className="flex cursor-pointer items-center gap-2 text-[16px] font-semibold text-ink">
          <span className="od-chev inline-block">›</span>
          {t("doors.techTitle")}
        </summary>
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
      </details>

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

/** A short recording of one fix, shown in plain sight next to the plain steps (press play). */
function ClipInline({ visual }: { visual: StepVisual }) {
  const { t } = useApp();
  return (
    <figure className="mt-5 max-w-2xl">
      <p className="mb-2 text-[16px] font-semibold text-ink">▶ {t("doors.visual")}</p>
      <video className="w-full rounded-2xl border border-line bg-black" src={visual.src} poster={visual.poster} autoPlay muted loop playsInline controls preload="auto" />
      <figcaption className="mt-2 text-[15px] text-muted">{t("doors.visualNote")}</figcaption>
    </figure>
  );
}
