"use client";

import Link from "next/link";
import { useState, type SyntheticEvent } from "react";
import { DeviceIcon } from "@/components/DeviceIcon";
import { DoorHelp } from "@/components/DoorHelp";
import { buttonClass, Empty, PageHeader, SeverityBadge } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { where } from "@/lib/client/doors";
import { useApi } from "@/lib/client/api";
import { STEP_VISUALS, type StepVisual } from "@/lib/client/visuals";
import { useStored } from "@/lib/client/storage";
import { useAnalysis } from "@/lib/client/useAnalysis";
import { useHashScroll } from "@/lib/client/useHashScroll";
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
              {visual?.step === i && <StepClip visual={visual} />}
            </li>
          ))}
        </ol>
      </div>

      <ShareHelp f={f} host={host} steps={steps} />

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

/**
 * "Send to someone who can help": a ready-made message (the problem, the device, the repair steps
 * exactly as shown) for a grandchild, a friend or the internet provider. Nothing leaves the laptop
 * unless the person presses WhatsApp or Email themselves; no hostname and no MAC go in the message.
 */
function ShareHelp({ f, host, steps }: { f: Finding; host?: Host; steps: string[] }) {
  const { t, lang } = useApp();
  const [copied, setCopied] = useState(false);
  const device = `${host ? `${host.device_type_label[lang]} · ` : ""}${where(f)}`;
  const message = [
    t("doors.share.hello"),
    "",
    `${t("doors.share.problem")}: ${f.title[lang]} (${t(`sev.${f.severity}`)})`,
    `${t("doors.share.device")}: ${device}`,
    "",
    `${t("doors.share.todo")}:`,
    ...steps.map((s, i) => `${i + 1}. ${s}`),
    "",
    t("doors.share.sig"),
  ].join("\n");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(message);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard blocked: the WhatsApp and Email buttons still work */
    }
  };
  return (
    <div className="mt-5 rounded-2xl border border-line bg-surface-2 p-4 sm:p-5">
      <p className="text-[17px] font-semibold text-ink">{t("doors.share")}</p>
      <p className="mt-1 text-[15px] text-muted">{t("doors.shareText")}</p>
      <div className="mt-3 flex flex-wrap gap-2.5">
        <a
          href={`https://wa.me/?text=${encodeURIComponent(message)}`}
          target="_blank"
          rel="noopener noreferrer"
          className={`${buttonClass("accent")} !h-12 !px-6 !text-base`}
        >
          {t("doors.shareWa")}
        </a>
        <a href={`mailto:?subject=${encodeURIComponent(t("doors.share.subject"))}&body=${encodeURIComponent(message)}`} className={`${buttonClass()} !h-12 !px-6 !text-base`}>
          {t("doors.shareMail")}
        </a>
        <button type="button" onClick={copy} className={`${buttonClass()} !h-12 !px-6 !text-base`}>
          {copied ? t("doors.shareCopied") : t("doors.shareCopy")}
        </button>
      </div>
    </div>
  );
}

/** A short recording of one step, collapsed under it. It plays (muted, looping) only while open. */
function StepClip({ visual }: { visual: StepVisual }) {
  const { t } = useApp();
  const onToggle = (e: SyntheticEvent<HTMLDetailsElement>) => {
    const video = e.currentTarget.querySelector("video");
    if (!video) return;
    const calm = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (e.currentTarget.open && !calm) video.play().catch(() => {});
    else video.pause();
  };
  return (
    <details className="ml-10 mt-1 mb-2" onToggle={onToggle}>
      <summary className="inline-flex cursor-pointer items-center gap-2 rounded-full border border-line-2 px-3.5 py-1.5 text-sm font-semibold text-ink hover:bg-surface-2">
        <span aria-hidden>▶</span>
        {t("doors.visual")}
      </summary>
      <figure className="mt-3 max-w-2xl">
        <video
          className="w-full rounded-2xl border border-line bg-black"
          src={visual.src}
          poster={visual.poster}
          muted
          loop
          playsInline
          controls
          preload="none"
        />
        <figcaption className="mt-2 text-sm text-muted">{t("doors.visualNote")}</figcaption>
      </figure>
    </details>
  );
}
