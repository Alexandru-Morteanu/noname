"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo } from "react";
import { Bulb } from "@/components/Bulb";
import { DeviceIcon } from "@/components/DeviceIcon";
import { DoorScrub } from "@/components/DoorScrub";
import { House, roomsFrom } from "@/components/House";
import { Pricing } from "@/components/Pricing";
import { buttonClass, Card, Empty, ErrorBox, Label, Loading, ScoreRing, SeverityBadge } from "@/components/ui";
import { enc, useApi } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { doorsFrom, where } from "@/lib/client/doors";
import { formatDate } from "@/lib/i18n";
import { bandOf } from "@/lib/score";
import { findingKey, isAnalysisError, type AnalyzeResult, type Diff, type HistoryEntry } from "@/lib/types";

export default function HomePage() {
  const { fileRef, ready, sources, t, lang, href, titleOf, light } = useApp();
  const router = useRouter();
  const analysis = useApi<AnalyzeResult>(fileRef ? `/api/analyze?file=${enc(fileRef)}` : null);
  const history = useApi<HistoryEntry[]>("/api/history");

  const a = analysis.data;

  // The newest history entry for this file, and the scan before it on the same network.
  const pair = useMemo(() => {
    if (!a || !history.data) return null;
    const entry = [...history.data].reverse().find((e) => e.file === a.file);
    if (!entry) return { entry: null, prev: null };
    const same = history.data
      .filter((e) => e.network === entry.network)
      .sort((x, y) => (x.scanned_at ?? 0) - (y.scanned_at ?? 0));
    const i = same.findIndex((e) => e.id === entry.id);
    return { entry, prev: i > 0 ? same[i - 1] : null };
  }, [a, history.data]);

  const compare = useApi<{ diff: Diff }>(
    pair?.entry && pair.prev ? `/api/history/diff?old=${enc(pair.prev.id)}&new=${enc(pair.entry.id)}` : null,
  );

  const hero = (
    <section className="relative -mt-12 mb-14 text-center sm:-mt-16">
      <div className="od-grid pointer-events-none absolute -inset-x-24 inset-y-0 -z-10" aria-hidden />
      <div
        className="od-halo pointer-events-none absolute left-1/2 top-[160px] -z-10 h-[1000px] w-[1000px] -translate-x-1/2 -translate-y-1/2"
        style={{ background: "radial-gradient(circle, rgba(255,204,128,.55) 0%, rgba(255,181,71,.18) 24%, transparent 58%)" }}
        aria-hidden
      />
      <Bulb />
      <p className="od-eyebrow od-intro mt-1">{t("home.eyebrow")}</p>
      <p className="od-intro mt-3 text-sm text-muted">{light ? t("home.lightsOn") : t("home.lightsOff")}</p>
    </section>
  );

  if (!ready) return <Loading />;
  const hasFiles = (sources ?? []).some((s) => s.files.length);
  if (!fileRef || !hasFiles) {
    return (
      <>
        {hero}
        <Empty title={t("home.noScanTitle")} text={t("home.noScanText")}>
          <Link className={buttonClass("primary")} href={href("/scan")}>
            {t("nav.scan")}
          </Link>
          <Link className={buttonClass()} href={href("/results")}>
            {t("results.uploadBtn")}
          </Link>
        </Empty>
        <Pricing />
      </>
    );
  }
  if (analysis.loading && !a) return (<>{hero}<Loading /></>);
  if (analysis.error) return (<>{hero}<ErrorBox message={analysis.error} onRetry={analysis.reload} /><Pricing /></>);
  if (!a) return null;

  if (isAnalysisError(a)) {
    return (
      <>
        {hero}
        <div className="grid items-start gap-6 lg:grid-cols-[1.2fr_1fr]">
          <House rooms={[]} score="ERROR" title={a.file} label={t("home.brokenTitle")} caption={t("home.brokenText")} />
          <Card>
            <h1 className="text-3xl font-semibold tracking-[-0.03em]">{t("home.brokenTitle")}</h1>
            <p className="mt-2 text-muted">{t("home.brokenText")}</p>
            <div className="mt-4 rounded-2xl bg-code p-3 font-mono text-xs text-ink/80">
              {a.file}: {a.error}
            </div>
            <div className="mt-6">
              <ScoreRing score="ERROR" />
            </div>
          </Card>
        </div>
        <Pricing />
      </>
    );
  }

  const band = bandOf(a.network_score);
  const b = band === "error" ? "wide" : band;
  const doors = doorsFrom(a.findings, lang, titleOf);
  const rooms = roomsFrom(
    a.hosts.map((h) => ({ ...h, label: h.device_type_label[lang] })),
    doors,
  );
  const danger = a.hosts.find((h) => h.ip === a.most_dangerous_ip);
  const first = a.first_fix
    ? a.findings.find((f) => f.ip === a.first_fix!.ip && f.port === a.first_fix!.port && f.code === a.first_fix!.code)
    : undefined;
  const lost = a.findings.reduce((s, f) => s + f.points, 0);
  const diff = compare.data?.diff;

  return (
    <div>
      {hero}

      {/* on wide screens the title shares the row with the door, which the scroll takes apart and puts back */}
      <div className="lg:grid lg:grid-cols-[1.2fr_0.8fr] lg:items-center lg:gap-10">
      {/* the entry animation stays on the words: on the door's parent it would isolate the blend and show a box */}
      <div className="od-intro mx-auto max-w-4xl text-center lg:mx-0 lg:text-left">
        <h1 className="text-[clamp(40px,6.4vw,92px)] font-semibold leading-[0.98] tracking-[-0.05em]">
          {t(`home.title.${b}`)}
          <br />
          <span className="od-serif text-accent-text">{t(`home.accent.${b}`)}</span>
        </h1>
        <p className="mx-auto mt-6 max-w-2xl text-lg leading-relaxed text-muted lg:mx-0">{t("home.doorExplainer")}</p>
        <p className="mt-3 text-sm text-faint">
          {t("home.file")}: <span className="font-mono text-ink">{a.file}</span> · {t("home.scannedAt")} {formatDate(a.scan_start, lang)}
        </p>
        <div className="mt-8 flex flex-wrap justify-center gap-3 lg:justify-start">
          <Link href={href("/doors")} className={buttonClass("accent")}>
            {t("home.walk")} ↓
          </Link>
          <Link href={href("/scan")} className={buttonClass()}>
            {t("home.checkAgain")}
          </Link>
        </div>
      </div>
      <DoorScrub className="hidden lg:block" />
      </div>

      {/* tools row, as in the design's "Try it" */}
      <div className="mt-16 grid gap-4 lg:grid-cols-[0.95fr_1.45fr_0.7fr]">
        <Card className="flex items-center">
          <ScoreRing
            score={a.network_score}
            sub={`${a.findings.length === 1 ? t("home.doors.1") : t("home.doors.n", { n: a.findings.length })} · 100 − ${lost} = ${a.network_score}`}
          />
        </Card>
        {first ? (
          <section className="flex flex-wrap items-center gap-4 rounded-3xl border border-accent bg-surface p-5 sm:p-6">
            <span className="flex h-11 w-11 flex-none items-center justify-center rounded-xl bg-surface-2 text-ink" aria-hidden>
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round">
                <path d="M7 3h10v18H7zM7 3 4 4.5v15L7 21" />
              </svg>
            </span>
            <div className="min-w-0 flex-1">
              <p className="od-eyebrow !text-accent-text">{t("home.firstFix")}</p>
              <p className="mt-1.5 text-[17px] font-semibold leading-snug">{first.title[lang]}</p>
              <p className="mt-1 font-mono text-xs text-muted">{where(first)}</p>
            </div>
            <Link href={href("/doors", `#door-${findingKey(first)}`)} className={buttonClass()}>
              {t("home.showMe")} →
            </Link>
          </section>
        ) : (
          <section className="flex items-center gap-4 rounded-3xl border border-safe bg-surface p-6">
            <span className="text-safe">✓</span>
            <p className="font-semibold">{t("doors.none")}</p>
          </section>
        )}
        <div className="flex flex-col gap-3">
          <Link href={href("/scan")} className={`${buttonClass("accent")} h-14 w-full rounded-2xl`}>
            ↻ {t("home.checkAgain")}
          </Link>
          <Link href={href("/report")} className={`${buttonClass()} w-full`}>
            {t("nav.report")}
          </Link>
        </div>
      </div>

      <div className="mt-4 grid items-start gap-4 lg:grid-cols-[1.35fr_1fr]">
        <House
          rooms={rooms}
          score={a.network_score}
          title={`${t("home.file")} · ${a.file}`}
          label={`${t(`home.title.${b}`)} ${t(`home.accent.${b}`)}`}
          caption={doors.length ? t("home.clickDoor") : t("doors.none")}
          onDoor={(d) => router.push(href("/doors", `#door-${d.key}`))}
        />

        <div className="flex min-w-0 flex-col gap-4">
          {danger && (
            <Card>
              <Label>{t("home.mostDangerous")}</Label>
              <div className="mt-4 flex items-center gap-4">
                <span className="flex h-12 w-12 flex-none items-center justify-center rounded-2xl bg-surface-2 text-ink">
                  <DeviceIcon type={danger.device_type} className="h-6 w-6" />
                </span>
                <div className="min-w-0">
                  <div className="truncate text-lg font-semibold">{danger.hostname ?? danger.device_type_label[lang]}</div>
                  <div className="font-mono text-xs text-muted">
                    {danger.device_type_label[lang]} · {danger.ip}
                  </div>
                </div>
                <span className="ml-auto font-mono text-xs text-accent-text">
                  {danger.risk_points} {t("common.points")}
                </span>
              </div>
              <ul className="mt-4 space-y-2">
                {a.findings
                  .filter((f) => f.ip === danger.ip)
                  .map((f) => (
                    <li key={findingKey(f)}>
                      <Link
                        href={href("/doors", `#door-${findingKey(f)}`)}
                        className="od-btn flex items-center gap-3 rounded-2xl border border-line px-3.5 py-3 hover:border-line-2"
                      >
                        <SeverityBadge severity={f.severity} />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium">{f.title[lang]}</span>
                          <span className="block font-mono text-xs text-muted">{where(f)}</span>
                        </span>
                        <span className="font-mono text-xs text-muted">−{f.points}</span>
                      </Link>
                    </li>
                  ))}
              </ul>
            </Card>
          )}

          {pair && (
            <Card>
              <Label>{t("home.lastCompare")}</Label>
              {diff ? (
                <div className="mt-3">
                  <div className="flex items-baseline gap-3 font-semibold tabular-nums">
                    <span className="text-3xl tracking-[-0.04em] text-muted">{diff.old.score}</span>
                    <span className="text-muted">→</span>
                    <span className="text-3xl tracking-[-0.04em]">{diff.new.score}</span>
                    <span className={`font-mono text-sm ${diff.score_delta >= 0 ? "text-safe" : "text-coral"}`}>
                      {diff.score_delta >= 0 ? "+" : ""}
                      {diff.score_delta}
                    </span>
                  </div>
                  <p className="mt-2 text-sm">
                    <span className="text-safe">{t("home.closed", { n: diff.resolved_findings.length })}</span>
                    {diff.new_findings.length > 0 && <span className="text-accent-text"> · {t("home.opened", { n: diff.new_findings.length })}</span>}
                  </p>
                </div>
              ) : (
                <p className="mt-3 text-sm text-muted">{pair.entry ? (compare.loading ? t("common.loading") : t("home.firstScan")) : t("home.addToHistory")}</p>
              )}
              <Link href={href("/history")} className={`${buttonClass()} mt-5`}>
                {t("home.seeHistory")} →
              </Link>
            </Card>
          )}
        </div>
      </div>

      {/* the plans, as low on the page as they go */}
      <Pricing />
    </div>
  );
}
