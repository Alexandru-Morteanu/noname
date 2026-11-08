"use client";

import Link from "next/link";
import { Bulb } from "@/components/Bulb";
import { DoorScrub } from "@/components/DoorScrub";
import { FilePicker } from "@/components/FilePicker";
import { House } from "@/components/House";
import { Pricing } from "@/components/Pricing";
import { RouterStory } from "@/components/RouterStory";
import { Stats } from "@/components/Stats";
import { buttonClass, Card, Empty, ErrorBox, Loading, ScoreRing } from "@/components/ui";
import { enc, useApi } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { formatDate } from "@/lib/i18n";
import { bandOf } from "@/lib/score";
import { isAnalysisError, type AnalyzeResult } from "@/lib/types";

export default function HomePage() {
  const { fileRef, ready, sources, t, lang, href, light } = useApp();
  const analysis = useApi<AnalyzeResult>(fileRef ? `/api/analyze?file=${enc(fileRef)}` : null);

  const a = analysis.data;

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
        <Stats />
        <RouterStory />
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
            <div className="mt-4 text-sm text-faint">
              <ScanChoice />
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
        <div className="mt-4 flex flex-wrap items-center justify-center gap-x-3 gap-y-2 text-sm text-faint lg:justify-start">
          <ScanChoice />
          <span>
            {t("home.scannedAt")} {formatDate(a.scan_start, lang)}
          </span>
        </div>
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

      {/* the product in numbers (illustrative demo figures, see components/Stats.tsx) */}
      <Stats />

      {/* scroll-telling: the router clip scrubbed by the scroll, facts on the left */}
      <RouterStory />

      {/* the plans, as low on the page as they go */}
      <Pricing />
    </div>
  );
}


/**
 * Which scan Home, Rooms, Doors and Report show. It used to sit in the navbar; it lives here now,
 * small, next to the scan date, because most people only ever look at their latest scan.
 */
function ScanChoice() {
  const { t, fileRef, setFileRef } = useApp();
  return (
    <label className="inline-flex items-center gap-2">
      <span>{t("home.shownScan")}</span>
      <FilePicker value={fileRef} onChange={setFileRef} ariaLabel={t("home.shownScan")} className="!w-auto max-w-[17rem] !py-1.5 font-mono !text-xs" />
    </label>
  );
}
