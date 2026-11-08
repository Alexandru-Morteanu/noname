"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { DeviceIcon } from "@/components/DeviceIcon";
import { sourceLabel } from "@/components/FilePicker";
import { EmptyMap, MapLegend, NetworkMap, roomOf, type Room } from "@/components/NetworkMap";
import { buttonClass, Card, PageHeader } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { useAnalysis } from "@/lib/client/useAnalysis";
import type { TKey } from "@/lib/i18n";
import { findingKey, type Lang, type Severity, type SourceInfo } from "@/lib/types";

/*
 * Rooms, made for someone who knows nothing about networks (think: a grandparent).
 *   1. one sentence: how many devices are connected, and how many have something to fix;
 *   2. one big card per device, worst first: what it is (in plain words), whether it is fine,
 *      its problems with plain labels ("Urgent", "Important"…) and a big "How to fix" button;
 *      the technical details (IP, maker, masked MAC, open services) fold away inside the card;
 *   (between the two: the network map, open and across the whole width; tap a device to jump to its card).
 * Everything shown comes from netcheck's analysis of your own scan; examples are never drawn here.
 */

/** Scans of our own network: live scans from the Scan page and our Docker lab. Everything else is an example. */
const isOwnScan = (s: SourceInfo | null | undefined) => s?.kind === "live" || s?.kind === "lab";

const TONE: Record<Severity | "ok", { text: string; ring: string }> = {
  high: { text: "text-coral", ring: "bg-coral/15 text-coral" },
  medium: { text: "text-accent-text", ring: "bg-accent/15 text-accent-text" },
  low: { text: "text-accent-text", ring: "bg-accent/10 text-accent-text" },
  info: { text: "text-safe", ring: "bg-safe/12 text-safe" },
  ok: { text: "text-safe", ring: "bg-safe/12 text-safe" },
};
const DOT: Record<Severity, string> = { high: "bg-coral", medium: "bg-accent", low: "bg-faint", info: "bg-safe" };

/** Romanian puts "de" after numbers whose last two digits are 00 or 20-99 ("20 de aparate"). */
const de = (n: number, lang: Lang) => (lang === "ro" && (n % 100 === 0 || n % 100 >= 20) ? `${n} de` : String(n));

export default function DevicesPage() {
  const { t, lang, fileRef, sources, ready, href, setFileRef } = useApp();
  const source = sources?.find((s) => s.files.some((f) => f.ref === fileRef)) ?? null;
  const own = isOwnScan(source);
  // only your own network is ever shown: with an example selected (or nothing), nothing is fetched
  const showEmpty = ready && !own;
  const latestOwn =
    (sources ?? [])
      .filter(isOwnScan)
      .flatMap((s) => s.files)
      .sort((x, y) => y.mtime - x.mtime)[0] ?? null;
  const { analysis: a, fallback } = useAnalysis(showEmpty);
  const [focus, setFocus] = useState<string | null>(null);

  const rooms = useMemo(() => (a ? a.hosts.map((h) => roomOf(h, a.findings, lang)) : []), [a, lang]);
  const problemsOf = (r: Room) => r.doors.filter((f) => f.severity !== "info");
  const sorted = [...rooms].sort((x, y) => y.points - x.points || x.name.localeCompare(y.name));
  const withProblems = rooms.filter((r) => problemsOf(r).length).length;

  // Links from the Doors page arrive as /devices#dev-<ip>: bring that device's card into view.
  const hashIp = useMemo(() => {
    if (!a || typeof window === "undefined") return null;
    const m = /^#dev-(.+)$/.exec(decodeURIComponent(window.location.hash));
    return m && a.hosts.some((h) => h.ip === m[1]) ? m[1] : null;
  }, [a]);
  const highlighted = focus ?? hashIp;
  useEffect(() => {
    if (hashIp) document.getElementById(`dev-${hashIp}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, [hashIp]);
  const goTo = (ip: string) => {
    setFocus(ip);
    document.getElementById(`dev-${ip}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  const header = <PageHeader eyebrow={`02 — ${t("nav.devices")}`} title={t("devices.title")} accent={t("devices.accent")} subtitle={t("devices.subtitle")} />;

  if (showEmpty) {
    const example = source && fileRef ? source.files.find((f) => f.ref === fileRef) : null;
    return (
      <div>
        {header}
        <figure className="od-map-card rounded-[28px] border border-line bg-surface p-4 shadow-[var(--shadow)] sm:p-6">
          <EmptyMap
            title={example ? t("devices.exampleTitle") : t("devices.emptyTitle")}
            text={example && source ? t("devices.exampleText", { file: example.name, source: sourceLabel(source, t) }) : t("devices.emptyText")}
          >
            <Link href={href("/scan")} className={`${buttonClass("accent")} !h-14 !px-7 !text-lg`}>
              ↻ {t("devices.scanCta")}
            </Link>
            {latestOwn && latestOwn.ref !== fileRef && (
              <button type="button" onClick={() => setFileRef(latestOwn.ref)} className={`${buttonClass()} !h-14 !px-7 !text-lg`}>
                {t("devices.openLatest")}
              </button>
            )}
          </EmptyMap>
        </figure>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {header}
      {fallback}
      {a && (
        <>
          {/* 1 · the answer, in one sentence */}
          <Card className="p-6 sm:p-10">
            <h2 className="text-[clamp(26px,3.2vw,40px)] font-semibold leading-tight tracking-[-0.035em]">
              {rooms.length === 1 ? t("devices.s.found1") : t("devices.s.found", { n: de(rooms.length, lang) })}
            </h2>
            <p className={`mt-3 text-xl ${withProblems ? "text-coral" : "text-safe"}`}>
              {withProblems === 0
                ? t("devices.s.allOk")
                : withProblems === 1
                  ? t("devices.s.someOne")
                  : t("devices.s.some", { n: de(withProblems, lang) })}
            </p>
          </Card>

          {/* 2 · the map of the home, open and across the whole width */}
          <section aria-labelledby="map-title">
            <h2 id="map-title" className="text-2xl font-semibold tracking-[-0.03em] sm:text-3xl">
              {t("devices.s.mapTitle")}
            </h2>
            <p className="mt-1 max-w-3xl text-lg text-muted">{t("devices.s.mapText")}</p>
            <figure className="od-map-card mt-5 rounded-[28px] border border-line bg-surface p-4 shadow-[var(--shadow)] sm:p-6">
              <NetworkMap rooms={rooms} selected={highlighted} onSelect={goTo} />
              <figcaption className="mt-4 border-t border-line pt-4">
                <MapLegend />
              </figcaption>
            </figure>
          </section>

          {/* 3 · one card per device, the ones with problems first */}
          <section aria-labelledby="cards-title">
            <h2 id="cards-title" className="text-2xl font-semibold tracking-[-0.03em] sm:text-3xl">
              {t("devices.s.cardsTitle")}
            </h2>
            <p className="mt-1 text-lg text-muted">{t("devices.s.cardsText")}</p>
            <ul className="mt-5 grid gap-5 lg:grid-cols-2">
              {sorted.map((r) => (
                <DeviceCard key={r.host.ip} room={r} highlighted={highlighted === r.host.ip} />
              ))}
            </ul>
          </section>
        </>
      )}
    </div>
  );
}

function DeviceCard({ room, highlighted }: { room: Room; highlighted: boolean }) {
  const { t, lang, href } = useApp();
  const h = room.host;
  const problems = room.doors.filter((f) => f.severity !== "info");
  const notes = room.doors.filter((f) => f.severity === "info");
  const urgent = problems.filter((f) => f.severity === "high").length;
  const worst: Severity | "ok" = problems[0]?.severity ?? (notes.length ? "info" : "ok");
  const what = `devices.what.${h.device_type}` as TKey;

  let status: string;
  if (!problems.length) status = notes.length ? t("devices.s.okInfo") : t("devices.s.ok");
  else {
    status = problems.length === 1 ? t("devices.s.one") : t("devices.s.many", { n: de(problems.length, lang) });
    if (urgent) status += urgent === 1 ? t("devices.s.urgent1") : t("devices.s.urgentN", { n: de(urgent, lang) });
  }

  return (
    <li
      id={`dev-${h.ip}`}
      className={`scroll-mt-40 rounded-3xl border bg-surface p-6 transition-colors sm:p-7 ${highlighted ? "border-accent" : urgent ? "border-coral/40" : "border-line"}`}
    >
      <div className="flex items-start gap-4">
        <span className={`flex h-16 w-16 flex-none items-center justify-center rounded-2xl ${TONE[worst].ring}`} aria-hidden>
          <DeviceIcon type={h.device_type} className="h-8 w-8" />
        </span>
        <div className="min-w-0">
          <h3 className="text-2xl font-semibold leading-tight tracking-[-0.03em]">{room.name}</h3>
          <p className="mt-1 text-lg leading-snug text-muted">{t(what) === what ? t("devices.what.unknown") : t(what)}</p>
        </div>
      </div>

      <p className={`mt-6 text-xl font-semibold ${TONE[worst].text}`}>{status}</p>

      {problems.length > 0 && (
        <ul className="mt-4 space-y-3">
          {problems.map((f) => (
            <li key={findingKey(f)} className="flex items-start gap-3">
              <span className={`mt-2.5 h-2.5 w-2.5 flex-none rounded-full ${DOT[f.severity]}`} aria-hidden />
              <span className="min-w-0 text-lg leading-snug">
                <span className={`mr-2 text-sm font-bold uppercase tracking-wider ${TONE[f.severity].text}`}>{t(`devices.prio.${f.severity}`)}</span>
                {f.title[lang]}
              </span>
            </li>
          ))}
        </ul>
      )}

      {problems.length > 0 && (
        <Link href={href("/doors", `#door-${findingKey(problems[0])}`)} className={`${buttonClass("accent")} mt-6 !h-14 !px-7 !text-lg`}>
          {t("devices.s.howToFix")} →
        </Link>
      )}

      <details className="group mt-6 border-t border-line pt-4">
        <summary className="flex cursor-pointer list-none items-center justify-between text-base text-muted">
          {t("devices.s.technical")}
          <span className="transition-transform group-open:rotate-180" aria-hidden>
            ▾
          </span>
        </summary>
        <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
          {(
            [
              ["devices.ip", h.ip],
              ["devices.vendor", h.vendor ?? t("devices.unknown")],
              ["devices.hostname", h.hostname ?? t("devices.unknown")],
              ["devices.mac", h.mac_masked ?? "–"],
            ] as [TKey, string][]
          ).map(([k, v]) => (
            <div key={k} className="min-w-0">
              <dt className="text-muted">{t(k)}</dt>
              <dd className="truncate font-mono text-ink">{v}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-sm text-muted">{t("devices.ports")}:</p>
        {h.ports.length ? (
          <ul className="mt-2 flex flex-wrap gap-2">
            {h.ports.map((p) => (
              <li key={`${p.protocol}-${p.port}`} className="rounded-lg border border-line bg-surface-2 px-2.5 py-1 font-mono text-xs">
                {p.protocol}/{p.port} <span className="text-muted">{p.service || "?"}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-sm">{t("devices.noPorts")}</p>
        )}
      </details>
    </li>
  );
}
