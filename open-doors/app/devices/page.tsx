"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { DeviceIcon } from "@/components/DeviceIcon";
import { sourceLabel } from "@/components/FilePicker";
import { DoorChips, EmptyMap, MapLegend, NetworkMap, roomOf, type Room } from "@/components/NetworkMap";
import { buttonClass, PageHeader, SeverityBadge } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { useAnalysis } from "@/lib/client/useAnalysis";
import type { TKey } from "@/lib/i18n";
import { findingKey, type SourceInfo } from "@/lib/types";

/** Scans of our own network: live scans from the Scan page and our Docker lab. Everything else is an example. */
const isOwnScan = (s: SourceInfo | null | undefined) => s?.kind === "live" || s?.kind === "lab";

export default function DevicesPage() {
  const { t, lang, fileRef, sources, ready, href, setFileRef } = useApp();
  const source = sources?.find((s) => s.files.some((f) => f.ref === fileRef)) ?? null;
  const own = isOwnScan(source);
  // the map only ever draws your own network: with an example selected (or nothing), nothing is fetched
  const showEmpty = ready && !own;
  const latestOwn =
    (sources ?? [])
      .filter(isOwnScan)
      .flatMap((s) => s.files)
      .sort((x, y) => y.mtime - x.mtime)[0] ?? null;
  const { analysis: a, fallback } = useAnalysis(showEmpty);
  const [picked, setPicked] = useState<string | null>(null);
  const mapRef = useRef<HTMLElement>(null);
  const panelRef = useRef<HTMLElement>(null);

  const rooms = useMemo(() => (a ? a.hosts.map((h) => roomOf(h, a.findings, lang)) : []), [a, lang]);

  // Links from the Doors page arrive as /devices#dev-<ip>: open that room on the map.
  const hashIp = useMemo(() => {
    if (!a || typeof window === "undefined") return null;
    const m = /^#dev-(.+)$/.exec(decodeURIComponent(window.location.hash));
    return m && a.hosts.some((h) => h.ip === m[1]) ? m[1] : null;
  }, [a]);
  useEffect(() => {
    if (hashIp) mapRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [hashIp]);

  const has = (ip: string | null | undefined) => !!ip && rooms.some((r) => r.host.ip === ip);
  const selectedIp = [picked, hashIp, a?.most_dangerous_ip, rooms.find((r) => r.host.device_type === "router")?.host.ip, rooms[0]?.host.ip].find(has) ?? null;
  const selected = rooms.find((r) => r.host.ip === selectedIp) ?? null;

  // Beside the map (wide screens) nothing needs to move; stacked, bring the details or the map into view.
  const select = (ip: string, from: "map" | "list") => {
    setPicked(ip);
    const wide = window.matchMedia("(min-width: 1024px)").matches;
    const target = wide ? (from === "list" ? mapRef.current : null) : panelRef.current;
    target?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const withDoors = rooms.filter((r) => r.doors.length).length;
  const byRisk = [...rooms].sort((x, y) => y.points - x.points || x.host.ip.localeCompare(y.host.ip));

  if (showEmpty) {
    const example = source && fileRef ? source.files.find((f) => f.ref === fileRef) : null;
    return (
      <div>
        <PageHeader eyebrow={`02 — ${t("nav.devices")}`} title={t("devices.title")} accent={t("devices.accent")} subtitle={t("devices.subtitle")} />
        <figure className="od-map-card rounded-[28px] border border-line bg-surface p-4 shadow-[var(--shadow)] sm:p-6">
          <figcaption className="od-eyebrow">{t("devices.map")}</figcaption>
          <EmptyMap
            title={example ? t("devices.exampleTitle") : t("devices.emptyTitle")}
            text={example && source ? t("devices.exampleText", { file: example.name, source: sourceLabel(source, t) }) : t("devices.emptyText")}
          >
            <Link href={href("/scan")} className={buttonClass("accent")}>
              ↻ {t("devices.scanCta")}
            </Link>
            {latestOwn && latestOwn.ref !== fileRef && (
              <button type="button" onClick={() => setFileRef(latestOwn.ref)} className={buttonClass()}>
                {t("devices.openLatest")} · <span className="font-mono text-xs">{latestOwn.name}</span>
              </button>
            )}
          </EmptyMap>
        </figure>
      </div>
    );
  }

  return (
    <div>
      <PageHeader eyebrow={`02 — ${t("nav.devices")}`} title={t("devices.title")} accent={t("devices.accent")} subtitle={t("devices.subtitle")}>
        {a && (
          <div className="od-intro flex flex-wrap gap-2">
            <Stat>{t("devices.count", { n: rooms.length })}</Stat>
            {withDoors > 0 && <Stat tone="risk">{t("devices.withDoors", { n: withDoors })}</Stat>}
            {rooms.length - withDoors > 0 && <Stat tone="safe">{t("devices.clean", { n: rooms.length - withDoors })}</Stat>}
          </div>
        )}
      </PageHeader>
      {fallback}
      {a && (
        <>
          <div className="grid items-start gap-4 lg:grid-cols-[1.6fr_1fr]">
            <figure ref={mapRef} className="od-map-card min-w-0 scroll-mt-36 rounded-[28px] border border-line bg-surface p-4 shadow-[var(--shadow)] sm:p-6">
              <figcaption>
                <p className="od-eyebrow">{t("devices.map")}</p>
                <p className="mt-2 max-w-xl text-sm leading-relaxed text-muted">{t("devices.mapHint")}</p>
              </figcaption>
              <div className="mt-4">
                <NetworkMap rooms={rooms} selected={selectedIp} onSelect={(ip) => select(ip, "map")} />
              </div>
              <div className="mt-4 border-t border-line pt-4">
                <MapLegend />
              </div>
            </figure>

            {selected && <RoomPanel ref={panelRef} room={selected} />}
          </div>

          <section className="mt-14" aria-labelledby="all-rooms">
            <h2 id="all-rooms" className="od-eyebrow">
              {t("devices.all")}
            </h2>
            <ul className="mt-4 grid gap-2.5 md:grid-cols-2">
              {byRisk.map((r) => {
                const sel = r.host.ip === selectedIp;
                return (
                  <li key={r.host.ip}>
                    <button
                      type="button"
                      onClick={() => select(r.host.ip, "list")}
                      aria-pressed={sel}
                      className={`od-btn flex w-full items-center gap-3 rounded-2xl border bg-surface px-3.5 py-3 text-left ${sel ? "border-ink/50" : "border-line hover:border-line-2"}`}
                    >
                      <span className="od-node-dot od-dot-sm" data-tone={r.tone}>
                        <DeviceIcon type={r.host.device_type} className="h-[18px] w-[18px]" />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm font-semibold">{r.name}</span>
                        <span className="block truncate font-mono text-xs text-muted">
                          {r.host.ip} · {r.host.device_type_label[lang]}
                        </span>
                      </span>
                      <span className="hidden sm:block">
                        <DoorChips doors={r.doors} max={3} />
                      </span>
                      <span className={`w-10 flex-none text-right font-mono text-xs ${r.points ? "text-accent-text" : "text-safe"}`}>
                        {r.points ? `−${r.points}` : "✓"}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        </>
      )}
    </div>
  );
}

function Stat({ children, tone }: { children: React.ReactNode; tone?: "risk" | "safe" }) {
  const cls = tone === "risk" ? "border-accent/40 bg-accent/10 text-accent-text" : tone === "safe" ? "border-safe/30 bg-safe/10 text-safe" : "border-line-2 text-muted";
  return <span className={`inline-flex h-8 items-center rounded-full border px-3 font-mono text-xs ${cls}`}>{children}</span>;
}

/** Everything about the chosen room: who it is, its doors (to the Doors page) and the other services that answered. */
function RoomPanel({ room, ref }: { room: Room; ref: React.Ref<HTMLElement> }) {
  const { t, lang, href } = useApp();
  const h = room.host;
  const quiet = h.ports.filter((p) => !room.doors.some((f) => f.port === p.port));
  const facts: [TKey, string][] = [
    ["devices.hostname", h.hostname ?? t("devices.unknown")],
    ["devices.ip", h.ip],
    ["devices.vendor", h.vendor ?? t("devices.unknown")],
    ["devices.mac", h.mac_masked ?? "–"],
  ];

  return (
    <aside ref={ref} aria-live="polite" className="min-w-0 scroll-mt-36 rounded-[28px] border border-line bg-surface p-5 sm:p-6">
      <div key={h.ip} className="od-intro">
        <div className="flex items-start gap-4">
          <span className="od-node-dot" data-tone={room.tone}>
            {room.tone === "high" && <span className="od-halo" />}
            <DeviceIcon type={h.device_type} className="h-7 w-7" />
          </span>
          <div className="min-w-0 flex-1">
            <p className="od-eyebrow">{h.device_type_label[lang]}</p>
            <h2 className="mt-1.5 truncate text-2xl font-semibold tracking-[-0.03em]">{room.name}</h2>
            <p className="mt-0.5 font-mono text-xs text-muted">{h.ip}</p>
          </div>
          <div className="flex-none text-right">
            <div className={`text-3xl font-semibold tabular-nums tracking-[-0.04em] ${room.points ? "text-accent-text" : "text-safe"}`}>
              {room.points ? `−${room.points}` : "0"}
            </div>
            <div className="text-xs text-muted">{t("devices.riskPoints")}</div>
          </div>
        </div>

        <dl className="mt-5 grid grid-cols-2 gap-px overflow-hidden rounded-2xl border border-line bg-line">
          {facts.map(([k, v]) => (
            <div key={k} className="min-w-0 bg-surface px-3.5 py-3">
              <dt className="od-eyebrow !text-[10px]">{t(k)}</dt>
              <dd className="mt-1 truncate font-mono text-[13px] text-ink">{v}</dd>
            </div>
          ))}
        </dl>

        <h3 className="od-eyebrow mt-6">{t("devices.doorsHere")}</h3>
        {room.doors.length > 0 ? (
          <ul className="mt-3 space-y-2">
            {room.doors.map((f) => (
              <li key={findingKey(f)}>
                <Link
                  href={href("/doors", `#door-${findingKey(f)}`)}
                  className={`od-btn flex items-center gap-3 rounded-2xl border px-3.5 py-3 ${f.severity === "high" ? "border-accent bg-accent/10" : "border-line hover:border-line-2"}`}
                >
                  <SeverityBadge severity={f.severity} />
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-medium">{f.title[lang]}</span>
                    <span className="block font-mono text-xs text-muted">{f.port == null ? t("doors.wholeDevice") : `${f.protocol}/${f.port}`}</span>
                  </span>
                  <span className="font-mono text-xs text-muted">−{f.points}</span>
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 flex items-center gap-2 text-sm">
            <span className="text-safe">✓</span>
            <b>{t("devices.noDoors")}</b>
          </p>
        )}

        {quiet.length > 0 && (
          <>
            <h3 className="od-eyebrow mt-6">{t("devices.otherPorts")}</h3>
            <ul className="mt-3 flex flex-wrap gap-2">
              {quiet.map((p) => {
                const product = [p.product, p.version].filter(Boolean).join(" ");
                return (
                  <li key={`${p.protocol}-${p.port}`} className="max-w-full rounded-xl border border-line bg-surface-2 px-3 py-2 text-xs">
                    <span className="font-mono font-semibold text-ink">
                      {p.protocol}/{p.port}
                    </span>{" "}
                    <span className="text-muted">{p.service || "?"}</span>
                    {product && <span className="block truncate text-faint">{product}</span>}
                    {p.http_title && <span className="block truncate text-faint">“{p.http_title}”</span>}
                  </li>
                );
              })}
            </ul>
          </>
        )}
        {h.ports.length === 0 && <p className="mt-4 text-sm text-muted">{t("devices.noPorts")}</p>}
      </div>
    </aside>
  );
}
