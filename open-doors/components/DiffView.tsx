"use client";

import { useEffect, useState } from "react";
import { useApp } from "@/lib/client/app-context";
import { byRisk, doorsFrom, where } from "@/lib/client/doors";
import { findingKey, type Diff, type DiffDevice, type DiffFinding, type DiffPort } from "@/lib/types";
import { DeviceIcon } from "./DeviceIcon";
import { House, roomsFrom } from "./House";
import { Card, Label, SeverityBadge } from "./ui";

/**
 * Before/after for two scans. `beforeFindings`/`afterFindings` are the full lists of the two
 * scans; the resolved ones are drawn on the "after" house as doors that swing shut.
 */
type HostLike = { ip: string; hostname: string | null; device_type: string };

export function DiffView({
  diff,
  beforeFindings,
  afterFindings,
  beforeHosts,
  afterHosts,
}: {
  diff: Diff;
  beforeFindings: DiffFinding[];
  afterFindings: DiffFinding[];
  beforeHosts: HostLike[];
  afterHosts: HostLike[];
}) {
  const { t, lang, titleOf, catalog } = useApp();
  const labelled = (hs: HostLike[]) => hs.map((h) => ({ ...h, label: catalog?.devices[h.device_type]?.[lang] }));
  // The resolved doors swing shut shortly after a pair is shown.
  const pairKey = `${diff.old.id}>${diff.new.id}`;
  const [shutFor, setShutFor] = useState<string | null>(null);
  const shut = shutFor === pairKey;

  useEffect(() => {
    const timer = setTimeout(() => setShutFor(pairKey), 900);
    return () => clearTimeout(timer);
  }, [pairKey]);

  const before = doorsFrom(byRisk(beforeFindings), lang, titleOf);
  const resolvedKeys = new Set(diff.resolved_findings.map(findingKey));
  const after = [
    ...doorsFrom(byRisk(diff.resolved_findings), lang, titleOf, shut ? "closed" : "open"),
    ...doorsFrom(byRisk(afterFindings.filter((f) => !resolvedKeys.has(findingKey(f)))), lang, titleOf),
  ];

  const delta = diff.score_delta;
  return (
    <div className="space-y-5">
      {diff.alerts.length > 0 && (
        <div role="alert" className="rounded-3xl border border-accent/50 bg-accent/10 p-5">
          <Label>{t("history.alerts")}</Label>
          <ul className="mt-2 space-y-1 text-sm">
            {diff.alerts.map((a, i) => (
              <li key={i} className="flex gap-2">
                <span className="relative mt-1.5 h-2 w-2 flex-none rounded-full bg-accent"><span className="od-pulse absolute inset-0 rounded-full bg-accent" /></span>
                <span>
                  <b>{a.type === "device" ? t("history.alert.device") : a.type === "port" ? t("history.alert.port") : a.type}</b>: {a.what}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <House
          rooms={roomsFrom(labelled(beforeHosts), before)}
          score={diff.old.score}
          title={`${t("history.before")} · ${diff.old.file}`}
          label={`${t("history.before")}: ${diff.old.score}/100`}
        />
        <House
          rooms={roomsFrom(labelled(afterHosts.length ? afterHosts : beforeHosts), after)}
          score={shut ? diff.new.score : diff.old.score}
          title={`${t("history.after")} · ${diff.new.file}`}
          label={`${t("history.after")}: ${diff.new.score}/100`}
          caption={`${t("history.delta")}: ${delta > 0 ? "+" : ""}${delta} · ${t("home.closed", { n: diff.resolved_findings.length })}`}
        />
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <FindingList title={t("history.resolved")} items={diff.resolved_findings} tone="good" titleOf={titleOf} />
        <FindingList title={t("history.newFindings")} items={diff.new_findings} tone="bad" titleOf={titleOf} />
        <DeviceList title={t("history.newDevices")} items={diff.new_devices} tone="bad" />
        <DeviceList title={t("history.removedDevices")} items={diff.removed_devices} tone="neutral" />
        <PortList title={t("history.openedPorts")} items={diff.opened_ports} tone="bad" />
        <PortList title={t("history.closedPorts")} items={diff.closed_ports} tone="good" />
      </div>
    </div>
  );
}

const toneClass = { good: "text-safe", bad: "text-accent-text", neutral: "text-muted" } as const;
type Tone = keyof typeof toneClass;

function ListCard({ title, count, tone, children }: { title: string; count: number; tone: Tone; children: React.ReactNode }) {
  const { t } = useApp();
  return (
    <Card>
      <div className="flex items-center justify-between">
        <Label>{title}</Label>
        <span className={`text-2xl font-semibold tabular-nums tracking-[-0.03em] ${count ? toneClass[tone] : "text-muted"}`}>{count}</span>
      </div>
      {count === 0 ? <p className="mt-2 text-sm text-muted">{t("common.none")}</p> : <ul className="mt-3 space-y-2 text-sm">{children}</ul>}
    </Card>
  );
}

function FindingList({ title, items, tone, titleOf }: { title: string; items: DiffFinding[]; tone: Tone; titleOf: (c: string) => string }) {
  return (
    <ListCard title={title} count={items.length} tone={tone}>
      {byRisk(items).map((f) => (
        <li key={findingKey(f)} className="flex flex-wrap items-center gap-2">
          <span className={tone === "good" ? "text-safe" : "text-accent-text"}>{tone === "good" ? "✓" : "✕"}</span>
          <span className="text-ink">{titleOf(f.code)}</span>
          <span className="font-mono text-xs text-muted">{where(f)}</span>
          <SeverityBadge severity={f.severity} />
        </li>
      ))}
    </ListCard>
  );
}

function DeviceList({ title, items, tone }: { title: string; items: DiffDevice[]; tone: Tone }) {
  const { catalog, lang } = useApp();
  return (
    <ListCard title={title} count={items.length} tone={tone}>
      {items.map((d) => (
        <li key={d.ip} className="flex items-center gap-2">
          <DeviceIcon type={d.device_type} className="h-4 w-4 text-muted" />
          <span className="font-mono">{d.ip}</span>
          <span className="text-muted">
            {d.hostname ?? catalog?.devices[d.device_type]?.[lang] ?? d.device_type}
            {d.vendor ? ` · ${d.vendor}` : ""}
          </span>
        </li>
      ))}
    </ListCard>
  );
}

function PortList({ title, items, tone }: { title: string; items: DiffPort[]; tone: Tone }) {
  return (
    <ListCard title={title} count={items.length} tone={tone}>
      {items.map((p) => (
        <li key={`${p.ip}-${p.protocol}-${p.port}`} className="font-mono text-xs">
          {p.ip} <span className="text-cream">{p.protocol}/{p.port}</span> <span className="text-muted">({p.service})</span>
        </li>
      ))}
    </ListCard>
  );
}
