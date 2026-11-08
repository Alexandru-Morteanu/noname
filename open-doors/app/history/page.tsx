"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { DeviceIcon } from "@/components/DeviceIcon";
import { DiffView } from "@/components/DiffView";
import { FilePicker } from "@/components/FilePicker";
import { ScoreTrend } from "@/components/ScoreTrend";
import { Button, buttonClass, Card, ErrorBox, Label, Loading, PageHeader, Pre, ScoreChip } from "@/components/ui";
import { enc, postJson, useApi } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { byRisk } from "@/lib/client/doors";
import { formatDate, type TKey } from "@/lib/i18n";
import { bandOf, BAND_COLOR } from "@/lib/score";
import {
  findingKey,
  isAnalysisError,
  type AnalyzeResult,
  type Diff,
  type DiffDevice,
  type DiffFinding,
  type HistoryEntry,
  type HistoryRecord,
  type Lang,
} from "@/lib/types";

/*
 * History, read top to bottom:
 *   1. a summary of the chosen network: where the score started, where it is now;
 *   2. the score over time: hover a scan for details, click it to select it;
 *   3. every scan in a list, newest first, with the change against the scan before it;
 *   4. "what changed" for the selected scan, in plain words (doors closed, new doors, devices),
 *      with the before/after houses one click away;
 *   5. advanced options folded away: compare any two files, add to or clear the history.
 * Every number comes from netcheck (history list / history diff); nothing is computed beyond counts.
 */

type T = ReturnType<typeof useApp>["t"];

function netLabel(n: string, t: T) {
  if (n === "default") return t("history.net.default");
  const m = /^(\d+\.\d+\.\d+)\.0\/24$/.exec(n);
  return m ? t("history.net.lan", { prefix: m[1] }) : n;
}

function doorsText(n: number, t: T) {
  return n === 0 ? t("home.doors.0") : n === 1 ? t("home.doors.1") : t("home.doors.n", { n });
}

/** "today, 00:04" / "yesterday, 23:10" / a full date. */
function when(ts: number | null, lang: Lang, t: T) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  const now = new Date();
  const day = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const days = Math.round((day(now) - day(d)) / 86_400_000);
  const time = d.toLocaleTimeString(lang === "ro" ? "ro-RO" : "en-GB", { hour: "2-digit", minute: "2-digit" });
  if (days === 0) return t("history.today", { time });
  if (days === 1) return t("history.yesterday", { time });
  return formatDate(ts, lang);
}

function Delta({ value, unit }: { value: number; unit?: string }) {
  const tone = value > 0 ? "bg-safe/12 text-safe" : value < 0 ? "bg-coral/12 text-coral" : "bg-surface-2 text-muted";
  return (
    <span className={`inline-flex h-6 items-center gap-1 rounded-full px-2 font-mono text-xs font-semibold ${tone}`}>
      {value > 0 ? "▲" : value < 0 ? "▼" : "="} {value > 0 ? "+" : ""}
      {value}
      {unit ? ` ${unit}` : ""}
    </span>
  );
}

export default function HistoryPage() {
  const { t } = useApp();
  const list = useApi<HistoryEntry[]>("/api/history");

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`04 — ${t("nav.history")}`} title={t("history.title")} accent={t("history.accent")} subtitle={t("history.subtitle")} />
      {list.loading && !list.data && <Loading />}
      {list.error && <ErrorBox message={list.error} onRetry={list.reload} />}
      {list.data && (list.data.length ? <Journey entries={list.data} /> : <EmptyHistory onAdded={list.reload} />)}
      <MoreOptions onChange={list.reload} />
    </div>
  );
}

function useNetworks(entries: HistoryEntry[]) {
  const { fileRef } = useApp();
  return useMemo(() => {
    const byNet = new Map<string, HistoryEntry[]>();
    for (const e of [...entries].sort((a, b) => (a.scanned_at ?? 0) - (b.scanned_at ?? 0))) {
      byNet.set(e.network, [...(byNet.get(e.network) ?? []), e]);
    }
    const currentName = fileRef?.split("/").pop();
    const mine = [...entries].reverse().find((e) => e.file === currentName)?.network;
    const newest = [...byNet.entries()].sort((a, b) => (b[1].at(-1)?.scanned_at ?? 0) - (a[1].at(-1)?.scanned_at ?? 0))[0]?.[0];
    return { byNet, preferred: mine ?? newest ?? null };
  }, [entries, fileRef]);
}

function Journey({ entries }: { entries: HistoryEntry[] }) {
  const { t, lang } = useApp();
  const { byNet, preferred } = useNetworks(entries);
  const [net, setNet] = useState<string | null>(null);
  const network = net && byNet.has(net) ? net : preferred;
  const rows = useMemo(() => (network ? (byNet.get(network) ?? []) : []), [byNet, network]);

  // The selected scan (default: the newest) and the one it is compared with (default: the one before it).
  const [picked, setPicked] = useState<{ sel?: string; base?: string }>({});
  const selected = rows.find((e) => e.id === picked.sel) ?? rows.at(-1) ?? null;
  const si = selected ? rows.indexOf(selected) : -1;
  const base = rows.find((e) => e.id === picked.base && e.id !== selected?.id) ?? (si > 0 ? rows[si - 1] : null);

  if (!network || !selected) return null;
  const select = (id: string) => setPicked({ sel: id });
  const first = rows[0];
  const last = rows[rows.length - 1];
  const change = last.score - first.score;

  return (
    <>
      {byNet.size > 1 && (
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label={t("history.network")}>
          {[...byNet.entries()].map(([n, rs]) => (
            <button
              key={n}
              role="tab"
              aria-selected={n === network}
              onClick={() => {
                setNet(n);
                setPicked({});
              }}
              className={`od-btn inline-flex h-10 items-center gap-2 rounded-full border px-4 text-sm font-semibold ${
                n === network ? "border-ink bg-ink text-night" : "border-line-2 text-muted hover:text-ink"
              }`}
            >
              {netLabel(n, t)}
              <span className="font-mono text-xs opacity-70">{rs.length}</span>
            </button>
          ))}
        </div>
      )}

      {/* 1 · summary */}
      <Card className="grid grid-cols-2 gap-6 lg:grid-cols-[1.5fr_1fr_1fr_1fr] lg:divide-x lg:divide-line [&>*]:lg:pl-6 [&>*:first-child]:col-span-2 [&>*:first-child]:lg:col-span-1 [&>*:first-child]:lg:pl-0">
        <div>
          <p className="od-eyebrow">{rows.length > 1 ? t("history.sinceFirst") : t("history.firstScanTitle")}</p>
          <div className="mt-3 flex flex-wrap items-baseline gap-3">
            {rows.length > 1 && (
              <>
                <span className="text-3xl font-semibold tabular-nums tracking-[-0.04em] text-muted">{first.score}</span>
                <span className="text-muted">→</span>
              </>
            )}
            <span className="text-5xl font-semibold tabular-nums tracking-[-0.05em]" style={{ color: BAND_COLOR[bandOf(last.score)] }}>
              {last.score}
            </span>
            {rows.length > 1 && <Delta value={change} unit={t("common.points")} />}
          </div>
          <p className="mt-2 text-sm text-muted">
            {rows.length < 2 ? t("history.oneScan") : change > 0 ? t("history.better") : change < 0 ? t("history.worse") : t("history.same")}
          </p>
        </div>
        <div>
          <p className="od-eyebrow">{t("history.nowScore")}</p>
          <p className="mt-3 text-lg font-semibold" style={{ color: BAND_COLOR[bandOf(last.score)] }}>
            {t(`band.${bandOf(last.score)}`)}
          </p>
          <p className="mt-1 text-sm text-muted">{last.score}/100</p>
        </div>
        <div>
          <p className="od-eyebrow">{t("history.nowDoors")}</p>
          <p className="mt-3 text-3xl font-semibold tabular-nums tracking-[-0.04em]">{last.findings}</p>
          {rows.length > 1 && <p className="mt-1 text-sm text-muted">{t("history.wasDoors", { n: first.findings })}</p>}
        </div>
        <div>
          <p className="od-eyebrow">{t("history.lastScan")}</p>
          <p className="mt-3 text-lg font-semibold">{when(last.scanned_at, lang, t)}</p>
          <p className="mt-1 text-sm text-muted">{rows.length === 1 ? t("history.scans1") : t("history.scansN", { n: rows.length })}</p>
        </div>
      </Card>

      {/* 2 · the score over time */}
      <Card>
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-2xl font-semibold tracking-[-0.03em]">{t("history.journey")}</h2>
          <p className="text-sm text-muted">{t("history.journeyHint")}</p>
        </div>
        <div className="mt-4">
          <ScoreTrend entries={rows} selectedId={selected.id} baseId={base?.id ?? null} onSelect={select} label={`${t("history.journey")}: ${netLabel(network, t)}`} />
        </div>
      </Card>

      {/* 3 · every scan   4 · what changed */}
      <div className="grid items-start gap-6 lg:grid-cols-[0.85fr_1.5fr]">
        <Card>
          <h2 className="text-xl font-semibold tracking-[-0.02em]">{t("history.timeline")}</h2>
          <ol className="mt-4 space-y-2">
            {[...rows].reverse().map((e) => {
              const i = rows.indexOf(e);
              const prev = i > 0 ? rows[i - 1] : null;
              const isSel = e.id === selected.id;
              const isBase = e.id === base?.id;
              return (
                <li key={e.id}>
                  <button
                    type="button"
                    onClick={() => select(e.id)}
                    aria-pressed={isSel}
                    className={`od-btn flex w-full items-center gap-3 rounded-2xl border px-3.5 py-3 text-left ${
                      isSel ? "border-accent bg-accent/10" : "border-line hover:border-line-2 hover:bg-surface-2"
                    }`}
                  >
                    <span className="h-2.5 w-2.5 flex-none rounded-full" style={{ background: BAND_COLOR[bandOf(e.score)] }} aria-hidden />
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-semibold text-ink">{when(e.scanned_at, lang, t)}</span>
                      <span className="block text-xs text-muted">
                        {doorsText(e.findings, t)}
                        {isBase && <span className="ml-2 rounded-full border border-line-2 px-1.5 py-px text-[10px] uppercase tracking-wider">{t("history.comparedTag")}</span>}
                      </span>
                    </span>
                    {prev ? <Delta value={e.score - prev.score} /> : <span className="text-[11px] uppercase tracking-wider text-faint">{t("history.first")}</span>}
                    <ScoreChip score={e.score} />
                  </button>
                </li>
              );
            })}
          </ol>
        </Card>

        <WhatChanged network={network} selected={selected} base={base} others={rows.filter((e) => e.id !== selected.id)} onBase={(id) => setPicked({ sel: selected.id, base: id })} />
      </div>
    </>
  );
}

function WhatChanged({
  network,
  selected,
  base,
  others,
  onBase,
}: {
  network: string;
  selected: HistoryEntry;
  base: HistoryEntry | null;
  others: HistoryEntry[];
  onBase: (id: string) => void;
}) {
  const { t, lang, titleOf, catalog } = useApp();
  // netcheck compares the older scan with the newer one, whichever was clicked first.
  const [older, newer] = base && (base.scanned_at ?? 0) > (selected.scanned_at ?? 0) ? [selected, base] : [base, selected];
  const res = useApi<{ diff: Diff; oldRecord: HistoryRecord | null; newRecord: HistoryRecord | null }>(
    older && newer ? `/api/history/diff?old=${enc(older.id)}&new=${enc(newer.id)}&network=${enc(network)}` : null,
  );

  if (!older || !newer) {
    return (
      <Card>
        <h2 className="text-xl font-semibold tracking-[-0.02em]">{t("history.firstScanTitle")}</h2>
        <p className="mt-2 text-muted">{t("history.firstScanText")}</p>
        <p className="mt-4 text-sm">
          {when(selected.scanned_at, lang, t)} · <b>{selected.score}/100</b> · {doorsText(selected.findings, t)}
        </p>
        <Link href="/scan" className={`${buttonClass("accent")} mt-5`}>
          ↻ {t("home.checkAgain")}
        </Link>
      </Card>
    );
  }

  const d = res.data?.diff;
  const name = (ip: string, rec: HistoryRecord | null | undefined) => {
    const h = rec?.hosts.find((x) => x.ip === ip);
    return h?.hostname ?? (h ? catalog?.devices[h.device_type]?.[lang] : null) ?? ip;
  };
  const delta = newer.score - older.score;

  return (
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-[-0.02em]">{t("history.changeTitle")}</h2>
          <p className="mt-1 text-sm text-muted">
            {when(older.scanned_at, lang, t)} → {when(newer.scanned_at, lang, t)}
          </p>
        </div>
        {others.length > 1 && (
          <label className="flex items-center gap-2 text-sm">
            <span className="text-muted">{t("history.compareWith")}</span>
            <select
              value={base?.id ?? ""}
              onChange={(e) => onBase(e.target.value)}
              className="rounded-2xl border border-line-2 bg-surface-2 px-3 py-1.5 text-sm outline-none focus:border-accent"
            >
              {others.map((e) => (
                <option key={e.id} value={e.id}>
                  {when(e.scanned_at, lang, t)} · {e.score}/100
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {/* the score, before → after */}
      <div className="mt-5 flex flex-wrap items-center gap-4 rounded-2xl bg-surface-2 p-4">
        <span className="text-3xl font-semibold tabular-nums tracking-[-0.04em] text-muted">{older.score}</span>
        <span className="text-xl text-muted" aria-hidden>
          →
        </span>
        <span className="text-4xl font-semibold tabular-nums tracking-[-0.05em]" style={{ color: BAND_COLOR[bandOf(newer.score)] }}>
          {newer.score}
        </span>
        <span className="min-w-0 flex-1 text-sm font-medium">
          {delta > 0 ? t("history.up", { d: delta }) : delta < 0 ? t("history.down", { d: -delta }) : t("history.flat")}
        </span>
      </div>

      {res.loading && <Loading />}
      {res.error && (
        <div className="mt-4">
          <ErrorBox message={res.error} />
        </div>
      )}
      {d && (
        <>
          {d.alerts.length > 0 && (
            <div role="alert" className="mt-4 rounded-2xl border border-accent/50 bg-accent/10 p-4 text-sm">
              <b>{t("history.alerts")}:</b>{" "}
              {d.alerts.map((a) => `${a.type === "device" ? t("history.alert.device") : a.type === "port" ? t("history.alert.port") : a.type}: ${a.what}`).join(" · ")}
            </div>
          )}

          {d.resolved_findings.length + d.new_findings.length + d.new_devices.length + d.removed_devices.length === 0 ? (
            <p className="mt-5 text-muted">{t("history.noChange")}</p>
          ) : (
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              <Group tone="good" icon="✓" title={t("history.resolved")} items={d.resolved_findings} rec={res.data?.oldRecord} name={name} titleOf={titleOf} />
              <Group tone="bad" icon="!" title={t("history.newFindings")} items={d.new_findings} rec={res.data?.newRecord} name={name} titleOf={titleOf} />
              {(d.new_devices.length > 0 || d.removed_devices.length > 0) && (
                <div className="md:col-span-2">
                  <Label>{t("history.devicesTitle")}</Label>
                  <ul className="mt-2 flex flex-wrap gap-2">
                    {d.new_devices.map((x) => (
                      <DeviceChip key={`n-${x.ip}`} d={x} label={t("history.devNew")} tone="bad" />
                    ))}
                    {d.removed_devices.map((x) => (
                      <DeviceChip key={`r-${x.ip}`} d={x} label={t("history.devGone")} tone="neutral" />
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          <details className="group mt-5 rounded-2xl border border-line">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-sm font-semibold">
              {t("history.seeHouses")}
              <span className="text-muted transition-transform group-open:rotate-180" aria-hidden>
                ▾
              </span>
            </summary>
            <div className="border-t border-line p-4">
              <DiffView
                diff={d}
                beforeFindings={res.data?.oldRecord?.findings ?? d.resolved_findings}
                afterFindings={res.data?.newRecord?.findings ?? d.new_findings}
                beforeHosts={res.data?.oldRecord?.hosts ?? []}
                afterHosts={res.data?.newRecord?.hosts ?? []}
              />
            </div>
          </details>
        </>
      )}
    </Card>
  );
}

function Group({
  tone,
  icon,
  title,
  items,
  rec,
  name,
  titleOf,
}: {
  tone: "good" | "bad";
  icon: string;
  title: string;
  items: DiffFinding[];
  rec: HistoryRecord | null | undefined;
  name: (ip: string, rec: HistoryRecord | null | undefined) => string;
  titleOf: (code: string) => string;
}) {
  const { t } = useApp();
  const color = tone === "good" ? "text-safe" : "text-accent-text";
  const bg = tone === "good" ? "bg-safe/12" : "bg-accent/15";
  return (
    <div className="rounded-2xl border border-line p-4">
      <div className="flex items-center justify-between">
        <span className="text-sm font-semibold">{title}</span>
        <span className={`text-2xl font-semibold tabular-nums tracking-[-0.03em] ${items.length ? color : "text-faint"}`}>{items.length}</span>
      </div>
      {items.length === 0 ? (
        <p className="mt-2 text-sm text-faint">{t("history.nothing")}</p>
      ) : (
        <ul className="mt-3 space-y-2.5">
          {byRisk(items).map((f) => (
            <li key={findingKey(f)} className="flex items-start gap-2.5">
              <span className={`mt-0.5 flex h-5 w-5 flex-none items-center justify-center rounded-full text-[11px] font-bold ${bg} ${color}`} aria-hidden>
                {icon}
              </span>
              <span className="min-w-0 text-sm leading-snug">
                <span className="block text-ink">{titleOf(f.code)}</span>
                <span className="block text-xs text-muted">{t("history.on", { device: name(f.ip, rec) })}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function DeviceChip({ d, label, tone }: { d: DiffDevice; label: string; tone: "bad" | "neutral" }) {
  const { catalog, lang } = useApp();
  return (
    <li
      className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm ${
        tone === "bad" ? "border-accent/40 bg-accent/10" : "border-line-2 text-muted"
      }`}
    >
      <DeviceIcon type={d.device_type} className="h-4 w-4" />
      <span>
        {label}: <b className="font-semibold text-ink">{d.hostname ?? catalog?.devices[d.device_type]?.[lang] ?? d.device_type}</b>
      </span>
      <span className="font-mono text-xs text-faint">{d.ip}</span>
    </li>
  );
}

function EmptyHistory({ onAdded }: { onAdded: () => void }) {
  const { t, href, fileRef, lang } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const steps: TKey[] = ["history.step1", "history.step2", "history.step3"];
  return (
    <Card className="text-center">
      <h2 className="text-3xl font-semibold tracking-[-0.03em]">{t("history.emptyTitle")}</h2>
      <p className="mx-auto mt-2 max-w-xl text-muted">{t("history.emptyText")}</p>
      <ol className="mx-auto mt-8 grid max-w-3xl gap-4 sm:grid-cols-3">
        {steps.map((k, i) => (
          <li key={k} className="rounded-2xl border border-line p-4 text-left">
            <span className="flex h-8 w-8 items-center justify-center rounded-full border border-line-2 font-mono text-sm text-muted">{i + 1}</span>
            <p className="mt-3 text-sm font-medium">{t(k)}</p>
          </li>
        ))}
      </ol>
      <div className="mt-8 flex flex-wrap justify-center gap-3">
        <Link href={href("/scan")} className={buttonClass("accent")}>
          {t("nav.scan")}
        </Link>
        {fileRef && (
          <Button
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await postJson("/api/history/add", { files: [fileRef], lang });
                onAdded();
              } catch (e) {
                setError((e as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? t("common.loading") : t("history.addCurrent")}
          </Button>
        )}
      </div>
      {error && (
        <div className="mx-auto mt-4 max-w-xl text-left">
          <ErrorBox message={error} />
        </div>
      )}
    </Card>
  );
}

/* ---- 5 · advanced options, folded away ---- */

function MoreOptions({ onChange }: { onChange: () => void }) {
  const { t } = useApp();
  return (
    <details className="group rounded-3xl border border-line bg-surface">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-4 p-5 sm:p-6">
        <span>
          <span className="block text-xl font-semibold tracking-[-0.02em]">{t("history.more")}</span>
          <span className="mt-1 block text-sm text-muted">{t("history.moreText")}</span>
        </span>
        <span className="flex h-10 w-10 flex-none items-center justify-center rounded-full border border-line-2 text-muted transition-transform group-open:rotate-180" aria-hidden>
          ▾
        </span>
      </summary>
      <div className="space-y-8 border-t border-line p-5 sm:p-6">
        <section>
          <h3 className="text-lg font-semibold">{t("history.compareFiles")}</h3>
          <p className="mt-1 text-sm text-muted">{t("history.compareFilesText")}</p>
          <div className="mt-4">
            <CompareFiles />
          </div>
        </section>
        <Manage onChange={onChange} />
      </div>
    </details>
  );
}

function CompareFiles() {
  const { t, sources, fileRef } = useApp();
  const all = useMemo(() => (sources ?? []).flatMap((s) => s.files.map((f) => f.ref)), [sources]);
  // Until the user picks, default to the official before/after pair.
  const demo = all.includes("validation/V6a_before.xml") && all.includes("validation/V6b_after.xml");
  const [pickedOld, setOldRef] = useState<string | null | undefined>(undefined);
  const [pickedNew, setNewRef] = useState<string | null | undefined>(undefined);
  const oldRef = pickedOld !== undefined ? pickedOld : demo ? "validation/V6a_before.xml" : null;
  const newRef = pickedNew !== undefined ? pickedNew : demo ? "validation/V6b_after.xml" : fileRef;

  const ok = oldRef && newRef && oldRef !== newRef;
  const res = useApi<{ diff: Diff; before: AnalyzeResult | null; after: AnalyzeResult | null }>(
    ok ? `/api/diff?old=${enc(oldRef)}&new=${enc(newRef)}` : null,
  );
  const findingsOf = (x: AnalyzeResult | null | undefined) => (x && !isAnalysisError(x) ? x.findings : []);
  const hostsOf = (x: AnalyzeResult | null | undefined) => (x && !isAnalysisError(x) ? x.hosts : []);

  return (
    <div className="space-y-5">
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="text-sm">
          <span className="mb-1 block text-muted">{t("history.before")}</span>
          <FilePicker value={oldRef} onChange={setOldRef} ariaLabel={t("history.before")} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block text-muted">{t("history.after")}</span>
          <FilePicker value={newRef} onChange={setNewRef} ariaLabel={t("history.after")} />
        </label>
      </div>
      {res.loading && <Loading />}
      {res.error && <ErrorBox message={res.error} />}
      {res.data && (
        <DiffView
          diff={res.data.diff}
          beforeFindings={findingsOf(res.data.before)}
          afterFindings={findingsOf(res.data.after)}
          beforeHosts={hostsOf(res.data.before)}
          afterHosts={hostsOf(res.data.after)}
        />
      )}
    </div>
  );
}

function Manage({ onChange }: { onChange: () => void }) {
  const { t, lang, fileRef } = useApp();
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const sourceId = fileRef ? fileRef.slice(0, fileRef.lastIndexOf("/")) : null;

  const run = async (url: string, body: unknown) => {
    setBusy(true);
    setError(null);
    setOutput(null);
    try {
      const r = await postJson<{ code: number; output: string }>(url, body);
      setOutput(r.output || "OK");
      onChange();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <h3 className="text-lg font-semibold">{t("history.manage")}</h3>
      <p className="mt-1 text-sm text-muted">{t("history.manageText")}</p>
      <div className="mt-4 flex flex-wrap gap-3">
        <Button kind="primary" disabled={busy || !fileRef} onClick={() => run("/api/history/add", { files: [fileRef], lang })}>
          {t("history.addCurrent")}
        </Button>
        <Button disabled={busy || !sourceId} onClick={() => run("/api/history/add", { source: sourceId, lang })}>
          {t("history.addSource")}
        </Button>
        <Button kind="danger" disabled={busy} onClick={() => setConfirming(true)} className="sm:ml-auto">
          {t("history.clear")}
        </Button>
      </div>
      {fileRef && <p className="mt-2 font-mono text-xs text-faint">{fileRef}</p>}
      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}
      {output && (
        <div className="mt-4">
          <Label>netcheck</Label>
          <div className="mt-2">
            <Pre>{output}</Pre>
          </div>
        </div>
      )}

      {confirming && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-night/80 p-4" role="dialog" aria-modal="true" aria-labelledby="clear-title">
          <div className="w-full max-w-md rounded-2xl border border-coral/50 bg-surface p-6">
            <h3 id="clear-title" className="text-2xl font-semibold tracking-[-0.03em]">
              {t("history.clearTitle")}
            </h3>
            <p className="mt-2 text-sm text-ink/90">{t("history.clearText")}</p>
            <div className="mt-6 flex justify-end gap-3">
              <Button autoFocus onClick={() => setConfirming(false)}>
                {t("common.cancel")}
              </Button>
              <Button
                kind="danger"
                onClick={() => {
                  setConfirming(false);
                  run("/api/history/clear", { confirm: true });
                }}
              >
                {t("history.clearYes")}
              </Button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
