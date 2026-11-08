"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { DiffView } from "@/components/DiffView";
import { FilePicker } from "@/components/FilePicker";
import { Button, buttonClass, Card, ErrorBox, Label, Loading, PageHeader, Pre } from "@/components/ui";
import { enc, postJson, useApi } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { byRisk } from "@/lib/client/doors";
import { type TKey } from "@/lib/i18n";
import { bandOf, BAND_COLOR } from "@/lib/score";
import { findingKey, isAnalysisError, type AnalyzeResult, type Diff, type HistoryEntry, type HistoryRecord, type Lang } from "@/lib/types";

/*
 * History, made for someone who knows nothing about networks (think: a grandparent).
 * Big text, whole sentences, no axes and no technical words:
 *   1. one sentence: is the home safer than at the start? Start → now, as big numbers and a bar;
 *   2. "what changed since last time", as a short list in plain words;
 *   3. every check as a big card ("Today, at 00:04 · Better by 55 points"); tap it for its changes;
 *   4. the technical tools (compare two files, add to / clear the history) folded away at the bottom.
 * Every number comes from netcheck (history list / history diff).
 */

type T = ReturnType<typeof useApp>["t"];

function netLabel(n: string, t: T) {
  if (n === "default") return t("history.net.default");
  const m = /^(\d+\.\d+\.\d+)\.0\/24$/.exec(n);
  return m ? t("history.net.lan", { prefix: m[1] }) : n;
}

/** "Today, at 00:04" / "Yesterday, at 23:10" / "7 November, at 22:58". */
function when(ts: number | null, lang: Lang, t: T) {
  if (!ts) return "–";
  const locale = lang === "ro" ? "ro-RO" : "en-GB";
  const d = new Date(ts * 1000);
  const day = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const days = Math.round((day(new Date()) - day(d)) / 86_400_000);
  const time = d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
  const date =
    days === 0
      ? t("history.s.today")
      : days === 1
        ? t("history.s.yesterday")
        : d.toLocaleDateString(locale, { day: "numeric", month: "long" });
  return t("history.s.at", { day: date, time });
}

/** "55 de" in Romanian (numbers whose last two digits are 00 or 20-99 take "de"), plain otherwise. */
function points(n: number, lang: Lang) {
  return lang === "ro" && (n % 100 === 0 || n % 100 >= 20) ? `${n} de` : String(n);
}

/** A thick bar from 0 to 100 in the traffic-light colour of the score. */
function ScoreBar({ score, className = "" }: { score: number; className?: string }) {
  return (
    <div className={`h-3 overflow-hidden rounded-full bg-surface-2 ${className}`} aria-hidden>
      <div className="h-full rounded-full transition-[width] duration-700" style={{ width: `${Math.max(2, score)}%`, background: BAND_COLOR[bandOf(score)] }} />
    </div>
  );
}

export default function HistoryPage() {
  const { t } = useApp();
  const list = useApi<HistoryEntry[]>("/api/history");

  return (
    <div className="space-y-8">
      <PageHeader eyebrow={`04 — ${t("nav.history")}`} title={t("history.title")} accent={t("history.accent")} subtitle={t("history.subtitle")} />
      {list.loading && !list.data && <Loading />}
      {list.error && <ErrorBox message={list.error} onRetry={list.reload} />}
      {list.data && (list.data.length ? <SimpleHistory entries={list.data} /> : <EmptyHistory onAdded={list.reload} />)}
      <Advanced onChange={list.reload} />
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

function SimpleHistory({ entries }: { entries: HistoryEntry[] }) {
  const { t, href, lang } = useApp();
  const { byNet, preferred } = useNetworks(entries);
  const [net, setNet] = useState<string | null>(null);
  const network = net && byNet.has(net) ? net : preferred;
  const rows = network ? (byNet.get(network) ?? []) : [];
  const [open, setOpen] = useState<string | null>(null);
  if (!network || !rows.length) return null;

  const first = rows[0];
  const last = rows[rows.length - 1];
  const prev = rows.length > 1 ? rows[rows.length - 2] : null;
  const change = last.score - first.score;
  const color = BAND_COLOR[bandOf(last.score)];
  const headline =
    rows.length === 1 ? t("history.s.one") : change > 0 ? t("history.s.better") : change < 0 ? t("history.s.worse") : t("history.s.same");

  return (
    <>
      {byNet.size > 1 && (
        <div className="flex flex-wrap items-center gap-3" role="tablist" aria-label={t("history.network")}>
          <span className="text-lg text-muted">{t("history.network")}:</span>
          {[...byNet.keys()].map((n) => (
            <button
              key={n}
              role="tab"
              aria-selected={n === network}
              onClick={() => {
                setNet(n);
                setOpen(null);
              }}
              className={`od-btn h-12 rounded-full border px-5 text-base font-semibold ${n === network ? "border-ink bg-ink text-night" : "border-line-2 text-ink"}`}
            >
              {netLabel(n, t)}
            </button>
          ))}
        </div>
      )}

      {/* 1 · the answer, in one sentence */}
      <Card className="p-6 sm:p-10">
        <h2 className="text-[clamp(28px,3.6vw,46px)] font-semibold leading-tight tracking-[-0.035em]">{headline}</h2>

        <div className="mt-8 flex flex-wrap items-end gap-x-10 gap-y-6">
          {rows.length > 1 && (
            <>
              <div>
                <p className="text-lg text-muted">{t("history.s.start")}</p>
                <p className="mt-1 text-6xl font-semibold tabular-nums tracking-[-0.05em] text-muted">
                  {first.score}
                  <span className="ml-2 text-xl font-medium tracking-normal">{t("history.s.of100")}</span>
                </p>
              </div>
              <span className="mb-4 text-4xl text-muted" aria-hidden>
                →
              </span>
            </>
          )}
          <div>
            <p className="text-lg text-muted">{t("history.s.now")}</p>
            <p className="mt-1 text-7xl font-semibold tabular-nums tracking-[-0.05em]" style={{ color }}>
              {last.score}
              <span className="ml-2 text-xl font-medium tracking-normal text-muted">{t("history.s.of100")}</span>
            </p>
          </div>
        </div>
        <ScoreBar score={last.score} className="mt-6 h-5" />
        <p className="mt-3 text-lg font-semibold" style={{ color }}>
          {t(`band.${bandOf(last.score)}`)}
        </p>

        <p className="mt-6 text-xl leading-relaxed">
          {rows.length > 1 ? t("history.s.doorsWere", { a: first.findings, b: last.findings }) : t("history.s.doorsNow", { n: last.findings })}
        </p>
        {rows.length === 1 && <p className="mt-2 text-lg text-muted">{t("history.s.oneHint")}</p>}

        <div className="mt-8 flex flex-wrap gap-3">
          <Link href={href("/scan")} className={`${buttonClass("accent")} !h-14 !px-7 !text-lg`}>
            ↻ {t("home.checkAgain")}
          </Link>
          {last.findings > 0 && (
            <Link href={href("/doors")} className={`${buttonClass()} !h-14 !px-7 !text-lg`}>
              {t("history.s.seeDoors")} →
            </Link>
          )}
        </div>
      </Card>

      {/* 2 · what changed since last time */}
      {prev && (
        <Card className="p-6 sm:p-8">
          <h2 className="text-2xl font-semibold tracking-[-0.03em] sm:text-3xl">{t("history.s.lastTime")}</h2>
          <p className="mt-1 text-lg text-muted">
            {when(prev.scanned_at, lang, t)} → {when(last.scanned_at, lang, t)}
          </p>
          <Changes network={network} older={prev} newer={last} />
        </Card>
      )}

      {/* 3 · every check, newest first */}
      <section>
        <h2 className="text-2xl font-semibold tracking-[-0.03em] sm:text-3xl">{t("history.s.list")}</h2>
        {rows.length > 1 && <p className="mt-1 text-lg text-muted">{t("history.s.listHint")}</p>}
        <ol className="mt-5 space-y-4">
          {[...rows].reverse().map((e) => {
            const i = rows.indexOf(e);
            const before = i > 0 ? rows[i - 1] : null;
            return <CheckCard key={e.id} entry={e} before={before} network={network} open={open === e.id} onToggle={() => setOpen(open === e.id ? null : e.id)} />;
          })}
        </ol>
      </section>
    </>
  );
}

function CheckCard({
  entry,
  before,
  network,
  open,
  onToggle,
}: {
  entry: HistoryEntry;
  before: HistoryEntry | null;
  network: string;
  open: boolean;
  onToggle: () => void;
}) {
  const { t, lang } = useApp();
  const d = before ? entry.score - before.score : 0;
  const sentence = !before
    ? t("history.s.first")
    : d > 0
      ? t("history.s.up", { d: points(d, lang) })
      : d < 0
        ? t("history.s.down", { d: points(-d, lang) })
        : t("history.s.flat");
  const tone = !before || d === 0 ? "text-muted" : d > 0 ? "text-safe" : "text-coral";
  const color = BAND_COLOR[bandOf(entry.score)];
  const inner = (
    <>
      <div className="flex items-start justify-between gap-3">
        <p className="text-xl font-semibold">{when(entry.scanned_at, lang, t)}</p>
        {before && (
          <span className={`flex h-10 w-10 flex-none items-center justify-center rounded-full border border-line-2 text-muted transition-transform ${open ? "rotate-180" : ""}`} aria-hidden>
            ▾
          </span>
        )}
      </div>
      <div className="mt-1 flex items-end justify-between gap-4">
        <p className={`min-w-0 text-lg font-medium ${tone}`}>
          {before && d !== 0 ? (d > 0 ? "▲ " : "▼ ") : ""}
          {sentence}
        </p>
        <p className="flex-none text-right">
          <span className="text-5xl font-semibold tabular-nums tracking-[-0.05em]" style={{ color }}>
            {entry.score}
          </span>
          <span className="ml-1 text-base text-muted">{t("history.s.of100")}</span>
        </p>
      </div>
      <ScoreBar score={entry.score} className="mt-4" />
    </>
  );

  return (
    <li className={`rounded-3xl border bg-surface ${open ? "border-accent" : "border-line"}`}>
      {before ? (
        <button type="button" onClick={onToggle} aria-expanded={open} className="w-full rounded-3xl p-5 text-left hover:bg-surface-2/60 sm:p-6">
          {inner}
        </button>
      ) : (
        <div className="p-5 sm:p-6">{inner}</div>
      )}
      {open && before && (
        <div className="border-t border-line px-5 pb-6 sm:px-6">
          <Changes network={network} older={before} newer={entry} />
        </div>
      )}
    </li>
  );
}

/** Doors closed, new doors and new devices between two checks, as plain sentences. */
function Changes({ network, older, newer }: { network: string; older: HistoryEntry; newer: HistoryEntry }) {
  const { t, lang, titleOf, catalog } = useApp();
  const res = useApi<{ diff: Diff; oldRecord: HistoryRecord | null; newRecord: HistoryRecord | null }>(
    `/api/history/diff?old=${enc(older.id)}&new=${enc(newer.id)}&network=${enc(network)}`,
  );
  if (res.loading && !res.data) return <Loading />;
  if (res.error) return <div className="mt-4"><ErrorBox message={res.error} /></div>;
  const d = res.data?.diff;
  if (!d) return null;

  const device = (ip: string, rec: HistoryRecord | null | undefined) => {
    const h = rec?.hosts.find((x) => x.ip === ip);
    return h?.hostname ?? (h ? catalog?.devices[h.device_type]?.[lang] : null) ?? ip;
  };
  const items: { key: string; icon: string; tone: string; text: string; where: string }[] = [
    ...byRisk(d.resolved_findings).map((f) => ({
      key: `c-${findingKey(f)}`,
      icon: "✓",
      tone: "bg-safe/15 text-safe",
      text: `${t("history.s.closed")}: ${titleOf(f.code)}`,
      where: device(f.ip, res.data?.oldRecord),
    })),
    ...byRisk(d.new_findings).map((f) => ({
      key: `n-${findingKey(f)}`,
      icon: "!",
      tone: "bg-coral/15 text-coral",
      text: `${t("history.s.opened")}: ${titleOf(f.code)}`,
      where: device(f.ip, res.data?.newRecord),
    })),
    ...d.new_devices.map((x) => ({
      key: `d-${x.ip}`,
      icon: "+",
      tone: "bg-accent/15 text-accent-text",
      text: t("history.s.newDevice"),
      where: x.hostname ?? catalog?.devices[x.device_type]?.[lang] ?? x.ip,
    })),
  ];

  // The same kind of door on the same device (e.g. a camera's two video ports) is one line: "(2 doors)".
  const grouped = new Map<string, (typeof items)[number] & { n: number }>();
  for (const it of items) {
    const k = `${it.text}|${it.where}`;
    const g = grouped.get(k);
    if (g) g.n += 1;
    else grouped.set(k, { ...it, n: 1 });
  }

  if (!items.length) return <p className="mt-5 text-lg text-muted">{t("history.s.nothingNew")}</p>;
  return (
    <ul className="mt-5 space-y-4">
      {[...grouped.values()].map((it) => (
        <li key={it.key} className="flex items-start gap-4">
          <span className={`mt-0.5 flex h-9 w-9 flex-none items-center justify-center rounded-full text-lg font-bold ${it.tone}`} aria-hidden>
            {it.icon}
          </span>
          <span className="min-w-0">
            <span className="block text-lg leading-snug text-ink">
              {it.text}
              {it.n > 1 && <span className="text-muted"> {t("history.s.times", { n: it.n })}</span>}
            </span>
            <span className="block text-base text-muted">{t("history.s.on", { device: it.where })}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function EmptyHistory({ onAdded }: { onAdded: () => void }) {
  const { t, href, fileRef, lang } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const steps: TKey[] = ["history.step1", "history.step2", "history.step3"];
  return (
    <Card className="p-6 text-center sm:p-10">
      <h2 className="text-3xl font-semibold tracking-[-0.03em] sm:text-4xl">{t("history.emptyTitle")}</h2>
      <p className="mx-auto mt-3 max-w-xl text-lg text-muted">{t("history.emptyText")}</p>
      <ol className="mx-auto mt-8 grid max-w-3xl gap-4 sm:grid-cols-3">
        {steps.map((k, i) => (
          <li key={k} className="rounded-2xl border border-line p-5 text-left">
            <span className="flex h-10 w-10 items-center justify-center rounded-full border border-line-2 text-lg font-semibold text-muted">{i + 1}</span>
            <p className="mt-3 text-lg font-medium">{t(k)}</p>
          </li>
        ))}
      </ol>
      <div className="mt-8 flex flex-wrap justify-center gap-3">
        <Link href={href("/scan")} className={`${buttonClass("accent")} !h-14 !px-7 !text-lg`}>
          {t("nav.scan")}
        </Link>
        {fileRef && (
          <Button
            className="!h-14 !px-7 !text-lg"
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

/* ---- the technical tools, folded away ---- */

function Advanced({ onChange }: { onChange: () => void }) {
  const { t } = useApp();
  return (
    <details className="group rounded-3xl border border-line">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-4 px-5 py-4 text-muted sm:px-6">
        <span>
          <span className="block text-base font-semibold">{t("history.more")}</span>
          <span className="mt-0.5 block text-sm">{t("history.moreText")}</span>
        </span>
        <span className="flex h-9 w-9 flex-none items-center justify-center rounded-full border border-line-2 transition-transform group-open:rotate-180" aria-hidden>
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
