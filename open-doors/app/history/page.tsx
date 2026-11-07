"use client";

import { useMemo, useState } from "react";
import { DiffView } from "@/components/DiffView";
import { FilePicker } from "@/components/FilePicker";
import { ScoreTrend } from "@/components/ScoreTrend";
import { Button, Card, Empty, ErrorBox, Label, Loading, PageHeader, Pre, ScoreChip } from "@/components/ui";
import { enc, postJson, useApi } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { formatDate } from "@/lib/i18n";
import { isAnalysisError, type AnalyzeResult, type Diff, type HistoryEntry, type HistoryRecord } from "@/lib/types";

type Tab = "history" | "files";

export default function HistoryPage() {
  const { t } = useApp();
  const list = useApi<HistoryEntry[]>("/api/history");
  const [tab, setTab] = useState<Tab>("history");

  return (
    <div className="space-y-8">
      <PageHeader eyebrow={`04 — ${t("nav.history")}`} title={t("history.title")} accent={t("history.accent")} subtitle={t("history.subtitle")} />
      {list.loading && !list.data && <Loading />}
      {list.error && <ErrorBox message={list.error} onRetry={list.reload} />}
      {list.data && <Trend entries={list.data} />}

      <section>
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-2xl font-semibold tracking-[-0.03em]">{t("history.compare")}</h2>
          <div className="inline-flex gap-1 rounded-full border border-line-2 bg-surface p-1 text-sm font-semibold" role="tablist">
            {(["history", "files"] as const).map((k) => (
              <button
                key={k}
                role="tab"
                aria-selected={tab === k}
                onClick={() => setTab(k)}
                className={`h-9 rounded-full px-4 ${tab === k ? "bg-ink text-night" : "text-muted hover:text-ink"}`}
              >
                {k === "history" ? t("history.tabHistory") : t("history.tabFiles")}
              </button>
            ))}
          </div>
        </div>
        {tab === "history" ? list.data && <CompareHistory entries={list.data} /> : <CompareFiles />}
      </section>

      <Manage onChange={list.reload} />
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

function NetworkSelect({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: string[] }) {
  const { t } = useApp();
  return (
    <label className="flex items-center gap-2 text-sm">
      <span className="text-muted">{t("history.network")}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-2xl border border-line-2 bg-surface-2 px-3 py-1.5 font-mono text-sm outline-none focus:border-accent"
      >
        {options.map((n) => (
          <option key={n} value={n}>
            {n}
          </option>
        ))}
      </select>
    </label>
  );
}

function Trend({ entries }: { entries: HistoryEntry[] }) {
  const { t, lang } = useApp();
  const { byNet, preferred } = useNetworks(entries);
  const [net, setNet] = useState<string | null>(null);
  const network = net && byNet.has(net) ? net : preferred;

  if (!entries.length || !network) return <Empty title={t("history.empty")} />;
  const rows = byNet.get(network) ?? [];

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-2xl font-semibold tracking-[-0.03em]">{t("history.trend")}</h2>
        <NetworkSelect value={network} onChange={setNet} options={[...byNet.keys()]} />
      </div>
      <div className="mt-4">
        <ScoreTrend entries={rows} lang={lang} label={`${t("history.trend")} ${network}`} />
      </div>
      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-xs uppercase tracking-wider text-muted">
            <tr>
              <th className="py-2 pr-4 font-semibold">{t("history.date")}</th>
              <th className="py-2 pr-4 font-semibold">{t("history.file")}</th>
              <th className="py-2 pr-4 font-semibold">{t("history.score")}</th>
              <th className="py-2 font-semibold">{t("history.findings")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {[...rows].reverse().map((e) => (
              <tr key={e.id}>
                <td className="py-2 pr-4 whitespace-nowrap">{formatDate(e.scanned_at, lang)}</td>
                <td className="py-2 pr-4 font-mono text-xs">{e.file}</td>
                <td className="py-2 pr-4">
                  <ScoreChip score={e.score} />
                </td>
                <td className="py-2">{e.findings}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function CompareHistory({ entries }: { entries: HistoryEntry[] }) {
  const { t, lang } = useApp();
  const { byNet, preferred } = useNetworks(entries);
  const [net, setNet] = useState<string | null>(null);
  const network = net && byNet.has(net) ? net : preferred;
  const rows = network ? byNet.get(network) ?? [] : [];
  // The user's picks, valid only while they still exist; otherwise the last two scans.
  const [picked, setPicked] = useState<{ old?: string; new?: string }>({});
  const has = (id?: string) => Boolean(id && rows.some((e) => e.id === id));
  const oldId = has(picked.old) ? picked.old! : rows.at(-2)?.id ?? null;
  const newId = has(picked.new) ? picked.new! : rows.at(-1)?.id ?? null;
  const setOldId = (id: string) => setPicked((p) => ({ ...p, old: id }));
  const setNewId = (id: string) => setPicked((p) => ({ ...p, new: id }));

  const ok = oldId && newId && oldId !== newId;
  const res = useApi<{ diff: Diff; oldRecord: HistoryRecord | null; newRecord: HistoryRecord | null }>(
    ok ? `/api/history/diff?old=${enc(oldId)}&new=${enc(newId)}&network=${enc(network!)}` : null,
  );

  if (!network || rows.length < 2) return <Empty title={t("history.needTwo")} text={t("history.manageText")} />;

  const option = (e: HistoryEntry) => `${e.file} · ${e.score}/100 · ${formatDate(e.scanned_at, lang)}`;
  return (
    <div className="space-y-5">
      <Card className="flex flex-wrap items-end gap-4">
        <NetworkSelect value={network} onChange={setNet} options={[...byNet.keys()]} />
        {(
          [
            [t("history.old"), oldId, setOldId],
            [t("history.new"), newId, setNewId],
          ] as const
        ).map(([label, value, set]) => (
          <label key={label} className="min-w-0 flex-1 text-sm">
            <span className="mb-1 block text-muted">{label}</span>
            <select
              value={value ?? ""}
              onChange={(e) => set(e.target.value)}
              className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent"
            >
              {rows.map((e) => (
                <option key={e.id} value={e.id}>
                  {option(e)}
                </option>
              ))}
            </select>
          </label>
        ))}
      </Card>
      {res.loading && <Loading />}
      {res.error && <ErrorBox message={res.error} />}
      {res.data && (
        <DiffView
          diff={res.data.diff}
          beforeFindings={res.data.oldRecord?.findings ?? res.data.diff.resolved_findings}
          afterFindings={res.data.newRecord?.findings ?? res.data.diff.new_findings}
          beforeHosts={res.data.oldRecord?.hosts ?? []}
          afterHosts={res.data.newRecord?.hosts ?? []}
        />
      )}
    </div>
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
      <Card className="grid gap-4 sm:grid-cols-2">
        <label className="text-sm">
          <span className="mb-1 block text-muted">{t("history.before")}</span>
          <FilePicker value={oldRef} onChange={setOldRef} ariaLabel={t("history.before")} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block text-muted">{t("history.after")}</span>
          <FilePicker value={newRef} onChange={setNewRef} ariaLabel={t("history.after")} />
        </label>
      </Card>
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
    <Card>
      <h2 className="text-2xl font-semibold tracking-[-0.03em]">{t("history.manage")}</h2>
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
    </Card>
  );
}
