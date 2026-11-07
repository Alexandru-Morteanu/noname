"use client";

import { useRef, useState } from "react";
import { sourceLabel } from "@/components/FilePicker";
import { Button, buttonClass, Card, ErrorBox, Label, PageHeader, Pre, ScoreChip } from "@/components/ui";
import { enc, postJson } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { SEVERITY_COLOR } from "@/lib/score";
import type { Severity } from "@/lib/types";

interface ExportResult {
  ok: boolean;
  source: string;
  findings: Record<string, string>[];
  scores: Record<string, string>[];
  output: string;
}
interface ValidateResult {
  pass: boolean;
  rows: { matched: number; expected: number; missing: number; extra: number } | null;
  scores: { matched: number; expected: number } | null;
  problems: string[];
  output: string;
}

export default function ResultsPage() {
  const { t, sources, fileRef, refreshSources } = useApp();
  const [picked, setSource] = useState<string | null>(null);
  const [exp, setExp] = useState<ExportResult | null>(null);
  const [val, setVal] = useState<ValidateResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Until the user picks a set, use the set of the selected scan.
  const fromFile = fileRef ? fileRef.slice(0, fileRef.lastIndexOf("/")) : null;
  const source = picked ?? fromFile ?? sources?.[0]?.id ?? null;

  const current = sources?.find((s) => s.id === source) ?? null;

  const choose = (id: string) => {
    setSource(id);
    setExp(null);
    setVal(null);
    setError(null);
  };

  const act = async (kind: "export" | "validate") => {
    if (!source) return;
    setBusy(kind);
    setError(null);
    try {
      if (kind === "export") setExp(await postJson<ExportResult>("/api/export", { source }));
      else setVal(await postJson<ValidateResult>("/api/validate", { source }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`06 — ${t("nav.results")}`} title={t("results.title")} accent={t("results.accent")} subtitle={t("results.subtitle")} />

      <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
        <Card>
          <label className="block text-sm">
            <span className="mb-1 block text-muted">{t("results.set")}</span>
            <select
              value={source ?? ""}
              onChange={(e) => choose(e.target.value)}
              className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2.5 text-sm outline-none focus:border-accent"
            >
              {(sources ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {sourceLabel(s, t)} · {s.files.length === 1 ? t("results.file1") : t("results.files", { n: s.files.length })}
                </option>
              ))}
            </select>
          </label>
          {current && current.files.length === 0 && <p className="mt-3 text-sm text-amber">{t("results.empty")}</p>}
          <div className="mt-5 flex flex-wrap gap-3">
            <Button kind="primary" disabled={!current?.files.length || busy !== null} onClick={() => act("export")}>
              {busy === "export" ? t("common.loading") : t("results.generate")}
            </Button>
            <Button disabled={!current?.hasExpected || busy !== null} onClick={() => act("validate")}>
              {busy === "validate" ? t("common.loading") : t("results.validate")}
            </Button>
          </div>
          {current && !current.hasExpected && <p className="mt-3 text-xs text-muted">{t("results.noExpected")}</p>}
          <p className="mt-5 rounded-xl border border-warm/30 bg-warm/5 p-3 text-xs text-ink/85">{t("results.note")}</p>
        </Card>

        <Upload
          onDone={async (id) => {
            await refreshSources();
            choose(id);
          }}
        />
      </div>

      {error && <ErrorBox message={error} />}

      {val && (
        <Card className={val.pass ? "border-safe/50" : "border-coral/50"}>
          <div className={`text-2xl font-semibold tracking-[-0.03em] ${val.pass ? "text-safe" : "text-coral"}`}>
            {val.pass ? `✓ ${t("results.pass")}` : `✕ ${t("results.fail")}`}
          </div>
          <div className="mt-2 flex flex-wrap gap-4 text-sm">
            {val.rows && <span>{t("results.rowsMatched", { a: val.rows.matched, b: val.rows.expected })}</span>}
            {val.scores && <span>{t("results.scoresMatched", { a: val.scores.matched, b: val.scores.expected })}</span>}
          </div>
          {val.problems.length > 0 && (
            <div className="mt-3">
              <Pre>{val.problems.join("\n")}</Pre>
            </div>
          )}
          {!val.rows && (
            <div className="mt-3">
              <Pre>{val.output}</Pre>
            </div>
          )}
        </Card>
      )}

      {exp && (
        <div className="grid gap-6 lg:grid-cols-[1fr_2fr]">
          <Card>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-xl font-semibold tracking-[-0.02em]">scores.csv</h2>
              <a className={buttonClass()} href={`/api/export/download?source=${enc(exp.source)}&kind=scores`}>
                ↓ CSV
              </a>
            </div>
            <table className="mt-4 w-full text-sm">
              <thead className="text-left text-xs uppercase tracking-wider text-muted">
                <tr>
                  <th className="py-1.5 font-semibold">file</th>
                  <th className="py-1.5 font-semibold">network_score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {exp.scores.map((r) => (
                  <tr key={r.file}>
                    <td className="py-1.5 pr-2 font-mono text-xs">{r.file}</td>
                    <td className="py-1.5">
                      <ScoreChip score={r.network_score} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
          <Card>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-xl font-semibold tracking-[-0.02em]">
                findings.csv <span className="text-base text-muted">({exp.findings.length})</span>
              </h2>
              <a className={buttonClass()} href={`/api/export/download?source=${enc(exp.source)}&kind=findings`}>
                ↓ CSV
              </a>
            </div>
            <div className="mt-4 max-h-[32rem] overflow-auto">
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-surface text-left text-xs uppercase tracking-wider text-muted">
                  <tr>
                    {["file", "ip", "port", "finding_code", "severity"].map((h) => (
                      <th key={h} className="py-1.5 pr-3 font-semibold">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {exp.findings.map((r, i) => (
                    <tr key={i}>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.file}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.ip}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.port}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.finding_code}</td>
                      <td className="py-1.5">
                        <span
                          className="rounded-full px-2 py-0.5 font-mono text-xs font-bold text-night"
                          style={{ background: SEVERITY_COLOR[r.severity as Severity] ?? "#8b93b8" }}
                        >
                          {r.severity}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <div className="lg:col-span-2">
            <Label>netcheck export</Label>
            <div className="mt-2">
              <Pre>{exp.output}</Pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function Upload({ onDone }: { onDone: (sourceId: string) => void }) {
  const { t } = useApp();
  const input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [name, setName] = useState("");
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [rejected, setRejected] = useState<{ name: string; reason: string }[]>([]);
  const [error, setError] = useState<string | null>(null);

  const send = async () => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const form = new FormData();
      if (name.trim()) form.set("set", name.trim());
      files.forEach((f) => form.append("files", f));
      const r = await fetch("/api/upload", { method: "POST", body: form });
      const data = await r.json();
      if (!r.ok) throw new Error(data?.error ?? `HTTP ${r.status}`);
      setMsg(t("results.uploaded", { n: data.saved.length, set: data.set }));
      setRejected(data.rejected ?? []);
      setFiles([]);
      if (data.saved.length) onDone(data.sourceId);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <h2 className="text-xl font-semibold tracking-[-0.02em]">{t("results.upload")}</h2>
      <button
        type="button"
        onClick={() => input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDrag(true);
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          setFiles(Array.from(e.dataTransfer.files));
        }}
        className={`mt-4 w-full rounded-2xl border-2 border-dashed border-line-2 p-8 text-center text-sm transition-colors ${
          drag ? "border-warm bg-warm/10" : "border-line hover:border-warm/60"
        }`}
      >
        <span className="text-muted">{files.length ? t("results.chosen", { n: files.length }) : t("results.drop")}</span>
      </button>
      <input
        ref={input}
        type="file"
        multiple
        accept=".xml,.csv"
        className="hidden"
        onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
      />
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="min-w-0 flex-1 text-sm">
          <span className="mb-1 block text-muted">{t("results.setName")}</span>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="test-set"
            pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,63}"
            className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2 font-mono text-sm outline-none focus:border-accent"
          />
        </label>
        <Button kind="primary" disabled={!files.length || busy} onClick={send}>
          {busy ? t("common.loading") : t("results.uploadBtn")}
        </Button>
      </div>
      {msg && <p className="mt-3 text-sm text-safe">{msg}</p>}
      {rejected.length > 0 && (
        <div className="mt-2 text-xs text-coral">
          {t("results.rejected")}: {rejected.map((r) => `${r.name} (${r.reason})`).join(", ")}
        </div>
      )}
      {error && (
        <div className="mt-3">
          <ErrorBox message={error} />
        </div>
      )}
    </Card>
  );
}
