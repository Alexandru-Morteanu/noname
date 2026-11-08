"use client";

import { useEffect, useRef, useState } from "react";
import { sourceLabel } from "@/components/FilePicker";
import { Button, buttonClass, Card, ErrorBox, PageHeader, Pre, ScoreChip } from "@/components/ui";
import { enc, postJson } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";
import { useStored } from "@/lib/client/storage";
import type { TKey } from "@/lib/i18n";
import { SEVERITY_COLOR } from "@/lib/score";
import type { Severity } from "@/lib/types";

/*
 * Results (FR-15) as four steps:
 *   1. the test (scan .xml files)   2. the answer key (expected_*.csv)
 *   3. run the test  -> netcheck export   -> findings.csv + scores.csv to download
 *   4. check         -> netcheck validate -> PASS / FAIL, row by row and score by score
 * Both boxes upload into the same set folder, which is exactly what `netcheck validate FOLDER` reads.
 */

type Zone = "test" | "answers";
type Kind = "scan" | "findings" | "scores";

interface UploadResult {
  set: string;
  sourceId: string;
  saved: { name: string; stored: string; kind: Kind }[];
  rejected: { name: string; reason: string; code?: string }[];
}
interface ZoneNote {
  added: number;
  toKey: string[];
  rejected: { name: string; reason: string }[];
}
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
  missing: string[][];
  extra: string[][];
  scoreMismatch: { file: string; expected: string; got: string }[];
  expectedScores: Record<string, string>;
  output: string;
}

const WHY = new Set(["type", "size", "taken", "notKey", "keyInTest", "twice"]);
const FINDING_COLS = ["file", "ip", "port", "finding_code", "severity"] as const;
const PER_UPLOAD = 100;

export default function ResultsPage() {
  const { t, sources, refreshSources } = useApp();
  // The open set survives a trip to another page; "" means none.
  const [stored, store] = useStored("od:results-set");
  const current = sources?.find((s) => s.id === stored) ?? null;
  const locked = current !== null && current.kind !== "upload";

  const [answers, setAnswers] = useState<ExportResult | null>(null);
  const [check, setCheck] = useState<(ValidateResult & { source: string }) | null>(null);
  const [busy, setBusy] = useState<Zone | "run" | "check" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notes, setNotes] = useState<Partial<Record<Zone, ZoneNote>>>({});

  // Results only count for the set they were made from.
  const ans = answers && answers.source === current?.id ? answers : null;
  const chk = check && check.source === current?.id && ans ? check : null;
  const canRun = Boolean(current?.files.length);
  const canCheck = Boolean(ans && current?.hasExpected);

  // A file dropped next to a box must not make the browser open it instead.
  useEffect(() => {
    const stop = (e: DragEvent) => e.preventDefault();
    window.addEventListener("dragover", stop);
    window.addEventListener("drop", stop);
    return () => {
      window.removeEventListener("dragover", stop);
      window.removeEventListener("drop", stop);
    };
  }, []);

  const choose = (id: string | null) => {
    store(id ?? "");
    setAnswers(null);
    setCheck(null);
    setNotes({});
    setError(null);
  };

  const upload = async (zone: Zone, picked: File[]) => {
    const keep: File[] = [];
    const note: ZoneNote = { added: 0, toKey: [], rejected: [] };
    for (const f of picked) {
      if (f.name.startsWith(".")) continue; // .DS_Store and friends
      if (/\.(xml|csv)$/i.test(f.name)) keep.push(f);
      else note.rejected.push({ name: f.name, reason: t("results.why.type") });
    }
    if (!keep.length) {
      setNotes((n) => ({ ...n, [zone]: note }));
      return;
    }
    setBusy(zone);
    setError(null);
    try {
      // Add to the open uploaded set; a built-in set (or none) starts a new one.
      let set = current?.kind === "upload" ? (current.set ?? null) : null;
      let sourceId = current?.id ?? null;
      let scans = false;
      for (let i = 0; i < keep.length; i += PER_UPLOAD) {
        const form = new FormData();
        form.set("role", zone);
        if (set) form.set("set", set);
        keep.slice(i, i + PER_UPLOAD).forEach((f) => form.append("files", f));
        const r = await fetch("/api/upload", { method: "POST", body: form });
        const data = (await r.json().catch(() => null)) as (UploadResult & { error?: string }) | null;
        if (!r.ok || !data) throw new Error(data?.error ?? `HTTP ${r.status}`);
        set = data.set;
        sourceId = data.sourceId;
        note.added += data.saved.length;
        if (zone === "test") note.toKey.push(...data.saved.filter((s) => s.kind !== "scan").map((s) => s.name));
        scans ||= data.saved.some((s) => s.kind === "scan");
        note.rejected.push(
          ...data.rejected.map((x) => ({
            name: x.name,
            reason: x.code && WHY.has(x.code) ? t(`results.why.${x.code}` as TKey) : x.reason,
          })),
        );
      }
      await refreshSources();
      if (sourceId !== current?.id) {
        store(sourceId ?? "");
        setAnswers(null);
        setNotes({});
      }
      if (scans) setAnswers(null); // new test files make old answers stale
      setCheck(null);
      setNotes((n) => ({ ...n, [zone]: note }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const run = async () => {
    if (!current) return;
    setBusy("run");
    setError(null);
    setCheck(null);
    try {
      setAnswers(await postJson<ExportResult>("/api/export", { source: current.id }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const verify = async () => {
    if (!current) return;
    setBusy("check");
    setError(null);
    try {
      const res = await postJson<ValidateResult>("/api/validate", { source: current.id });
      setCheck({ ...res, source: current.id });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const listed = (sources ?? []).filter((s) => s.files.length > 0 || s.id === current?.id);
  const nFiles = current?.files.length ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`06 — ${t("nav.results")}`} title={t("results.title")} accent={t("results.accent")} subtitle={t("results.subtitle")} />

      <div className="grid gap-6 lg:grid-cols-2">
        {/* 1 · the test */}
        <Card>
          <StepHead n={1} title={t("results.testTitle")} text={t("results.testText")} done={nFiles > 0} />
          <DropZone
            className="mt-5"
            text={t("results.testDrop")}
            accept=".xml,.csv"
            folder
            busy={busy === "test"}
            disabled={busy !== null}
            onFiles={(f) => upload("test", f)}
          />
          <ZoneFeedback note={notes.test} />
          {current && nFiles > 0 && (
            <div className="mt-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
                <span className="font-semibold">{nFiles === 1 ? t("results.inTest1") : t("results.inTest", { n: nFiles })}</span>
                <span className="font-mono text-xs text-muted">{sourceLabel(current, t)}</span>
              </div>
              <ul className="mt-2 flex max-h-32 flex-wrap gap-1.5 overflow-auto">
                {current.files.map((f) => (
                  <li key={f.ref} className="rounded-full border border-line-2 px-2.5 py-0.5 font-mono text-xs text-ink/85">
                    {f.name}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="mt-5 flex flex-wrap items-end gap-3 border-t border-line pt-4">
            <label className="min-w-0 flex-1 text-sm">
              <span className="mb-1 block text-muted">{t("results.existing")}</span>
              <select
                value={current?.id ?? ""}
                onChange={(e) => choose(e.target.value || null)}
                disabled={busy !== null}
                className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2.5 text-sm outline-none focus:border-accent"
              >
                <option value="">{t("results.existingNone")}</option>
                {listed.map((s) => (
                  <option key={s.id} value={s.id}>
                    {sourceLabel(s, t)} · {s.files.length === 1 ? t("results.file1") : t("results.files", { n: s.files.length })}
                  </option>
                ))}
              </select>
            </label>
            {current && (
              <Button disabled={busy !== null} onClick={() => choose(null)}>
                {t("results.newTest")}
              </Button>
            )}
          </div>
        </Card>

        {/* 2 · the answer key */}
        <Card>
          <StepHead n={2} title={t("results.keyTitle")} text={t("results.keyText")} done={Boolean(current?.hasExpected)} />
          {locked ? (
            <p className="mt-5 rounded-2xl border border-line bg-surface-2 p-4 text-sm text-muted">
              {current?.hasExpected ? t("results.keyBuiltIn") : t("results.keyLocked")}
            </p>
          ) : (
            <DropZone
              className="mt-5"
              text={t("results.keyDrop")}
              accept=".csv"
              busy={busy === "answers"}
              disabled={busy !== null}
              onFiles={(f) => upload("answers", f)}
            />
          )}
          <ZoneFeedback note={notes.answers} />
          <ul className="mt-4 space-y-2">
            {(["findings", "scores"] as const).map((k) => {
              const ok = Boolean(current?.expected?.[k]);
              return (
                <li key={k} className="flex items-center justify-between gap-3 rounded-2xl border border-line px-4 py-2.5 text-sm">
                  <span className="min-w-0">
                    <span className="font-mono text-xs text-ink">expected_{k}.csv</span>{" "}
                    <span className="text-muted">· {t(k === "findings" ? "results.keyFindings" : "results.keyScores")}</span>
                  </span>
                  <span className={`flex-none font-semibold ${ok ? "text-safe" : "text-faint"}`}>
                    {ok ? `✓ ${t("results.keyReady")}` : t("results.keyMissing")}
                  </span>
                </li>
              );
            })}
          </ul>
        </Card>
      </div>

      {/* 3 · run   4 · check */}
      <Card>
        <div className="grid gap-8 md:grid-cols-2 md:gap-0 md:divide-x md:divide-line">
          <div className="md:pr-6">
            <StepHead n={3} title={t("results.runTitle")} text={t("results.runText")} done={Boolean(ans)} />
            <div className="mt-5 sm:pl-13">
              <Button kind="primary" disabled={!canRun || busy !== null} onClick={run}>
                {busy === "run" ? t("common.loading") : `▶ ${t("results.runBtn")}`}
              </Button>
              {!canRun && <p className="mt-2 text-xs text-muted">{t("results.runNeed")}</p>}
              {ans && (
                <div className="mt-3">
                  <p className="text-sm text-safe">✓ {t("results.runDone", { rows: ans.findings.length, files: ans.scores.length })}</p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {(["findings", "scores"] as const).map((k) => (
                      <a key={k} className={buttonClass()} href={`/api/export/download?source=${enc(ans.source)}&kind=${k}`}>
                        ↓ {k}.csv
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
          <div className="md:pl-6">
            <StepHead n={4} title={t("results.checkTitle")} text={t("results.checkText")} done={Boolean(chk?.pass)} />
            <div className="mt-5 sm:pl-13">
              <Button kind="accent" disabled={!canCheck || busy !== null} onClick={verify}>
                {busy === "check" ? t("common.loading") : `✓ ${t("results.checkBtn")}`}
              </Button>
              {!ans ? (
                <p className="mt-2 text-xs text-muted">{t("results.checkNeedRun")}</p>
              ) : !current?.hasExpected ? (
                <p className="mt-2 text-xs text-muted">{t("results.checkNeedKey")}</p>
              ) : null}
              {chk && (
                <p className={`mt-3 text-sm font-semibold ${chk.pass ? "text-safe" : "text-coral"}`}>
                  {chk.pass ? "✓ PASS" : "✕ FAIL"}
                  {chk.rows && ` · ${t("results.rowsMatched", { a: chk.rows.matched, b: chk.rows.expected })}`}
                  {chk.scores && ` · ${t("results.scoresMatched", { a: chk.scores.matched, b: chk.scores.expected })}`}
                </p>
              )}
            </div>
          </div>
        </div>
        <p className="mt-6 rounded-xl border border-warm/30 bg-warm/5 p-3 text-xs text-ink/85">{t("results.note")}</p>
      </Card>

      {error && <ErrorBox message={error} />}

      {chk && <Verdict v={chk} />}

      {ans && <Answers ans={ans} chk={chk} />}
    </div>
  );
}

function StepHead({ n, title, text, done }: { n: number; title: string; text: string; done: boolean }) {
  const { t } = useApp();
  return (
    <div className="flex items-start gap-4">
      <span
        aria-hidden
        className={`flex h-9 w-9 flex-none items-center justify-center rounded-full border font-mono text-sm font-semibold ${
          done ? "border-safe bg-safe/15 text-safe" : "border-line-2 text-muted"
        }`}
      >
        {done ? "✓" : n}
      </span>
      <div className="min-w-0">
        <p className="od-eyebrow">{t("results.step", { n })}</p>
        <h2 className="mt-1 text-xl font-semibold tracking-[-0.02em]">{title}</h2>
        <p className="mt-1 text-sm leading-relaxed text-muted">{text}</p>
      </div>
    </div>
  );
}

/** Files from a drop, folders included (read up to three levels deep). */
async function filesFromDrop(dt: DataTransfer): Promise<File[]> {
  // Entries must be taken while the drop event is still running.
  const entries = Array.from(dt.items ?? [])
    .map((i) => i.webkitGetAsEntry?.() ?? null)
    .filter((e): e is FileSystemEntry => e !== null);
  if (!entries.length) return Array.from(dt.files);
  const out: File[] = [];
  const walk = async (e: FileSystemEntry, depth: number): Promise<void> => {
    if (e.isFile) {
      out.push(await new Promise<File>((res, rej) => (e as FileSystemFileEntry).file(res, rej)));
    } else if (e.isDirectory && depth < 3 && !e.name.startsWith(".")) {
      const reader = (e as FileSystemDirectoryEntry).createReader();
      for (;;) {
        const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
        if (!batch.length) break;
        for (const child of batch) await walk(child, depth + 1);
      }
    }
  };
  for (const e of entries) await walk(e, 0);
  return out;
}

function DropZone({
  text,
  accept,
  folder = false,
  busy,
  disabled,
  onFiles,
  className = "",
}: {
  text: string;
  accept: string;
  folder?: boolean;
  busy: boolean;
  disabled: boolean;
  onFiles: (files: File[]) => void;
  className?: string;
}) {
  const { t } = useApp();
  const pick = useRef<HTMLInputElement>(null);
  const pickDir = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);

  useEffect(() => {
    // Not in React's attribute list; lets the second input choose a whole folder.
    pickDir.current?.setAttribute("webkitdirectory", "");
  }, []);

  const take = (input: HTMLInputElement) => {
    const files = Array.from(input.files ?? []);
    input.value = ""; // choosing the same files again still fires
    if (files.length) onFiles(files);
  };

  return (
    <div
      className={className}
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDrag(true);
      }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDrag(false);
        if (disabled) return;
        filesFromDrop(e.dataTransfer).then(onFiles, () => onFiles(Array.from(e.dataTransfer.files)));
      }}
    >
      <button
        type="button"
        disabled={disabled}
        onClick={() => pick.current?.click()}
        className={`flex min-h-32 w-full flex-col items-center justify-center gap-3 rounded-2xl border-2 border-dashed p-6 text-center text-sm transition-colors disabled:cursor-wait ${
          drag ? "border-warm bg-warm/10" : "border-line-2 hover:border-warm/60"
        }`}
      >
        <svg viewBox="0 0 24 24" className="h-6 w-6 text-muted" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M12 15V4M7.5 8.5 12 4l4.5 4.5" />
          <path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15" />
        </svg>
        <span className="max-w-sm text-muted">{busy ? t("common.loading") : text}</span>
      </button>
      <input ref={pick} type="file" multiple accept={accept} className="hidden" onChange={(e) => take(e.currentTarget)} />
      {folder && (
        <>
          <button
            type="button"
            disabled={disabled}
            onClick={() => pickDir.current?.click()}
            className="mt-2 text-xs font-semibold text-muted underline underline-offset-4 hover:text-ink disabled:opacity-40"
          >
            {t("results.folder")}
          </button>
          <input ref={pickDir} type="file" multiple className="hidden" onChange={(e) => take(e.currentTarget)} />
        </>
      )}
    </div>
  );
}

function ZoneFeedback({ note }: { note?: ZoneNote }) {
  const { t } = useApp();
  if (!note) return null;
  return (
    <div className="mt-3 space-y-1 text-sm">
      {note.added > 0 && <p className="text-safe">{note.added === 1 ? t("results.added1") : t("results.added", { n: note.added })}</p>}
      {note.toKey.length > 0 && <p className="text-muted">→ {t("results.movedToKey", { names: note.toKey.join(", ") })}</p>}
      {note.rejected.length > 0 && (
        <p className="text-xs text-coral">
          {t("results.rejected")}: {note.rejected.map((r) => `${r.name} (${r.reason})`).join(", ")}
        </p>
      )}
    </div>
  );
}

function SevPill({ severity }: { severity: string }) {
  return (
    <span
      className="rounded-full px-2 py-0.5 font-mono text-xs font-bold text-night"
      style={{ background: SEVERITY_COLOR[severity as Severity] ?? "#8b93b8" }}
    >
      {severity}
    </span>
  );
}

function RowsTable({ rows }: { rows: string[][] }) {
  return (
    <div className="mt-2 max-h-72 overflow-auto">
      <table className="w-full text-sm">
        <thead className="sticky top-0 bg-surface text-left text-xs uppercase tracking-wider text-muted">
          <tr>
            {FINDING_COLS.map((h) => (
              <th key={h} className="py-1.5 pr-3 font-semibold">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {rows.map((r, i) => (
            <tr key={i}>
              {FINDING_COLS.map((h, j) => (
                <td key={h} className="py-1.5 pr-3 font-mono text-xs">
                  {h === "severity" ? <SevPill severity={r[j] ?? ""} /> : (r[j] ?? "")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Verdict({ v }: { v: ValidateResult }) {
  const { t } = useApp();
  return (
    <Card className={v.pass ? "border-safe/50" : "border-coral/50"}>
      <div className={`text-2xl font-semibold tracking-[-0.03em] ${v.pass ? "text-safe" : "text-coral"}`}>
        {v.pass ? `✓ ${t("results.pass")}` : `✕ ${t("results.fail")}`}
      </div>
      <div className="mt-2 flex flex-wrap gap-4 text-sm">
        {v.rows && <span>{t("results.rowsMatched", { a: v.rows.matched, b: v.rows.expected })}</span>}
        {v.scores && <span>{t("results.scoresMatched", { a: v.scores.matched, b: v.scores.expected })}</span>}
      </div>
      {v.missing.length > 0 && (
        <div className="mt-5">
          <h3 className="text-sm font-semibold text-coral">
            {t("results.missingRows")} ({v.missing.length})
          </h3>
          <RowsTable rows={v.missing} />
        </div>
      )}
      {v.extra.length > 0 && (
        <div className="mt-5">
          <h3 className="text-sm font-semibold text-accent-text">
            {t("results.extraRows")} ({v.extra.length})
          </h3>
          <RowsTable rows={v.extra} />
        </div>
      )}
      {v.scoreMismatch.length > 0 && (
        <div className="mt-5">
          <h3 className="text-sm font-semibold text-coral">
            {t("results.wrongScores")} ({v.scoreMismatch.length})
          </h3>
          <table className="mt-2 w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted">
              <tr>
                <th className="py-1.5 pr-3 font-semibold">file</th>
                <th className="py-1.5 pr-3 font-semibold">{t("results.expected")}</th>
                <th className="py-1.5 font-semibold">network_score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {v.scoreMismatch.map((m) => (
                <tr key={m.file}>
                  <td className="py-1.5 pr-3 font-mono text-xs">{m.file}</td>
                  <td className="py-1.5 pr-3 font-mono text-xs">{m.expected}</td>
                  <td className="py-1.5 font-mono text-xs text-coral">{m.got}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!v.rows && (
        <div className="mt-3">
          <Pre>{v.output}</Pre>
        </div>
      )}
    </Card>
  );
}

function Answers({ ans, chk }: { ans: ExportResult; chk: ValidateResult | null }) {
  const { t } = useApp();
  const wrong = new Set(chk?.scoreMismatch.map((m) => m.file) ?? []);
  // Mark generated rows that netcheck reported as EXTRA (counted, so duplicates stay exact).
  const extraLeft = new Map<string, number>();
  for (const r of chk?.extra ?? []) extraLeft.set(r.join(","), (extraLeft.get(r.join(",")) ?? 0) + 1);
  const isExtra = (r: Record<string, string>) => {
    const k = FINDING_COLS.map((h) => r[h] ?? "").join(",");
    const n = extraLeft.get(k) ?? 0;
    if (n > 0) extraLeft.set(k, n - 1);
    return n > 0;
  };

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-semibold tracking-[-0.03em]">{t("results.answersTitle")}</h2>
      <div className="grid gap-6 lg:grid-cols-[1fr_2fr]">
        <Card>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xl font-semibold tracking-[-0.02em]">scores.csv</h3>
            <a className={buttonClass()} href={`/api/export/download?source=${enc(ans.source)}&kind=scores`}>
              ↓ CSV
            </a>
          </div>
          <table className="mt-4 w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted">
              <tr>
                <th className="py-1.5 font-semibold">file</th>
                <th className="py-1.5 font-semibold">network_score</th>
                {chk && <th className="py-1.5 font-semibold">{t("results.expected")}</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {ans.scores.map((r) => {
                const exp = chk?.expectedScores[r.file];
                return (
                  <tr key={r.file}>
                    <td className="py-1.5 pr-2 font-mono text-xs">{r.file}</td>
                    <td className="py-1.5">
                      <ScoreChip score={r.network_score} />
                    </td>
                    {chk && (
                      <td className="py-1.5 font-mono text-xs">
                        {exp === undefined ? (
                          <span className="text-faint">{t("results.notInKey")}</span>
                        ) : wrong.has(r.file) ? (
                          <span className="font-semibold text-coral">✕ {exp}</span>
                        ) : (
                          <span className="font-semibold text-safe">✓ {exp}</span>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Card>
        <Card>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xl font-semibold tracking-[-0.02em]">
              findings.csv <span className="text-base text-muted">({ans.findings.length})</span>
            </h3>
            <a className={buttonClass()} href={`/api/export/download?source=${enc(ans.source)}&kind=findings`}>
              ↓ CSV
            </a>
          </div>
          <div className="mt-4 max-h-[32rem] overflow-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 bg-surface text-left text-xs uppercase tracking-wider text-muted">
                <tr>
                  {FINDING_COLS.map((h) => (
                    <th key={h} className="py-1.5 pr-3 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {ans.findings.map((r, i) => {
                  const extra = chk ? isExtra(r) : false;
                  return (
                    <tr key={i} className={extra ? "bg-accent/10" : undefined}>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.file}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.ip}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.port}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{r.finding_code}</td>
                      <td className="py-1.5">
                        <span className="inline-flex items-center gap-2">
                          <SevPill severity={r.severity} />
                          {extra && <span className="text-xs font-semibold text-accent-text">{t("results.extraTag")}</span>}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
      <details className="rounded-2xl border border-line p-4">
        <summary className="cursor-pointer text-sm font-semibold text-muted">{t("results.output")}</summary>
        <div className="mt-3">
          <Pre>{[ans.output, chk?.output].filter(Boolean).join("\n\n")}</Pre>
        </div>
      </details>
    </div>
  );
}
