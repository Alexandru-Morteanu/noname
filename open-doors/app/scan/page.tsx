"use client";

import Link from "next/link";
import { useState } from "react";
import { LinuxSetup, type LinuxSetupStatus } from "@/components/LinuxSetup";
import { Button, buttonClass, Card, CopyButton, ErrorBox, Label, Loading, PageHeader, Pre } from "@/components/ui";
import { postJson, useApi } from "@/lib/client/api";
import { defaultRef, useApp } from "@/lib/client/app-context";
import type { DetectInfo } from "@/lib/types";

interface CheckResult {
  status: "ok" | "refused" | "error";
  reason?: string;
  inScope?: string;
  command?: string;
  output: string;
}
type RunResult =
  | { status: "done"; ref: string | null; output: string }
  | { status: "needs_root"; why?: "sandbox" | "refused" | "no_prompt"; command: string; output: string }
  | (CheckResult & { status: "refused" | "error" });

export default function ScanPage() {
  const { t, setFileRef, refreshSources, href } = useApp();
  const detect = useApi<DetectInfo>("/api/detect");
  const setup = useApi<LinuxSetupStatus>("/api/scan/setup");
  // Prefilled with the detected subnet until the user types.
  const [typed, setTarget] = useState<string | null>(null);
  const target = typed ?? detect.data?.network ?? "";
  const [allow, setAllow] = useState("");
  const [check, setCheck] = useState<{ key: string; result: CheckResult } | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState<"check" | "run" | null>(null);
  const [run, setRun] = useState<RunResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const allowList = allow
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const formKey = JSON.stringify([target.trim(), allowList]);
  const checkedOk = check?.key === formKey && check.result.status === "ok";

  const doCheck = async () => {
    setBusy("check");
    setError(null);
    setRun(null);
    try {
      const result = await postJson<CheckResult>("/api/scan/check", { target: target.trim(), allow: allowList });
      setCheck({ key: formKey, result });
    } catch (e) {
      setError((e as Error).message);
      setCheck(null);
    } finally {
      setBusy(null);
    }
  };

  const doRun = async () => {
    setBusy("run");
    setError(null);
    setRun(null);
    try {
      const result = await postJson<RunResult>("/api/scan/run", { target: target.trim(), allow: allowList, confirm: true });
      setRun(result);
      if (result.status === "done") {
        await refreshSources();
        if (result.ref) setFileRef(result.ref);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const afterTerminal = async () => {
    const src = await refreshSources();
    const live = src.find((s) => s.kind === "live")?.files.sort((a, b) => b.mtime - a.mtime)[0]?.ref;
    setFileRef(live ?? defaultRef(src));
  };

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`05 — ${t("nav.scan")}`} title={t("scan.title")} accent={t("scan.accent")} subtitle={t("scan.subtitle")} />

      {/* Linux: one-time setup so scans need no terminal and no password (components/LinuxSetup.tsx) */}
      {setup.data?.supported && <LinuxSetup status={setup.data} onChange={setup.reload} />}

      <div className="grid gap-6 lg:grid-cols-[1fr_1.4fr]">
        <Card>
          <h2 className="text-xl font-semibold tracking-[-0.02em]">{t("scan.yourNetwork")}</h2>
          {detect.loading && <Loading />}
          {detect.error && (
            <div className="mt-3">
              <ErrorBox message={`${t("scan.detectFail")} ${detect.error}`} onRetry={detect.reload} />
            </div>
          )}
          {detect.data && (
            <dl className="mt-4 space-y-3 text-sm">
              {(
                [
                  [t("scan.interface"), detect.data.interface],
                  [t("scan.address"), detect.data.address],
                  [t("scan.subnet"), `${detect.data.network} (${t("scan.hosts", { n: detect.data.hosts_in_subnet })})`],
                  [t("scan.gateway"), detect.data.gateway ?? "–"],
                ] as const
              ).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-4 border-b border-line/60 pb-2">
                  <dt className="text-muted">{k}</dt>
                  <dd className="text-right font-mono text-cream">{v}</dd>
                </div>
              ))}
            </dl>
          )}
          <div className="mt-6 rounded-xl border border-warm/30 bg-warm/5 p-3 text-sm text-ink/90">
            <div className="mb-1 font-semibold text-warm">{t("scan.subtitle")}</div>
            {t("scan.rules")}
          </div>
        </Card>

        <Card>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              doCheck();
            }}
            className="space-y-4"
          >
            <label className="block text-sm">
              <span className="mb-1 block text-muted">{t("scan.target")}</span>
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="172.20.10.0/28"
                inputMode="decimal"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2.5 font-mono outline-none focus:border-accent"
              />
              <span className="mt-1 block text-xs text-muted">{t("scan.demoHint")}</span>
            </label>
            <label className="block text-sm">
              <span className="mb-1 block text-muted">{t("scan.allow")}</span>
              <input
                value={allow}
                onChange={(e) => setAllow(e.target.value)}
                placeholder="172.20.10.0/28"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2.5 font-mono outline-none focus:border-accent"
              />
              <span className="mt-1 block text-xs text-muted">{t("scan.allowHint")}</span>
            </label>
            <Button type="submit" kind="primary" disabled={busy !== null}>
              {busy === "check" ? t("common.loading") : t("scan.check")}
            </Button>
          </form>

          {check && check.key === formKey && (
            <div
              className={`mt-5 rounded-2xl border p-4 ${
                check.result.status === "ok" ? "border-safe/50 bg-safe/10" : "border-coral/50 bg-coral/10"
              }`}
              role="status"
            >
              {check.result.status === "ok" ? (
                <>
                  <div className="text-xl font-semibold tracking-[-0.02em] text-safe">✓ {t("scan.inScope")}</div>
                  <div className="mt-1 font-mono text-sm">{check.result.inScope}</div>
                  {check.result.command && (
                    <div className="mt-3">
                      <Label>{t("scan.wouldRun")}</Label>
                      <code className="mt-1 block break-all rounded-lg bg-night/60 p-2 font-mono text-xs text-ink/80">{check.result.command}</code>
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div className="text-xl font-semibold tracking-[-0.02em] text-coral">✕ {check.result.status === "refused" ? t("scan.refused") : t("common.error")}</div>
                  <div className="mt-1 text-sm text-ink">{check.result.reason}</div>
                </>
              )}
            </div>
          )}

          <div className="mt-6 border-t border-line/60 pt-5">
            <label className="flex items-start gap-3 text-sm">
              <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} className="mt-0.5 h-4 w-4 accent-[#ffc56b]" />
              <span>{t("scan.confirm")}</span>
            </label>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <Button kind="primary" disabled={!checkedOk || !confirm || busy !== null} onClick={doRun}>
                {t("scan.run")}
              </Button>
              {!checkedOk && <span className="text-xs text-muted">{t("scan.checkFirst")}</span>}
            </div>
            <p className="mt-3 text-xs text-muted">{setup.data?.ready ? t("scan.setup.noPasswordHint") : t("scan.passwordHint")}</p>
          </div>

          {busy === "run" && (
            <div className="mt-4 flex items-center gap-3 text-sm text-muted" role="status">
              <span className="h-3 w-3 animate-ping rounded-full bg-warm" />
              {t("scan.running")}
            </div>
          )}
          {error && (
            <div className="mt-4">
              <ErrorBox message={error} />
            </div>
          )}
          {run?.status === "done" && (
            <div className="mt-5 space-y-3 rounded-2xl border border-safe/50 bg-safe/10 p-4">
              <div className="text-xl font-semibold tracking-[-0.02em] text-safe">✓ {t("scan.done")}</div>
              <Link href={href("/")} className={buttonClass("primary")}>
                {t("scan.openResult")} →
              </Link>
              <Pre>{run.output}</Pre>
            </div>
          )}
          {run?.status === "needs_root" && (
            <div className="mt-5 space-y-3 rounded-2xl border border-amber/50 bg-amber/10 p-4">
              <div className="text-xl font-semibold tracking-[-0.02em] text-amber">
                {run.why === "sandbox" ? t("scan.sandbox") : run.why === "refused" ? t("scan.noPassword") : t("scan.needsRoot")}
              </div>
              <p className="text-sm text-ink/90">
                {run.why === "sandbox" ? t("scan.sandboxText") : run.why === "refused" ? t("scan.noPasswordText") : t("scan.needsRootText")}
              </p>
              {setup.data?.supported && !setup.data.ready && <p className="text-sm font-semibold text-ink">{t("scan.setup.hint")}</p>}
              <code className="block break-all rounded-lg bg-night/70 p-3 font-mono text-xs text-cream">{run.command}</code>
              <div className="flex flex-wrap gap-3">
                <CopyButton text={run.command} />
                <Button onClick={afterTerminal}>{t("scan.refresh")}</Button>
              </div>
            </div>
          )}
          {run && (run.status === "refused" || run.status === "error") && (
            <div className="mt-5">
              <ErrorBox message={run.reason ?? run.output} />
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
