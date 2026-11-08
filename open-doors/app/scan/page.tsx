"use client";

import Link from "next/link";
import { useState } from "react";
import { LinuxSetup, type LinuxSetupStatus } from "@/components/LinuxSetup";
import { Button, buttonClass, Card, CopyButton, ErrorBox, Loading, PageHeader, Pre } from "@/components/ui";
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
interface SetupReply {
  ok: boolean;
  refused: boolean;
  output: string;
}

/*
 * One button does the whole scan, in plain steps the person can follow:
 *   1. check that the network is theirs (the scope rule, FR-02): always first, always shown;
 *   2. on Linux, the first time only: prepare scanning (one password in the system's window);
 *   3. scan.
 * "Only check" stays for the guardrail demo (try 8.8.8.8). Addresses are filled in by themselves
 * and sit under "for technicians".
 */
type StepState = "wait" | "active" | "done" | "fail" | "skip";
type Steps = { check: StepState; prepare: StepState; scan: StepState };
type Problem =
  | { kind: "setup_refused" }
  | { kind: "setup_failed"; output: string }
  | { kind: "error"; message: string };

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
  const [busy, setBusy] = useState(false);
  const [steps, setSteps] = useState<Steps | null>(null);
  const [run, setRun] = useState<RunResult | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);

  const allowList = allow
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const formKey = JSON.stringify([target.trim(), allowList]);
  const s = setup.data;
  // the first scan on Linux prepares itself when a password window can appear here
  const willPrepare = Boolean(s?.supported && !s.ready && s.canPrompt);

  const scopeCheck = async (): Promise<CheckResult | null> => {
    try {
      const result = await postJson<CheckResult>("/api/scan/check", { target: target.trim(), allow: allowList });
      setCheck({ key: formKey, result });
      return result;
    } catch (e) {
      setCheck(null);
      setProblem({ kind: "error", message: (e as Error).message });
      return null;
    }
  };

  const onlyCheck = async () => {
    setBusy(true);
    setProblem(null);
    setRun(null);
    setSteps(null);
    await scopeCheck();
    setBusy(false);
  };

  const scanNow = async () => {
    setBusy(true);
    setProblem(null);
    setRun(null);
    const next: Steps = { check: "active", prepare: willPrepare ? "wait" : "skip", scan: "wait" };
    const show = (patch: Partial<Steps>) => setSteps({ ...Object.assign(next, patch) });
    show({});
    try {
      // 1. the scope rule, before anything else
      const scope = await scopeCheck();
      if (!scope || scope.status !== "ok") return show({ check: "fail" });
      show({ check: "done" });

      // 2. Linux, first time: one password in the system's own window
      if (willPrepare) {
        show({ prepare: "active" });
        let reply: SetupReply;
        try {
          reply = await postJson<SetupReply>("/api/scan/setup", { action: "install" });
        } catch (e) {
          setProblem({ kind: "error", message: (e as Error).message });
          return show({ prepare: "fail" });
        } finally {
          setup.reload();
        }
        if (!reply.ok) {
          setProblem(reply.refused ? { kind: "setup_refused" } : { kind: "setup_failed", output: reply.output });
          return show({ prepare: "fail" });
        }
        show({ prepare: "done" });
      }

      // 3. the scan
      show({ scan: "active" });
      const result = await postJson<RunResult>("/api/scan/run", { target: target.trim(), allow: allowList, confirm: true });
      setRun(result);
      if (result.status !== "done") return show({ scan: "fail" });
      show({ scan: "done" });
      await refreshSources();
      if (result.ref) setFileRef(result.ref);
    } catch (e) {
      setProblem({ kind: "error", message: (e as Error).message });
      show({ scan: "fail" });
    } finally {
      setBusy(false);
    }
  };

  const afterTerminal = async () => {
    const src = await refreshSources();
    const live = src.find((x) => x.kind === "live")?.files.sort((a, b) => b.mtime - a.mtime)[0]?.ref;
    setFileRef(live ?? defaultRef(src));
  };

  const scope = check && check.key === formKey ? check.result : null;

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`05 — ${t("nav.scan")}`} title={t("scan.title")} accent={t("scan.accent")} subtitle={t("scan.subtitle")} />

      {/* Linux, once prepared: the small "ready" card with the way to undo it (components/LinuxSetup.tsx) */}
      {s?.supported && s.ready && <LinuxSetup status={s} onChange={setup.reload} />}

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
          <p className="text-sm text-muted">{t("scan.willScan")}</p>
          <p className="mt-1 font-mono text-2xl font-semibold tracking-[-0.02em] text-ink">{target || "–"}</p>

          <details className="mt-3 rounded-2xl border border-line">
            <summary className="flex items-center gap-2 px-4 py-3 text-sm text-muted">
              <span className="od-chev inline-block">›</span>
              {t("scan.techOptions")}
            </summary>
            <div className="space-y-4 px-4 pb-4">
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
            </div>
          </details>

          <label className="mt-5 flex items-start gap-3 text-sm">
            <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} className="mt-0.5 h-5 w-5 accent-[#ffc56b]" />
            <span>{t("scan.confirm")}</span>
          </label>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Button kind="accent" className="h-14 px-8 text-base" disabled={!confirm || !target.trim() || busy} onClick={scanNow}>
              {busy && steps ? t("scan.working") : t("scan.run")}
            </Button>
            <Button kind="ghost" disabled={!target.trim() || busy} onClick={onlyCheck}>
              {t("scan.check")}
            </Button>
          </div>
          {!confirm && <p className="mt-2 text-xs text-muted">{t("scan.tickFirst")}</p>}
          <p className="mt-3 text-xs text-muted">{s?.ready ? t("scan.setup.noPasswordHint") : willPrepare ? t("scan.prepareOnce") : t("scan.passwordHint")}</p>

          {steps && (
            <ol className="mt-6 space-y-2" aria-label={t("scan.run")}>
              <Step state={steps.check} label={t("scan.flow.check")} />
              {steps.prepare !== "skip" && <Step state={steps.prepare} label={t("scan.flow.prepare")} hint={steps.prepare === "active" ? t("scan.setup.working") : undefined} />}
              <Step state={steps.scan} label={t("scan.flow.scan")} hint={steps.scan === "active" ? t("scan.running") : undefined} />
            </ol>
          )}

          {/* the scope rule, said plainly: shown for "Scan now" and "Only check" alike */}
          {scope && (
            <div className={`mt-5 rounded-2xl border p-4 ${scope.status === "ok" ? "border-safe/50 bg-safe/10" : "border-coral/50 bg-coral/10"}`} role="status">
              {scope.status === "ok" ? (
                <>
                  <div className="text-lg font-semibold tracking-[-0.02em] text-safe">✓ {t("scan.yes.title")}</div>
                  <p className="mt-1 text-sm text-ink/90">{t("scan.yes.text")}</p>
                  <p className="mt-2 font-mono text-xs text-muted">
                    {t("scan.inScope")}: {scope.inScope}
                  </p>
                </>
              ) : (
                <>
                  <div className="text-lg font-semibold tracking-[-0.02em] text-coral">✕ {t("scan.no.title")}</div>
                  <p className="mt-1 text-sm text-ink/90">{t("scan.no.text")}</p>
                  <p className="mt-2 text-sm text-ink">{scope.reason}</p>
                  <p className="mt-2 font-mono text-xs text-muted">{scope.status === "refused" ? t("scan.refused") : t("common.error")}</p>
                </>
              )}
            </div>
          )}

          {run?.status === "done" && (
            <div className="mt-5 space-y-3 rounded-2xl border border-safe/50 bg-safe/10 p-4">
              <div className="text-xl font-semibold tracking-[-0.02em] text-safe">✓ {t("scan.done")}</div>
              <Link href={href("/")} className={buttonClass("primary")}>
                {t("scan.openResult")} →
              </Link>
              <TechDetails>
                <Pre>{run.output}</Pre>
              </TechDetails>
            </div>
          )}

          {run?.status === "needs_root" && (
            <Notice
              title={t(run.why === "sandbox" ? "scan.sandbox" : run.why === "refused" ? "scan.noPassword" : "scan.needsRoot")}
              text={t(run.why === "sandbox" ? "scan.sandboxText" : run.why === "refused" ? "scan.noPasswordText" : "scan.needsRootText")}
            >
              <TechDetails>
                <p className="text-sm text-muted">{t(run.why === "sandbox" ? "scan.tech.sandbox" : "scan.tech.terminal")}</p>
                <code className="block break-all rounded-lg bg-night/70 p-3 font-mono text-xs text-cream">{run.command}</code>
                <div className="flex flex-wrap gap-3">
                  <CopyButton text={run.command} />
                  <Button onClick={afterTerminal}>{t("scan.refresh")}</Button>
                </div>
              </TechDetails>
            </Notice>
          )}

          {problem?.kind === "setup_refused" && <Notice title={t("scan.noPassword")} text={t("scan.setup.refused")} />}
          {problem?.kind === "setup_failed" && (
            <Notice title={t("scan.failed")} text={t("scan.askHelp")}>
              <TechDetails>
                <Pre>{problem.output}</Pre>
              </TechDetails>
            </Notice>
          )}
          {run && (run.status === "refused" || run.status === "error") && (
            <Notice title={t("scan.failed")} text={t("scan.askHelp")}>
              <TechDetails>
                <Pre>{run.reason ?? run.output}</Pre>
              </TechDetails>
            </Notice>
          )}
          {problem?.kind === "error" && (
            <Notice title={t("scan.failed")} text={t("scan.askHelp")}>
              <TechDetails>
                <Pre>{problem.message}</Pre>
              </TechDetails>
            </Notice>
          )}
        </Card>
      </div>
    </div>
  );
}

function Step({ state, label, hint }: { state: StepState; label: string; hint?: string }) {
  const icon = { wait: "", active: "", done: "✓", fail: "✕", skip: "" }[state];
  const ring =
    state === "done"
      ? "bg-safe/15 text-safe"
      : state === "fail"
        ? "bg-coral/15 text-coral"
        : state === "active"
          ? "border-2 border-accent"
          : "border border-line-2";
  return (
    <li className="flex items-start gap-3">
      <span className={`relative mt-0.5 flex h-6 w-6 flex-none items-center justify-center rounded-full text-xs font-bold ${ring}`} aria-hidden>
        {state === "active" ? <span className="od-pulse absolute inset-1 rounded-full bg-accent" /> : icon}
      </span>
      <span className="min-w-0">
        <span className={`block text-sm ${state === "wait" ? "text-muted" : "font-semibold text-ink"}`}>{label}</span>
        {hint && <span className="mt-0.5 block text-xs text-muted">{hint}</span>}
      </span>
    </li>
  );
}

/** A plain-language message; the technical part, when there is one, stays folded underneath. */
function Notice({ title, text, children }: { title: string; text: string; children?: React.ReactNode }) {
  return (
    <div className="mt-5 space-y-3 rounded-2xl border border-amber/50 bg-amber/10 p-4" role="alert">
      <div className="text-xl font-semibold tracking-[-0.02em] text-amber">{title}</div>
      <p className="text-[15px] leading-relaxed text-ink/90">{text}</p>
      {children}
    </div>
  );
}

function TechDetails({ children }: { children: React.ReactNode }) {
  const { t } = useApp();
  return (
    <details className="rounded-xl border border-line/70 bg-night/30">
      <summary className="flex items-center gap-2 px-3 py-2 text-xs text-muted">
        <span className="od-chev inline-block">›</span>
        {t("scan.techDetails")}
      </summary>
      <div className="space-y-3 px-3 pb-3">{children}</div>
    </details>
  );
}
