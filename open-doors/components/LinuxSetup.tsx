"use client";

import { useState } from "react";
import { Button, Card, CopyButton, Pre } from "@/components/ui";
import { postJson } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";

/*
 * Linux only: the one-time "Prepare scanning" card on the Scan page (PLAN.md §9). One click, one
 * password in the system's own window, and from then on live scans run with no terminal and no
 * password (only Open Doors scans of private networks, through the root-side helper).
 */

export interface LinuxSetupStatus {
  supported: boolean;
  ready: boolean;
  nmap: string | null;
  helper: "missing" | "outdated" | "ok";
  canPrompt: boolean;
  blocker: "sandbox" | "no_gui" | "no_pkexec" | null;
  command: string;
}

interface SetupReply {
  ok: boolean;
  refused: boolean;
  output: string;
  status?: LinuxSetupStatus;
}

function Check({ ok, label }: { ok: boolean; label: string }) {
  return (
    <li className="flex items-center gap-2.5 text-sm">
      <span
        className={`flex h-5 w-5 flex-none items-center justify-center rounded-full text-[11px] font-bold ${ok ? "bg-safe/15 text-safe" : "border border-line-2 text-faint"}`}
        aria-hidden
      >
        {ok ? "✓" : ""}
      </span>
      <span className={ok ? "text-ink" : "text-muted"}>{label}</span>
    </li>
  );
}

export function LinuxSetup({ status, onChange }: { status: LinuxSetupStatus; onChange: () => void }) {
  const { t } = useApp();
  const [busy, setBusy] = useState<"install" | "remove" | null>(null);
  const [reply, setReply] = useState<(SetupReply & { action: "install" | "remove" }) | null>(null);
  const [error, setError] = useState<string | null>(null);

  const act = async (action: "install" | "remove") => {
    setBusy(action);
    setError(null);
    setReply(null);
    try {
      const r = await postJson<SetupReply>("/api/scan/setup", { action });
      setReply({ ...r, action });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
      onChange();
    }
  };

  if (status.ready) {
    return (
      <Card className="flex flex-wrap items-center gap-4 border-safe/40">
        <span className="flex h-10 w-10 flex-none items-center justify-center rounded-full bg-safe/15 text-lg font-bold text-safe" aria-hidden>
          ✓
        </span>
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{reply?.action === "install" ? t("scan.setup.done") : t("scan.setup.ready")}</p>
          <p className="mt-0.5 text-sm text-muted">{t("scan.setup.readyText")}</p>
        </div>
        <Button kind="ghost" disabled={busy !== null} onClick={() => act("remove")}>
          {busy === "remove" ? t("common.loading") : t("scan.setup.remove")}
        </Button>
        {error && <p className="w-full text-sm text-coral">{error}</p>}
      </Card>
    );
  }

  const outdated = status.helper === "outdated";
  return (
    <Card className="border-accent/50">
      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] lg:items-center">
        <div>
          <p className="od-eyebrow !text-accent-text">Linux</p>
          <h2 className="mt-2 text-2xl font-semibold tracking-[-0.03em]">{t("scan.setup.title")}</h2>
          <p className="mt-2 max-w-xl text-muted">{outdated ? t("scan.setup.outdated") : t("scan.setup.text")}</p>
          <ul className="mt-4 space-y-2">
            <Check ok={status.nmap !== null} label={t("scan.setup.nmap")} />
            <Check ok={status.helper === "ok"} label={t("scan.setup.access")} />
          </ul>
        </div>

        <div className="space-y-3">
          {status.canPrompt ? (
            <>
              <Button kind="accent" className="h-12 w-full" disabled={busy !== null} onClick={() => act("install")}>
                {busy === "install" ? t("common.loading") : outdated ? t("scan.setup.update") : t("scan.setup.btn")}
              </Button>
              <p className="text-xs text-muted">{busy === "install" ? t("scan.setup.working") : t("scan.setup.once")}</p>
            </>
          ) : (
            <>
              <p className="text-sm text-ink/90">{t(`scan.setup.blocker.${status.blocker ?? "no_pkexec"}`)}</p>
              <code className="block break-all rounded-lg bg-night/70 p-3 font-mono text-xs text-cream">{status.command}</code>
              <div className="flex flex-wrap gap-2">
                <CopyButton text={status.command} />
                <Button onClick={onChange}>{t("scan.refresh")}</Button>
              </div>
            </>
          )}
        </div>
      </div>

      {reply && !reply.ok && (
        <div className="mt-5 space-y-3">
          <p className={`text-sm font-semibold ${reply.refused ? "text-accent-text" : "text-coral"}`}>
            {reply.refused ? t("scan.setup.refused") : t("scan.setup.failed")}
          </p>
          {!reply.refused && reply.output && <Pre>{reply.output}</Pre>}
        </div>
      )}
      {reply?.ok && reply.action === "remove" && <p className="mt-4 text-sm text-muted">{t("scan.setup.removed")}</p>}
      {error && <p className="mt-4 text-sm text-coral">{error}</p>}
    </Card>
  );
}
