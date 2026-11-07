"use client";

import { useState } from "react";
import { useApp } from "@/lib/client/app-context";
import { bandOf, BAND_COLOR, type Band } from "@/lib/score";
import type { Severity } from "@/lib/types";

/** Page heading in the design's voice: mono eyebrow, sans title, italic serif accent. */
export function PageHeader({
  eyebrow,
  title,
  accent,
  subtitle,
  children,
}: {
  eyebrow?: string;
  title: string;
  accent?: string;
  subtitle?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="relative mb-10 flex flex-wrap items-end justify-between gap-6">
      <div className="od-grid pointer-events-none absolute -inset-x-24 -top-24 bottom-0 -z-10" aria-hidden />
      <div className="od-intro max-w-3xl">
        {eyebrow && <p className="od-eyebrow">{eyebrow}</p>}
        <h1 className="mt-4 text-[clamp(36px,4.6vw,64px)] font-semibold leading-none tracking-[-0.045em] text-ink">
          {title} {accent && <span className="od-serif">{accent}</span>}
        </h1>
        {subtitle && <p className="mt-5 text-lg leading-relaxed text-muted">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

export function Card({ children, className = "", id }: { children: React.ReactNode; className?: string; id?: string }) {
  return (
    <section id={id} className={`rounded-3xl border border-line bg-surface p-5 sm:p-6 ${className}`}>
      {children}
    </section>
  );
}

export function Label({ children }: { children: React.ReactNode }) {
  return <div className="od-eyebrow">{children}</div>;
}

export function Loading() {
  const { t } = useApp();
  return (
    <div className="flex items-center gap-3 py-10 text-muted" role="status">
      <span className="relative h-2.5 w-2.5 rounded-full bg-safe">
        <span className="od-pulse absolute inset-0 rounded-full bg-safe" />
      </span>
      {t("common.loading")}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  const { t } = useApp();
  return (
    <div role="alert" className="rounded-2xl border border-coral/40 bg-coral/10 p-4 text-sm">
      <div className="font-semibold text-coral">{t("common.error")}</div>
      <div className="mt-1 break-words font-mono text-xs text-ink/80">{message}</div>
      {onRetry && (
        <button onClick={onRetry} className="mt-3 text-sm font-semibold text-ink underline underline-offset-4">
          {t("common.retry")}
        </button>
      )}
    </div>
  );
}

export function Empty({ title, text, children }: { title: string; text?: string; children?: React.ReactNode }) {
  return (
    <div className="rounded-3xl border border-dashed border-line-2 p-10 text-center">
      <div className="text-2xl font-semibold tracking-tight text-ink">{title}</div>
      {text && <p className="mx-auto mt-2 max-w-lg text-muted">{text}</p>}
      {children && <div className="mt-5 flex flex-wrap justify-center gap-3">{children}</div>}
    </div>
  );
}

const btn = {
  /** white pill (dark theme) / ink pill (light theme) */
  primary: "bg-ink text-night border border-ink disabled:opacity-40",
  /** amber pill, the "check again" action */
  accent: "bg-accent text-accent-ink border border-accent disabled:opacity-40",
  ghost: "border border-line-2 bg-transparent text-ink hover:border-ink/40 disabled:opacity-40",
  danger: "border border-coral/50 bg-transparent text-coral hover:bg-coral/10 disabled:opacity-40",
};

export function buttonClass(kind: keyof typeof btn = "ghost") {
  return `od-btn inline-flex h-11 items-center justify-center gap-2 rounded-full px-5 text-sm font-semibold disabled:cursor-not-allowed ${btn[kind]}`;
}

export function Button({
  kind = "ghost",
  className = "",
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof btn }) {
  return <button {...props} className={`${buttonClass(kind)} ${className}`} />;
}

/** Segmented pill control (language, tabs). */
export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (v: T) => void;
  label: string;
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex items-center gap-1 rounded-full border border-line-2 bg-surface p-1">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={`h-9 rounded-full px-4 text-sm font-semibold ${value === o.value ? "bg-ink text-night" : "text-muted hover:text-ink"}`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function SevIcon({ severity, className = "h-3.5 w-3.5" }: { severity: Severity | "closed"; className?: string }) {
  const common = { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 2, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, className, "aria-hidden": true };
  if (severity === "closed")
    return (
      <svg {...common}>
        <rect x="5" y="10.5" width="14" height="10" rx="2.2" />
        <path d="M8.2 10.5V7.8a3.8 3.8 0 0 1 7.6 0v2.7" />
      </svg>
    );
  if (severity === "high")
    return (
      <svg {...common}>
        <path d="M12 3.6 21.6 20.4H2.4Z" />
        <path d="M12 9.8v4.6M12 17.4h.01" />
      </svg>
    );
  return (
    <svg {...common}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5.4M12 7.6h.01" />
    </svg>
  );
}

/** Severity pill as in the design: high = amber, medium = outline, info = blue. */
export function SeverityBadge({ severity, extra }: { severity: Severity; extra?: string }) {
  const { t } = useApp();
  const style =
    severity === "high"
      ? "bg-accent/15 text-accent-text border-transparent"
      : severity === "info"
        ? "bg-safe/10 text-safe border-transparent"
        : severity === "low"
          ? "text-muted border-line-2"
          : "text-ink border-line-2";
  return (
    <span className={`inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-semibold ${style}`}>
      <SevIcon severity={severity} />
      {t(`sev.${severity}`)}
      {extra && <span className="opacity-80">· {extra}</span>}
    </span>
  );
}

export function ScoreChip({ score }: { score: number | "ERROR" | string }) {
  const n = typeof score === "number" ? score : Number.isFinite(Number(score)) ? Number(score) : "ERROR";
  const color = BAND_COLOR[bandOf(n)];
  return (
    <span
      className="inline-flex min-w-12 items-center justify-center rounded-full px-2.5 py-0.5 font-mono text-sm font-semibold tabular-nums"
      style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}
    >
      {n}
    </span>
  );
}

export function BandIcon({ band, className = "h-4.5 w-4.5" }: { band: Band; className?: string }) {
  const common = { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 2, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, className, "aria-hidden": true };
  if (band === "safe")
    return (
      <svg {...common}>
        <circle cx="12" cy="12" r="9" />
        <path d="m8.2 12.4 2.6 2.6 5-5.4" />
      </svg>
    );
  if (band === "error")
    return (
      <svg {...common}>
        <circle cx="12" cy="12" r="8.5" strokeDasharray="3 3" />
      </svg>
    );
  return <SevIcon severity={band === "wide" ? "high" : "medium"} className={className} />;
}

/** The design's score ring with the band underneath. */
export function ScoreRing({ score, sub }: { score: number | "ERROR"; sub?: string }) {
  const { t } = useApp();
  const band = bandOf(score);
  const C = 226.2;
  const value = typeof score === "number" ? score : 0;
  const ring = band === "safe" ? "var(--safe)" : band === "error" ? "var(--faint)" : "var(--accent)";
  return (
    <div className="flex items-center gap-5">
      <div className="relative h-[88px] w-[88px] flex-none">
        <svg viewBox="0 0 88 88" width="88" height="88" aria-hidden className="-rotate-90">
          <circle cx="44" cy="44" r="36" fill="none" stroke="var(--line)" strokeWidth="8" />
          <circle
            cx="44"
            cy="44"
            r="36"
            fill="none"
            stroke={ring}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={C}
            strokeDashoffset={(C * (1 - value / 100)).toFixed(1)}
            style={{ transition: "stroke-dashoffset 0.9s cubic-bezier(0.2,0.8,0.2,1), stroke 0.45s ease" }}
          />
        </svg>
        <span className="absolute inset-0 flex items-center justify-center text-[26px] font-semibold tracking-[-0.04em] tabular-nums">
          {score === "ERROR" ? "—" : score}
        </span>
      </div>
      <div className="min-w-0">
        <p className="od-eyebrow">{t("home.score")}</p>
        <p className="mt-2 flex items-center gap-2 text-[19px] font-semibold leading-tight" style={{ color: BAND_COLOR[band] }}>
          <BandIcon band={band} />
          <span className="text-ink">{t(`band.${band}`)}</span>
        </p>
        {sub && <p className="mt-1 text-sm text-muted">{sub}</p>}
      </div>
    </div>
  );
}

export function CopyButton({ text }: { text: string }) {
  const { t } = useApp();
  const [done, setDone] = useState(false);
  return (
    <Button
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard blocked */
        }
      }}
    >
      {done ? t("common.copied") : t("common.copy")}
    </Button>
  );
}

export function Pre({ children }: { children: React.ReactNode }) {
  return (
    <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-2xl border border-line bg-code p-4 font-mono text-xs leading-relaxed text-ink/85">
      {children}
    </pre>
  );
}

/** Small mono "code" chip, e.g. a file name inside a sentence. */
export function Mono({ children }: { children: React.ReactNode }) {
  return <span className="font-mono text-[0.88em] text-ink">{children}</span>;
}
