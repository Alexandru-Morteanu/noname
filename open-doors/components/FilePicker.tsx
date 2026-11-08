"use client";

import { useApp } from "@/lib/client/app-context";
import type { Lang, SourceInfo } from "@/lib/types";

export function sourceLabel(s: SourceInfo, t: ReturnType<typeof useApp>["t"]): string {
  if (s.kind === "upload") return `${t("source.upload")}: ${s.set}`;
  return t(`source.${s.kind}`);
}

const SCAN_NAME = /^scan_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})\.xml$/i;

/**
 * How a scan is named for people: your own scans by when they were made ("Azi, la 09:41"),
 * everything else (examples, uploaded sets) by its file name, which is what the jury knows it by.
 */
export function fileLabel(name: string, kind: SourceInfo["kind"], lang: Lang, t: ReturnType<typeof useApp>["t"]): string {
  const m = kind === "live" || kind === "lab" ? SCAN_NAME.exec(name) : null;
  if (!m) return name;
  const when = new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  const locale = lang === "ro" ? "ro-RO" : "en-GB";
  const time = when.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
  const today = new Date();
  const days = Math.round((new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime() - new Date(when.getFullYear(), when.getMonth(), when.getDate()).getTime()) / 86_400_000);
  const day = days === 0 ? t("history.s.today") : days === 1 ? t("history.s.yesterday") : when.toLocaleDateString(locale, { day: "numeric", month: "short" });
  return t("history.s.at", { day, time });
}

/** Your own scans first (newest on top), then the lab, uploaded sets and the examples. */
const ORDER: Record<SourceInfo["kind"], number> = { live: 0, lab: 1, upload: 2, validation: 3 };

interface Props {
  value: string | null;
  onChange: (ref: string | null) => void;
  /** Adds an empty first option with this label. */
  emptyLabel?: string;
  id?: string;
  className?: string;
  ariaLabel?: string;
}

/** Scan file selector, grouped by source. Only files the server listed can be chosen. */
export function FilePicker({ value, onChange, emptyLabel, id, className = "", ariaLabel }: Props) {
  const { sources, t, lang } = useApp();
  const groups = (sources ?? []).filter((s) => s.files.length).sort((a, b) => ORDER[a.kind] - ORDER[b.kind]);
  return (
    <select
      id={id}
      aria-label={ariaLabel ?? t("picker.label")}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      className={`w-full rounded-2xl border border-line-2 bg-surface-2 px-3 py-2 text-sm text-ink outline-none focus:border-accent ${className}`}
    >
      {(emptyLabel || !value) && <option value="">{emptyLabel ?? t("picker.none")}</option>}
      {groups.map((s) => (
        <optgroup key={s.id} label={sourceLabel(s, t)}>
          {(s.kind === "live" || s.kind === "lab" ? [...s.files].sort((a, b) => b.name.localeCompare(a.name)) : s.files).map((f) => (
            <option key={f.ref} value={f.ref}>
              {fileLabel(f.name, s.kind, lang, t)}
            </option>
          ))}
        </optgroup>
      ))}
    </select>
  );
}
