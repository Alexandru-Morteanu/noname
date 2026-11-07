"use client";

import { useApp } from "@/lib/client/app-context";
import type { SourceInfo } from "@/lib/types";

export function sourceLabel(s: SourceInfo, t: ReturnType<typeof useApp>["t"]): string {
  if (s.kind === "upload") return `${t("source.upload")}: ${s.set}`;
  return t(`source.${s.kind}`);
}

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
  const { sources, t } = useApp();
  const groups = (sources ?? []).filter((s) => s.files.length);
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
          {s.files.map((f) => (
            <option key={f.ref} value={f.ref}>
              {f.name}
            </option>
          ))}
        </optgroup>
      ))}
    </select>
  );
}
