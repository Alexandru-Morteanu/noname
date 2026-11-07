import { translate } from "../i18n";
import { SEVERITY_ORDER } from "../score";
import { findingKey, type DiffFinding, type Door, type Finding, type Lang } from "../types";

export const where = (f: { ip: string; port: number | null }) => (f.port == null ? f.ip : `${f.ip}:${f.port}`);

/** Doors in netcheck's own priority order (the order the findings arrive in). */
export function doorsFrom(
  findings: (Finding | DiffFinding)[],
  lang: Lang,
  titleOf: (code: string) => string,
  state: Door["state"] = "open",
): Door[] {
  return findings.map((f) => {
    const title = "title" in f ? f.title[lang] : titleOf(f.code);
    return {
      key: findingKey(f),
      ip: f.ip,
      port: f.port,
      code: f.code,
      severity: f.severity,
      state,
      label: `${title} · ${where(f)} · ${translate(lang, `sev.${f.severity}`)}`,
    };
  });
}

/** For lists that only carry codes (history): highest risk first, then IP. */
export function byRisk<T extends DiffFinding>(items: T[]): T[] {
  return [...items].sort(
    (a, b) => b.points - a.points || SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.ip.localeCompare(b.ip, undefined, { numeric: true }),
  );
}
