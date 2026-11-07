import type { Severity } from "./types";

export type Band = "safe" | "some" | "wide" | "error";

/** Traffic light for the standard score: >=80 good, 50-79 some doors open, <50 wide open. */
export function bandOf(score: number | "ERROR" | null | undefined): Band {
  if (typeof score !== "number") return "error";
  if (score >= 80) return "safe";
  if (score >= 50) return "some";
  return "wide";
}

/** Theme-aware colours (CSS variables) for the UI. */
export const BAND_COLOR: Record<Band, string> = {
  safe: "var(--safe)",
  some: "var(--accent-text)",
  wide: "var(--danger)",
  error: "var(--faint)",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  high: "var(--accent)",
  medium: "var(--muted)",
  low: "var(--faint)",
  info: "var(--safe)",
};

/** Fixed colours for the standalone HTML report (printed on white paper). */
export const REPORT_BAND_COLOR: Record<Band, string> = {
  safe: "#1F4FD1",
  some: "#9A4700",
  wide: "#B42318",
  error: "#626977",
};
export const REPORT_SEVERITY_COLOR: Record<Severity, string> = {
  high: "#E07A10",
  medium: "#4D5361",
  low: "#868F9E",
  info: "#1F4FD1",
};

export const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };
