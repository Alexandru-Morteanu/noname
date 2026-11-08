export type Lang = "ro" | "en";
export type L10n = { en: string; ro: string };
export type Severity = "high" | "medium" | "low" | "info";

export type SourceKind = "validation" | "lab" | "live" | "upload";

export interface FileInfo {
  ref: string;
  name: string;
  size: number;
  mtime: number;
}

export interface SourceInfo {
  id: string;
  kind: SourceKind;
  set?: string;
  files: FileInfo[];
  /** Which half of the answer key (expected_findings.csv / expected_scores.csv) is present. */
  expected: { findings: boolean; scores: boolean };
  hasExpected: boolean;
}

/* ---- netcheck analyze --json ---- */

export interface Port {
  protocol: string;
  port: number;
  state: string;
  service: string;
  product: string;
  version: string;
  tunnel: string;
  http_title: string | null;
}

export interface Host {
  ip: string;
  mac_masked: string | null;
  vendor: string | null;
  hostname: string | null;
  device_type: string;
  device_type_label: L10n;
  is_self?: boolean;
  risk_points: number;
  ports: Port[];
}

export interface Finding {
  ip: string;
  port: number | null;
  protocol: string | null;
  code: string;
  severity: Severity;
  points: number;
  evidence: string;
  title: L10n;
  explanation: L10n;
  fix_steps: { en: string[]; ro: string[] };
  references: string[];
  /** Everyday comparison (newer netcheck versions only). */
  analogy?: L10n;
}

export interface Analysis {
  file: string;
  scan_start: number | null;
  network_score: number;
  most_dangerous_ip: string | null;
  first_fix: { ip: string; port: number | null; code: string } | null;
  hosts: Host[];
  findings: Finding[];
}

export interface AnalysisError {
  file: string;
  error: string;
  network_score: "ERROR";
}

export type AnalyzeResult = (Analysis | AnalysisError) & { ref: string };

export function isAnalysisError(a: Analysis | AnalysisError | null | undefined): a is AnalysisError {
  return !!a && (a as AnalysisError).network_score === "ERROR";
}

/* ---- netcheck diff / history ---- */

export interface DiffFinding {
  ip: string;
  port: number | null;
  code: string;
  severity: Severity;
  points: number;
}

export interface DiffDevice {
  ip: string;
  mac_masked: string | null;
  vendor: string | null;
  hostname: string | null;
  device_type: string;
  open_ports: { protocol: string; port: number; service: string; product: string; version: string }[];
}

export interface DiffPort {
  ip: string;
  protocol: string;
  port: number;
  service: string;
}

export interface ScanRef {
  id: string;
  file: string;
  scanned_at: number | null;
  score: number;
}

export interface Diff {
  old: ScanRef;
  new: ScanRef;
  score_delta: number;
  resolved_findings: DiffFinding[];
  new_findings: DiffFinding[];
  new_devices: DiffDevice[];
  removed_devices: DiffDevice[];
  opened_ports: DiffPort[];
  closed_ports: DiffPort[];
  alerts: { type: string; what: string }[];
}

export interface HistoryEntry {
  id: string;
  network: string;
  file: string;
  scanned_at: number | null;
  score: number;
  findings: number;
}

export interface HistoryRecord {
  id: string;
  network: string;
  file: string;
  scanned_at: number | null;
  score: number;
  hosts: DiffDevice[];
  findings: DiffFinding[];
}

export interface DetectInfo {
  interface: string;
  address: string;
  network: string;
  gateway: string | null;
  hosts_in_subnet: number;
}

export interface Catalog {
  titles: Record<string, L10n>;
  devices: Record<string, L10n>;
}

/** A door on the house: one finding. */
export interface Door {
  key: string;
  ip: string;
  port: number | null;
  code: string;
  severity: Severity;
  label: string;
  state: "open" | "closed" | "plain";
}

export function findingKey(f: { ip: string; port: number | null; code: string }): string {
  return `${f.ip}-${f.port ?? "x"}-${f.code}`;
}
