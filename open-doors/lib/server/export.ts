import path from "node:path";
import { EXPORTS_DIR } from "./config";

/** Each source gets its own export folder: $NETCHECK_HOME/exports/<source>. */
export function exportDir(sourceId: string): string {
  return path.join(EXPORTS_DIR, sourceId.replace(":", "-"));
}

export const EXPORT_FILES = { findings: "findings.csv", scores: "scores.csv" } as const;
export type ExportKind = keyof typeof EXPORT_FILES;
