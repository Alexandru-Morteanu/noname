import fs from "node:fs/promises";
import path from "node:path";
import type { HistoryRecord } from "../types";
import { HISTORY_DIR } from "./config";
import { isHistoryId } from "./http";

/** Reads one stored netcheck history record (read-only). */
export async function readRecord(id: string): Promise<HistoryRecord | null> {
  if (!isHistoryId(id)) return null;
  const p = path.join(HISTORY_DIR, `${id}.json`);
  if (path.dirname(p) !== HISTORY_DIR) return null;
  try {
    const st = await fs.lstat(p);
    if (!st.isFile()) return null;
    return JSON.parse(await fs.readFile(p, "utf8")) as HistoryRecord;
  } catch {
    return null;
  }
}
