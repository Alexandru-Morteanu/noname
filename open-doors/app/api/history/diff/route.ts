import type { NextRequest } from "next/server";
import { readRecord } from "@/lib/server/history";
import { bad, isHistoryId, isNetwork, json } from "@/lib/server/http";
import { EXIT_OK, failureText, parseJson, runNetcheck } from "@/lib/server/netcheck";
import type { Diff } from "@/lib/types";

/**
 * `netcheck history diff [OLD NEW] --json` (default: the last two scans of the newest network).
 * The two stored records come along so the UI can draw every door, not only the changed ones.
 */
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const oldId = q.get("old");
  const newId = q.get("new");
  let network = q.get("network");

  const args = ["history", "diff"];
  if (oldId || newId) {
    if (!isHistoryId(oldId) || !isHistoryId(newId)) return bad("give two scan ids");
    args.push(oldId, newId);
    if (!network) network = (await readRecord(newId))?.network ?? null;
  }
  if (network) {
    if (!isNetwork(network)) return bad("invalid network name");
    args.push("--network", network);
  }
  args.push("--json");

  const r = await runNetcheck(args);
  const diff = r.code === EXIT_OK ? parseJson<Diff>(r.stdout) : null;
  if (!diff) return bad(failureText(r), 422);
  const [oldRecord, newRecord] = await Promise.all([readRecord(diff.old.id), readRecord(diff.new.id)]);
  return json({ diff, oldRecord, newRecord });
}
