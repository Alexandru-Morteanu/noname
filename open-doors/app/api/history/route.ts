import type { NextRequest } from "next/server";
import { bad, isNetwork, json } from "@/lib/server/http";
import { EXIT_OK, failureText, parseJson, runNetcheck } from "@/lib/server/netcheck";
import type { HistoryEntry } from "@/lib/types";

/** `netcheck history list --json` (all networks, or one). */
export async function GET(request: NextRequest) {
  const network = request.nextUrl.searchParams.get("network");
  const args = ["history", "list", "--json"];
  if (network) {
    if (!isNetwork(network)) return bad("invalid network name");
    args.push("--network", network);
  }
  const r = await runNetcheck(args);
  const data = r.code === EXIT_OK ? parseJson<HistoryEntry[]>(r.stdout) : null;
  return data ? json(data) : bad(failureText(r), 500);
}
