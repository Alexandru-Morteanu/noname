import { bad, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { parseScanOutput, readScanInput, scanArgs } from "@/lib/server/scan";

/** Dry run: netcheck checks the target against its guardrail and shows the nmap command. */
export async function POST(request: Request) {
  const input = readScanInput(await readBody(request));
  if (typeof input === "string") return bad(input);
  const r = await runNetcheck(scanArgs(input, false));
  if (r.spawnError) return bad(failureText(r), 500);
  return json(parseScanOutput(r.code, r.stdout, r.stderr));
}
