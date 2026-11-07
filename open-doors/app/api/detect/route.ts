import { connection } from "next/server";
import { bad, json } from "@/lib/server/http";
import { EXIT_OK, failureText, parseJson, runNetcheck } from "@/lib/server/netcheck";
import type { DetectInfo } from "@/lib/types";

/** FR-01: active interface, own IP, subnet and gateway. */
export async function GET() {
  await connection();
  const r = await runNetcheck(["detect", "--json"]);
  const data = r.code === EXIT_OK ? parseJson<DetectInfo>(r.stdout) : null;
  return data ? json(data) : bad(failureText(r), 503);
}
