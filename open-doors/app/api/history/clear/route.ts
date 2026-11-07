import { bad, json, readBody } from "@/lib/server/http";
import { runNetcheck } from "@/lib/server/netcheck";

/** NFR-02 "delete my history". The UI asks for confirmation first; the body must say so too. */
export async function POST(request: Request) {
  const body = await readBody(request);
  if (body.confirm !== true) return bad("confirmation required");
  const r = await runNetcheck(["history", "clear", "--yes"]);
  return json({ code: r.code, output: [r.stdout, r.stderr].filter(Boolean).join("\n").trim() });
}
