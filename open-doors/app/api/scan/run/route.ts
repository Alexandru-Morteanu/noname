import { askpassEnv } from "@/lib/server/askpass";
import { NETCHECK_DIR, PYTHON } from "@/lib/server/config";
import { bad, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { parseScanOutput, readScanInput, scanArgs, terminalCommand } from "@/lib/server/scan";

let running = false;

/**
 * Live scan (`netcheck scan ... --confirm`). netcheck still applies its guardrail. nmap runs via
 * sudo; without a terminal sudo cannot ask for a password, so we answer `needs_root` with the
 * exact command to run in a terminal instead of hanging.
 */
export async function POST(request: Request) {
  const body = await readBody(request);
  if (body.confirm !== true) return bad("confirm that this is your own network");
  const input = readScanInput(body);
  if (typeof input === "string") return bad(input);
  if (running) return bad("a scan is already running", 409);

  running = true;
  try {
    const dialog = askpassEnv();
    const r = await runNetcheck(scanArgs(input, true), {
      timeoutMs: 31 * 60_000,
      detached: true,
      env: dialog ?? undefined,
    });
    const output = [r.stdout, r.stderr].filter(Boolean).join("\n").trim();
    if (r.code === 0) {
      const saved = /Saved scan: (.+)$/m.exec(r.stdout)?.[1]?.trim();
      const name = saved ? saved.split(/[\\/]/).pop() : undefined;
      return json({ status: "done", ref: name ? `live/${name}` : null, output });
    }
    // e.g. "error: nmap failed (exit 1): sudo: a terminal is required to read the password"
    if (r.code !== 3 && /sudo:.*(password|terminal)/i.test(r.stderr)) {
      // With the dialog: cancelled or wrong password. Without it: no way to ask. Either way the
      // terminal command still works.
      return json({
        status: "needs_root",
        dialog: Boolean(dialog),
        command: terminalCommand(NETCHECK_DIR, PYTHON, input),
        output,
      });
    }
    if (r.spawnError || r.timedOut) return json({ status: "error", reason: failureText(r), output });
    return json(parseScanOutput(r.code, r.stdout, r.stderr));
  } finally {
    running = false;
  }
}
