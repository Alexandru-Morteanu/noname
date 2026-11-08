import { elevation, isElevationFailure, noNewPrivs } from "@/lib/server/askpass";
import { NETCHECK_DIR, PYTHON } from "@/lib/server/config";
import { bad, fromThisApp, json, readBody } from "@/lib/server/http";
import { failureText, runNetcheck } from "@/lib/server/netcheck";
import { parseScanOutput, readScanInput, scanArgs, terminalCommand } from "@/lib/server/scan";

let running = false;

/**
 * Live scan (`netcheck scan ... --confirm`). netcheck still applies its guardrail. Only nmap gets
 * administrator rights, through the system's own window (lib/server/askpass.ts: polkit on Linux,
 * a password dialog on macOS, UAC on Windows). When that is impossible or refused we answer
 * `needs_root` with the reason and the exact command to run in a terminal instead of hanging.
 */
export async function POST(request: Request) {
  // After the Linux setup a scan needs no password, so another web page must not be able to start one.
  if (!fromThisApp(request)) return bad("only the Open Doors page itself can start a scan", 403);
  const body = await readBody(request);
  if (body.confirm !== true) return bad("confirm that this is your own network");
  const input = readScanInput(body);
  if (typeof input === "string") return bad(input);
  if (running) return bad("a scan is already running", 409);

  running = true;
  try {
    const { prompt, env } = elevation();
    const r = await runNetcheck(scanArgs(input, true), {
      timeoutMs: 31 * 60_000,
      detached: true,
      env: env ?? undefined,
    });
    const output = [r.stdout, r.stderr].filter(Boolean).join("\n").trim();
    if (r.code === 0) {
      const saved = /Saved scan: (.+)$/m.exec(r.stdout)?.[1]?.trim();
      const name = saved ? saved.split(/[\\/]/).pop() : undefined;
      return json({ status: "done", ref: name ? `live/${name}` : null, output });
    }
    // e.g. "error: nmap failed (exit 1): sudo: a terminal is required to read the password"
    if (r.code !== 3 && isElevationFailure(r.stderr)) {
      // sandbox: this server may not gain rights at all ("no new privileges").
      // refused: the system window was shown and closed, or the password was wrong.
      // no_prompt: no window can be shown here. In every case the terminal command still works.
      const why = noNewPrivs() ? "sandbox" : prompt && !/No authentication agent/i.test(r.stderr) ? "refused" : "no_prompt";
      return json({
        status: "needs_root",
        why,
        prompt,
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
