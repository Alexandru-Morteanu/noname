import { connection } from "next/server";
import { bad, fromThisApp, json, readBody } from "@/lib/server/http";
import { linuxSetupStatus, runLinuxSetup } from "@/lib/server/linuxSetup";

let running = false;

/** Linux one-time scan setup: where it stands (helper, nmap, can a password window appear). */
export async function GET() {
  await connection();
  return json(linuxSetupStatus());
}

/**
 * Install or remove the scan helper and its polkit rule through one pkexec password window
 * (scripts/linux/setup.sh). Only from this UI itself: it changes the system.
 */
export async function POST(request: Request) {
  if (!fromThisApp(request)) return bad("only the Open Doors page itself can do this", 403);
  const body = await readBody(request);
  const action = body.action === "remove" ? "remove" : body.action === "install" ? "install" : null;
  if (!action) return bad("action must be install or remove");
  const status = linuxSetupStatus();
  if (!status.supported) return bad("this setup is only for Linux");
  if (!status.canPrompt) return json({ ok: false, refused: false, blocker: status.blocker, command: status.command, output: "", status }, 409);
  if (running) return bad("the setup is already running", 409);
  running = true;
  try {
    const r = await runLinuxSetup(action);
    return json({ ok: r.code === 0, refused: r.refused, output: r.output, status: linuxSetupStatus() });
  } finally {
    running = false;
  }
}
