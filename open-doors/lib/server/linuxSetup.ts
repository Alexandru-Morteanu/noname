import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/*
 * Linux: the one-time "Prepare scanning" setup (PLAN.md §9). scripts/linux/setup.sh, run once
 * through pkexec (one polkit password window), installs nmap if needed plus two root-owned files:
 *   - HELPER: a scan helper that re-checks nmap's arguments and only allows an Open Doors scan of
 *     a private network (scripts/linux/open-doors-nmap);
 *   - POLICY: the polkit rule ro.opendoors.scan, so the person at the computer may run that
 *     helper without a password.
 * Afterwards live scans go through the helper (lib/server/askpass.ts) with no window at all.
 */

export const HELPER_PATH = "/usr/local/libexec/open-doors-nmap";
export const POLICY_PATH = "/usr/share/polkit-1/actions/ro.opendoors.scan.policy";
const NMAP_PATHS = ["/usr/bin/nmap", "/usr/local/bin/nmap", "/bin/nmap"]; // the helper's own list

const LINUX = path.join(/*turbopackIgnore: true*/ process.cwd(), "scripts", "linux");
export const SETUP_SCRIPT = path.join(/*turbopackIgnore: true*/ LINUX, "setup.sh");
export const HELPER_BIN = path.join(/*turbopackIgnore: true*/ LINUX, "helper-bin");
const SHIPPED_HELPER = path.join(/*turbopackIgnore: true*/ LINUX, "open-doors-nmap");
const SHIPPED_POLICY = path.join(/*turbopackIgnore: true*/ LINUX, "ro.opendoors.scan.policy");

export function executable(file: string): boolean {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

export function onPath(name: string): boolean {
  return (process.env.PATH ?? "").split(path.delimiter).some((dir) => dir && executable(path.join(/*turbopackIgnore: true*/ dir, name)));
}

/**
 * Linux "no new privileges": set on processes started inside some sandboxes (e.g. an app's built-in
 * terminal or preview). Under it no program can gain rights (sudo and pkexec both fail), so the
 * only way is to start Open Doors, or the scan, from a normal terminal.
 */
export function noNewPrivs(): boolean {
  if (process.platform !== "linux") return false;
  try {
    return /^NoNewPrivs:\s*1\s*$/m.test(fs.readFileSync("/proc/self/status", "utf8"));
  } catch {
    return false;
  }
}

function sha256(file: string): string | null {
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  } catch {
    return null;
  }
}

/** An installed file we can trust: a regular file (not a link), owned by root, not writable by others. */
function rootOwned(file: string): boolean {
  try {
    const st = fs.lstatSync(file);
    return st.isFile() && st.uid === 0 && (st.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

export type HelperState = "missing" | "outdated" | "ok";

/** ok = both files installed, root-owned and identical to the ones shipped with this Open Doors. */
export function helperState(): HelperState {
  const present = [HELPER_PATH, POLICY_PATH].filter((f) => fs.existsSync(f));
  if (present.length === 0) return "missing";
  const ok =
    rootOwned(HELPER_PATH) &&
    rootOwned(POLICY_PATH) &&
    sha256(HELPER_PATH) === sha256(SHIPPED_HELPER) &&
    sha256(POLICY_PATH) === sha256(SHIPPED_POLICY);
  return ok ? "ok" : "outdated";
}

export function installedNmap(): string | null {
  return NMAP_PATHS.find(executable) ?? null;
}

/** Live scans can use the helper right now (no window, no password). */
export function helperReady(): boolean {
  return process.platform === "linux" && helperState() === "ok" && installedNmap() !== null && onPath("pkexec") && !noNewPrivs();
}

export type SetupBlocker = "sandbox" | "no_gui" | "no_pkexec";

export interface LinuxSetupStatus {
  /** Only Linux needs (and offers) this setup. */
  supported: boolean;
  ready: boolean;
  nmap: string | null;
  helper: HelperState;
  /** Whether the setup itself can ask for the password in a window here. */
  canPrompt: boolean;
  blocker: SetupBlocker | null;
  /** The same setup from a terminal, for when no window can be shown. */
  command: string;
}

const shellQuote = (s: string) => (/^[A-Za-z0-9_./:@-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);

export function linuxSetupStatus(): LinuxSetupStatus {
  const command = `sudo sh ${shellQuote(SETUP_SCRIPT)} install`;
  if (process.platform !== "linux") {
    return { supported: false, ready: false, nmap: null, helper: "missing", canPrompt: false, blocker: null, command };
  }
  const blocker: SetupBlocker | null = noNewPrivs()
    ? "sandbox"
    : !(process.env.WAYLAND_DISPLAY || process.env.DISPLAY)
      ? "no_gui"
      : !onPath("pkexec")
        ? "no_pkexec"
        : null;
  return {
    supported: true,
    ready: helperReady(),
    nmap: installedNmap(),
    helper: helperState(),
    canPrompt: blocker === null,
    blocker,
    command,
  };
}

export interface SetupRun {
  code: number;
  output: string;
  /** The password window was closed, or the password was wrong. */
  refused: boolean;
}

/** `pkexec /bin/sh setup.sh install|remove`: one polkit window; arguments as a list, never a shell string. */
export function runLinuxSetup(action: "install" | "remove"): Promise<SetupRun> {
  return new Promise((resolve) => {
    let out = "";
    const child = spawn("pkexec", ["/bin/sh", SETUP_SCRIPT, action], { stdio: ["ignore", "pipe", "pipe"] });
    const add = (b: Buffer) => {
      if (out.length < 64_000) out += b.toString("utf8");
    };
    child.stdout.on("data", add);
    child.stderr.on("data", add);
    // installing nmap can take a while on a slow connection
    const timer = setTimeout(() => child.kill("SIGTERM"), 15 * 60_000);
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ code: -1, output: `pkexec could not start: ${e.message}`, refused: false });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      // pkexec: 126 = not authorised or the window was dismissed, 127 = could not authenticate
      resolve({ code: code ?? -1, output: out.trim(), refused: code === 126 || code === 127 || /Request dismissed|Not authorized/i.test(out) });
    });
  });
}
