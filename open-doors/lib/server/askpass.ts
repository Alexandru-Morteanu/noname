import fs from "node:fs";
import path from "node:path";

/*
 * How a live scan gets administrator rights for nmap (and only nmap) when it is started from the
 * web UI, where there is no terminal to type a password into. Each system uses its own window:
 *
 * - macOS: netcheck's `sudo -- nmap …` becomes `sudo -A` with a native password dialog (osascript).
 * - Linux: `sudo -- nmap …` becomes `pkexec nmap …`, the desktop's polkit "Authentication required"
 *   window. Needs pkexec and a graphical session.
 * - Windows: netcheck itself asks through UAC (scan/scanner.py), so nothing is needed here.
 *
 * The wrappers in scripts/<os>/bin are put first on PATH for the one scan process only.
 */

export type Prompt = "macos" | "polkit" | "uac";

export interface Elevation {
  /** Which system window will ask, or null when none can (then the UI shows a terminal command). */
  prompt: Prompt | null;
  /** Extra environment for the scan process. */
  env: Record<string, string> | null;
}

const SCRIPTS = path.join(/*turbopackIgnore: true*/ process.cwd(), "scripts");

function executable(file: string): boolean {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function onPath(name: string): boolean {
  return (process.env.PATH ?? "").split(path.delimiter).some((dir) => dir && executable(path.join(/*turbopackIgnore: true*/ dir, name)));
}

export function elevation(): Elevation {
  const PATH = process.env.PATH ?? "/usr/bin:/bin";
  if (process.platform === "darwin") {
    const bin = path.join(/*turbopackIgnore: true*/ SCRIPTS, "macos", "bin");
    const helper = path.join(/*turbopackIgnore: true*/ SCRIPTS, "macos", "askpass.sh");
    if (!executable(path.join(/*turbopackIgnore: true*/ bin, "sudo")) || !executable(helper)) return { prompt: null, env: null };
    return { prompt: "macos", env: { SUDO_ASKPASS: helper, PATH: `${bin}:${PATH}` } };
  }
  if (process.platform === "linux") {
    const bin = path.join(/*turbopackIgnore: true*/ SCRIPTS, "linux", "bin");
    const graphical = Boolean(process.env.WAYLAND_DISPLAY || process.env.DISPLAY);
    if (!graphical || !onPath("pkexec") || !executable(path.join(/*turbopackIgnore: true*/ bin, "sudo"))) return { prompt: null, env: null };
    return { prompt: "polkit", env: { PATH: `${bin}:${PATH}` } };
  }
  if (process.platform === "win32") return { prompt: "uac", env: null };
  return { prompt: null, env: null };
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

/**
 * True when a scan failed only because nmap could not get its rights: sudo without a terminal or
 * blocked by "no new privileges", pkexec cancelled / without an agent / not setuid, or UAC refused.
 */
export function isElevationFailure(stderr: string): boolean {
  return [
    /sudo:.*(password|terminal|no new privileges)/i,
    /Error executing command as another user/i,
    /pkexec must be setuid root/i,
    /No authentication agent found/i,
    /Request dismissed|Not authorized/i,
    /administrator rights were refused/i,
  ].some((re) => re.test(stderr));
}
