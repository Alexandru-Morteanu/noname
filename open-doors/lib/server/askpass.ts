import path from "node:path";
import { executable, HELPER_BIN, helperReady, noNewPrivs, onPath } from "./linuxSetup";

export { noNewPrivs };

/*
 * How a live scan gets administrator rights for nmap (and only nmap) when it is started from the
 * web UI, where there is no terminal to type a password into. Each system uses its own window:
 *
 * - macOS: netcheck's `sudo -- nmap …` becomes `sudo -A` with a native password dialog (osascript).
 * - Linux, after the one-time setup (lib/server/linuxSetup.ts): `sudo -- nmap …` becomes
 *   `pkexec /usr/local/libexec/open-doors-nmap …`, which polkit allows without a window; the helper
 *   re-checks the arguments as root before it starts nmap.
 * - Linux otherwise: `sudo -- nmap …` becomes `pkexec nmap …`, the desktop's polkit "Authentication
 *   required" window. Needs pkexec and a graphical session.
 * - Windows: netcheck itself asks through UAC (scan/scanner.py), so nothing is needed here.
 *
 * The wrappers in scripts/<os>/bin are put first on PATH for the one scan process only.
 */

export type Prompt = "macos" | "polkit" | "helper" | "uac";

export interface Elevation {
  /** Which system window will ask, or null when none can (then the UI shows a terminal command). */
  prompt: Prompt | null;
  /** Extra environment for the scan process. */
  env: Record<string, string> | null;
}

const SCRIPTS = path.join(/*turbopackIgnore: true*/ process.cwd(), "scripts");

export function elevation(): Elevation {
  const PATH = process.env.PATH ?? "/usr/bin:/bin";
  if (process.platform === "darwin") {
    const bin = path.join(/*turbopackIgnore: true*/ SCRIPTS, "macos", "bin");
    const helper = path.join(/*turbopackIgnore: true*/ SCRIPTS, "macos", "askpass.sh");
    if (!executable(path.join(/*turbopackIgnore: true*/ bin, "sudo")) || !executable(helper)) return { prompt: null, env: null };
    return { prompt: "macos", env: { SUDO_ASKPASS: helper, PATH: `${bin}:${PATH}` } };
  }
  if (process.platform === "linux") {
    if (helperReady() && executable(path.join(/*turbopackIgnore: true*/ HELPER_BIN, "sudo"))) {
      return { prompt: "helper", env: { PATH: `${HELPER_BIN}:${PATH}` } };
    }
    const bin = path.join(/*turbopackIgnore: true*/ SCRIPTS, "linux", "bin");
    const graphical = Boolean(process.env.WAYLAND_DISPLAY || process.env.DISPLAY);
    if (!graphical || !onPath("pkexec") || !executable(path.join(/*turbopackIgnore: true*/ bin, "sudo"))) return { prompt: null, env: null };
    return { prompt: "polkit", env: { PATH: `${bin}:${PATH}` } };
  }
  if (process.platform === "win32") return { prompt: "uac", env: null };
  return { prompt: null, env: null };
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
