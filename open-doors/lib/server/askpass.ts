import fs from "node:fs";
import path from "node:path";

const DIR = path.join(/*turbopackIgnore: true*/ process.cwd(), "scripts", "macos");

/**
 * On macOS: environment that makes netcheck's `sudo -- nmap …` ask for the password in a
 * native dialog (sudo -A + SUDO_ASKPASS) instead of a terminal. The wrapper is first on PATH
 * only for this one process. Elsewhere (or if the scripts are missing): null.
 */
export function askpassEnv(): Record<string, string> | null {
  if (process.platform !== "darwin") return null;
  const bin = path.join(/*turbopackIgnore: true*/ DIR, "bin");
  const helper = path.join(/*turbopackIgnore: true*/ DIR, "askpass.sh");
  try {
    fs.accessSync(path.join(/*turbopackIgnore: true*/ bin, "sudo"), fs.constants.X_OK);
    fs.accessSync(helper, fs.constants.X_OK);
  } catch {
    return null;
  }
  return { SUDO_ASKPASS: helper, PATH: `${bin}:${process.env.PATH ?? "/usr/bin:/bin"}` };
}
