import { spawn } from "node:child_process";
import { NETCHECK_DIR, NETCHECK_HOME, PYTHON } from "./config";

export interface RunResult {
  /** Process exit code; -1 when the process could not start or was killed. */
  code: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  /** Set when Python itself could not be started (e.g. not installed). */
  spawnError?: string;
}

export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_REFUSED = 3;

interface RunOptions {
  timeoutMs?: number;
  /**
   * Run in a new session without a controlling terminal. Used for live scans so that
   * `sudo` fails fast instead of waiting for a password nobody can type.
   */
  detached?: boolean;
  /** Extra environment variables for this run only. */
  env?: Record<string, string>;
}

function childEnv(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    NETCHECK_HOME,
    // The UI parses a few English output lines (REFUSED, In scope, Saved scan, validate summary);
    // commands that show text to people get an explicit --lang instead.
    NETCHECK_LANG: "en",
    PYTHONIOENCODING: "utf-8",
    PYTHONDONTWRITEBYTECODE: "1",
    NO_COLOR: "1",
  };
}

/**
 * Runs `python -m netcheck <args>` with spawn (no shell). Arguments are passed as a list, so
 * nothing in them is ever interpreted by a shell. Callers validate every argument first.
 */
export function runNetcheck(args: string[], opts: RunOptions = {}): Promise<RunResult> {
  return runPython(["-m", "netcheck", ...args], opts);
}

const MAX_OUTPUT = 64 * 1024 * 1024;

export function runPython(args: string[], opts: RunOptions = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(PYTHON, args, {
      cwd: NETCHECK_DIR,
      env: { ...childEnv(), ...opts.env },
      detached: opts.detached ?? false,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let size = 0;
    let timedOut = false;
    let settled = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, opts.timeoutMs ?? 30_000);
    const finish = (r: RunResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    const collect = (bucket: Buffer[]) => (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_OUTPUT) child.kill("SIGKILL");
      else bucket.push(chunk);
    };
    child.stdout.on("data", collect(out));
    child.stderr.on("data", collect(err));
    child.on("error", (e) => finish({ code: -1, stdout: "", stderr: "", timedOut: false, spawnError: e.message }));
    child.on("close", (code) =>
      finish({
        code: code ?? -1,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
        timedOut,
      }),
    );
  });
}

/** Parses JSON printed by a `--json` command. Returns null instead of guessing. */
export function parseJson<T>(text: string): T | null {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

/** Short, human readable reason for a failed run. */
export function failureText(r: RunResult): string {
  if (r.spawnError) return `netcheck could not start (${PYTHON}): ${r.spawnError}`;
  if (r.timedOut) return "netcheck took too long and was stopped";
  const text = (r.stderr || r.stdout).trim();
  return text || `netcheck exited with code ${r.code}`;
}
