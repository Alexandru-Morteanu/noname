import { isTarget } from "./http";

export interface ScanInput {
  target: string | null;
  allow: string[];
}

/** Validates the form. The real guardrail (FR-02) is netcheck's own; this only keeps input clean. */
export function readScanInput(body: Record<string, unknown>): ScanInput | string {
  const rawTarget = typeof body.target === "string" ? body.target.trim() : "";
  if (rawTarget && !isTarget(rawTarget)) return "target: an IPv4 address or CIDR, e.g. 172.20.10.0/28";
  const rawAllow = Array.isArray(body.allow) ? body.allow : [];
  const allow: string[] = [];
  for (const a of rawAllow.slice(0, 8)) {
    const v = typeof a === "string" ? a.trim() : "";
    if (!v) continue;
    if (!isTarget(v)) return "allowlist: IPv4 CIDR ranges only, e.g. 172.20.10.0/28";
    allow.push(v);
  }
  return { target: rawTarget || null, allow };
}

export function scanArgs(input: ScanInput, confirm: boolean): string[] {
  const args = ["scan"];
  if (input.target) args.push(input.target);
  for (const a of input.allow) args.push("--allow", a);
  if (confirm) args.push("--confirm");
  return args;
}

/** What a person would type in a terminal to run the same live scan. */
export function terminalCommand(netcheckDir: string, python: string, input: ScanInput): string {
  const q = (s: string) => (/^[A-Za-z0-9_./:-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);
  return [`cd ${q(netcheckDir)} &&`, q(python), "-m netcheck", ...scanArgs(input, true).map(q)].join(" ");
}

export interface ScanCheck {
  status: "ok" | "refused" | "error";
  reason?: string;
  inScope?: string;
  command?: string;
  output: string;
}

export function parseScanOutput(code: number, stdout: string, stderr: string): ScanCheck {
  const output = [stdout, stderr].filter(Boolean).join("\n").trim();
  const lines = output.split("\n");
  const refused = lines.find((l) => l.startsWith("REFUSED:"));
  const inScope = lines.find((l) => l.startsWith("In scope:"));
  const cmdIdx = lines.findIndex((l) => l.startsWith("Dry run"));
  const command = cmdIdx >= 0 ? lines[cmdIdx + 1]?.trim() : undefined;
  if (code === 3 || refused) {
    return { status: "refused", reason: refused?.replace(/^REFUSED:\s*/, "") ?? output, output };
  }
  if (code === 0) return { status: "ok", inScope: inScope?.replace(/^In scope:\s*/, ""), command, output };
  return { status: "error", reason: output, output };
}
