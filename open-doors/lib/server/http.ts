import type { Lang } from "../types";

export function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

export function bad(message: string, status = 400): Response {
  return json({ error: message }, status);
}

export async function readBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = await request.json();
    return body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export function langOf(value: unknown): Lang {
  return value === "en" ? "en" : "ro";
}

/** IPv4 address or IPv4 CIDR, digits/dots/slash only. Never starts with "-". */
const TARGET_RE = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/;

export function isTarget(value: unknown): value is string {
  return typeof value === "string" && TARGET_RE.test(value);
}

/** History ids look like 20261102-102401-11288d0a; list numbers are plain digits. */
const HISTORY_ID_RE = /^[A-Za-z0-9-]{1,64}$/;

export function isHistoryId(value: unknown): value is string {
  return typeof value === "string" && HISTORY_ID_RE.test(value) && !value.startsWith("-");
}

/** Network group names come from nmap command lines, e.g. 192.168.1.0/24. */
const NETWORK_RE = /^[A-Za-z0-9][A-Za-z0-9./:_-]{0,63}$/;

export function isNetwork(value: unknown): value is string {
  return typeof value === "string" && NETWORK_RE.test(value);
}
