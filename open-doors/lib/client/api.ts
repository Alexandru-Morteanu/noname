"use client";

import { useEffect, useState } from "react";

async function readJson(r: Response): Promise<unknown> {
  try {
    return await r.json();
  } catch {
    return null;
  }
}

interface Settled<T> {
  url: string;
  nonce: number;
  data: T | null;
  error: string | null;
}

/**
 * GET a JSON route. Pass null to skip. While the same URL reloads, the previous data stays
 * visible; a different URL shows no data until it arrives.
 */
export function useApi<T>(url: string | null) {
  const [nonce, setNonce] = useState(0);
  const [settled, setSettled] = useState<Settled<T> | null>(null);

  useEffect(() => {
    if (!url) return;
    const ac = new AbortController();
    fetch(url, { signal: ac.signal, cache: "no-store" })
      .then(async (r) => {
        const body = (await readJson(r)) as T & { error?: string };
        if (!r.ok) throw new Error(body?.error ?? `HTTP ${r.status}`);
        return body;
      })
      .then((data) => setSettled({ url, nonce, data, error: null }))
      .catch((e: Error) => {
        if (!ac.signal.aborted) setSettled({ url, nonce, data: null, error: e.message });
      });
    return () => ac.abort();
  }, [url, nonce]);

  const sameUrl = url !== null && settled?.url === url;
  return {
    data: sameUrl ? settled!.data : null,
    error: sameUrl ? settled!.error : null,
    loading: url !== null && (!sameUrl || settled!.nonce !== nonce),
    reload: () => setNonce((n) => n + 1),
  };
}

/** POST JSON; throws with the server's error message. */
export async function postJson<T>(url: string, body: unknown): Promise<T> {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await readJson(r)) as T & { error?: string };
  if (!r.ok) throw new Error(data?.error ?? `HTTP ${r.status}`);
  return data;
}

export const enc = encodeURIComponent;
