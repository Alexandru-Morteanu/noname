/**
 * Stripe Checkout in TEST mode (sandbox), through Stripe's REST API with fetch: no SDK, no extra
 * dependency. The secret key comes from STRIPE_SECRET_KEY (open-doors/.env.local, git-ignored),
 * stays on the server, and must be a test key: a live key is refused so no real card is charged.
 */
const API = "https://api.stripe.com/v1";

export class StripeConfigError extends Error {}

function secretKey(): string {
  const key = process.env.STRIPE_SECRET_KEY?.trim();
  if (!key) throw new StripeConfigError("Stripe is not set up: put STRIPE_SECRET_KEY=sk_test_... in open-doors/.env.local and restart.");
  if (!key.startsWith("sk_test_") && !key.startsWith("rk_test_"))
    throw new StripeConfigError("Only a Stripe TEST key (sk_test_...) is accepted here; live keys are refused.");
  return key;
}

export async function stripe<T>(method: "GET" | "POST", path: string, form?: Record<string, string>): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${secretKey()}`,
      ...(form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
    },
    body: form ? new URLSearchParams(form) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(15_000),
  });
  const data = (await r.json().catch(() => null)) as (T & { error?: { message?: string } }) | null;
  if (!r.ok || !data) throw new Error(data?.error?.message ?? `Stripe HTTP ${r.status}`);
  return data;
}
