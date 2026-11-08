import type { NextRequest } from "next/server";
import { bad, json } from "@/lib/server/http";
import { stripe, StripeConfigError } from "@/lib/server/stripe";
import { isPaidPlan } from "@/lib/plans";

const SESSION_RE = /^cs_test_[A-Za-z0-9]{10,200}$/;

/** What happened to a test Checkout Session, for the banner on Home after Stripe sends you back. */
export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get("id") ?? "";
  if (!SESSION_RE.test(id)) return bad("unknown session");
  try {
    const s = await stripe<{
      status: string;
      payment_status: string;
      amount_total: number | null;
      currency: string | null;
      metadata: Record<string, string> | null;
    }>("GET", `/checkout/sessions/${id}`);
    const plan = s.metadata?.plan;
    return json({
      paid: s.status === "complete" && s.payment_status === "paid",
      status: s.status,
      plan: isPaidPlan(plan) ? plan : null,
      amount: s.amount_total,
      currency: s.currency,
    });
  } catch (e) {
    return bad((e as Error).message, e instanceof StripeConfigError ? 503 : 502);
  }
}
