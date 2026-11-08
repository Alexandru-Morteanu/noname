import type { NextRequest } from "next/server";
import { bad, json, langOf, readBody } from "@/lib/server/http";
import { stripe, StripeConfigError } from "@/lib/server/stripe";
import { isPaidPlan, PLAN_PRICE_EUR } from "@/lib/plans";

const LOCAL_HOST_RE = /^(localhost|127\.0\.0\.1|\[::1\]):\d{1,5}$/;
const NAME = { family: { ro: "Familie", en: "Family" }, office: { ro: "Birou", en: "Office" } } as const;

/** Starts a Stripe Checkout (test mode) monthly subscription for a paid plan; returns its URL. */
export async function POST(request: NextRequest) {
  const body = await readBody(request);
  if (!isPaidPlan(body.plan)) return bad("unknown plan");
  const plan = body.plan;
  const lang = langOf(body.lang);
  // Send Stripe back to the exact address the user is on (127.0.0.1 vs localhost keep separate
  // settings in the browser); only local hosts are trusted, anything else falls back.
  const host = request.headers.get("host") ?? "";
  const origin = LOCAL_HOST_RE.test(host) ? `http://${host}` : request.nextUrl.origin;
  try {
    const session = await stripe<{ id: string; url: string }>("POST", "/checkout/sessions", {
      mode: "subscription",
      locale: lang,
      "line_items[0][quantity]": "1",
      "line_items[0][price_data][currency]": "eur",
      "line_items[0][price_data][unit_amount]": String(PLAN_PRICE_EUR[plan] * 100),
      "line_items[0][price_data][recurring][interval]": "month",
      "line_items[0][price_data][product_data][name]": `Open Doors · ${NAME[plan][lang]}`,
      "metadata[plan]": plan,
      "subscription_data[metadata][plan]": plan,
      success_url: `${origin}/?checkout=success&session_id={CHECKOUT_SESSION_ID}#plans`,
      cancel_url: `${origin}/?checkout=cancel#plans`,
    });
    return json({ url: session.url });
  } catch (e) {
    return bad((e as Error).message, e instanceof StripeConfigError ? 503 : 502);
  }
}
