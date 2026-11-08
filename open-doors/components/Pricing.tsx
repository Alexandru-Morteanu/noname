"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type CSSProperties, type PointerEvent } from "react";
import { buttonClass } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { postJson } from "@/lib/client/api";
import type { TKey } from "@/lib/i18n";
import { PLAN_PRICE_EUR, isPaidPlan, type PaidPlan } from "@/lib/plans";

/*
 * The plans at the bottom of Home. Each part animates in once, when it scrolls into view: the heading
 * rises word by word, the cards tilt up out of a blur, the little doors swing shut (the amber light
 * behind them goes out) and the prices roll in like an odometer. The slider recommends a plan for the
 * number of networks you want guarded. The paid buttons open Stripe Checkout in TEST mode (sandbox,
 * /api/checkout): no real money moves; Stripe sends you back here and the card shows the outcome.
 * All of it is CSS keyed on a data-in attribute set by an IntersectionObserver (globals.css, "pricing").
 */

type Tier = "free" | "family" | "office";

const TIERS: { id: Tier; price: number; doors: number; features: TKey[] }[] = [
  { id: "free", price: PLAN_PRICE_EUR.free, doors: 1, features: ["pricing.free.f1", "pricing.free.f2", "pricing.free.f3", "pricing.free.f4"] },
  {
    id: "family",
    price: PLAN_PRICE_EUR.family,
    doors: 2,
    features: ["pricing.family.f1", "pricing.family.f2", "pricing.family.f3", "pricing.family.f4", "pricing.family.f5"],
  },
  {
    id: "office",
    price: PLAN_PRICE_EUR.office,
    doors: 3,
    features: ["pricing.office.f1", "pricing.office.f2", "pricing.office.f3", "pricing.office.f4", "pricing.office.f5", "pricing.office.f6"],
  },
];

/** Slider stops: how many networks you want guarded. */
const STEPS = [1, 2, 3, 4, 5, 8, 12, 20, 30, 50];
const LAST = STEPS.length - 1;
const tierFor = (n: number): Tier => (n <= 1 ? "free" : n <= 5 ? "family" : "office");
/** Where each plan's stretch of the slider sits, as a share of the track (labels and colour bands). */
const ZONES: { id: Tier; from: number; to: number; pick: number }[] = [
  { id: "free", from: 0, to: 0, pick: 0 },
  { id: "family", from: 1, to: 4, pick: 2 },
  { id: "office", from: 5, to: LAST, pick: 7 },
];

const vars = (v: Record<string, string | number>) => v as CSSProperties;

export function Pricing() {
  const { t, lang, href } = useApp();
  const rootRef = useRef<HTMLElement>(null);
  const [step, setStep] = useState(2);
  const [chosen, setChosen] = useState<Tier | null>(null);
  const [burst, setBurst] = useState(0);
  const [paying, setPaying] = useState<PaidPlan | null>(null);
  const [outcome, setOutcome] = useState<{ plan: PaidPlan | null; kind: "paid" | "open" | "canceled" | "error"; msg?: string } | null>(null);

  // Back from Stripe: ?checkout=success&session_id=cs_test_... or ?checkout=cancel. Ask the server what
  // happened, show it on the card, then drop the parameters from the address bar.
  useEffect(() => {
    const url = new URL(window.location.href);
    const back = url.searchParams.get("checkout");
    if (!back) return;
    const id = url.searchParams.get("session_id");
    url.searchParams.delete("checkout");
    url.searchParams.delete("session_id");
    window.history.replaceState(null, "", url);
    if (back !== "success" || !id) {
      queueMicrotask(() => setOutcome({ plan: null, kind: "canceled" }));
      return;
    }
    fetch(`/api/checkout/session?id=${encodeURIComponent(id)}`, { cache: "no-store" })
      .then(async (r) => {
        const d = await r.json();
        if (!r.ok) throw new Error(d?.error ?? `HTTP ${r.status}`);
        const plan = isPaidPlan(d.plan) ? d.plan : null;
        setOutcome({ plan, kind: d.paid ? "paid" : "open" });
        if (plan && d.paid) {
          setChosen(plan);
          setBurst((b) => b + 1);
        }
      })
      .catch((e: Error) => setOutcome({ plan: null, kind: "error", msg: e.message }));
  }, []);

  const pay = async (plan: PaidPlan) => {
    setPaying(plan);
    setOutcome(null);
    try {
      const { url } = await postJson<{ url: string }>("/api/checkout", { plan, lang });
      window.location.assign(url);
    } catch (e) {
      setOutcome({ plan, kind: "error", msg: (e as Error).message });
      setPaying(null);
    }
  };

  const nets = STEPS[step];
  const rec = tierFor(nets);
  const netsLabel = nets === 1 ? t("pricing.nets.1") : t(nets >= 20 ? "pricing.nets.nDe" : "pricing.nets.n", { n: nets });

  // Reveal each part once, as it enters the viewport. The attribute is set on the DOM node directly:
  // React does not own it, so re-renders (language, theme, slider) leave it in place.
  useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const parts = Array.from(root.querySelectorAll<HTMLElement>(".od-rv"));
    if (typeof IntersectionObserver === "undefined") {
      parts.forEach((el) => el.setAttribute("data-in", ""));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          e.target.setAttribute("data-in", "");
          io.unobserve(e.target);
        }
      },
      { threshold: 0.22, rootMargin: "0px 0px -6% 0px" },
    );
    parts.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);

  return (
    <section ref={rootRef} id="plans" aria-labelledby="plans-title" className="od-price relative mt-32 sm:mt-44">
      {/* heading */}
      <div className="od-rv relative pt-20 text-center sm:pt-28">
        <div className="od-price-rule absolute inset-x-0 top-0" aria-hidden />
        <div className="od-grid pointer-events-none absolute -inset-x-24 -top-10 bottom-0 -z-10" aria-hidden />
        <div className="od-price-glow pointer-events-none absolute left-1/2 top-24 -z-10 h-[620px] w-[min(1100px,140vw)] -translate-x-1/2" aria-hidden />
        <p className="od-eyebrow od-fade">{t("pricing.eyebrow")}</p>
        <h2 id="plans-title" className="mt-5 text-[clamp(40px,6vw,84px)] font-semibold leading-[0.98] tracking-[-0.05em]">
          <Words text={t("pricing.title")} />{" "}
          <Words text={t("pricing.accent")} start={t("pricing.title").split(" ").length} className="od-serif text-accent-text" />
        </h2>
        <p className="od-fade mx-auto mt-6 max-w-2xl text-lg leading-relaxed text-muted" style={vars({ "--f": 1 })}>
          {t("pricing.subtitle")}
        </p>
      </div>

      {/* network slider */}
      <div className="od-rv od-fade mx-auto mt-12 max-w-xl rounded-3xl border border-line bg-surface/70 p-5 backdrop-blur sm:p-6" style={vars({ "--f": 2 })}>
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <label htmlFor="od-nets" className="text-sm font-medium text-ink">
            {t("pricing.slider")}
          </label>
          <output htmlFor="od-nets" className="font-mono text-sm tabular-nums text-accent-text">
            {netsLabel}
          </output>
        </div>
        <div className="relative mt-5">
          <input
            id="od-nets"
            type="range"
            min={0}
            max={LAST}
            step={1}
            value={step}
            onChange={(e) => setStep(Number(e.target.value))}
            aria-valuetext={`${netsLabel} · ${t(`pricing.${rec}.name`)}`}
            className="od-range"
            style={vars({ "--p": `${(step / LAST) * 100}%` })}
          />
        </div>
        <div className="relative mt-2 h-7 text-xs font-semibold">
          {ZONES.map((z) => (
            <button
              key={z.id}
              type="button"
              tabIndex={-1}
              onClick={() => setStep(z.pick)}
              className={`absolute top-0 h-7 rounded-full px-1 ${z.from === 0 ? "" : "-translate-x-1/2"} ${rec === z.id ? "text-accent-text" : "text-faint hover:text-muted"}`}
              style={{ left: z.from === 0 ? 0 : `${((z.from + z.to) / 2 / LAST) * 100}%` }}
            >
              {t(`pricing.${z.id}.name`)}
            </button>
          ))}
        </div>
        <p className="mt-4 flex items-center gap-2 text-sm text-muted">
          <span>{t("pricing.fits")}</span>
          <span aria-hidden>→</span>
          <span key={rec} className="od-pop inline-block font-semibold text-ink">
            {t(`pricing.${rec}.name`)}
          </span>
        </p>
      </div>

      {/* the three plans */}
      <div className="mt-14 grid items-stretch gap-5 lg:grid-cols-3">
        {TIERS.map((tier, i) => {
          const isRec = rec === tier.id;
          const isChosen = chosen === tier.id;
          return (
            <div key={tier.id} className="od-rv od-plan-wrap" style={vars({ "--i": i })}>
              <article
                className="od-plan flex h-full flex-col rounded-[28px] border border-line bg-surface p-6 sm:p-7"
                data-rec={isRec ? "" : undefined}
                onPointerMove={tilt}
                onPointerLeave={untilt}
              >
                <span className="od-ring" aria-hidden />
                {isRec && (
                  <span className="od-rec-tag" key={`rec-${tier.id}`}>
                    {t("pricing.recommended")}
                  </span>
                )}

                <div className="flex items-start justify-between gap-3">
                  <MiniDoors count={tier.doors} />
                  {tier.id === "family" && (
                    <span className="inline-flex h-7 items-center rounded-full bg-accent/15 px-3 text-xs font-semibold text-accent-text">
                      {t("pricing.popular")}
                    </span>
                  )}
                </div>

                <h3 className="mt-6 text-2xl font-semibold tracking-[-0.03em]">{t(`pricing.${tier.id}.name`)}</h3>
                <p className="mt-2 text-sm leading-relaxed text-muted lg:min-h-[4.5em]">{t(`pricing.${tier.id}.tagline`)}</p>

                <div className="mt-6 flex items-end gap-2">
                  <span className="flex items-start font-semibold tracking-[-0.05em]" aria-hidden>
                    {lang === "en" && <span className="mr-1 mt-2 text-3xl text-muted">€</span>}
                    <Odometer value={tier.price} />
                    {lang === "ro" && <span className="ml-1.5 mt-2 text-3xl text-muted">€</span>}
                  </span>
                  <span className="mb-[13px] text-sm text-muted" aria-hidden>
                    {tier.price === 0 ? t("pricing.forever") : t("pricing.perMonth")}
                  </span>
                  <span className="sr-only">
                    {tier.price} € {tier.price === 0 ? t("pricing.forever") : t("pricing.perMonth")}
                  </span>
                </div>

                <div className="relative mt-6">
                  {tier.id === "free" ? (
                    <Link href={href("/scan")} className={`${buttonClass("ghost")} h-12 w-full`}>
                      {t("pricing.free.cta")} →
                    </Link>
                  ) : (
                    <button
                      type="button"
                      aria-pressed={isChosen}
                      disabled={paying !== null}
                      onClick={() => pay(tier.id as PaidPlan)}
                      className={`${buttonClass(tier.id === "family" ? "accent" : "primary")} od-cta h-12 w-full`}
                    >
                      {paying === tier.id ? (
                        t("pricing.redirecting")
                      ) : isChosen ? (
                        <>
                          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
                            <path d="m5 12.5 4.5 4.5L19 7.5" />
                          </svg>
                          {t("pricing.chosen")}
                        </>
                      ) : (
                        t(`pricing.${tier.id}.cta`)
                      )}
                    </button>
                  )}
                  {isChosen && (
                    <span className="od-burst" key={burst} aria-hidden>
                      {Array.from({ length: 14 }, (_, k) => (
                        <i key={k} style={vars({ "--a": `${(360 / 14) * k}deg`, "--r": `${46 + (k % 3) * 14}px` })} />
                      ))}
                    </span>
                  )}
                </div>
                {tier.id !== "free" && outcome && (outcome.plan === tier.id || (outcome.plan === null && tier.id === "family")) && (
                  <p
                    className={`od-pop mt-3 text-center text-xs ${outcome.kind === "paid" ? "font-semibold text-safe" : outcome.kind === "error" ? "text-coral" : "text-faint"}`}
                    role="status"
                  >
                    {outcome.kind === "paid"
                      ? t("pricing.paid", { plan: t(`pricing.${tier.id}.name`) })
                      : outcome.kind === "canceled"
                        ? t("pricing.canceled")
                        : outcome.kind === "open"
                          ? t("pricing.notPaid")
                          : outcome.msg}
                  </p>
                )}
                {tier.id !== "free" && !outcome && <p className="mt-3 text-center text-xs text-faint">{t("pricing.demo")}</p>}

                <div className="my-6 h-px bg-line" aria-hidden />

                <ul className="space-y-3">
                  {tier.features.map((f, j) => (
                    <li key={f} className="od-feat flex items-start gap-3 text-sm leading-snug" style={vars({ "--j": j })}>
                      <span className={`mt-px flex h-5 w-5 flex-none items-center justify-center rounded-full ${isRec ? "bg-accent/20 text-accent-text" : "bg-surface-2 text-muted"}`}>
                        <svg className="od-check" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
                          <path d="m5 12.5 4.5 4.5L19 7.5" pathLength={1} />
                        </svg>
                      </span>
                      <span className="text-ink/90">{t(f)}</span>
                    </li>
                  ))}
                </ul>
              </article>
            </div>
          );
        })}
      </div>

      {/* what every plan keeps */}
      <ul className="od-rv mt-10 flex flex-wrap items-center justify-center gap-2.5">
        {(["consent", "rules", "mac"] as const).map((k, i) => (
          <li
            key={k}
            className="od-fade inline-flex h-9 items-center gap-2 rounded-full border border-line-2 px-3.5 text-[13px] text-muted"
            style={vars({ "--f": i })}
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="text-safe" aria-hidden>
              <rect x="5" y="10.5" width="14" height="10" rx="2.2" />
              <path d="M8.2 10.5V7.8a3.8 3.8 0 0 1 7.6 0v2.7" />
            </svg>
            {t(`pricing.trust.${k}`)}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Mouse-only 3D tilt and a spotlight that follows the pointer; written to CSS variables, no re-render. */
function tilt(e: PointerEvent<HTMLElement>) {
  if (e.pointerType !== "mouse") return;
  const el = e.currentTarget;
  const r = el.getBoundingClientRect();
  const x = (e.clientX - r.left) / r.width;
  const y = (e.clientY - r.top) / r.height;
  el.style.setProperty("--mx", `${(x * 100).toFixed(1)}%`);
  el.style.setProperty("--my", `${(y * 100).toFixed(1)}%`);
  el.style.setProperty("--ry", `${((x - 0.5) * 9).toFixed(2)}deg`);
  el.style.setProperty("--rx", `${((0.5 - y) * 7).toFixed(2)}deg`);
  el.setAttribute("data-tilt", "");
}

function untilt(e: PointerEvent<HTMLElement>) {
  const el = e.currentTarget;
  el.style.setProperty("--rx", "0deg");
  el.style.setProperty("--ry", "0deg");
  el.removeAttribute("data-tilt");
}

/** Heading words that rise out of a mask one after another. */
function Words({ text, start = 0, className = "" }: { text: string; start?: number; className?: string }) {
  const words = text.split(" ");
  return (
    <>
      {words.map((w, k) => (
        <span key={k}>
          <span className={`od-word ${className}`}>
            <span style={vars({ "--w": start + k })}>{w}</span>
          </span>
          {k < words.length - 1 ? " " : null}
        </span>
      ))}
    </>
  );
}

/** Price digits that each roll through a full turn before landing (0 → 9 → the digit). */
function Odometer({ value }: { value: number }) {
  const digits = String(value).split("").map(Number);
  return (
    <span className="od-odo text-[64px] tabular-nums sm:text-[72px]">
      {digits.map((d, k) => (
        <span key={k} className="od-odo-win">
          <span className="od-odo-col" style={vars({ "--n": 10 + d, "--k": k })}>
            {Array.from({ length: 20 }, (_, m) => (
              <span key={m}>{m % 10}</span>
            ))}
          </span>
        </span>
      ))}
    </span>
  );
}

/** One small door per tier step; the amber light behind each goes out as its leaf swings shut. */
function MiniDoors({ count }: { count: number }) {
  return (
    <span className="flex h-12 items-end gap-1.5 rounded-2xl bg-surface-2 px-3 pb-2.5 pt-3" aria-hidden>
      {Array.from({ length: count }, (_, k) => (
        <span key={k} className="od-mdoor" style={vars({ "--k": k })}>
          <span className="od-mleaf" />
        </span>
      ))}
    </span>
  );
}
