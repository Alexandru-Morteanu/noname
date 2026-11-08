"use client";

import { useEffect, useRef, useState } from "react";
import { useApp } from "@/lib/client/app-context";
import type { TKey } from "@/lib/i18n";

/*
 * "Open Doors in numbers" on Home: a showcase band for the demo. The figures below are
 * ILLUSTRATIVE (the page says so in a small note); change them here, in one place.
 * Everything animates once, when it scrolls into view, and stays still with reduced motion.
 */

const HEADLINE: { key: "ips" | "users" | "closed" | "rating"; value: number; decimals?: number; suffix?: string; trend: number; spark: number[] }[] = [
  { key: "ips", value: 128400, suffix: "+", trend: 22, spark: [18, 24, 29, 35, 44, 52, 63, 71, 84, 100] },
  { key: "users", value: 21700, suffix: "+", trend: 18, spark: [22, 27, 31, 38, 45, 51, 60, 72, 86, 100] },
  { key: "closed", value: 46900, trend: 27, spark: [12, 19, 24, 33, 39, 50, 58, 69, 83, 100] },
  { key: "rating", value: 4.9, decimals: 1, suffix: "/5", trend: 2, spark: [88, 90, 89, 92, 93, 94, 95, 96, 97, 98] },
];

/** Doors closed per month, December 2025 to November 2026. */
const MONTHLY = [1240, 1580, 1910, 2350, 2720, 3180, 3460, 3990, 4520, 5170, 5880, 6740];
const FIRST_MONTH = new Date(Date.UTC(2025, 11, 1));

/** Share of scanned networks where each kind of door was found (catalog codes, titles from netcheck). */
const TOP: { code: string; pct: number }[] = [
  { code: "HTTP_ADMIN_CLEARTEXT", pct: 31 },
  { code: "UPNP_EXPOSED", pct: 24 },
  { code: "TELNET_OPEN", pct: 17 },
  { code: "CAMERA_STREAM_EXPOSED", pct: 12 },
  { code: "DB_EXPOSED", pct: 9 },
];

const FACTS: { value: string; key: TKey }[] = [
  { value: "41", key: "stats.fact.counties" },
  { value: "2 min", key: "stats.fact.time" },
  { value: "94%", key: "stats.fact.sameDay" },
  { value: "0", key: "stats.fact.private" },
];

/** True once the element has scrolled into view (immediately without IntersectionObserver). */
function useInView<T extends Element>() {
  const ref = useRef<T>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      const id = requestAnimationFrame(() => setSeen(true));
      return () => cancelAnimationFrame(id);
    }
    const io = new IntersectionObserver(
      ([e]) => {
        if (!e?.isIntersecting) return;
        setSeen(true);
        io.disconnect();
      },
      { threshold: 0.3 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return [ref, seen] as const;
}

function useLocale() {
  const { lang } = useApp();
  return lang === "ro" ? "ro-RO" : "en-GB";
}

function CountUp({ to, decimals = 0, suffix = "" }: { to: number; decimals?: number; suffix?: string }) {
  const locale = useLocale();
  const [ref, seen] = useInView<HTMLSpanElement>();
  const [v, setV] = useState(0);
  useEffect(() => {
    if (!seen) return;
    let raf = 0;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      raf = requestAnimationFrame(() => setV(to));
      return () => cancelAnimationFrame(raf);
    }
    const t0 = performance.now();
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / 1600);
      setV(to * (1 - Math.pow(1 - p, 3)));
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [seen, to]);
  return (
    <span ref={ref} className="tabular-nums">
      {v.toLocaleString(locale, { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}
      {suffix && <span className="text-[0.55em] text-muted">{suffix}</span>}
    </span>
  );
}

/** Decorative trend line under a headline number (the number itself is the data). */
function Sparkline({ points }: { points: number[] }) {
  const w = 120;
  const h = 32;
  const max = Math.max(...points);
  const min = Math.min(...points);
  const xy = points.map((p, i) => [(i / (points.length - 1)) * w, h - 3 - ((p - min) / Math.max(1, max - min)) * (h - 6)]);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-8 w-full" preserveAspectRatio="none" aria-hidden>
      <path d={`${line} L${w} ${h} L0 ${h} Z`} fill="var(--accent)" opacity="0.12" />
      <path d={line} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

function Trend({ pct }: { pct: number }) {
  const { t } = useApp();
  return (
    <span className="inline-flex h-6 items-center gap-1 rounded-full bg-safe/12 px-2 text-xs font-semibold text-safe">
      <svg viewBox="0 0 12 12" width="10" height="10" aria-hidden>
        <path d="M6 2 10.5 9h-9Z" fill="currentColor" />
      </svg>
      {t("stats.trend", { p: pct })}
    </span>
  );
}

function MonthlyChart() {
  const { t } = useApp();
  const locale = useLocale();
  const [ref, seen] = useInView<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const month = (i: number, style: "short" | "long") =>
    new Date(Date.UTC(FIRST_MONTH.getUTCFullYear(), FIRST_MONTH.getUTCMonth() + i, 1)).toLocaleString(locale, { month: style, timeZone: "UTC" });
  const fmt = (n: number) => n.toLocaleString(locale);
  const ticks = [0, 2500, 5000, 7500];
  const top = 7500;

  return (
    <div ref={ref}>
      <div className="relative mt-6 h-56">
        {/* recessive grid */}
        {ticks.map((v) => (
          <div key={v} className="absolute inset-x-0 flex items-center gap-2" style={{ bottom: `${(v / top) * 100}%` }} aria-hidden>
            <span className="w-10 -translate-y-1/2 text-right font-mono text-[10px] text-faint">{v ? fmt(v) : "0"}</span>
            <span className="h-px flex-1 -translate-y-1/2 bg-line" />
          </div>
        ))}
        <div className="absolute inset-y-0 left-12 right-0 flex items-end gap-[2px] sm:gap-1.5">
          {MONTHLY.map((v, i) => (
            <button
              key={i}
              type="button"
              className="group relative flex h-full flex-1 items-end justify-center outline-none"
              onMouseEnter={() => setHover(i)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(i)}
              onBlur={() => setHover(null)}
              aria-label={`${month(i, "long")}: ${t("stats.chart.tip", { v: fmt(v) })}`}
            >
              <span
                className={`block w-full max-w-7 rounded-t-[4px] transition-[height,opacity] duration-700 ease-out ${
                  hover === null || hover === i ? "opacity-100" : "opacity-45"
                } ${i === MONTHLY.length - 1 ? "bg-accent" : "bg-accent/70"}`}
                style={{ height: seen ? `${(v / top) * 100}%` : "0%", transitionDelay: seen ? `${i * 45}ms` : "0ms" }}
              />
              {hover === i && (
                <span className="pointer-events-none absolute z-10 -translate-y-2 whitespace-nowrap rounded-xl border border-line-2 bg-surface-2 px-2.5 py-1.5 text-left text-xs shadow-lg" style={{ bottom: `${(v / top) * 100}%` }}>
                  <span className="block text-muted">{month(i, "long")}</span>
                  <span className="block font-semibold text-ink">{t("stats.chart.tip", { v: fmt(v) })}</span>
                </span>
              )}
            </button>
          ))}
        </div>
      </div>
      <div className="ml-12 mt-2 flex gap-[2px] sm:gap-1.5" aria-hidden>
        {MONTHLY.map((_, i) => (
          <span key={i} className={`flex-1 text-center text-[10px] text-faint ${i % 2 ? "max-sm:invisible" : ""}`}>
            {month(i, "short").replace(".", "")}
          </span>
        ))}
      </div>
    </div>
  );
}

function TopDoors() {
  const { titleOf } = useApp();
  const [ref, seen] = useInView<HTMLUListElement>();
  return (
    <ul ref={ref} className="mt-6 space-y-4">
      {TOP.map((d, i) => (
        <li key={d.code}>
          <div className="flex items-baseline justify-between gap-3 text-sm">
            <span className="min-w-0 truncate text-ink">{titleOf(d.code)}</span>
            <span className="flex-none font-mono text-xs font-semibold text-ink">{d.pct}%</span>
          </div>
          <div className="mt-1.5 h-2 rounded-full bg-surface-2">
            <div
              className="h-full rounded-full bg-accent transition-[width] duration-700 ease-out"
              style={{ width: seen ? `${(d.pct / TOP[0].pct) * 100}%` : "0%", transitionDelay: seen ? `${i * 80}ms` : "0ms" }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Stats() {
  const { t } = useApp();

  return (
    <section className="mt-20 sm:mt-28" aria-labelledby="stats-title">
      <div className="max-w-3xl">
        <p className="od-eyebrow">{t("stats.eyebrow")}</p>
        <h2 id="stats-title" className="mt-4 text-[clamp(34px,4.4vw,60px)] font-semibold leading-[1.02] tracking-[-0.045em]">
          {t("stats.title")} <span className="od-serif text-accent-text">{t("stats.accent")}</span>
        </h2>
        <p className="mt-5 text-lg leading-relaxed text-muted">{t("stats.subtitle")}</p>
      </div>

      {/* headline numbers */}
      <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {HEADLINE.map((s) => (
          <div key={s.key} className="flex min-w-0 flex-col rounded-3xl border border-line bg-surface p-5 sm:p-6">
            <div className="flex items-center justify-between gap-2">
              <span className="od-eyebrow">{t(`stats.${s.key}`)}</span>
              <Trend pct={s.trend} />
            </div>
            <div className="mt-5 text-[clamp(40px,4.2vw,56px)] font-semibold leading-none tracking-[-0.05em] text-ink">
              <CountUp to={s.value} decimals={s.decimals} suffix={s.suffix} />
            </div>
            <p className="mt-2 text-sm text-muted">{t(`stats.${s.key}.sub`)}</p>
            <div className="mt-auto pt-5">
              <Sparkline points={s.spark} />
            </div>
          </div>
        ))}
      </div>

      {/* charts */}
      <div className="mt-4 grid gap-4 lg:grid-cols-[1.45fr_1fr]">
        <div className="min-w-0 rounded-3xl border border-line bg-surface p-5 sm:p-6">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-xl font-semibold tracking-[-0.02em]">{t("stats.chart.title")}</h3>
            <span className="text-sm text-muted">{t("stats.chart.sub")}</span>
          </div>
          <MonthlyChart />
        </div>
        <div className="min-w-0 rounded-3xl border border-line bg-surface p-5 sm:p-6">
          <h3 className="text-xl font-semibold tracking-[-0.02em]">{t("stats.top.title")}</h3>
          <p className="mt-1 text-sm text-muted">{t("stats.top.sub")}</p>
          <TopDoors />
        </div>
      </div>

      {/* short facts */}
      <ul className="mt-4 grid gap-px overflow-hidden rounded-3xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
        {FACTS.map((f) => (
          <li key={f.key} className="flex items-baseline gap-3 bg-surface px-5 py-4">
            <span className="flex-none whitespace-nowrap text-2xl font-semibold tracking-[-0.04em] text-accent-text">{f.value}</span>
            <span className="text-sm text-muted">{t(f.key)}</span>
          </li>
        ))}
      </ul>

      <p className="mt-3 text-xs text-faint">{t("stats.note")}</p>
    </section>
  );
}
