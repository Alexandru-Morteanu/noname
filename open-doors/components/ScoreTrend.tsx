"use client";

import { useEffect, useRef, useState } from "react";
import { useApp } from "@/lib/client/app-context";
import { bandOf, BAND_COLOR } from "@/lib/score";
import type { HistoryEntry } from "@/lib/types";

/**
 * The score of one network over time, one point per scan, evenly spaced so every scan stays readable.
 * Hover (or focus) a scan for its details; click it to select it. The selected scan gets a ring, the
 * scan it is compared with a dashed ring, and the stretch between the two is drawn thicker.
 */
export function ScoreTrend({
  entries,
  selectedId,
  baseId,
  onSelect,
  label,
}: {
  entries: HistoryEntry[];
  selectedId: string | null;
  baseId: string | null;
  onSelect: (id: string) => void;
  label: string;
}) {
  const { t, lang } = useApp();
  const [hover, setHover] = useState<number | null>(null);
  const locale = lang === "ro" ? "ro-RO" : "en-GB";

  // The drawing is as wide as its box (in px), so labels keep their real size on a phone.
  const boxRef = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(800);
  useEffect(() => {
    const el = boxRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => e && setW(Math.max(300, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const narrow = W < 520;
  const H = narrow ? 240 : 280;
  const pad = { l: narrow ? 34 : 44, r: narrow ? 18 : 28, t: 36, b: 52 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const n = entries.length;
  const x = (i: number) => pad.l + (n === 1 ? iw / 2 : (i / (n - 1)) * iw);
  const y = (s: number) => pad.t + ih - (s / 100) * ih;
  const pts = entries.map((e, i) => [x(i), y(e.score)] as const);
  const line = pts.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)} ${py.toFixed(1)}`).join(" ");
  const area = n > 1 ? `${line} L${pts[n - 1][0].toFixed(1)} ${y(0)} L${pts[0][0].toFixed(1)} ${y(0)} Z` : "";

  const si = entries.findIndex((e) => e.id === selectedId);
  const bi = entries.findIndex((e) => e.id === baseId);
  const [lo, hi] = si >= 0 && bi >= 0 ? [Math.min(si, bi), Math.max(si, bi)] : [-1, -1];
  const segment = lo >= 0 ? pts.slice(lo, hi + 1).map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)} ${py.toFixed(1)}`).join(" ") : "";

  const date = (ts: number | null) =>
    ts ? new Date(ts * 1000).toLocaleDateString(locale, { day: "numeric", month: "short" }).replace(".", "") : "–";
  const time = (ts: number | null) => (ts ? new Date(ts * 1000).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }) : "");
  // With many scans, label every k-th one so the dates never collide.
  const every = Math.max(1, Math.ceil(n / (narrow ? 4 : 8)));
  const colW = n === 1 ? iw : iw / (n - 1);
  const tip = hover !== null ? entries[hover] : null;

  return (
    <div ref={boxRef} className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label={label} className="block w-full select-none">
        <defs>
          <linearGradient id="od-trend-fill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0" stopColor="var(--accent)" stopOpacity="0.22" />
            <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* the three bands of the traffic light, faintly tinted */}
        {(
          [
            [80, 100, "var(--safe)", "safe"],
            [50, 80, "var(--accent)", "some"],
            [0, 50, "var(--danger)", "wide"],
          ] as const
        ).map(([a, b, c, band]) => (
          <g key={band}>
            <rect x={pad.l} width={iw} y={y(b)} height={y(a) - y(b)} fill={c} opacity="0.05" />
          </g>
        ))}
        {[0, 50, 80, 100].map((s) => (
          <g key={s}>
            <line x1={pad.l} x2={W - pad.r} y1={y(s)} y2={y(s)} stroke="var(--line)" />
            <text x={pad.l - 10} y={y(s) + 4} textAnchor="end" fontSize="11" fontFamily="var(--font-mono)" fill="var(--faint)">
              {s}
            </text>
          </g>
        ))}

        {n > 1 && <path d={area} fill="url(#od-trend-fill)" />}
        {n > 1 && <path d={line} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" opacity="0.55" />}
        {segment && <path d={segment} fill="none" stroke="var(--accent)" strokeWidth="4" strokeLinejoin="round" strokeLinecap="round" />}

        {hover !== null && <line x1={pts[hover][0]} x2={pts[hover][0]} y1={pad.t - 8} y2={y(0)} stroke="var(--line2)" strokeDasharray="3 4" />}

        {entries.map((e, i) => {
          const c = BAND_COLOR[bandOf(e.score)];
          const sel = i === si;
          const base = i === bi;
          return (
            <g key={e.id}>
              {sel && <circle cx={pts[i][0]} cy={pts[i][1]} r="15" fill={c} opacity="0.18" />}
              {base && <circle cx={pts[i][0]} cy={pts[i][1]} r="13" fill="none" stroke="var(--muted)" strokeWidth="1.5" strokeDasharray="3 3" />}
              <circle cx={pts[i][0]} cy={pts[i][1]} r={sel ? 8 : 6} fill={c} stroke="var(--card)" strokeWidth="2.5" />
              <text x={pts[i][0]} y={pts[i][1] - (sel ? 20 : 15)} textAnchor="middle" fontSize={sel ? 15 : 12} fontWeight="700" fill="var(--fg)">
                {e.score}
              </text>
              {(i % every === 0 || i === n - 1 || sel) && (
                <text x={pts[i][0]} y={H - pad.b + 22} textAnchor="middle" fontSize="11" fill={sel ? "var(--fg)" : "var(--faint)"} fontWeight={sel ? 600 : 400}>
                  <tspan x={pts[i][0]}>{date(e.scanned_at)}</tspan>
                  <tspan x={pts[i][0]} dy="14" fontFamily="var(--font-mono)" fontSize="10">
                    {time(e.scanned_at)}
                  </tspan>
                </text>
              )}
              {/* a full-height column is the hit target, much bigger than the dot */}
              <rect
                x={pts[i][0] - Math.min(colW / 2, 60)}
                width={Math.min(colW, 120)}
                y={0}
                height={H}
                fill="transparent"
                className="cursor-pointer outline-none"
                role="button"
                tabIndex={0}
                aria-pressed={sel}
                aria-label={`${date(e.scanned_at)} ${time(e.scanned_at)}: ${e.score}/100`}
                onMouseEnter={() => setHover(i)}
                onMouseLeave={() => setHover(null)}
                onFocus={() => setHover(i)}
                onBlur={() => setHover(null)}
                onClick={() => onSelect(e.id)}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    onSelect(e.id);
                  }
                }}
              />
            </g>
          );
        })}
      </svg>

      {tip && hover !== null && (
        <div
          className="pointer-events-none absolute z-10 w-max max-w-[220px] rounded-xl border border-line-2 bg-surface-2 px-3 py-2 text-xs shadow-lg"
          style={{
            left: `${(pts[hover][0] / W) * 100}%`,
            top: `calc(${(pts[hover][1] / H) * 100}% - 26px)`,
            // near an edge the box opens inwards instead of being cut off
            transform:
              pts[hover][0] / W < 0.2
                ? "translate(-18px, -100%)"
                : pts[hover][0] / W > 0.8
                  ? "translate(calc(-100% + 18px), -100%)"
                  : "translate(-50%, -100%)",
          }}
        >
          <div className="text-muted">
            {date(tip.scanned_at)} · {time(tip.scanned_at)}
          </div>
          <div className="mt-0.5 text-sm font-semibold text-ink">
            {tip.score}/100 · {t(`band.${bandOf(tip.score)}`)}
          </div>
          <div className="text-muted">{tip.findings === 0 ? t("home.doors.0") : tip.findings === 1 ? t("home.doors.1") : t("home.doors.n", { n: tip.findings })}</div>
          {tip.id !== selectedId && <div className="mt-1 font-semibold text-accent-text">{t("history.clickToSee")}</div>}
        </div>
      )}
    </div>
  );
}
