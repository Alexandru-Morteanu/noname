"use client";

import { bandOf, BAND_COLOR } from "@/lib/score";
import { formatDate } from "@/lib/i18n";
import type { HistoryEntry, Lang } from "@/lib/types";

/** Score over time for one network; evenly spaced so every scan stays readable. */
export function ScoreTrend({ entries, lang, label }: { entries: HistoryEntry[]; lang: Lang; label: string }) {
  const W = 640;
  const H = 220;
  const pad = { l: 36, r: 20, t: 22, b: 40 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const x = (i: number) => pad.l + (entries.length === 1 ? iw / 2 : (i / (entries.length - 1)) * iw);
  const y = (s: number) => pad.t + ih - (s / 100) * ih;
  const pts = entries.map((e, i) => [x(i), y(e.score)] as const);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label} className="w-full">
      {[
        [0, 50, "var(--danger)"],
        [50, 80, "var(--accent)"],
        [80, 100, "var(--safe)"],
      ].map(([lo, hi, c]) => (
        <rect key={String(lo)} x={pad.l} width={iw} y={y(Number(hi))} height={y(Number(lo)) - y(Number(hi))} fill={String(c)} opacity="0.06" />
      ))}
      {[0, 50, 80, 100].map((s) => (
        <g key={s}>
          <line x1={pad.l} x2={W - pad.r} y1={y(s)} y2={y(s)} stroke="var(--line2)" strokeDasharray="3 4" />
          <text x={pad.l - 8} y={y(s) + 4} textAnchor="end" fontSize="10" fontFamily="var(--font-mono)" fill="var(--faint)">
            {s}
          </text>
        </g>
      ))}
      {pts.length > 1 && (
        <polyline points={pts.map((p) => p.join(",")).join(" ")} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" />
      )}
      {entries.map((e, i) => {
        const c = BAND_COLOR[bandOf(e.score)];
        return (
          <g key={e.id}>
            <circle cx={pts[i][0]} cy={pts[i][1]} r="6" fill={c} stroke="var(--card)" strokeWidth="2.5">
              <title>{`${e.file} · ${e.score}/100 · ${formatDate(e.scanned_at, lang)}`}</title>
            </circle>
            <text x={pts[i][0]} y={pts[i][1] - 12} textAnchor="middle" fontSize="12" fontWeight="700" fill={c}>
              {e.score}
            </text>
            <text x={pts[i][0]} y={H - pad.b + 18} textAnchor="middle" fontSize="10" fontFamily="var(--font-mono)" fill="var(--faint)">
              {e.file.length > 18 ? `${e.file.slice(0, 16)}…` : e.file}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
