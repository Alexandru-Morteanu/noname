"use client";

import { useApp } from "@/lib/client/app-context";

/** The design's hanging bulb with a pull cord: pulling it turns the lights (theme) on or off. */
export function Bulb() {
  const { light, toggleLight, t } = useApp();
  return (
    <div className="relative mx-auto h-[250px] w-[240px]">
      <div aria-hidden className="absolute left-1/2 top-0 -ml-14 h-[230px] w-28">
        <span className="absolute left-1/2 top-0 -ml-px h-[86px] w-0.5 bg-[var(--chain)]" />
        <svg className="od-bulb absolute left-0 top-[82px] overflow-visible" viewBox="0 0 112 150" width="112" height="150">
          <rect x="40" y="0" width="32" height="32" rx="5" fill="var(--card2)" stroke="var(--line2)" strokeWidth="1.5" />
          <path d="M40 10.5h32M40 18.5h32M40 26.5h32" fill="none" stroke="var(--line2)" strokeWidth="1.5" />
          <path className="od-glass" d="M44 32 L44 48 C44 60 18 72 18 102 C18 126 35 144 56 144 C77 144 94 126 94 102 C94 72 68 60 68 48 L68 32 Z" strokeWidth="1.5" />
          <path className="od-fil" d="M49 34 L49 92 Q52.5 101 56 93 Q59.5 85 63 93 L63 34" fill="none" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M30 98 C30 86 35 78 42 73" fill="none" stroke="rgba(255,255,255,.6)" strokeWidth="3" strokeLinecap="round" opacity=".5" />
        </svg>
      </div>
      <div className="absolute left-1/2 top-0 ml-[60px] flex w-11 flex-col items-center">
        <span aria-hidden className="block h-[150px] w-0 border-l-[3px] border-dotted border-[var(--chain)]" />
        <button
          type="button"
          onClick={toggleLight}
          aria-pressed={light}
          aria-label={light ? t("lights.offLabel") : t("lights.onLabel")}
          className="-mt-1 flex h-12 w-11 items-start justify-center rounded-xl transition-transform active:translate-y-1.5"
        >
          <span aria-hidden className="block h-[30px] w-[18px] rounded-[9px] bg-accent shadow-[0_0_0_5px_var(--accent-soft),0_10px_22px_rgba(0,0,0,.28)]" />
        </button>
        <span aria-hidden className="mt-1.5 whitespace-nowrap font-mono text-[11px] font-medium uppercase tracking-[0.16em] text-faint">
          {t("home.pull")}
        </span>
      </div>
    </div>
  );
}
