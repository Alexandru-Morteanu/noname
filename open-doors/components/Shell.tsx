"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, type CSSProperties } from "react";
import { useApp } from "@/lib/client/app-context";
import type { TKey } from "@/lib/i18n";
import { DoorLogo } from "./DeviceIcon";

const NAV: { path: string; key: TKey }[] = [
  { path: "/", key: "nav.home" },
  { path: "/devices", key: "nav.devices" },
  { path: "/doors", key: "nav.doors" },
  { path: "/history", key: "nav.history" },
  { path: "/scan", key: "nav.scan" },
  { path: "/results", key: "nav.results" },
  { path: "/report", key: "nav.report" },
];

function BulbIcon({ on }: { on: boolean }) {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden className="flex-none text-accent-text" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 18h6M10 21.5h4" />
      <path d="M12 2.5a6.5 6.5 0 0 0-3.9 11.7c.6.5.9 1.2.9 2V16h6v-.2c0-.8.4-1.5 1-2A6.5 6.5 0 0 0 12 2.5z" fill={on ? "var(--accent)" : "none"} />
    </svg>
  );
}

/**
 * A label whose letters roll on hover: each letter slides up and an identical copy (in --roll's
 * colour, the link's own colour by default) slides in from below, one letter after the other.
 * Screen readers get the plain word from the link's sr-only text; this is decoration.
 */
function RollText({ text }: { text: string }) {
  return (
    <span className="od-roll" aria-hidden>
      {Array.from(text).map((ch, i) => {
        const c = ch === " " ? "\u00a0" : ch;
        return (
          <span key={i} className="od-roll-ch" style={{ "--i": i } as CSSProperties}>
            <span>{c}</span>
            <span>{c}</span>
          </span>
        );
      })}
    </span>
  );
}

export function LightsButton() {
  const { light, toggleLight, t } = useApp();
  return (
    <button
      type="button"
      onClick={toggleLight}
      aria-pressed={light}
      aria-label={light ? t("lights.offLabel") : t("lights.onLabel")}
      className="od-btn inline-flex h-10 min-w-10 flex-none items-center justify-center gap-2 rounded-full border border-line-2 px-2.5 text-[13px] font-medium text-ink xl:px-4"
    >
      <BulbIcon on={light} />
      <span className="hidden xl:inline">{light ? t("lights.on") : t("lights.off")}</span>
    </button>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const { t, lang, setLang, href } = useApp();
  const pathname = usePathname();
  const headerRef = useRef<HTMLElement>(null);

  // The island is see-through at the top of the page and a little more solid once content scrolls
  // under it. Set on the element directly, so scrolling never re-renders the app.
  useEffect(() => {
    const el = headerRef.current;
    if (!el) return;
    const update = () => el.toggleAttribute("data-scrolled", window.scrollY > 8);
    update();
    window.addEventListener("scroll", update, { passive: true });
    return () => window.removeEventListener("scroll", update);
  }, []);

  return (
    <div className="flex min-h-screen flex-col">
      <a href="#main" className="absolute -top-20 left-4 z-[100] rounded-xl bg-ink px-4 py-3 font-semibold text-night focus:top-3">
        {t("common.skip")}
      </a>
      {/* the navbar is a floating, see-through island (globals.css, "navbar island") */}
      <header ref={headerRef} className="od-island-bar pointer-events-none sticky top-0 z-40 px-3 pt-3 sm:px-4">
        {/* logo, links and controls spread with equal space between them on wide screens */}
        <div className="od-island pointer-events-auto mx-auto flex max-w-[1240px] items-center gap-1.5 rounded-full p-1.5 sm:gap-2 sm:p-2 lg:justify-between">
          <Link
            href={href("/")}
            aria-label="Open Doors"
            className="od-btn flex h-10 flex-none items-center gap-2.5 rounded-full pl-1.5 pr-1.5 text-ink lg:justify-self-start xl:pr-3"
          >
            <DoorLogo className="h-7 w-7" />
            <span className="hidden text-[15px] font-semibold tracking-[-0.02em] xl:inline">{t("app.name")}</span>
          </Link>
          <nav className="od-island-nav relative min-w-0 flex-1 overflow-x-auto lg:flex-none lg:overflow-visible" aria-label="Main">
            <ul className="flex gap-1 lg:justify-center">
              {NAV.map((n) => {
                const active = n.path === "/" ? pathname === "/" : pathname.startsWith(n.path);
                // Scan is the one action of the app: always amber; the others are quiet until hovered.
                const scan = n.path === "/scan";
                const look = scan
                  ? `bg-accent text-accent-ink ${active ? "ring-2 ring-accent/45 ring-offset-2 ring-offset-[var(--bg)]" : "hover:brightness-105"}`
                  : active
                    ? "bg-ink text-night"
                    : "text-muted hover:bg-ink/[0.06] hover:text-ink [--roll:var(--accent-text)]";
                return (
                  <li key={n.path}>
                    <Link
                      href={href(n.path)}
                      aria-current={active ? "page" : undefined}
                      className={`od-btn od-roll-link inline-flex h-10 items-center whitespace-nowrap rounded-full px-3.5 text-[13px] font-medium sm:px-4 sm:text-[14px] ${scan ? "font-semibold" : ""} ${look}`}
                    >
                      <span className="sr-only">{t(n.key)}</span>
                      <RollText text={t(n.key)} />
                    </Link>
                  </li>
                );
              })}
            </ul>
          </nav>
          <div className="flex flex-none items-center gap-1.5 sm:gap-2 lg:justify-self-end">
          {/* phones: one button that switches the language, so more links fit */}
          <button
            type="button"
            onClick={() => setLang(lang === "ro" ? "en" : "ro")}
            aria-label={lang === "ro" ? "Switch to English" : "Schimbă în română"}
            className="od-btn flex h-10 w-10 flex-none items-center justify-center rounded-full border border-line-2 text-xs font-semibold uppercase text-ink sm:hidden"
          >
            {lang}
          </button>
          <div role="group" aria-label="Language" className="hidden flex-none items-center gap-0.5 rounded-full border border-line-2 p-1 text-xs font-semibold sm:flex">
            {(["ro", "en"] as const).map((l) => (
              <button
                key={l}
                onClick={() => setLang(l)}
                aria-pressed={lang === l}
                className={`h-8 rounded-full px-3 uppercase ${lang === l ? "bg-ink text-night" : "text-muted hover:text-ink"}`}
              >
                {l}
              </button>
            ))}
          </div>
          <LightsButton />
          </div>
        </div>
      </header>
      <main id="main" className="relative mx-auto w-full max-w-[1240px] flex-1 overflow-x-clip px-4 py-12 sm:px-6 sm:py-16">
        {children}
      </main>
      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-[1240px] flex-wrap items-center justify-between gap-3 px-4 py-8 text-sm text-faint sm:px-6">
          <span className="flex items-center gap-2 text-ink">
            <DoorLogo className="h-5 w-5" /> Open Doors
          </span>
          <span className="font-mono text-xs uppercase tracking-[0.14em]">R Systems Hackathon 2026 · {t("scan.subtitle")}</span>
        </div>
      </footer>
    </div>
  );
}
