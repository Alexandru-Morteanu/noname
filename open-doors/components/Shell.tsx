"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useApp } from "@/lib/client/app-context";
import type { TKey } from "@/lib/i18n";
import { DoorLogo } from "./DeviceIcon";
import { FilePicker } from "./FilePicker";

const NAV: { path: string; key: TKey }[] = [
  { path: "/", key: "nav.home" },
  { path: "/devices", key: "nav.devices" },
  { path: "/doors", key: "nav.doors" },
  { path: "/history", key: "nav.history" },
  { path: "/scan", key: "nav.scan" },
  { path: "/results", key: "nav.results" },
  { path: "/report", key: "nav.report" },
  { path: "/intro", key: "nav.intro" },
];

function BulbIcon({ on }: { on: boolean }) {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden className="flex-none text-accent-text" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 18h6M10 21.5h4" />
      <path d="M12 2.5a6.5 6.5 0 0 0-3.9 11.7c.6.5.9 1.2.9 2V16h6v-.2c0-.8.4-1.5 1-2A6.5 6.5 0 0 0 12 2.5z" fill={on ? "var(--accent)" : "none"} />
    </svg>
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
      className="od-btn inline-flex h-11 flex-none items-center gap-2 rounded-full border border-line-2 px-4 text-[13px] font-medium text-ink"
    >
      <BulbIcon on={light} />
      <span className="hidden sm:inline">{light ? t("lights.on") : t("lights.off")}</span>
    </button>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const { t, lang, setLang, fileRef, setFileRef, href } = useApp();
  const pathname = usePathname();
  // /intro is a full-screen landing with its own header: no app chrome hidden (and focusable) under it
  if (pathname === "/intro") return <>{children}</>;

  return (
    <div className="flex min-h-screen flex-col">
      <a href="#main" className="absolute -top-20 left-4 z-[100] rounded-xl bg-ink px-4 py-3 font-semibold text-night focus:top-3">
        {t("common.skip")}
      </a>
      <header className="sticky top-0 z-40 border-b border-line bg-[var(--nav)] backdrop-blur-xl backdrop-saturate-150">
        <div className="mx-auto flex max-w-[1240px] flex-wrap items-center gap-x-5 gap-y-3 px-4 py-3.5 sm:px-6">
          <Link href={href("/")} className="flex min-h-11 items-center gap-2.5 text-ink" aria-label="Open Doors">
            <DoorLogo />
            <span className="leading-tight">
              <span className="block text-[17px] font-semibold tracking-[-0.02em]">{t("app.name")}</span>
              <span className="hidden text-[11px] text-faint sm:block">{t("app.tagline")}</span>
            </span>
          </Link>
          <div className="flex w-full min-w-0 items-center gap-2 sm:ml-auto sm:w-auto">
            <FilePicker value={fileRef} onChange={setFileRef} className="min-w-0 flex-1 sm:w-64 sm:flex-none" />
            <div role="group" aria-label="Language" className="flex flex-none items-center gap-0.5 rounded-full border border-line-2 p-1 text-xs font-semibold">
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
        <nav className="mx-auto max-w-[1240px] overflow-x-auto px-4 sm:px-6" aria-label="Main">
          <ul className="flex gap-1.5 pb-3">
            {NAV.map((n, i) => {
              const active = n.path === "/" ? pathname === "/" : pathname.startsWith(n.path);
              return (
                <li key={n.path}>
                  <Link
                    href={href(n.path)}
                    aria-current={active ? "page" : undefined}
                    className={`od-btn inline-flex h-9 items-center gap-2 whitespace-nowrap rounded-full border px-3.5 text-[13px] font-medium ${
                      active ? "border-ink bg-ink text-night" : "border-line-2 text-muted hover:text-ink"
                    }`}
                  >
                    <span className="font-mono text-[11px] opacity-75">0{i + 1}</span>
                    {t(n.key)}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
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
