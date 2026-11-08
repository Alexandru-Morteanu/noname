"use client";

import { useApp } from "@/lib/client/app-context";

/*
 * A drawing of the Mac's System Settings window, pointing at the one switch to turn off. Used on the
 * Doors page when the device is an Apple computer: "AirPlay Receiver" (the RTSP doors on 5000/7000)
 * and "File Sharing" (SMB). It is an illustration made of plain HTML, not a screenshot.
 */

type Kind = "airplay" | "sharing";

const TEXT = {
  ro: {
    sidebar: ["Wi-Fi", "Bluetooth", "Rețea", "General", "Aspect", "Notificări"],
    airplay: {
      path: "General › AirDrop și Handoff",
      rows: [
        ["Permite Handoff între acest Mac și dispozitivele tale", true],
        ["AirDrop: doar contacte", true],
        ["Receptor AirPlay", true],
      ],
      target: "Receptor AirPlay",
    },
    sharing: {
      path: "General › Partajare",
      rows: [
        ["Partajare ecran", false],
        ["Partajare fișiere", true],
        ["Partajare imprimante", false],
        ["Autentificare la distanță", false],
      ],
      target: "Partajare fișiere",
    },
    turnOff: "Oprește aici",
  },
  en: {
    sidebar: ["Wi-Fi", "Bluetooth", "Network", "General", "Appearance", "Notifications"],
    airplay: {
      path: "General › AirDrop & Handoff",
      rows: [
        ["Allow Handoff between this Mac and your devices", true],
        ["AirDrop: contacts only", true],
        ["AirPlay Receiver", true],
      ],
      target: "AirPlay Receiver",
    },
    sharing: {
      path: "General › Sharing",
      rows: [
        ["Screen Sharing", false],
        ["File Sharing", true],
        ["Printer Sharing", false],
        ["Remote Login", false],
      ],
      target: "File Sharing",
    },
    turnOff: "Turn off here",
  },
} as const;

export function MacSettings({ kind }: { kind: Kind }) {
  const { t, lang } = useApp();
  const L = TEXT[lang];
  const pane = L[kind];
  return (
    <figure className="mt-5 max-w-2xl" aria-label={t("doors.visualMac")}>
      <p className="mb-2 text-[16px] font-semibold text-ink">▶ {t("doors.visualMac")}</p>
      <div className="overflow-hidden rounded-2xl border border-line-2 bg-[#1e1f24] text-[#e8e8ea] shadow-[var(--shadow)]" aria-hidden>
        {/* title bar */}
        <div className="flex items-center gap-2 border-b border-white/10 px-4 py-2.5">
          <span className="h-3 w-3 rounded-full bg-[#ff5f57]" />
          <span className="h-3 w-3 rounded-full bg-[#febc2e]" />
          <span className="h-3 w-3 rounded-full bg-[#28c840]" />
          <span className="ml-3 text-[14px] text-white/70">{pane.path}</span>
        </div>
        <div className="flex">
          {/* sidebar */}
          <ul className="hidden w-40 flex-none space-y-0.5 border-r border-white/10 p-2 text-[14px] sm:block">
            {L.sidebar.map((s) => (
              <li key={s} className={`rounded-md px-2.5 py-1.5 ${s === "General" ? "bg-[#0a64d6] text-white" : "text-white/75"}`}>
                {s}
              </li>
            ))}
          </ul>
          {/* the pane with its switches */}
          <ul className="flex-1 space-y-2 p-3 sm:p-4">
            {pane.rows.map(([label, on]) => {
              const target = label === pane.target;
              return (
                <li
                  key={label}
                  className={`flex items-center justify-between gap-3 rounded-xl px-3.5 py-3 text-[15px] ${target ? "bg-white/10 ring-2 ring-[#ffb547]" : "bg-white/[0.04]"}`}
                >
                  <span className={target ? "font-semibold text-white" : "text-white/80"}>{label}</span>
                  <span className="flex items-center gap-2.5">
                    {target && <span className="whitespace-nowrap rounded-full bg-[#ffb547] px-2.5 py-0.5 text-[13px] font-semibold text-[#1a1206]">← {L.turnOff}</span>}
                    <span className={`relative inline-block h-6 w-10 flex-none rounded-full ${on ? "bg-[#28c840]" : "bg-white/20"}`}>
                      <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow ${on ? "left-[18px]" : "left-0.5"}`} />
                    </span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      </div>
      <figcaption className="mt-2 text-[15px] text-muted">{t("doors.visualMacNote")}</figcaption>
    </figure>
  );
}
