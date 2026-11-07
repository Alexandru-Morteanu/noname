"use client";

import { useApp } from "@/lib/client/app-context";
import { bandOf } from "@/lib/score";
import type { Door } from "@/lib/types";
import { DeviceIcon } from "./DeviceIcon";
import { BandIcon } from "./ui";

export interface Room {
  ip: string;
  name: string;
  type: string;
  doors: Door[];
}

const MAX_ROOMS = 8;

/** Rooms for the house: one per device, its doors are its findings. Riskiest rooms first. */
export function roomsFrom(
  hosts: { ip: string; hostname: string | null; device_type: string; label?: string }[],
  doors: Door[],
): Room[] {
  const rooms: Room[] = hosts.map((h) => ({
    ip: h.ip,
    name: h.hostname ?? h.label ?? h.device_type,
    type: h.device_type,
    doors: doors.filter((d) => d.ip === h.ip),
  }));
  for (const d of doors) {
    if (!rooms.some((r) => r.ip === d.ip)) rooms.push({ ip: d.ip, name: d.ip, type: "unknown", doors: [d] });
  }
  const weight = (r: Room) => r.doors.filter((d) => d.state === "open").length * 10 + r.doors.length;
  return rooms.sort((a, b) => weight(b) - weight(a));
}

interface HouseProps {
  rooms: Room[];
  score: number | "ERROR" | null;
  /** Eyebrow over the house, e.g. the scan file. */
  title: string;
  label: string;
  caption?: string;
  onDoor?: (door: Door) => void;
  scanning?: boolean;
  className?: string;
}

/**
 * The design's house: a line-drawn roof over a grid of rooms (devices). Every finding is a door:
 * open doors are lit amber and swing out; doors a newer scan proved closed carry a blue lock.
 */
export function House({ rooms, score, title, label, caption, onDoor, scanning, className = "" }: HouseProps) {
  const { t } = useApp();
  const band = bandOf(score);
  const shown = rooms.slice(0, MAX_ROOMS);
  const extra = rooms.length - shown.length;
  const anyClosed = rooms.some((r) => r.doors.some((d) => d.state === "closed"));

  return (
    <figure className={`relative min-w-0 rounded-[28px] border border-line bg-surface px-5 pb-4 pt-5 shadow-[var(--shadow)] sm:px-6 ${className}`} aria-label={label}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="od-eyebrow truncate">{title}</p>
        <p className="inline-flex h-[38px] items-center gap-2.5 rounded-full border border-line bg-surface-2 px-3.5">
          <span style={{ color: band === "safe" ? "var(--safe)" : band === "error" ? "var(--faint)" : "var(--accent-text)" }}>
            <BandIcon band={band} className="h-4 w-4" />
          </span>
          <span className="text-[15px] font-semibold tabular-nums">{typeof score === "number" ? `${score}/100` : "—"}</span>
          <span className="text-[13px] text-muted">{t(`band.${band}`)}</span>
        </p>
      </div>

      <div className="relative mx-auto mt-5 max-w-[560px]">
        {/* roof + chimney */}
        <div className="relative h-[96px] sm:h-[116px]">
          <svg viewBox="0 0 540 116" preserveAspectRatio="none" width="100%" height="100%" aria-hidden className="absolute inset-0 overflow-visible">
            <path d="M404 60 L404 22 L432 22 L432 72" fill="var(--card2)" stroke="var(--line2)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
            <path d="M0 116 L270 4 L540 116 Z" fill="var(--card2)" stroke="var(--line2)" strokeWidth="1.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
          </svg>
        </div>
        {/* rooms */}
        <div className="relative grid grid-cols-2 overflow-hidden border-[1.5px] border-t-0 border-line-2 bg-surface">
          {shown.length === 0 && (
            <div className="col-span-2 flex min-h-[150px] items-end justify-center p-4">
              <DoorButton door={{ key: "front", ip: "", port: null, code: "", severity: "info", label: "", state: "closed" }} />
            </div>
          )}
          {shown.map((r, i) => {
            const lastOdd = shown.length % 2 === 1 && i === shown.length - 1;
            const lit = r.doors.some((d) => d.state === "open");
            return (
              <div
                key={r.ip}
                className={`relative flex min-h-[150px] flex-col justify-between gap-2.5 px-3.5 pt-3.5 ${lastOdd ? "col-span-2" : ""} ${
                  i % 2 === 0 && !lastOdd ? "border-r-[1.5px] border-line-2" : ""
                } ${i < shown.length - (shown.length % 2 === 0 ? 2 : 1) ? "border-b-[1.5px] border-line-2" : ""}`}
                style={{
                  background: lit
                    ? "radial-gradient(130% 90% at 18% 100%, color-mix(in srgb, var(--accent) 16%, transparent), transparent 62%), var(--card)"
                    : "var(--card)",
                }}
              >
                <div className="flex items-start gap-2.5">
                  <span className="flex h-[34px] w-[34px] flex-none items-center justify-center rounded-[10px] bg-surface-2 text-ink" aria-hidden>
                    <DeviceIcon type={r.type} className="h-[18px] w-[18px]" />
                  </span>
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="truncate text-sm font-semibold leading-tight">{r.name}</span>
                    <span className="font-mono text-xs text-muted">{r.ip}</span>
                  </span>
                </div>
                <div className="flex min-h-16 flex-wrap items-end gap-0.5">
                  {r.doors.length === 0 ? (
                    <DoorButton door={{ key: `${r.ip}-none`, ip: r.ip, port: null, code: "", severity: "info", label: "", state: "plain" }} />
                  ) : (
                    r.doors.map((d) => <DoorButton key={d.key} door={d} onDoor={onDoor} />)
                  )}
                </div>
              </div>
            );
          })}
          {scanning && (
            <span
              className="od-scanbeam pointer-events-none absolute inset-y-0 w-[16%]"
              style={{ background: "linear-gradient(90deg, transparent, color-mix(in srgb, var(--safe) 30%, transparent), transparent)" }}
              aria-hidden
            />
          )}
        </div>
        {/* ground */}
        <div
          aria-hidden
          className="-mx-5 h-3 border-t-2 border-line-2 sm:-mx-6"
          style={{ background: "repeating-linear-gradient(135deg, var(--line) 0 2px, transparent 2px 10px)" }}
        />
      </div>

      <figcaption className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <span className="text-sm leading-snug text-ink/90">{caption ?? (extra > 0 ? t("house.more", { n: extra }) : "")}</span>
        <span className="flex flex-none items-center gap-3 text-xs text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-3 w-2 rounded-[2px]" style={{ background: "linear-gradient(180deg,#FFE7B0,#FFB547)" }} />
            {t("house.open")}
          </span>
          {anyClosed && (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-3 w-2 rounded-[2px] border border-safe" />
              {t("house.closed")}
            </span>
          )}
        </span>
      </figcaption>
    </figure>
  );
}

function DoorButton({ door, onDoor }: { door: Door; onDoor?: (d: Door) => void }) {
  const open = door.state === "open";
  const closed = door.state === "closed";
  const plain = door.state === "plain";
  const high = door.severity === "high";
  const interactive = Boolean(onDoor && door.label && !plain);
  const plate = door.code ? (door.port == null ? "•" : String(door.port)) : null;

  const body = (
    <>
      {/* light spilling on the floor */}
      <span
        aria-hidden
        className="absolute bottom-[-10px] left-1/2 -ml-[35px] h-[22px] w-[70px] rounded-[50%]"
        style={{ background: "radial-gradient(ellipse at 50% 0%, rgba(255,181,71,.55), transparent 70%)", opacity: open ? (high ? 1 : 0.6) : 0, transition: "opacity .6s ease" }}
      />
      {/* door frame and the lit room behind */}
      <span
        aria-hidden
        className="absolute left-2 top-2 h-[54px] w-7 rounded-t-[3px] border-2 border-b-0"
        style={{
          borderColor: open ? "var(--accent)" : closed ? "var(--safe)" : "var(--line2)",
          background: open ? "linear-gradient(180deg, #FFE7B0, #FFB547)" : "var(--card2)",
          boxShadow: open ? (high ? "0 0 0 3px rgba(255,181,71,.3), 0 0 26px rgba(255,181,71,.75)" : "0 0 18px rgba(255,181,71,.45)") : "none",
        }}
      />
      {/* the leaf, swinging on its hinge */}
      <span
        aria-hidden
        className="od-leaf absolute left-2.5 top-2.5 h-[52px] w-6 rounded-t-[2px] border border-b-0 border-line-2 bg-surface-2"
        style={{ transform: `perspective(160px) rotateY(${open ? (high ? -76 : -64) : 0}deg)` }}
      />
      <span aria-hidden className="absolute left-7 top-9 h-1 w-1 rounded-full bg-faint" style={{ opacity: open ? 0 : 1 }} />
      {closed && (
        <span aria-hidden className="absolute left-1/2 top-[-2px] -ml-2.5 flex h-5 w-5 items-center justify-center rounded-full bg-safe text-surface">
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
            <rect x="5" y="10.5" width="14" height="10" rx="2.2" />
            <path d="M8.2 10.5V7.8a3.8 3.8 0 0 1 7.6 0v2.7" />
          </svg>
        </span>
      )}
      {plate && !closed && (
        <span
          aria-hidden
          className="absolute left-1/2 top-[-6px] -translate-x-1/2 rounded-full px-1.5 font-mono text-[9.5px] font-semibold leading-[14px]"
          style={{ background: open ? "var(--accent)" : "var(--card2)", color: open ? "var(--accent-ink)" : "var(--muted)" }}
        >
          {plate}
        </span>
      )}
    </>
  );

  const cls = "relative h-[62px] w-11 flex-none p-0";
  if (!interactive) return <span className={cls} aria-hidden style={{ opacity: plain ? 0.55 : 1 }}>{body}</span>;
  return (
    <button type="button" className={`${cls} cursor-pointer`} aria-label={door.label} title={door.label} onClick={() => onDoor!(door)}>
      {body}
    </button>
  );
}
