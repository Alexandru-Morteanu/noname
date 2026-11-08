"use client";

import { useEffect, useRef, useState, type CSSProperties, type PointerEvent } from "react";
import { DeviceIcon } from "@/components/DeviceIcon";
import { useApp } from "@/lib/client/app-context";
import { SEVERITY_ORDER } from "@/lib/score";
import type { Finding, Host, Lang, Severity } from "@/lib/types";

/*
 * The Rooms map: the router is the hallway in the middle and every other device is a room around it.
 * A room's colour is its worst door (finding): amber for risk, blue when only informative or closed.
 * Lines to rooms with risky doors carry a flow of amber dashes toward the room. Wide screens get the
 * star; narrow screens (or very busy networks) get the same thing as a tree, so labels stay readable.
 * Everything drawn here comes from netcheck's analysis: nothing is computed but the layout.
 */

export type Tone = Severity | "none";

export interface Room {
  host: Host;
  doors: Finding[];
  tone: Tone;
  points: number;
  name: string;
}

export function roomOf(host: Host, findings: Finding[], lang: Lang): Room {
  const doors = findings
    .filter((f) => f.ip === host.ip)
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || (a.port ?? -1) - (b.port ?? -1));
  return {
    host,
    doors,
    tone: doors.length ? doors[0].severity : "none",
    points: doors.reduce((s, f) => s + f.points, 0),
    name: host.hostname ?? host.device_type_label[lang],
  };
}

const ipNum = (ip: string) => ip.split(".").reduce((n, o) => n * 256 + (Number(o) || 0), 0);
export const byIp = (a: Room, b: Room) => ipNum(a.host.ip) - ipNum(b.host.ip) || a.host.ip.localeCompare(b.host.ip);

/** "192.168.1.x" when every device shares the first three parts of its address. */
function prefixOf(rooms: Room[]): string | null {
  const parts = rooms.map((r) => r.host.ip.split("."));
  if (!parts.length || parts.some((p) => p.length !== 4)) return null;
  const head = parts[0].slice(0, 3).join(".");
  return parts.every((p) => p.slice(0, 3).join(".") === head) ? `${head}.x` : null;
}

const vars = (v: Record<string, string | number>) => v as CSSProperties;

/** The star needs room for its labels: a little more width as rooms are added, and at most ten of them. */
const radialFits = (width: number, rooms: number) => rooms <= 10 && width >= (rooms <= 6 ? 560 : 680);

export function NetworkMap({ rooms, selected, onSelect }: { rooms: Room[]; selected: string | null; onSelect: (ip: string) => void }) {
  const { t } = useApp();
  const boxRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [hover, setHover] = useState<string | null>(null);

  useEffect(() => {
    const el = boxRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.round(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const hub = rooms.find((r) => r.host.device_type === "router") ?? null;
  const others = rooms.filter((r) => r !== hub).sort(byIp);
  const radial = radialFits(width, others.length);
  const isOn = (ip: string) => (hover ? hover === ip : selected === ip);
  const nodeProps = (r: Room) => ({
    room: r,
    on: isOn(r.host.ip),
    sel: selected === r.host.ip,
    onSelect,
    onHover: setHover,
  });

  const hubNode = (style?: CSSProperties, tree = false) =>
    hub ? (
      <MapNode {...nodeProps(hub)} hub tree={tree} style={style} />
    ) : (
      <VirtualHub label={t("devices.hub")} sub={prefixOf(rooms)} tree={tree} style={style} />
    );

  let body: React.ReactNode = null;
  if (width && radial) {
    const n = others.length;
    // 170 px of the height is margin: the top room's dot above, the bottom rooms' labels below.
    // At least ~180 px of vertical radius keeps the top room's labels clear of the hub.
    const H = n <= 3 ? 540 : n <= 6 ? 580 : 640;
    const ry = (H - 170) / 2;
    const cy = ry + 50;
    const cx = width / 2;
    const rx = Math.max(140, width / 2 - 88);
    // even counts start half a step round, so no room ever sits straight under the hub's label
    const start = -90 + (n % 2 === 0 && n > 0 ? 180 / n : 0);
    const pts = others.map((r, i) => {
      const a = ((start + (360 / Math.max(n, 1)) * i) * Math.PI) / 180;
      return { r, x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) };
    });
    body = (
      <div className="relative" style={{ height: H }}>
        <svg className="pointer-events-none absolute inset-0 overflow-visible" width={width} height={H} aria-hidden>
          <ellipse className="od-orbit" cx={cx} cy={cy} rx={rx} ry={ry} />
          {pts.map(({ r, x, y }, i) => {
            const d = `M${cx.toFixed(1)} ${cy.toFixed(1)}L${x.toFixed(1)} ${y.toFixed(1)}`;
            return (
              <g key={r.host.ip} className="od-link" data-tone={r.tone} data-on={isOn(r.host.ip) ? "" : undefined} style={vars({ "--i": i })}>
                <path className="od-link-base" d={d} pathLength={1} />
                {(r.tone === "high" || r.tone === "medium") && <path className="od-link-flow" d={d} />}
              </g>
            );
          })}
        </svg>
        {hubNode({ left: cx, top: cy })}
        {pts.map(({ r, x, y }, i) => (
          <MapNode key={r.host.ip} {...nodeProps(r)} style={vars({ left: x, top: y, "--i": i })} />
        ))}
      </div>
    );
  } else if (width) {
    body = (
      <div className="od-tree">
        {hubNode(undefined, true)}
        <ul className="od-tree-list">
          {others.map((r, i) => (
            <li key={r.host.ip} className="od-branch" data-tone={r.tone} style={vars({ "--i": i })}>
              <MapNode {...nodeProps(r)} tree />
            </li>
          ))}
        </ul>
      </div>
    );
  }

  return (
    <div ref={boxRef} role="group" aria-label={t("devices.map")} className="od-map relative" data-focus={hover ? "" : undefined} style={{ minHeight: width ? undefined : 480 }}>
      {body}
    </div>
  );
}

function MapNode({
  room,
  on,
  sel,
  hub = false,
  tree = false,
  style,
  onSelect,
  onHover,
}: {
  room: Room;
  on: boolean;
  sel: boolean;
  hub?: boolean;
  tree?: boolean;
  style?: CSSProperties;
  onSelect: (ip: string) => void;
  onHover: (ip: string | null) => void;
}) {
  const { t, lang } = useApp();
  const ip = room.host.ip;
  const enter = (e: PointerEvent) => e.pointerType === "mouse" && onHover(ip);
  return (
    <button
      type="button"
      className={tree ? `od-row ${hub ? "od-row-hub" : ""}` : `od-node ${hub ? "od-hub" : ""}`}
      data-on={on ? "" : undefined}
      aria-pressed={sel}
      aria-label={`${room.name}, ${room.host.device_type_label[lang]}, ${ip}, −${room.points} ${t("common.points")}`}
      style={style}
      onClick={() => onSelect(ip)}
      onPointerEnter={enter}
      onPointerLeave={() => onHover(null)}
      onFocus={() => onHover(ip)}
      onBlur={() => onHover(null)}
    >
      <Dot room={room} hub={hub} tree={tree} />
      <span className={tree ? "min-w-0 flex-1" : "contents"}>
        <span className="od-node-name">{room.name}</span>
        <span className="od-node-ip">
          {ip}
          {tree && <span className="text-faint"> · {room.host.device_type_label[lang]}</span>}
        </span>
        <DoorChips doors={room.doors} />
      </span>
    </button>
  );
}

function Dot({ room, hub, tree }: { room: Room; hub: boolean; tree: boolean }) {
  const size = hub ? (tree ? "od-dot-lg" : "od-dot-hub") : tree ? "od-dot-md" : "";
  return (
    <span className={`od-node-dot ${size}`} data-tone={room.tone}>
      {hub && !tree && (
        <>
          <span className="od-ripple" />
          <span className="od-ripple" />
        </>
      )}
      {room.tone === "high" && (
        <>
          <span className="od-halo" />
          <span className="od-halo od-halo-2" />
        </>
      )}
      <DeviceIcon type={room.host.device_type} className={hub && !tree ? "h-9 w-9" : tree ? "h-6 w-6" : "h-7 w-7"} />
      {room.points > 0 && <span className="od-node-pts">−{room.points}</span>}
      {room.doors.length === 0 && (
        <span className="od-node-ok" aria-hidden>
          <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="m5 12.5 4.5 4.5L19 7.5" />
          </svg>
        </span>
      )}
    </span>
  );
}

/** When the router itself did not answer the scan, the middle of the map is just "your network". */
function VirtualHub({ label, sub, tree, style }: { label: string; sub: string | null; tree: boolean; style?: CSSProperties }) {
  return (
    <div className={tree ? "od-row od-row-hub" : "od-node od-hub"} style={style}>
      <span className={`od-node-dot od-hub-virtual ${tree ? "od-dot-lg" : "od-dot-hub"}`} data-tone="none">
        {!tree && (
          <>
            <span className="od-ripple" />
            <span className="od-ripple" />
          </>
        )}
        <DeviceIcon type="access_point" className={tree ? "h-6 w-6" : "h-9 w-9"} />
      </span>
      <span className={tree ? "min-w-0 flex-1" : "contents"}>
        <span className="od-node-name">{label}</span>
        {sub && <span className="od-node-ip">{sub}</span>}
      </span>
    </div>
  );
}

/** One small pill per door: its port, coloured by severity (high doors first). */
export function DoorChips({ doors, max = 4 }: { doors: Finding[]; max?: number }) {
  const { lang, t } = useApp();
  if (!doors.length) return null;
  return (
    <span className="od-chips">
      {doors.slice(0, max).map((f) => (
        <span key={`${f.port}-${f.code}`} className="od-chip" data-sev={f.severity} title={`${t(`sev.${f.severity}`)} · ${f.title[lang]}`}>
          {f.port ?? "!"}
        </span>
      ))}
      {doors.length > max && <span className="od-chip">+{doors.length - max}</span>}
    </span>
  );
}

/** The colour key under the map. */
export function MapLegend() {
  const { t } = useApp();
  const keys: Tone[] = ["high", "medium", "low", "info", "none"];
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-2 text-xs text-muted">
      {keys.map((k) => (
        <li key={k} className="flex items-center gap-1.5">
          <span className="od-key" data-tone={k} aria-hidden />
          {k === "none" ? t("devices.legend.none") : t(`sev.${k}`)}
        </li>
      ))}
    </ul>
  );
}

/** Ghost rooms on the radar: angle clockwise from the top, distance from the centre (share of the radius). */
const GHOSTS: [number, number][] = [
  [38, 0.72],
  [118, 0.56],
  [205, 0.78],
  [292, 0.6],
  [340, 0.42],
];
const SWEEP_SECONDS = 4;

/**
 * The map before there is anything real to draw: an empty network with a radar sweeping over it and
 * a few dashed rooms that light up as the beam passes. Nothing here comes from a scan; the caller says
 * why it is empty and offers the way out (scan, or open your latest scan).
 */
export function EmptyMap({ title, text, children }: { title: string; text: string; children?: React.ReactNode }) {
  const { t } = useApp();
  return (
    <div className="flex flex-col items-center px-2 pb-4 pt-6 text-center">
      <div className="od-radar" aria-hidden>
        {[0, 16, 32].map((inset) => (
          <span key={inset} className="od-radar-ring" style={{ inset: `${inset}%` }} />
        ))}
        <span className="od-radar-sweep" />
        {GHOSTS.map(([deg, dist]) => {
          const a = ((deg - 90) * Math.PI) / 180;
          return (
            <span
              key={deg}
              className="od-ghost"
              style={vars({
                left: `${50 + 50 * dist * Math.cos(a)}%`,
                top: `${50 + 50 * dist * Math.sin(a)}%`,
                "--d": `${((deg / 360) * SWEEP_SECONDS).toFixed(2)}s`,
              })}
            >
              ?
            </span>
          );
        })}
        <span className="od-radar-hub">
          <span className="od-node-dot od-hub-virtual" data-tone="none">
            <DeviceIcon type="access_point" className="h-7 w-7" />
          </span>
          <span className="mt-2 text-xs font-semibold text-muted">{t("devices.hub")}</span>
        </span>
      </div>
      <h2 className="mt-8 text-2xl font-semibold tracking-[-0.03em] text-ink">{title}</h2>
      <p className="mt-2 max-w-md text-sm leading-relaxed text-muted">{text}</p>
      {children && <div className="mt-6 flex flex-wrap justify-center gap-3">{children}</div>}
    </div>
  );
}
