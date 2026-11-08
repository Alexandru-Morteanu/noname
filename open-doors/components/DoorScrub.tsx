"use client";

import { useEffect, useRef } from "react";
import { useApp } from "@/lib/client/app-context";

/*
 * The security door on Home, scrubbed by the page scroll: closed at the top, it comes apart into its
 * parts and back together as you scroll down past it. Two clips, one per theme, so only the door shows:
 * lights on = the wall and floor keyed to the paper colour, lights off = keyed to the night colour
 * (the door stands dim in the dark until the bulb's cord is pulled). Both are 720×1280, 8 s, 192 frames,
 * encoded all-intra (every frame a keyframe), so a scrub lands on an exact frame instantly.
 */
const SRC = { light: "/home/door-light.mp4", dark: "/home/door-dark.mp4" };

const clamp = (v: number, a: number, b: number) => (v < a ? a : v > b ? b : v);

export function DoorScrub({ className = "" }: { className?: string }) {
  const { light } = useApp();
  const boxRef = useRef<HTMLDivElement>(null);
  const clipRef = useRef<HTMLVideoElement>(null);

  useEffect(() => {
    const box = boxRef.current;
    const clip = clipRef.current;
    if (!box || !clip) return;
    const url = light ? SRC.light : SRC.dark;

    let seekTo = 0; // target video time
    let seekAt = 0; // actual video time, eased toward seekTo
    let duration = 0;
    let alive = true;
    let raf = 0;
    let blobUrl: string | null = null;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;

    // 0 with the page at the top, 1 once the door has scrolled out above the viewport
    const readScroll = () => {
      const top = box.getBoundingClientRect().top + window.scrollY;
      const range = Math.max(1, top + box.offsetHeight);
      if (duration) seekTo = clamp(window.scrollY / range, 0, 1) * duration;
    };

    // Easing currentTime toward the scroll target (instead of snapping) turns a jumpy scrub into a smooth one.
    const frame = () => {
      if (duration) {
        const gap = seekTo - seekAt;
        if (Math.abs(gap) > 0.0008) {
          seekAt += gap * 0.115;
          if (clip.readyState >= 2 && !clip.seeking) {
            try {
              clip.currentTime = seekAt;
            } catch {}
          }
        }
      }
      raf = requestAnimationFrame(frame);
    };

    const onMeta = () => {
      duration = clip.duration || 0;
      clip.pause();
      readScroll();
      seekAt = seekTo;
      try {
        clip.currentTime = seekAt;
      } catch {}
    };

    const attach = (src: string) => {
      if (!alive) return;
      clip.addEventListener("loadedmetadata", onMeta);
      clip.src = src;
      clip.load();
    };

    // The whole clip as a blob first: seeking inside a buffered blob is near instant, while seeking over
    // the network means a range request per jump.
    fetch(url, ctrl ? { signal: ctrl.signal } : {})
      .then((res) => {
        if (!res.ok) throw new Error(String(res.status));
        return res.blob();
      })
      .then((blob) => {
        if (!alive) return;
        blobUrl = URL.createObjectURL(blob);
        attach(blobUrl);
      })
      .catch(() => attach(url));

    // iOS will not paint a frame from a video that has never played: nudge it once on the first interaction.
    const unlock = () => {
      const p = clip.play();
      if (p && p.then) p.then(() => clip.pause()).catch(() => {});
      else clip.pause();
    };
    const unlockEvents = ["touchstart", "pointerdown", "wheel", "keydown"] as const;
    unlockEvents.forEach((ev) => window.addEventListener(ev, unlock, { once: true, passive: true }));
    window.addEventListener("scroll", readScroll, { passive: true });
    window.addEventListener("resize", readScroll);
    raf = requestAnimationFrame(frame);

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      ctrl?.abort();
      unlockEvents.forEach((ev) => window.removeEventListener(ev, unlock));
      window.removeEventListener("scroll", readScroll);
      window.removeEventListener("resize", readScroll);
      clip.removeEventListener("loadedmetadata", onMeta);
      clip.removeAttribute("src");
      clip.load();
      if (blobUrl) URL.revokeObjectURL(blobUrl);
    };
  }, [light]);

  return (
    <div ref={boxRef} className={`od-door ${className}`} aria-hidden>
      <video ref={clipRef} muted playsInline preload="auto" disablePictureInPicture />
    </div>
  );
}
