"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { buttonClass } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import type { TKey } from "@/lib/i18n";

/*
 * Scroll-telling on Home, between the numbers and the plans. The section is several screens tall and
 * its inner stage sticks to the viewport while you scroll through it:
 *   - the router clip (public/home/router.mp4, 720×1280, 10 s, 240 frames, all-intra so every seek lands
 *     on an exact frame) is scrubbed by the scroll from its first frame to its last;
 *   - in the first stretch it slides from the middle to the right, and the text column fades in on the left;
 *   - then the text walks through CHAPTERS, one per stretch of scroll.
 * Progress goes to CSS variables on the stage (--m: the slide, 0..1); React only re-renders when the
 * chapter changes. Styles: globals.css, "router story".
 */

const SRC = "/home/router.mp4";
const POSTER = "/home/router.jpg";

const CHAPTERS: { key: string; stat: string }[] = [
  { key: "door", stat: "17" },
  { key: "password", stat: "5 min" },
  { key: "upnp", stat: "1/4" },
  { key: "telnet", stat: "1969" },
  { key: "update", stat: "1 click" },
];

/** Share of the scroll used to slide the clip to the right before the chapters start. */
const SLIDE = 0.16;

const clamp = (v: number, a = 0, b = 1) => (v < a ? a : v > b ? b : v);
const smooth = (v: number) => v * v * (3 - 2 * v);

export function RouterStory() {
  const { t, href } = useApp();
  const sectionRef = useRef<HTMLElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const clipRef = useRef<HTMLVideoElement>(null);
  const [active, setActive] = useState(0);

  useEffect(() => {
    const section = sectionRef.current;
    const stage = stageRef.current;
    const clip = clipRef.current;
    if (!section || !stage || !clip) return;

    let alive = true;
    let raf = 0;
    let duration = 0;
    let seekTo = 0;
    let seekAt = 0;
    let shown = -1;
    let loading = false;
    let blobUrl: string | null = null;
    const ctrl = new AbortController();

    const progress = () => {
      const rect = section.getBoundingClientRect();
      const run = Math.max(1, section.offsetHeight - window.innerHeight);
      return clamp(-rect.top / run);
    };

    const frame = () => {
      const p = progress();
      const m = smooth(clamp(p / SLIDE));
      stage.style.setProperty("--m", m.toFixed(4));
      const chapter = Math.min(CHAPTERS.length - 1, Math.floor(clamp((p - SLIDE) / (1 - SLIDE)) * CHAPTERS.length));
      if (chapter !== shown) {
        shown = chapter;
        setActive(chapter);
      }
      if (duration) {
        seekTo = p * (duration - 0.05);
        const gap = seekTo - seekAt;
        if (Math.abs(gap) > 0.0008) {
          seekAt += gap * 0.14;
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
      seekAt = seekTo = progress() * duration;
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
    // Load the clip (as a blob, so seeking never waits on the network) only when the section is near.
    const load = () => {
      if (loading) return;
      loading = true;
      fetch(SRC, { signal: ctrl.signal })
        .then((r) => {
          if (!r.ok) throw new Error(String(r.status));
          return r.blob();
        })
        .then((b) => {
          if (!alive) return;
          blobUrl = URL.createObjectURL(b);
          attach(blobUrl);
        })
        .catch(() => attach(SRC));
    };
    let io: IntersectionObserver | null = null;
    if (typeof IntersectionObserver === "undefined") load();
    else {
      io = new IntersectionObserver((es) => es.some((e) => e.isIntersecting) && (load(), io?.disconnect()), { rootMargin: "150% 0px" });
      io.observe(section);
    }

    // iOS paints no frame from a video that never played: nudge it once on the first interaction.
    const unlock = () => {
      const pr = clip.play();
      if (pr && pr.then) pr.then(() => clip.pause()).catch(() => {});
      else clip.pause();
    };
    const unlockEvents = ["touchstart", "pointerdown", "wheel", "keydown"] as const;
    unlockEvents.forEach((ev) => window.addEventListener(ev, unlock, { once: true, passive: true }));
    raf = requestAnimationFrame(frame);

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      ctrl.abort();
      unlockEvents.forEach((ev) => window.removeEventListener(ev, unlock));
      clip.removeEventListener("loadedmetadata", onMeta);
      clip.removeAttribute("src");
      clip.load();
      if (blobUrl) URL.revokeObjectURL(blobUrl);
    };
  }, []);

  const k = (chapter: string, part: string) => `story.${chapter}.${part}` as TKey;

  return (
    <section ref={sectionRef} className="od-story relative -mt-8" style={{ height: `${120 + CHAPTERS.length * 80}svh` }} aria-labelledby="story-title">
      <div ref={stageRef} className="od-story-stage sticky top-0 h-[100svh]">
        <div className="od-story-clip" aria-hidden>
          <video ref={clipRef} muted playsInline preload="none" poster={POSTER} disablePictureInPicture />
        </div>

        <div className="od-story-text">
          <p className="od-eyebrow">{t("story.eyebrow")}</p>
          <h2 id="story-title" className="sr-only">
            {t("story.eyebrow")}
          </h2>
          <div className="relative grid lg:mt-5">
            {CHAPTERS.map((c, i) => (
              <article key={c.key} className="od-story-chapter col-start-1 row-start-1" data-on={i === active ? "" : undefined} aria-hidden={i !== active}>
                <p className="font-mono text-xs text-faint">
                  {String(i + 1).padStart(2, "0")} / {String(CHAPTERS.length).padStart(2, "0")} · {t(k(c.key, "kicker"))}
                </p>
                <h3 className="mt-3 text-[clamp(30px,3.6vw,52px)] font-semibold leading-[1.02] tracking-[-0.045em] text-ink">{t(k(c.key, "title"))}</h3>
                <p className="mt-3 max-w-md text-[15px] leading-relaxed text-muted sm:text-lg lg:mt-4">{t(k(c.key, "text"))}</p>
                <div className="mt-4 flex items-baseline gap-3 lg:mt-6">
                  <span className="text-4xl font-semibold tracking-[-0.05em] text-accent-text sm:text-5xl">{c.stat}</span>
                  <span className="max-w-[16rem] text-sm leading-snug text-muted">{t(k(c.key, "stat"))}</span>
                </div>
                {i === CHAPTERS.length - 1 && (
                  <Link href={href("/scan")} className={`${buttonClass("accent")} mt-5 lg:mt-7`} tabIndex={i === active ? 0 : -1}>
                    {t("story.cta")} →
                  </Link>
                )}
              </article>
            ))}
          </div>
          <ol className="mt-5 flex gap-1.5 lg:mt-8" aria-hidden>
            {CHAPTERS.map((c, i) => (
              <li key={c.key} className={`h-1 rounded-full transition-all duration-500 ${i === active ? "w-10 bg-accent" : i < active ? "w-5 bg-ink/40" : "w-5 bg-line-2"}`} />
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}
