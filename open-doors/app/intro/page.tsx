"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useApp } from "@/lib/client/app-context";
import type { TKey } from "@/lib/i18n";
import "./intro.css";

// The security-door clip: 720×1280 (portrait), 8.0 s, 192 frames, encoded all-intra (every frame is a
// keyframe), so a scroll scrub lands on an exact frame instantly. Its wall and floor were keyed to the
// page colour #f2f0ec when it was encoded (the command is in landing/index.html).
const VIDEO_URL = "/intro/door.mp4";
const APPROX_BYTES = 5.1e6; // used for the loading bar only when the server sends no content-length

// Each panel owns a slice of page progress: [fadeInStart, fadeInEnd, fadeOutStart, fadeOutEnd]. The gaps
// between one panel's fade-out and the next one's fade-in are deliberate dead zones (door only), so two
// panels are never readable at the same time.
const CUES: [number, number, number, number][] = [
  [0.0, 0.0, 0.15, 0.23],
  [0.35, 0.43, 0.57, 0.65],
  [0.77, 0.85, 1.1, 1.2],
];
const DRIFT = 22; // px of counter-scroll travel per panel

const PANELS: { n: 1 | 2 | 3; to: string }[] = [
  { n: 1, to: "/" },
  { n: 2, to: "/doors" },
  { n: 3, to: "/scan" },
];

const clamp = (v: number, a: number, b: number) => (v < a ? a : v > b ? b : v);
const smooth = (t: number) => t * t * (3 - 2 * t);
const ramp = (p: number, a: number, b: number) => (b <= a ? (p >= b ? 1 : 0) : smooth(clamp((p - a) / (b - a), 0, 1)));

export default function IntroPage() {
  const { t, lang, setLang, href } = useApp();
  const clipRef = useRef<HTMLVideoElement>(null);
  const meterRef = useRef<HTMLElement>(null);
  const panelRefs = useRef<(HTMLElement | null)[]>([]);
  const [loaded, setLoaded] = useState(0);
  const [booted, setBooted] = useState(false);

  useEffect(() => {
    const clip = clipRef.current;
    if (!clip) return;
    window.scrollTo(0, 0);

    let progress = 0; // 0..1 down the page
    let seekTo = 0; // target video time
    let seekAt = 0; // actual video time, eased toward seekTo
    let duration = 0;
    let ready = false;
    let started = false;
    let attached = false;
    let alive = true;
    let raf = 0;
    let blobUrl: string | null = null;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timers: number[] = [];

    const readScroll = () => {
      const max = document.documentElement.scrollHeight - window.innerHeight;
      progress = max > 0 ? clamp(window.pageYOffset / max, 0, 1) : 0;
      if (duration) seekTo = progress * duration;
    };

    const paint = () => {
      if (meterRef.current) meterRef.current.style.transform = `scaleX(${progress})`;
      panelRefs.current.forEach((el, i) => {
        if (!el) return;
        const c = CUES[i];
        const enter = ramp(progress, c[0], c[1]);
        const leave = ramp(progress, c[2], c[3]);
        const o = enter * (1 - leave);
        const y = (1 - enter) * DRIFT - leave * DRIFT;
        el.style.opacity = String(o);
        el.style.transform = `translate3d(0,${y}px,0)`;
        el.style.pointerEvents = o > 0.6 ? "auto" : "none";
      });
    };

    // Easing currentTime toward the scroll target (instead of snapping) turns a jumpy scrub into a smooth one.
    const frame = () => {
      if (ready && duration) {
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
      paint();
      raf = requestAnimationFrame(frame);
    };

    const start = () => {
      if (started || !alive) return;
      started = true;
      ready = true;
      setBooted(true);
      readScroll();
      seekAt = seekTo;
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
      if (attached || !alive) return;
      attached = true;
      clip.addEventListener("loadedmetadata", onMeta);
      clip.addEventListener("loadeddata", start);
      clip.addEventListener("canplaythrough", start);
      clip.addEventListener("error", start);
      clip.src = src;
      clip.load();
      timers.push(window.setTimeout(start, 12000)); // a stalled decode never strands the page behind the loader
    };

    // Fetch the whole mp4 as a blob first: seeking inside a buffered blob is near instant, while seeking over
    // the network means a range request per jump, which plays like a slideshow.
    const preload = () => {
      timers.push(
        window.setTimeout(() => {
          if (attached) return;
          ctrl?.abort();
          setLoaded(1);
          attach(VIDEO_URL);
        }, 15000),
      );
      fetch(VIDEO_URL, ctrl ? { signal: ctrl.signal } : {})
        .then(async (res) => {
          if (!res.ok || !res.body) throw new Error("no body");
          const total = Number(res.headers.get("content-length")) || 0;
          const reader = res.body.getReader();
          const chunks: BlobPart[] = [];
          let got = 0;
          for (;;) {
            const r = await reader.read();
            if (r.done) break;
            chunks.push(r.value);
            got += r.value.length;
            if (alive) setLoaded(total ? got / total : Math.min(got / APPROX_BYTES, 0.95));
          }
          return new Blob(chunks, { type: "video/mp4" });
        })
        .then((blob) => {
          if (!alive) return;
          setLoaded(1);
          blobUrl = URL.createObjectURL(blob);
          attach(blobUrl);
        })
        .catch(() => {
          if (!alive) return;
          setLoaded(1);
          attach(VIDEO_URL); // abort, offline or no body: stream from the URL instead
        });
    };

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
    readScroll();
    paint();
    preload();
    raf = requestAnimationFrame(frame);

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      timers.forEach((id) => clearTimeout(id));
      ctrl?.abort();
      unlockEvents.forEach((ev) => window.removeEventListener(ev, unlock));
      window.removeEventListener("scroll", readScroll);
      window.removeEventListener("resize", readScroll);
      clip.removeEventListener("loadedmetadata", onMeta);
      clip.removeEventListener("loadeddata", start);
      clip.removeEventListener("canplaythrough", start);
      clip.removeEventListener("error", start);
      clip.removeAttribute("src");
      clip.load();
      if (blobUrl) URL.revokeObjectURL(blobUrl);
    };
  }, []);

  const k = (name: string) => t(`intro.${name}` as TKey);

  return (
    <div className="odi-root">
      <div className={`odi-boot${booted ? " odi-boot-done" : ""}`} aria-hidden={booted}>
        <div className="odi-bar">
          <i style={{ transform: `scaleX(${loaded})` }} />
        </div>
        <p>
          {k("loading")} {Math.round(loaded * 100)}%
        </p>
      </div>

      <div className="odi-stage" aria-hidden>
        <video ref={clipRef} muted playsInline preload="auto" disablePictureInPicture />
        <div className="odi-grain" />
      </div>

      <i className="odi-meter" ref={meterRef} aria-hidden />

      <header className="odi-chrome">
        <Link href={href("/")} className="odi-mark">
          <span aria-hidden>&#10037;</span> Open Doors
        </Link>
        <nav className="odi-nav" aria-label="Intro">
          <div role="group" aria-label="Language" className="odi-lang">
            {(["ro", "en"] as const).map((l) => (
              <button key={l} type="button" onClick={() => setLang(l)} aria-pressed={lang === l}>
                {l}
              </button>
            ))}
          </div>
          <Link className="odi-pill" href={href("/")}>
            {k("open")}
          </Link>
        </nav>
      </header>

      <div className="odi-panels">
        {PANELS.map((p, i) => (
          <section
            key={p.n}
            className="odi-panel"
            ref={(el) => {
              panelRefs.current[i] = el;
            }}
          >
            <p className="odi-eyebrow">{k(`eyebrow${p.n}`)}</p>
            <h1 className="odi-title">
              {k(`title${p.n}`)} <em>{k(`title${p.n}em`)}</em>
            </h1>
            <p className="odi-sub">{k(`sub${p.n}`)}</p>
            <div className="odi-cta">
              <Link className="odi-pill" href={href(p.to)}>
                {k(`cta${p.n}`)}
              </Link>
            </div>
          </section>
        ))}
      </div>

      <p className="odi-foot">{k("foot")}</p>

      <div className="odi-track" />
    </div>
  );
}
