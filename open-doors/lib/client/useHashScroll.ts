"use client";

import { useEffect } from "react";

/** Content loads after navigation, so scroll to #hash once it exists. */
export function useHashScroll(ready: boolean) {
  useEffect(() => {
    if (!ready) return;
    const id = decodeURIComponent(window.location.hash.slice(1));
    if (!id) return;
    const el = document.getElementById(id);
    if (!el) return;
    el.scrollIntoView({ behavior: "smooth", block: "start" });
    el.classList.add("ring-2", "ring-warm/70");
    const timer = setTimeout(() => el.classList.remove("ring-2", "ring-warm/70"), 2200);
    return () => clearTimeout(timer);
  }, [ready]);
}
