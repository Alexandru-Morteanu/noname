"use client";

import { usePathname } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { translate, type TKey } from "../i18n";
import type { Catalog, Lang, SourceInfo } from "../types";
import { useStored } from "./storage";

interface AppState {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (key: TKey, vars?: Record<string, string | number>) => string;
  /** Selected scan file, e.g. "validation/V6a_before.xml". */
  fileRef: string | null;
  setFileRef: (ref: string | null) => void;
  sources: SourceInfo[] | null;
  refreshSources: () => Promise<SourceInfo[]>;
  catalog: Catalog | null;
  ready: boolean;
  /** Link that keeps the selected scan, e.g. href("/doors", "#door-x"). */
  href: (path: string, hash?: string) => string;
  titleOf: (code: string) => string;
  /** "Lights on" = light theme; "lights off" (default) = dark theme. */
  light: boolean;
  toggleLight: () => void;
}

const Ctx = createContext<AppState | null>(null);

function safeGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}
function safeSet(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* private mode */
  }
}

/** Newest live scan, else newest lab scan, else the before/after demo file. */
export function defaultRef(sources: SourceInfo[]): string | null {
  const newest = (kind: string) =>
    sources
      .filter((s) => s.kind === kind)
      .flatMap((s) => s.files)
      .sort((a, b) => b.mtime - a.mtime)[0]?.ref;
  const all = sources.flatMap((s) => s.files.map((f) => f.ref));
  const demo = "validation/V6a_before.xml";
  return newest("live") ?? newest("lab") ?? (all.includes(demo) ? demo : all[0] ?? null);
}

export function AppProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [storedLang, storeLang] = useStored("od:lang");
  const lang: Lang = storedLang === "en" ? "en" : "ro";
  const [storedLight, storeLight] = useStored("od:light");
  const light = storedLight === "1";
  const [fileRef, setFileRefState] = useState<string | null>(null);
  const [sources, setSources] = useState<SourceInfo[] | null>(null);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [ready, setReady] = useState(false);

  const refreshSources = useCallback(async () => {
    const r = await fetch("/api/files", { cache: "no-store" });
    const data = (await r.json()) as SourceInfo[];
    setSources(data);
    return data;
  }, []);

  useEffect(() => {
    fetch("/api/catalog")
      .then((r) => (r.ok ? r.json() : null))
      .then(setCatalog)
      .catch(() => setCatalog(null));
    fetch("/api/files", { cache: "no-store" })
      .then((r) => r.json() as Promise<SourceInfo[]>)
      .then((src) => {
        setSources(src);
        const wanted = new URLSearchParams(window.location.search).get("file") ?? safeGet("od:file");
        const all = src.flatMap((s) => s.files.map((f) => f.ref));
        setFileRefState(wanted && all.includes(wanted) ? wanted : defaultRef(src));
      })
      .catch(() => setSources([]))
      .finally(() => setReady(true));
  }, []);

  // Keep the selected scan in the URL (shareable) and in localStorage.
  useEffect(() => {
    if (!fileRef) return;
    safeSet("od:file", fileRef);
    const url = new URL(window.location.href);
    if (url.searchParams.get("file") !== fileRef) {
      url.searchParams.set("file", fileRef);
      window.history.replaceState(null, "", url);
    }
  }, [fileRef, pathname]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    document.documentElement.classList.toggle("od-light", light);
    document.documentElement.classList.toggle("od-dark", !light);
  }, [light]);

  const toggleLight = useCallback(() => storeLight(light ? "0" : "1"), [light, storeLight]);

  const setLang = useCallback((l: Lang) => storeLang(l), [storeLang]);

  const value = useMemo<AppState>(
    () => ({
      lang,
      setLang,
      t: (key, vars) => translate(lang, key, vars),
      fileRef,
      setFileRef: setFileRefState,
      sources,
      refreshSources,
      catalog,
      ready,
      href: (path, hash = "") => (fileRef ? `${path}?file=${encodeURIComponent(fileRef)}${hash}` : `${path}${hash}`),
      titleOf: (code) => catalog?.titles[code]?.[lang] ?? code,
      light,
      toggleLight,
    }),
    [lang, setLang, fileRef, sources, refreshSources, catalog, ready, light, toggleLight],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp(): AppState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useApp outside AppProvider");
  return v;
}
