"use client";

import Link from "next/link";
import { buttonClass, Empty, ErrorBox, Loading } from "@/components/ui";
import { enc, useApi } from "./api";
import { useApp } from "./app-context";
import { isAnalysisError, type Analysis, type AnalyzeResult } from "../types";

/**
 * Loads the selected scan and returns either the analysis or the element to show instead
 * (loading, error, broken file, no scan). With skip, nothing is fetched (the caller shows something else).
 */
export function useAnalysis(skip = false): { analysis: Analysis | null; fallback: React.ReactNode | null } {
  const { fileRef, ready, t, href } = useApp();
  const res = useApi<AnalyzeResult>(fileRef && !skip ? `/api/analyze?file=${enc(fileRef)}` : null);

  if (!ready || (res.loading && !res.data)) return { analysis: null, fallback: <Loading /> };
  if (!fileRef)
    return {
      analysis: null,
      fallback: (
        <Empty title={t("home.noScanTitle")} text={t("home.noScanText")}>
          <Link className={buttonClass("primary")} href={href("/scan")}>
            {t("nav.scan")}
          </Link>
        </Empty>
      ),
    };
  if (res.error) return { analysis: null, fallback: <ErrorBox message={res.error} onRetry={res.reload} /> };
  if (!res.data) return { analysis: null, fallback: <Loading /> };
  if (isAnalysisError(res.data))
    return {
      analysis: null,
      fallback: (
        <Empty title={t("home.brokenTitle")} text={t("home.brokenText")}>
          <code className="rounded-lg bg-night/60 px-3 py-2 font-mono text-xs text-ink/80">
            {res.data.file}: {res.data.error}
          </code>
        </Empty>
      ),
    };
  return { analysis: res.data, fallback: null };
}
