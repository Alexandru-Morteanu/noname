import type { NextRequest } from "next/server";
import { analyzeRef, diffRefs, loadCatalog } from "@/lib/server/analyze";
import { bad, langOf } from "@/lib/server/http";
import { renderReportHtml } from "@/lib/server/report";

/** FR-14: a one-page, self-contained HTML report (no external resources). */
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const lang = langOf(q.get("lang"));
  const fileRef = q.get("file");
  const compareRef = q.get("compare") || null;

  const [current, compare, diff, catalog] = await Promise.all([
    analyzeRef(fileRef),
    compareRef ? analyzeRef(compareRef) : Promise.resolve(null),
    compareRef ? diffRefs(compareRef, fileRef) : Promise.resolve(null),
    loadCatalog(),
  ]);
  if (!current.ok) return bad(current.error, current.status);

  const html = renderReportHtml({
    lang,
    current: current.data,
    compare: compare?.ok ? compare.data : null,
    diff: diff?.ok ? diff.data : null,
    catalog: catalog.ok ? catalog.data : null,
  });
  const name = current.data.file.replace(/\.xml$/i, "");
  const headers: Record<string, string> = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
  };
  if (q.get("download") === "1") {
    headers["Content-Disposition"] = `attachment; filename="open-doors-report-${name.replace(/[^A-Za-z0-9._-]/g, "_")}.html"`;
  }
  return new Response(html, { headers });
}
