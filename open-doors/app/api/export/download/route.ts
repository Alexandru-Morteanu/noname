import fs from "node:fs/promises";
import path from "node:path";
import type { NextRequest } from "next/server";
import { EXPORT_FILES, exportDir, type ExportKind } from "@/lib/server/export";
import { bad } from "@/lib/server/http";
import { parseSourceId } from "@/lib/server/sources";

/** Serves findings.csv / scores.csv byte for byte as netcheck wrote them. */
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const source = q.get("source") ?? "";
  const kind = q.get("kind") as ExportKind;
  if (!parseSourceId(source) || !(kind in EXPORT_FILES)) return bad("unknown export");
  const file = path.join(exportDir(source), EXPORT_FILES[kind]);
  try {
    const data = await fs.readFile(file);
    return new Response(data, {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="${EXPORT_FILES[kind]}"`,
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return bad("generate the results first", 404);
  }
}
