import type { NextRequest } from "next/server";
import { analyzeRef, diffRefs } from "@/lib/server/analyze";
import { bad, json } from "@/lib/server/http";

/** Compare two scan files directly (nothing is stored). Both analyses come along for the doors. */
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const oldRef = q.get("old");
  const newRef = q.get("new");
  const [diff, before, after] = await Promise.all([diffRefs(oldRef, newRef), analyzeRef(oldRef), analyzeRef(newRef)]);
  if (!diff.ok) return bad(diff.error, diff.status);
  return json({
    diff: diff.data,
    before: before.ok ? before.data : null,
    after: after.ok ? after.data : null,
  });
}
