import type { NextRequest } from "next/server";
import { analyzeRef } from "@/lib/server/analyze";
import { bad, json } from "@/lib/server/http";

export async function GET(request: NextRequest) {
  const out = await analyzeRef(request.nextUrl.searchParams.get("file"));
  return out.ok ? json(out.data) : bad(out.error, out.status);
}
