import { connection } from "next/server";
import { loadCatalog } from "@/lib/server/analyze";
import { bad, json } from "@/lib/server/http";

export async function GET() {
  await connection();
  const out = await loadCatalog();
  return out.ok ? json(out.data) : bad(out.error, out.status);
}
