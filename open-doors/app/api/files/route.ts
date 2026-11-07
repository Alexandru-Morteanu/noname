import { connection } from "next/server";
import { json } from "@/lib/server/http";
import { listSources } from "@/lib/server/sources";

export async function GET() {
  await connection();
  return json(await listSources());
}
