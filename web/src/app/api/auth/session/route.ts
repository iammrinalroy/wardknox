import { NextRequest, NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";

const BACKEND_URL =
  process.env.WARDKNOX_INTERNAL_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";

export async function GET(req: NextRequest) {
  let needsSetup = false;
  let backendOnline = true;
  try {
    const r = await fetch(`${BACKEND_URL.replace(/\/$/, "")}/api/v1/auth/status`, {
      signal: AbortSignal.timeout(4000),
      cache: "no-store",
    });
    if (r.ok) {
      const d = await r.json();
      needsSetup = Boolean(d?.needs_setup);
    }
  } catch {
    backendOnline = false;
  }
  const user = getSessionUser(req);
  return NextResponse.json(
    {
      needs_setup: needsSetup,
      backend_online: backendOnline,
      authenticated: Boolean(user),
      user,
    },
    { headers: { "cache-control": "no-store" } }
  );
}
