import { NextRequest, NextResponse } from "next/server";

const BACKEND_URL =
  process.env.WARDKNOX_INTERNAL_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({}));
  try {
    const r = await fetch(`${BACKEND_URL.replace(/\/$/, "")}/api/v1/auth/setup/totp-preview`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
    const d = await r.json().catch(() => ({}));
    return NextResponse.json(d, { status: r.status });
  } catch {
    return NextResponse.json({ error: "Control plane unreachable." }, { status: 503 });
  }
}
