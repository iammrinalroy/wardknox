import { NextRequest, NextResponse } from "next/server";
import { cookieOptions, createUserSessionToken, SESSION_COOKIE } from "@/lib/auth";

const BACKEND_URL =
  process.env.WARDKNOX_INTERNAL_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({}));
  try {
    const r = await fetch(`${BACKEND_URL.replace(/\/$/, "")}/api/v1/auth/setup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d?.user) {
      return NextResponse.json(d, { status: r.status || 400 });
    }
    const token = createUserSessionToken(d.user);
    const res = NextResponse.json({ ok: true, user: d.user }, { status: 201 });
    res.cookies.set(SESSION_COOKIE, token, cookieOptions());
    return res;
  } catch {
    return NextResponse.json(
      { error: "Control plane unreachable. Start wardknox-server and verify PostgreSQL first." },
      { status: 503 }
    );
  }
}
