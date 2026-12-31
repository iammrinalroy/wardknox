import { NextRequest, NextResponse } from "next/server";
import { cookieOptions, createUserSessionToken, SESSION_COOKIE } from "@/lib/auth";

const BACKEND_URL =
  process.env.WARDKNOX_INTERNAL_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";

const LOGIN_WINDOW_MS = 60_000;
const LOGIN_MAX_ATTEMPTS = 15;
const loginBuckets = new Map<string, number[]>();

function allowLoginAttempt(ip: string): boolean {
  const now = Date.now();
  const prev = (loginBuckets.get(ip) ?? []).filter((ts) => now - ts < LOGIN_WINDOW_MS);
  if (prev.length >= LOGIN_MAX_ATTEMPTS) {
    loginBuckets.set(ip, prev);
    return false;
  }
  prev.push(now);
  loginBuckets.set(ip, prev);
  if (loginBuckets.size > 4096) {
    for (const [k, v] of loginBuckets.entries()) {
      if (v.every((ts) => now - ts >= LOGIN_WINDOW_MS)) loginBuckets.delete(k);
    }
  }
  return true;
}

export async function POST(req: NextRequest) {
  const ip =
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    req.headers.get("x-real-ip") ||
    "unknown";
  if (!allowLoginAttempt(ip)) {
    return NextResponse.json(
      { error: "Too many login attempts from this IP. Please wait a minute and try again." },
      { status: 429 }
    );
  }
  const body = await req.json().catch(() => ({}));
  try {
    const r = await fetch(`${BACKEND_URL.replace(/\/$/, "")}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d?.user) {
      return NextResponse.json(d, { status: r.status || 401 });
    }
    const token = createUserSessionToken(d.user);
    const res = NextResponse.json({ ok: true, user: d.user });
    res.cookies.set(SESSION_COOKIE, token, cookieOptions());
    return res;
  } catch {
    return NextResponse.json(
      { error: "Control plane unreachable." },
      { status: 503 }
    );
  }
}
