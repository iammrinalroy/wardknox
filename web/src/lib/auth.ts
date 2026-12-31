import crypto from "crypto";
import type { NextRequest } from "next/server";

export const SESSION_COOKIE = "wardknox_session";

export interface SessionUser {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst" | "viewer";
  totp_enabled?: boolean;
  exp: number;
}

function signingSecret(): string {
  const base =
    process.env.WARDKNOX_SESSION_SECRET ||
    process.env.WARDKNOX_ADMIN_API_KEY ||
    process.env.WARDKNOX_DASHBOARD_PASSWORD ||
    "wardknox-local-dev-session-key";
  return crypto.createHash("sha256").update(`wardknox-session-v2:${base}`).digest("hex");
}

export function createUserSessionToken(user: Omit<SessionUser, "exp">): string {
  const payloadObj: SessionUser = {
    id: user.id,
    email: user.email,
    full_name: user.full_name,
    role: user.role,
    totp_enabled: Boolean(user.totp_enabled),
    exp: Date.now() + 24 * 3600_000,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", signingSecret()).update(payloadB64).digest("base64url");
  return `${payloadB64}.${sig}`;
}

export function readSessionFromToken(token?: string | null): SessionUser | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  const expected = crypto.createHmac("sha256", signingSecret()).update(payloadB64).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as SessionUser;
    if (!parsed?.id || !parsed?.email || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function getSessionUser(req: NextRequest): SessionUser | null {
  return readSessionFromToken(req.cookies.get(SESSION_COOKIE)?.value);
}

export function cookieOptions(maxAge = 86400) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge,
  };
}
