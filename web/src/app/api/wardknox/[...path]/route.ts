import { NextRequest, NextResponse } from "next/server";
import { getSessionUser, type SessionUser } from "@/lib/auth";
import {
  clearLocalPlatformSecret,
  getLocalPublicPlatformConfig,
  resetLocalPlatformConfig,
  saveLocalPlatformConfig,
  testLocalDbConnection,
} from "@/lib/platform-config";

const BACKEND_URL =
  process.env.WARDKNOX_INTERNAL_API_URL || process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";
const LLM_URL = process.env.LLM_SERVICE_URL || "http://127.0.0.1:8090";
const LLM_INTERNAL_API_KEY = (process.env.LLM_INTERNAL_API_KEY || "").trim();
const ADMIN_API_KEY = process.env.WARDKNOX_ADMIN_API_KEY || "";

function authorize(
  req: NextRequest,
  joined: string,
  method: string
): { user: SessionUser } | { error: NextResponse } {
  const user = getSessionUser(req);
  if (!user) {
    return {
      error: NextResponse.json(
        { error: "Operator sign-in required. Visit /login or /setup." },
        { status: 401, headers: { "cache-control": "no-store" } }
      ),
    };
  }
  const isAdminOnly =
    joined.startsWith("users") ||
    joined.startsWith("system/config") ||
    joined.startsWith("llm/config") ||
    (joined.startsWith("rules") && method !== "GET");
  if (isAdminOnly && user.role !== "admin") {
    return {
      error: NextResponse.json(
        { error: "Admin role required for this action." },
        { status: 403, headers: { "cache-control": "no-store" } }
      ),
    };
  }
  if (user.role === "viewer" && method !== "GET") {
    return {
      error: NextResponse.json(
        { error: "Viewer role is read-only." },
        { status: 403, headers: { "cache-control": "no-store" } }
      ),
    };
  }
  return { user };
}

async function proxyBackend(req: NextRequest, apiPath: string): Promise<NextResponse | null> {
  try {
    const query = req.nextUrl.search || "";
    const target = `${BACKEND_URL.replace(/\/$/, "")}/api/v1/${apiPath}${query}`;
    const body =
      req.method === "GET" || req.method === "DELETE" ? undefined : await req.text();
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (ADMIN_API_KEY) {
      headers.authorization = `Bearer ${ADMIN_API_KEY}`;
    }
    const upstream = await fetch(target, {
      method: req.method,
      headers,
      body: body && body.length > 0 ? body : undefined,
      signal: AbortSignal.timeout(5000),
    });
    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: {
        "content-type": "application/json",
        "x-wardknox-mode": "live",
        "cache-control": "no-store",
      },
    });
  } catch {
    return null;
  }
}

async function proxyLlm(req: NextRequest, llmPath: string, timeoutMs = 5000): Promise<NextResponse> {
  try {
    const query = req.nextUrl.search || "";
    const target = `${LLM_URL.replace(/\/$/, "")}/${llmPath}${query}`;
    const body =
      req.method === "GET" || req.method === "DELETE" ? undefined : await req.text();
    const llmHeaders: Record<string, string> = { "content-type": "application/json" };
    if (LLM_INTERNAL_API_KEY) {
      llmHeaders.authorization = `Bearer ${LLM_INTERNAL_API_KEY}`;
    }
    const upstream = await fetch(target, {
      method: req.method,
      headers: llmHeaders,
      body: body && body.length > 0 ? body : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { error: `LLM service unreachable at ${LLM_URL}. Start it with: uvicorn app.main:app --port 8090` },
      { status: 503, headers: { "cache-control": "no-store" } }
    );
  }
}

function backendOffline() {
  return NextResponse.json(
    {
      error: `Control plane (wardknox-server) unreachable at ${BACKEND_URL}. Start wardknox-server and verify PostgreSQL under Admin Settings → Database & Infra.`,
    },
    { status: 503, headers: { "x-wardknox-mode": "offline", "cache-control": "no-store" } }
  );
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  const { path } = await context.params;
  const joined = path.join("/");
  const auth = authorize(req, joined, "GET");
  if ("error" in auth) return auth.error;
  if (joined === "llm/config" || joined === "llm/health") {
    return proxyLlm(req, joined.replace(/^llm\//, ""));
  }
  const proxied = await proxyBackend(req, joined);
  if (proxied) return proxied;

  // Allow reading real platform config even before wardknox-server is running
  if (joined === "system/config") {
    return NextResponse.json(getLocalPublicPlatformConfig(), {
      headers: { "x-wardknox-mode": "config-only", "cache-control": "no-store" },
    });
  }
  return backendOffline();
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  const { path } = await context.params;
  const joined = path.join("/");
  const auth = authorize(req, joined, "POST");
  if ("error" in auth) return auth.error;
  if (joined === "llm/config/test") {
    return proxyLlm(req, "config/test", 35000);
  }
  if (joined === "llm/config/reset") {
    return proxyLlm(req, "config/reset");
  }
  // Clone body before proxying in case we need local config fallback for test-db
  const rawBody = await req.text().catch(() => "");
  try {
    const query = req.nextUrl.search || "";
    const target = `${BACKEND_URL.replace(/\/$/, "")}/api/v1/${joined}${query}`;
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (ADMIN_API_KEY) headers.authorization = `Bearer ${ADMIN_API_KEY}`;
    const upstream = await fetch(target, {
      method: "POST",
      headers,
      body: rawBody.length > 0 ? rawBody : undefined,
      signal: AbortSignal.timeout(10000),
    });
    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: {
        "content-type": "application/json",
        "x-wardknox-mode": "live",
        "cache-control": "no-store",
      },
    });
  } catch {
    if (joined === "system/config/test-db") {
      const parsed = rawBody ? JSON.parse(rawBody) : {};
      return NextResponse.json(await testLocalDbConnection(parsed?.database_url), {
        headers: { "x-wardknox-mode": "config-only", "cache-control": "no-store" },
      });
    }
    if (joined === "system/config/reset") {
      return NextResponse.json(resetLocalPlatformConfig(), {
        headers: { "x-wardknox-mode": "config-only", "cache-control": "no-store" },
      });
    }
    return backendOffline();
  }
}

export async function PUT(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  const { path } = await context.params;
  const joined = path.join("/");
  const auth = authorize(req, joined, "PUT");
  if ("error" in auth) return auth.error;
  if (joined === "llm/config") {
    return proxyLlm(req, "config");
  }
  const rawBody = await req.text().catch(() => "");
  try {
    const query = req.nextUrl.search || "";
    const target = `${BACKEND_URL.replace(/\/$/, "")}/api/v1/${joined}${query}`;
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (ADMIN_API_KEY) headers.authorization = `Bearer ${ADMIN_API_KEY}`;
    const upstream = await fetch(target, {
      method: "PUT",
      headers,
      body: rawBody.length > 0 ? rawBody : undefined,
      signal: AbortSignal.timeout(5000),
    });
    const data = await upstream.text();
    return new NextResponse(data, {
      status: upstream.status,
      headers: {
        "content-type": "application/json",
        "x-wardknox-mode": "live",
        "cache-control": "no-store",
      },
    });
  } catch {
    if (joined === "system/config") {
      try {
        const parsed = rawBody ? JSON.parse(rawBody) : {};
        return NextResponse.json(saveLocalPlatformConfig(parsed), {
          headers: { "x-wardknox-mode": "config-only", "cache-control": "no-store" },
        });
      } catch (err) {
        return NextResponse.json(
          { error: err instanceof Error ? err.message : "Invalid config" },
          { status: 400 }
        );
      }
    }
    return backendOffline();
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  const { path } = await context.params;
  const joined = path.join("/");
  const auth = authorize(req, joined, "DELETE");
  if ("error" in auth) return auth.error;
  if (joined === "llm/config/key") {
    return proxyLlm(req, "config/key");
  }
  const proxied = await proxyBackend(req, joined);
  if (proxied) return proxied;

  if (path.length === 4 && path[0] === "system" && path[1] === "config" && path[2] === "secret") {
    try {
      return NextResponse.json(clearLocalPlatformSecret(path[3]), {
        headers: { "x-wardknox-mode": "config-only", "cache-control": "no-store" },
      });
    } catch (err) {
      return NextResponse.json(
        { error: err instanceof Error ? err.message : "Invalid secret field" },
        { status: 400 }
      );
    }
  }
  return backendOffline();
}
