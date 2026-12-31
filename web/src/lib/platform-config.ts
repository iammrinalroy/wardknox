import crypto from "crypto";
import fs from "fs";
import path from "path";
import { execFile } from "child_process";
import { promisify } from "util";

const execFileAsync = promisify(execFile);

const REPO_ROOT = path.resolve(process.cwd(), "..");
const RUNTIME_PATH = path.join(REPO_ROOT, ".runtime_platform_config.json");
const DOTENV_PATH = path.join(REPO_ROOT, ".env");

const SECRET_FIELDS = new Set([
  "admin_api_key",
  "smtp_password",
  "telegram_bot_token",
  "whatsapp_access_token",
  "twilio_auth_token",
  "slack_default_webhook_url",
  "webhook_signing_secret",
  "database_url",
]);

function readDotenv(): Record<string, string> {
  const out: Record<string, string> = {};
  if (!fs.existsSync(DOTENV_PATH)) return out;
  for (const raw of fs.readFileSync(DOTENV_PATH, "utf-8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    const idx = line.indexOf("=");
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
    if (k) out[k] = v;
  }
  return out;
}

function readOverrides(): Record<string, unknown> {
  if (!fs.existsSync(RUNTIME_PATH)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(RUNTIME_PATH, "utf-8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeOverrides(ov: Record<string, unknown>) {
  const tmp = `${RUNTIME_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(ov, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, RUNTIME_PATH);
}

function maskSecret(raw?: string | null): string | null {
  const t = (raw || "").trim();
  if (!t) return null;
  if (t.length <= 8) return "••••••••";
  return `••••${t.slice(-4)}`;
}

function maskDbUrl(raw?: string | null): string {
  const t = (raw || "").trim();
  if (!t) return "";
  try {
    const u = new URL(t);
    if (u.password) u.password = "REDACTED";
    return u.toString().replace(":REDACTED@", ":••••@");
  } catch {
    return "postgres://••••";
  }
}

function sha256File(filePath: string): { size_bytes: number; sha256: string } | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    const buf = fs.readFileSync(filePath);
    return {
      size_bytes: buf.length,
      sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    };
  } catch {
    return null;
  }
}

function getStagedBinaries(releasesDir: string) {
  const resolved = path.isAbsolute(releasesDir)
    ? releasesDir
    : path.join(REPO_ROOT, releasesDir);
  const items = [
    { name: "wardknox-agent-windows-amd64.exe", target: "windows/amd64" },
    { name: "wardknox-agent-linux-amd64", target: "linux/amd64" },
    { name: "wardknox-agent-linux-arm64", target: "linux/arm64" },
  ];
  return items.map((item) => {
    let candidate = path.join(resolved, item.name);
    if (!fs.existsSync(candidate) && item.name === "wardknox-agent-windows-amd64.exe") {
      candidate = path.join(REPO_ROOT, "target", "release", "wardknox-agent.exe");
    }
    const info = sha256File(candidate);
    return {
      name: item.name,
      target: item.target,
      staged: Boolean(info),
      size_bytes: info?.size_bytes ?? 0,
      sha256: info?.sha256 ?? null,
    };
  });
}

function pickStr(
  ov: Record<string, unknown>,
  env: Record<string, string>,
  ovKey: string,
  envKey: string,
  fallback = ""
): string {
  const o = ov[ovKey];
  if (typeof o === "string" && o.trim() !== "") return o.trim();
  const e = process.env[envKey] || env[envKey];
  if (typeof e === "string" && e.trim() !== "") return e.trim();
  return fallback;
}

function pickBool(
  ov: Record<string, unknown>,
  env: Record<string, string>,
  ovKey: string,
  envKey: string,
  fallback: boolean
): boolean {
  if (typeof ov[ovKey] === "boolean") return ov[ovKey] as boolean;
  const e = process.env[envKey] || env[envKey];
  if (typeof e === "string" && e.trim() !== "") return e.toLowerCase() === "true";
  return fallback;
}

function pickNum(
  ov: Record<string, unknown>,
  env: Record<string, string>,
  ovKey: string,
  envKey: string,
  fallback: number
): number {
  if (typeof ov[ovKey] === "number" && Number.isFinite(ov[ovKey] as number)) {
    return ov[ovKey] as number;
  }
  const e = Number(process.env[envKey] || env[envKey]);
  return Number.isFinite(e) && e > 0 ? e : fallback;
}

export function getLocalPublicPlatformConfig() {
  const ov = readOverrides();
  const env = readDotenv();
  const hasUi = fs.existsSync(RUNTIME_PATH);

  const dbUrl = pickStr(ov, env, "database_url", "DATABASE_URL", "postgres://wardknox:wardknox@localhost:5432/wardknox");
  const releasesDir = pickStr(ov, env, "releases_dir", "WARDKNOX_RELEASES_DIR", "releases");
  const adminKey = pickStr(ov, env, "admin_api_key", "WARDKNOX_ADMIN_API_KEY", "");
  const smtpPass = pickStr(ov, env, "smtp_password", "SMTP_PASSWORD", "");
  const tgToken = pickStr(ov, env, "telegram_bot_token", "TELEGRAM_BOT_TOKEN", "");
  const waToken = pickStr(ov, env, "whatsapp_access_token", "WHATSAPP_ACCESS_TOKEN", "");
  const twToken = pickStr(ov, env, "twilio_auth_token", "TWILIO_AUTH_TOKEN", "");
  const slackUrl = pickStr(ov, env, "slack_default_webhook_url", "SLACK_DEFAULT_WEBHOOK_URL", "");
  const whSecret = pickStr(ov, env, "webhook_signing_secret", "WEBHOOK_SIGNING_SECRET", "dev-secret");

  return {
    source: hasUi ? "ui" : "env",
    is_production: (process.env.WARDKNOX_ENV || env.WARDKNOX_ENV || "development").toLowerCase() === "production",
    verify_pubkey_hex: "Ed25519 (starts with wardknox-server)",
    database_url_preview: maskDbUrl(dbUrl),
    database_url_source: typeof ov.database_url === "string" && ov.database_url.trim() ? "ui" : "env",
    clickhouse_url: pickStr(ov, env, "clickhouse_url", "CLICKHOUSE_URL", "http://localhost:8123"),
    clickhouse_database: pickStr(ov, env, "clickhouse_database", "CLICKHOUSE_DATABASE", "wardknox"),
    nats_url: pickStr(ov, env, "nats_url", "NATS_URL", "nats://localhost:4222"),
    llm_service_url: pickStr(ov, env, "llm_service_url", "LLM_SERVICE_URL", "http://127.0.0.1:8090"),
    public_url: pickStr(ov, env, "public_url", "WARDKNOX_PUBLIC_URL", "http://localhost:8080"),
    cors_origin: pickStr(ov, env, "cors_origin", "WARDKNOX_CORS_ORIGIN", "http://localhost:3000"),
    releases_dir: releasesDir,
    rules_dir: pickStr(ov, env, "rules_dir", "WARDKNOX_RULES_DIR", "rules-content"),
    staged_binaries: getStagedBinaries(releasesDir),

    admin_api_key_configured: Boolean(adminKey && adminKey !== "change-me-strong-random-key"),
    admin_api_key_preview: maskSecret(adminKey),
    allow_private_webhooks: pickBool(ov, env, "allow_private_webhooks", "ALLOW_PRIVATE_WEBHOOKS", false),

    residency_region: pickStr(ov, env, "residency_region", "DATA_RESIDENCY_REGION", "IN"),
    security_log_retention_days: Math.max(365, pickNum(ov, env, "security_log_retention_days", "DATA_RETENTION_SECURITY_LOGS_DAYS", 365)),
    personal_data_retention_days: Math.max(7, pickNum(ov, env, "personal_data_retention_days", "PERSONAL_DATA_RETENTION_DAYS", 90)),
    grievance_sla_days: Math.min(90, Math.max(1, pickNum(ov, env, "grievance_sla_days", "GRIEVANCE_SLA_DAYS", 30))),
    privacy_notice_version: pickStr(ov, env, "privacy_notice_version", "PRIVACY_NOTICE_VERSION", "v1.0-2026"),
    dpo_name: pickStr(ov, env, "dpo_name", "DPO_NAME", "Data Protection Officer"),
    dpo_email: pickStr(ov, env, "dpo_email", "DPO_EMAIL", "dpo@company.example"),
    dpo_phone: pickStr(ov, env, "dpo_phone", "DPO_PHONE", ""),
    allow_cross_border_llm: pickBool(ov, env, "allow_cross_border_llm", "ALLOW_CROSS_BORDER_LLM", false),
    alert_redact_pii: pickBool(ov, env, "alert_redact_pii", "ALERT_REDACT_PII", true),

    smtp_host: pickStr(ov, env, "smtp_host", "SMTP_HOST", ""),
    smtp_port: pickNum(ov, env, "smtp_port", "SMTP_PORT", 587),
    smtp_username: pickStr(ov, env, "smtp_username", "SMTP_USERNAME", ""),
    smtp_password_configured: Boolean(smtpPass),
    smtp_password_preview: maskSecret(smtpPass),
    smtp_from: pickStr(ov, env, "smtp_from", "SMTP_FROM", "alerts@wardknox.local"),
    smtp_starttls: pickBool(ov, env, "smtp_starttls", "SMTP_STARTTLS", true),
    telegram_bot_token_configured: Boolean(tgToken),
    telegram_bot_token_preview: maskSecret(tgToken),
    telegram_default_chat_id: pickStr(ov, env, "telegram_default_chat_id", "TELEGRAM_DEFAULT_CHAT_ID", ""),
    whatsapp_provider: pickStr(ov, env, "whatsapp_provider", "WHATSAPP_PROVIDER", "meta"),
    whatsapp_phone_number_id: pickStr(ov, env, "whatsapp_phone_number_id", "WHATSAPP_PHONE_NUMBER_ID", ""),
    whatsapp_access_token_configured: Boolean(waToken),
    whatsapp_access_token_preview: maskSecret(waToken),
    twilio_account_sid: pickStr(ov, env, "twilio_account_sid", "TWILIO_ACCOUNT_SID", ""),
    twilio_auth_token_configured: Boolean(twToken),
    twilio_auth_token_preview: maskSecret(twToken),
    twilio_whatsapp_from: pickStr(ov, env, "twilio_whatsapp_from", "TWILIO_WHATSAPP_FROM", ""),
    secrets_encrypted_at_rest: Boolean(process.env.WARDKNOX_MASTER_KEY || env.WARDKNOX_MASTER_KEY),
    slack_webhook_configured: Boolean(slackUrl),
    slack_webhook_preview: maskSecret(slackUrl),
    webhook_signing_secret_configured: Boolean(whSecret && whSecret !== "dev-secret"),
    webhook_signing_secret_preview: maskSecret(whSecret),
  };
}

export function saveLocalPlatformConfig(patch: Record<string, unknown>) {
  const ov = readOverrides();
  const restartRequired: string[] = [];

  if (typeof patch.database_url === "string" && patch.database_url.trim()) {
    const url = patch.database_url.trim();
    if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
      throw new Error("database_url must start with postgres:// or postgresql://");
    }
    if (url !== ov.database_url) restartRequired.push("database_url");
    ov.database_url = url;
  }

  const stringFields = [
    "clickhouse_url",
    "clickhouse_database",
    "nats_url",
    "llm_service_url",
    "public_url",
    "cors_origin",
    "releases_dir",
    "rules_dir",
    "residency_region",
    "privacy_notice_version",
    "dpo_name",
    "dpo_email",
    "dpo_phone",
    "smtp_host",
    "smtp_username",
    "smtp_from",
    "telegram_default_chat_id",
    "whatsapp_provider",
    "whatsapp_phone_number_id",
    "twilio_account_sid",
    "twilio_whatsapp_from",
  ];
  for (const k of stringFields) {
    if (typeof patch[k] === "string") {
      ov[k] = (patch[k] as string).trim();
    }
  }

  const secretFields = [
    "admin_api_key",
    "smtp_password",
    "telegram_bot_token",
    "whatsapp_access_token",
    "twilio_auth_token",
    "slack_default_webhook_url",
    "webhook_signing_secret",
  ];
  for (const k of secretFields) {
    if (typeof patch[k] === "string" && (patch[k] as string).trim()) {
      ov[k] = (patch[k] as string).trim();
    }
  }

  const boolFields = [
    "allow_private_webhooks",
    "allow_cross_border_llm",
    "alert_redact_pii",
    "smtp_starttls",
  ];
  for (const k of boolFields) {
    if (typeof patch[k] === "boolean") ov[k] = patch[k];
  }

  if (patch.smtp_port !== undefined) {
    const n = Number(patch.smtp_port);
    if (Number.isFinite(n) && n >= 1 && n <= 65535) ov.smtp_port = Math.round(n);
  }
  if (patch.security_log_retention_days !== undefined) {
    ov.security_log_retention_days = Math.max(365, Math.round(Number(patch.security_log_retention_days) || 365));
  }
  if (patch.personal_data_retention_days !== undefined) {
    ov.personal_data_retention_days = Math.max(7, Math.round(Number(patch.personal_data_retention_days) || 90));
  }
  if (patch.grievance_sla_days !== undefined) {
    ov.grievance_sla_days = Math.min(90, Math.max(1, Math.round(Number(patch.grievance_sla_days) || 30)));
  }

  writeOverrides(ov);
  return { ok: true, config: getLocalPublicPlatformConfig(), restart_required: restartRequired };
}

export function clearLocalPlatformSecret(field: string) {
  if (!SECRET_FIELDS.has(field)) {
    throw new Error(`Unknown secret field '${field}'`);
  }
  const ov = readOverrides();
  delete ov[field];
  writeOverrides(ov);
  return getLocalPublicPlatformConfig();
}

export function resetLocalPlatformConfig() {
  if (fs.existsSync(RUNTIME_PATH)) fs.unlinkSync(RUNTIME_PATH);
  return { ok: true, config: getLocalPublicPlatformConfig() };
}

function findPsqlBinary(): string | null {
  const candidates = [
    "C:\\Program Files\\PostgreSQL\\18\\bin\\psql.exe",
    "C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe",
    "C:\\Program Files\\PostgreSQL\\16\\bin\\psql.exe",
    "psql",
  ];
  for (const c of candidates) {
    if (c === "psql" || fs.existsSync(c)) return c;
  }
  return null;
}

export async function testLocalDbConnection(candidateUrl?: string) {
  const ov = readOverrides();
  const env = readDotenv();
  const rawUrl =
    candidateUrl && candidateUrl.trim()
      ? candidateUrl.trim()
      : pickStr(ov, env, "database_url", "DATABASE_URL", "postgres://wardknox:wardknox@localhost:5432/wardknox");

  if (!rawUrl.startsWith("postgres://") && !rawUrl.startsWith("postgresql://")) {
    return { ok: false, error: "database_url must start with postgres:// or postgresql://" };
  }

  const psql = findPsqlBinary();
  if (!psql) {
    return {
      ok: false,
      error: "psql CLI not found locally and wardknox-server (:8080) is offline. Start wardknox-server or install PostgreSQL client tools.",
    };
  }

  const started = Date.now();
  try {
    const { stdout } = await execFileAsync(
      psql,
      [rawUrl, "-tAc", "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';"],
      { timeout: 6000, env: { ...process.env, PGCONNECT_TIMEOUT: "5" } }
    );
    return {
      ok: true,
      latency_ms: Date.now() - started,
      tables_count: Number(stdout.trim()) || 0,
      database_url_preview: maskDbUrl(rawUrl),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    let clean = "Could not connect to PostgreSQL. Verify host, port, username, password, and database name.";
    if (msg.includes("password authentication failed")) {
      clean = "Authentication failed: wrong username or password for PostgreSQL.";
    } else if (msg.includes("does not exist")) {
      clean = "Database does not exist yet. Create it or run initialization.";
    } else if (msg.includes("ECONNREFUSED") || msg.includes("Connection refused")) {
      clean = "Connection refused. Check that PostgreSQL is running on the specified host and port.";
    }
    return { ok: false, latency_ms: Date.now() - started, error: clean };
  }
}
