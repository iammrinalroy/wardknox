"use client";

import { useEffect, useState } from "react";
import {
  Bell,
  CheckCircle2,
  Database,
  FileCode2,
  HardDrive,
  RotateCcw,
  Save,
  Scale,
  ShieldAlert,
  Trash2,
  Zap,
} from "lucide-react";

export type PlatformTabId = "infra" | "alerts" | "compliance" | "backend";

interface StagedBinary {
  name: string;
  target: string;
  staged: boolean;
  size_bytes: number;
  sha256: string | null;
}

interface PlatformConfig {
  source: "ui" | "env";
  is_production: boolean;
  verify_pubkey_hex: string;
  database_url_preview: string;
  database_url_source: "ui" | "env";
  clickhouse_url: string;
  clickhouse_database: string;
  nats_url: string;
  llm_service_url: string;
  public_url: string;
  cors_origin: string;
  releases_dir: string;
  rules_dir: string;
  staged_binaries: StagedBinary[];

  admin_api_key_configured: boolean;
  admin_api_key_preview: string | null;
  allow_private_webhooks: boolean;

  residency_region: string;
  security_log_retention_days: number;
  personal_data_retention_days: number;
  grievance_sla_days: number;
  privacy_notice_version: string;
  dpo_name: string;
  dpo_email: string;
  dpo_phone: string;
  allow_cross_border_llm: boolean;
  alert_redact_pii: boolean;
  auto_investigate_enabled: boolean;
  auto_investigate_min_severity: string;
  max_investigation_rounds: number;

  smtp_host: string;
  smtp_port: number;
  smtp_username: string;
  smtp_password_configured: boolean;
  smtp_password_preview: string | null;
  smtp_from: string;
  smtp_from_name: string;
  smtp_starttls: boolean;
  telegram_bot_token_configured: boolean;
  telegram_bot_token_preview: string | null;
  telegram_default_chat_id: string;
  whatsapp_provider: string;
  whatsapp_phone_number_id: string;
  whatsapp_access_token_configured: boolean;
  whatsapp_access_token_preview: string | null;
  twilio_account_sid: string;
  twilio_auth_token_configured: boolean;
  twilio_auth_token_preview: string | null;
  twilio_whatsapp_from: string;
  secrets_encrypted_at_rest: boolean;
  slack_webhook_configured: boolean;
  slack_webhook_preview: string | null;
  webhook_signing_secret_configured: boolean;
  webhook_signing_secret_preview: string | null;
}

interface DbTestResult {
  ok: boolean;
  latency_ms?: number;
  tables_count?: number;
  database_url_preview?: string;
  error?: string;
}

export function PlatformSettingsTabs({ tab }: { tab: PlatformTabId }) {
  const [cfg, setCfg] = useState<PlatformConfig | null>(null);
  const [dbUrlInput, setDbUrlInput] = useState("");
  const [adminKeyInput, setAdminKeyInput] = useState("");
  const [smtpPassInput, setSmtpPassInput] = useState("");
  const [tgTokenInput, setTgTokenInput] = useState("");
  const [waTokenInput, setWaTokenInput] = useState("");
  const [twilioTokenInput, setTwilioTokenInput] = useState("");
  const [slackInput, setSlackInput] = useState("");
  const [hmacInput, setHmacInput] = useState("");

  const [saving, setSaving] = useState(false);
  const [testingDb, setTestingDb] = useState(false);
  const [dbTest, setDbTest] = useState<DbTestResult | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = async () => {
    try {
      const r = await fetch("/api/wardknox/system/config", { cache: "no-store" });
      if (!r.ok) {
        setNotice({ kind: "err", text: "Failed to load platform configuration." });
        return;
      }
      setCfg(await r.json());
    } catch {
      setNotice({ kind: "err", text: "Could not reach /api/wardknox/system/config." });
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (!cfg) {
    return (
      <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 animate-pulse space-y-3">
        <div className="h-4 w-48 rounded bg-slate-800" />
        <div className="h-10 rounded bg-slate-800/70" />
        <div className="h-10 rounded bg-slate-800/70" />
      </div>
    );
  }

  const patchCfg = <K extends keyof PlatformConfig>(k: K, v: PlatformConfig[K]) => {
    setCfg((prev) => (prev ? { ...prev, [k]: v } : prev));
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setNotice(null);
    try {
      const payload = {
        database_url: dbUrlInput.trim() || undefined,
        clickhouse_url: cfg.clickhouse_url,
        clickhouse_database: cfg.clickhouse_database,
        nats_url: cfg.nats_url,
        llm_service_url: cfg.llm_service_url,
        public_url: cfg.public_url,
        cors_origin: cfg.cors_origin,
        releases_dir: cfg.releases_dir,
        rules_dir: cfg.rules_dir,
        admin_api_key: adminKeyInput.trim() || undefined,
        allow_private_webhooks: cfg.allow_private_webhooks,
        residency_region: cfg.residency_region,
        security_log_retention_days: Number(cfg.security_log_retention_days),
        personal_data_retention_days: Number(cfg.personal_data_retention_days),
        grievance_sla_days: Number(cfg.grievance_sla_days),
        privacy_notice_version: cfg.privacy_notice_version,
        dpo_name: cfg.dpo_name,
        dpo_email: cfg.dpo_email,
        dpo_phone: cfg.dpo_phone,
        allow_cross_border_llm: cfg.allow_cross_border_llm,
        alert_redact_pii: cfg.alert_redact_pii,
        auto_investigate_enabled: cfg.auto_investigate_enabled,
        auto_investigate_min_severity: cfg.auto_investigate_min_severity,
        max_investigation_rounds: Number(cfg.max_investigation_rounds) || 12,
        smtp_host: cfg.smtp_host,
        smtp_port: Number(cfg.smtp_port),
        smtp_username: cfg.smtp_username,
        smtp_password: smtpPassInput.trim() || undefined,
        smtp_from: cfg.smtp_from,
        smtp_from_name: cfg.smtp_from_name,
        smtp_starttls: cfg.smtp_starttls,
        telegram_bot_token: tgTokenInput.trim() || undefined,
        telegram_default_chat_id: cfg.telegram_default_chat_id,
        whatsapp_provider: cfg.whatsapp_provider || "meta",
        whatsapp_phone_number_id: cfg.whatsapp_phone_number_id,
        whatsapp_access_token: waTokenInput.trim() || undefined,
        twilio_account_sid: cfg.twilio_account_sid,
        twilio_auth_token: twilioTokenInput.trim() || undefined,
        twilio_whatsapp_from: cfg.twilio_whatsapp_from,
        slack_default_webhook_url: slackInput.trim() || undefined,
        webhook_signing_secret: hmacInput.trim() || undefined,
      };
      const r = await fetch("/api/wardknox/system/config", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await r.json();
      if (!r.ok) {
        setNotice({ kind: "err", text: d.error || "Failed to save settings." });
        return;
      }
      setCfg(d.config);
      setDbUrlInput("");
      setAdminKeyInput("");
      setSmtpPassInput("");
      setTgTokenInput("");
      setWaTokenInput("");
      setTwilioTokenInput("");
      setSlackInput("");
      setHmacInput("");
      const rr = (d.restart_required ?? []) as string[];
      setNotice({
        kind: "ok",
        text:
          rr.length > 0
            ? `Saved to .runtime_platform_config.json. Restart wardknox-server to apply: ${rr.join(", ")}.`
            : "Saved to .runtime_platform_config.json. No backend code changes required.",
      });
    } catch {
      setNotice({ kind: "err", text: "Network error saving platform settings." });
    } finally {
      setSaving(false);
    }
  };

  const handleTestDb = async () => {
    setTestingDb(true);
    setDbTest(null);
    try {
      const r = await fetch("/api/wardknox/system/config/test-db", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ database_url: dbUrlInput.trim() || undefined }),
      });
      setDbTest(await r.json());
    } catch {
      setDbTest({ ok: false, error: "Failed to run DB connectivity check." });
    } finally {
      setTestingDb(false);
    }
  };

  const handleClearSecret = async (field: string, label: string) => {
    if (!window.confirm(`Remove the UI override for ${label} and revert to .env?`)) return;
    const r = await fetch(`/api/wardknox/system/config/secret/${field}`, { method: "DELETE" });
    if (r.ok) {
      setCfg(await r.json());
      setNotice({ kind: "ok", text: `Cleared UI override for ${label}.` });
    }
  };

  const handleReset = async () => {
    if (!window.confirm("Reset ALL platform UI overrides and fall back to .env / backend env vars?")) return;
    const r = await fetch("/api/wardknox/system/config/reset", { method: "POST" });
    const d = await r.json();
    if (r.ok) {
      setCfg(d.config);
      setDbUrlInput("");
      setDbTest(null);
      setNotice({ kind: "ok", text: "Reverted all platform settings to .env / backend defaults." });
    }
  };

  return (
    <form onSubmit={handleSave} className="space-y-6">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="whitespace-nowrap px-2.5 py-1 rounded-full bg-sky-500/10 border border-sky-500/30 text-sky-300">
          Active Source: {cfg.source === "ui" ? "Admin UI (.runtime_platform_config.json)" : ".env / OS Env"}
        </span>
        <span className="whitespace-nowrap px-2.5 py-1 rounded-full bg-obsidian-900 border border-slate-700 text-slate-300">
          DB Source: {cfg.database_url_source === "ui" ? "UI Override" : ".env"}
        </span>
        <span
          className={`whitespace-nowrap px-2.5 py-1 rounded-full border ${
            cfg.secrets_encrypted_at_rest
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
              : "bg-amber-500/10 border-amber-500/30 text-amber-300"
          }`}
        >
          {cfg.secrets_encrypted_at_rest
            ? "At-Rest Encryption: AES-256-GCM"
            : "Set WARDKNOX_MASTER_KEY for AES-256-GCM"}
        </span>
      </div>

      {notice && (
        <div
          className={`px-4 py-3 rounded-xl border text-sm flex items-center gap-2.5 ${
            notice.kind === "ok"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
              : "bg-rose-500/10 border-rose-500/30 text-rose-300"
          }`}
        >
          {notice.kind === "ok" ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {tab === "infra" && (
        <div className="space-y-6">
          <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-semibold text-white flex items-center gap-2">
                <Database className="w-4 h-4 text-emerald-400" /> PostgreSQL Database Connection
              </h2>
              <button
                type="button"
                onClick={handleTestDb}
                disabled={testingDb}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-sky-500/15 text-sky-300 border border-sky-500/30 hover:bg-sky-500/25 inline-flex items-center gap-1.5 disabled:opacity-50"
              >
                <Zap className="w-3.5 h-3.5" />
                {testingDb ? "Testing DB…" : "Test Connection"}
              </button>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-medium text-slate-300">
                  PostgreSQL URL (password masked server-side)
                </label>
                {cfg.database_url_source === "ui" && (
                  <button
                    type="button"
                    onClick={() => handleClearSecret("database_url", "DATABASE_URL")}
                    className="text-[11px] text-rose-300 hover:text-rose-200 inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3 h-3" /> Revert to .env URL
                  </button>
                )}
              </div>
              <input
                type="text"
                autoComplete="off"
                value={dbUrlInput}
                onChange={(e) => setDbUrlInput(e.target.value)}
                placeholder={`Current: ${cfg.database_url_preview} — leave blank to keep`}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
              <p className="text-[11px] text-slate-500">
                Format: <code>postgres://USER:PASSWORD@HOST:5432/wardknox</code>. Stored in{" "}
                <code>.runtime_platform_config.json</code> (gitignored); never returned with the password.
              </p>
            </div>

            {dbTest && (
              <div
                className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
                  dbTest.ok
                    ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                    : "bg-rose-500/10 border-rose-500/30 text-rose-300"
                }`}
              >
                {dbTest.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <ShieldAlert className="w-4 h-4 shrink-0" />}
                <span>
                  {dbTest.ok
                    ? `Connected (${dbTest.latency_ms} ms) — ${dbTest.tables_count} tables found in public schema.`
                    : dbTest.error}
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800/80">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">ClickHouse URL</label>
                <input
                  value={cfg.clickhouse_url}
                  onChange={(e) => patchCfg("clickhouse_url", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">ClickHouse Database</label>
                <input
                  value={cfg.clickhouse_database}
                  onChange={(e) => patchCfg("clickhouse_database", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">NATS JetStream URL</label>
                <input
                  value={cfg.nats_url}
                  onChange={(e) => patchCfg("nats_url", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">LLM Service URL</label>
                <input
                  value={cfg.llm_service_url}
                  onChange={(e) => patchCfg("llm_service_url", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Public Control Plane URL</label>
                <input
                  value={cfg.public_url}
                  onChange={(e) => patchCfg("public_url", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">CORS Allowed Origin</label>
                <input
                  value={cfg.cors_origin}
                  onChange={(e) => patchCfg("cors_origin", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
            </div>
          </section>

          <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-4">
            <h2 className="font-semibold text-white flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-sky-400" /> Agent Installer Binaries &amp; Rules Paths
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Releases Directory</label>
                <input
                  value={cfg.releases_dir}
                  onChange={(e) => patchCfg("releases_dir", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Rules Directory</label>
                <input
                  value={cfg.rules_dir}
                  onChange={(e) => patchCfg("rules_dir", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              {cfg.staged_binaries.map((b) => (
                <div key={b.name} className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-white truncate">{b.target}</span>
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] border ${
                        b.staged
                          ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                          : "bg-slate-800 border-slate-700 text-slate-400"
                      }`}
                    >
                      {b.staged ? `${(b.size_bytes / (1024 * 1024)).toFixed(2)} MB` : "Not staged"}
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 truncate">{b.name}</div>
                  {b.sha256 && (
                    <div className="font-mono text-[10px] text-emerald-400/80 truncate">
                      sha256: {b.sha256.slice(0, 16)}…
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {tab === "alerts" && (
        <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-5">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <Bell className="w-4 h-4 text-amber-400" /> SMTP, Telegram, Slack &amp; Webhook Secrets
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP Host</label>
              <input
                value={cfg.smtp_host}
                onChange={(e) => patchCfg("smtp_host", e.target.value)}
                placeholder="smtp.example.com"
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP Port</label>
              <input
                type="number"
                value={cfg.smtp_port}
                onChange={(e) => patchCfg("smtp_port", Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP Username</label>
              <input
                value={cfg.smtp_username}
                onChange={(e) => patchCfg("smtp_username", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP Password</label>
              <input
                type="password"
                autoComplete="off"
                value={smtpPassInput}
                onChange={(e) => setSmtpPassInput(e.target.value)}
                placeholder={
                  cfg.smtp_password_configured
                    ? `Saved (${cfg.smtp_password_preview}) — leave blank to keep`
                    : "Enter SMTP password"
                }
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP Sender Name</label>
              <input
                value={cfg.smtp_from_name || ""}
                onChange={(e) => patchCfg("smtp_from_name", e.target.value)}
                placeholder="Wardknox Security"
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">SMTP From Address</label>
              <input
                value={cfg.smtp_from}
                onChange={(e) => patchCfg("smtp_from", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Telegram Default Chat ID</label>
              <input
                value={cfg.telegram_default_chat_id}
                onChange={(e) => patchCfg("telegram_default_chat_id", e.target.value)}
                placeholder="-100..."
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Telegram Bot Token</label>
              <input
                type="password"
                autoComplete="off"
                value={tgTokenInput}
                onChange={(e) => setTgTokenInput(e.target.value)}
                placeholder={
                  cfg.telegram_bot_token_configured
                    ? `Saved (${cfg.telegram_bot_token_preview}) — leave blank to keep`
                    : "123456:ABC..."
                }
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Slack Default Webhook URL</label>
              <input
                type="password"
                autoComplete="off"
                value={slackInput}
                onChange={(e) => setSlackInput(e.target.value)}
                placeholder={
                  cfg.slack_webhook_configured
                    ? `Saved (${cfg.slack_webhook_preview}) — leave blank to keep`
                    : "https://hooks.slack.com/services/..."
                }
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5 md:col-span-2">
              <label className="text-xs font-medium text-slate-300">Webhook HMAC Signing Secret</label>
              <input
                type="password"
                autoComplete="off"
                value={hmacInput}
                onChange={(e) => setHmacInput(e.target.value)}
                placeholder={
                  cfg.webhook_signing_secret_configured
                    ? `Saved (${cfg.webhook_signing_secret_preview}) — leave blank to keep`
                    : "Enter strong random secret"
                }
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800/80 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-semibold text-white">WhatsApp Live Alerts (Threats &amp; Resolution Updates)</div>
              <select
                value={cfg.whatsapp_provider || "meta"}
                onChange={(e) => patchCfg("whatsapp_provider", e.target.value)}
                className="px-3 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
              >
                <option value="meta">Meta WhatsApp Cloud API</option>
                <option value="twilio">Twilio WhatsApp API</option>
              </select>
            </div>
            {(cfg.whatsapp_provider || "meta") === "meta" ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Meta Phone Number ID</label>
                  <input
                    value={cfg.whatsapp_phone_number_id || ""}
                    onChange={(e) => patchCfg("whatsapp_phone_number_id", e.target.value)}
                    placeholder="e.g. 123456789012345"
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Meta Access Token</label>
                  <input
                    type="password"
                    autoComplete="off"
                    value={waTokenInput}
                    onChange={(e) => setWaTokenInput(e.target.value)}
                    placeholder={
                      cfg.whatsapp_access_token_configured
                        ? `Saved (${cfg.whatsapp_access_token_preview}) — leave blank to keep`
                        : "EAAG..."
                    }
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                  />
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Twilio Account SID</label>
                  <input
                    value={cfg.twilio_account_sid || ""}
                    onChange={(e) => patchCfg("twilio_account_sid", e.target.value)}
                    placeholder="AC..."
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Twilio Auth Token</label>
                  <input
                    type="password"
                    autoComplete="off"
                    value={twilioTokenInput}
                    onChange={(e) => setTwilioTokenInput(e.target.value)}
                    placeholder={
                      cfg.twilio_auth_token_configured
                        ? `Saved (${cfg.twilio_auth_token_preview}) — leave blank to keep`
                        : "Enter token"
                    }
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Twilio WhatsApp From</label>
                  <input
                    value={cfg.twilio_whatsapp_from || ""}
                    onChange={(e) => patchCfg("twilio_whatsapp_from", e.target.value)}
                    placeholder="whatsapp:+14155238886"
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap gap-4 pt-2 border-t border-slate-800/80 text-xs">
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={cfg.smtp_starttls}
                onChange={(e) => patchCfg("smtp_starttls", e.target.checked)}
                className="accent-emerald-500"
              />
              Enable SMTP STARTTLS
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={cfg.allow_private_webhooks}
                onChange={(e) => patchCfg("allow_private_webhooks", e.target.checked)}
                className="accent-emerald-500"
              />
              Allow private/loopback webhooks (disable SSRF guard — dev only)
            </label>
          </div>
        </section>
      )}

      {tab === "compliance" && (
        <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-5">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <Scale className="w-4 h-4 text-emerald-400" /> DPDP Act 2023, CERT-In &amp; GDPR Controls
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Data Residency Region</label>
              <input
                value={cfg.residency_region}
                onChange={(e) => patchCfg("residency_region", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Privacy Notice Version</label>
              <input
                value={cfg.privacy_notice_version}
                onChange={(e) => patchCfg("privacy_notice_version", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Security Log Retention (Days, min 365)</label>
              <input
                type="number"
                min={365}
                value={cfg.security_log_retention_days}
                onChange={(e) => patchCfg("security_log_retention_days", Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Personal Data Retention (Days, min 7)</label>
              <input
                type="number"
                min={7}
                value={cfg.personal_data_retention_days}
                onChange={(e) => patchCfg("personal_data_retention_days", Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Grievance Redressal SLA (1–90 days)</label>
              <input
                type="number"
                min={1}
                max={90}
                value={cfg.grievance_sla_days}
                onChange={(e) => patchCfg("grievance_sla_days", Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">DPO Name</label>
              <input
                value={cfg.dpo_name}
                onChange={(e) => patchCfg("dpo_name", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">DPO Email</label>
              <input
                type="email"
                value={cfg.dpo_email}
                onChange={(e) => patchCfg("dpo_email", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">DPO Phone</label>
              <input
                value={cfg.dpo_phone}
                onChange={(e) => patchCfg("dpo_phone", e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-6 pt-2 border-t border-slate-800/80 text-xs">
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={cfg.alert_redact_pii}
                onChange={(e) => patchCfg("alert_redact_pii", e.target.checked)}
                className="accent-emerald-500"
              />
              Redact PII/secrets in outbound alerts (DPDP Rule 6)
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={cfg.allow_cross_border_llm}
                onChange={(e) => patchCfg("allow_cross_border_llm", e.target.checked)}
                className="accent-emerald-500"
              />
              Allow cross-border cloud LLM transfers (control plane flag)
            </label>
          </div>
        </section>
      )}

      {tab === "backend" && (
        <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-5 text-xs">
          <h2 className="font-semibold text-base text-white flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-sky-400" /> Configuration Precedence &amp; Backend Overrides
          </h2>
          <p className="text-slate-400 leading-relaxed">
            Every setting can be managed directly from this Admin Dashboard with <strong>zero backend code changes</strong>.
            If an operator wants to manage infrastructure via code/IaC instead, full <code>.env</code> and OS environment variable overrides remain supported.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="p-4 rounded-lg bg-obsidian-950 border border-emerald-500/30">
              <div className="font-semibold text-emerald-300">1. Admin UI Override</div>
              <p className="text-slate-400 mt-1">
                Saved to <code>.runtime_platform_config.json</code> and <code>llm/.runtime_llm_config.json</code> (both gitignored).
              </p>
            </div>
            <div className="p-4 rounded-lg bg-obsidian-950 border border-sky-500/30">
              <div className="font-semibold text-sky-300">2. Backend .env / Env Vars</div>
              <p className="text-slate-400 mt-1">
                Loaded automatically from <code>.env</code> or container env vars (Docker/Kubernetes/systemd).
              </p>
            </div>
            <div className="p-4 rounded-lg bg-obsidian-950 border border-slate-700">
              <div className="font-semibold text-slate-200">3. Safe Built-In Defaults</div>
              <p className="text-slate-400 mt-1">
                Monitor-first mode, 365-day log retention, PII redaction enabled, SSRF guard enabled.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800/80">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Operator Admin API Key</label>
              <input
                type="password"
                autoComplete="off"
                value={adminKeyInput}
                onChange={(e) => setAdminKeyInput(e.target.value)}
                placeholder={
                  cfg.admin_api_key_configured
                    ? `Saved (${cfg.admin_api_key_preview}) — leave blank to keep`
                    : "Optional in dev; required (>=16 chars) in prod"
                }
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Ed25519 Command Signing Public Key</label>
              <div className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-800 font-mono text-emerald-300 break-all">
                {cfg.verify_pubkey_hex}
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800/80 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Autonomous Read-Only AI Investigation</h3>
              <p className="text-slate-400 mt-0.5">
                Automatically runs multi-round read-only forensic checks (process details, outbound connections, recent files, persistence, logs) with <strong>no hard token-cost cap</strong> so deep threats are never cut short. All round tokens are logged under Token Usage.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
              <label className="flex items-center gap-2 cursor-pointer text-slate-200 p-2.5 rounded-lg bg-obsidian-950 border border-slate-800">
                <input
                  type="checkbox"
                  checked={cfg.auto_investigate_enabled ?? true}
                  onChange={(e) => patchCfg("auto_investigate_enabled", e.target.checked)}
                  className="accent-emerald-500"
                />
                Enable Auto-Investigation
              </label>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Minimum Severity</label>
                <select
                  value={cfg.auto_investigate_min_severity || "high"}
                  onChange={(e) => patchCfg("auto_investigate_min_severity", e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
                >
                  <option value="medium">Medium &amp; above</option>
                  <option value="high">High &amp; Critical (recommended)</option>
                  <option value="critical">Critical only</option>
                </select>
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Max Safety Rounds (1–50)</label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={cfg.max_investigation_rounds ?? 12}
                  onChange={(e) => patchCfg("max_investigation_rounds", Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
            </div>
          </div>
        </section>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="submit"
          disabled={saving}
          className="px-5 py-2.5 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2 disabled:opacity-50"
        >
          <Save className="w-4 h-4" />
          {saving ? "Saving…" : "Save Platform Settings"}
        </button>
        <button
          type="button"
          onClick={handleReset}
          className="px-4 py-2.5 rounded-lg text-sm font-medium text-slate-400 border border-slate-700 hover:bg-slate-800 hover:text-slate-200 inline-flex items-center gap-2 ml-auto"
        >
          <RotateCcw className="w-4 h-4" /> Reset Platform to .env
        </button>
      </div>
    </form>
  );
}
