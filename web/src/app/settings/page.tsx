"use client";

import { useEffect, useState } from "react";
import {
  Bell,
  CheckCircle2,
  Coins,
  Cpu,
  Database,
  Eye,
  EyeOff,
  FileCode2,
  KeyRound,
  Lock,
  RotateCcw,
  Save,
  Scale,
  ShieldAlert,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import { PlatformSettingsTabs, type PlatformTabId } from "@/components/PlatformSettingsTabs";
import { LlmUsagePanel } from "@/components/LlmUsagePanel";

type ProviderId = "openai" | "gemini" | "ollama" | "vllm";

interface LlmConfig {
  provider: ProviderId;
  model: string;
  base_url: string;
  reasoning_effort: string;
  max_tokens: number;
  allow_cross_border_llm: boolean;
  redact_pii: boolean;
  mask_ips: boolean;
  api_key_configured: boolean;
  api_key_source: "ui" | "env" | "none";
  api_key_preview: string | null;
  configured_providers: Record<ProviderId, boolean>;
  source: "ui" | "env";
  data_residency_region: string;
  is_local_provider: boolean;
  blocked_for_residency: boolean;
  production_locked_redaction: boolean;
  defaults: {
    models: Record<ProviderId, string>;
    base_urls: Record<ProviderId, string>;
  };
}

interface TestResult {
  ok: boolean;
  provider_used?: string;
  latency_ms?: number;
  summary?: string;
  severity?: string;
  recommended_actions?: string[];
  token_usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    reasoning_tokens: number;
    total_tokens: number;
    estimated_cost_usd: number;
  } | null;
  error?: string;
}

const PROVIDERS: Array<{
  id: ProviderId;
  name: string;
  tag: string;
  desc: string;
  cloud: boolean;
  presets: string[];
}> = [
  {
    id: "openai",
    name: "OpenAI",
    tag: "Cloud API",
    desc: "Supports gpt-6-luna & reasoning models.",
    cloud: true,
    presets: ["gpt-6-luna", "gpt-5-mini", "gpt-4.1-mini"],
  },
  {
    id: "gemini",
    name: "Google Gemini",
    tag: "Cloud API",
    desc: "Fast JSON triage via Gemini API key.",
    cloud: true,
    presets: ["gemini-2.5-flash", "gemini-2.5-pro"],
  },
  {
    id: "ollama",
    name: "Ollama (Self-Hosted)",
    tag: "Local / Private",
    desc: "Runs on your own server — no API key needed.",
    cloud: false,
    presets: ["phi3:mini", "qwen2.5:7b-instruct", "llama3.1:8b"],
  },
  {
    id: "vllm",
    name: "vLLM (Self-Hosted)",
    tag: "OpenAI-Compatible",
    desc: "Custom self-hosted or VPC inference endpoint.",
    cloud: false,
    presets: ["Qwen/Qwen2.5-7B-Instruct", "meta-llama/Llama-3.1-8B-Instruct"],
  },
];

export default function LlmSettingsPage() {
  const [activeTab, setActiveTab] = useState<"llm" | "usage" | PlatformTabId>("llm");
  const [loaded, setLoaded] = useState<LlmConfig | null>(null);
  const [provider, setProvider] = useState<ProviderId>("openai");
  const [model, setModel] = useState("gpt-5-nano");
  const [baseUrl, setBaseUrl] = useState("https://api.openai.com/v1");
  const [reasoningEffort, setReasoningEffort] = useState("low");
  const [maxTokens, setMaxTokens] = useState(1024);
  const [allowCrossBorder, setAllowCrossBorder] = useState(true);
  const [redactPii, setRedactPii] = useState(true);
  const [maskIps, setMaskIps] = useState(true);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [showKey, setShowKey] = useState(false);

  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [testResult, setTestResult] = useState<TestResult | null>(null);

  const applyConfig = (cfg: LlmConfig) => {
    setLoaded(cfg);
    setProvider(cfg.provider);
    setModel(cfg.model);
    setBaseUrl(cfg.base_url);
    setReasoningEffort(cfg.reasoning_effort);
    setMaxTokens(cfg.max_tokens);
    setAllowCrossBorder(cfg.allow_cross_border_llm);
    setRedactPii(cfg.redact_pii);
    setMaskIps(cfg.mask_ips);
  };

  const load = async () => {
    try {
      const r = await fetch("/api/wardknox/llm/config", { cache: "no-store" });
      const d = await r.json();
      if (!r.ok) {
        setNotice({ kind: "err", text: d.error || "Could not load LLM configuration." });
        return;
      }
      applyConfig(d);
    } catch {
      setNotice({ kind: "err", text: "Failed to reach /api/wardknox/llm/config." });
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectProvider = (next: ProviderId) => {
    setProvider(next);
    setApiKeyInput("");
    setTestResult(null);
    if (loaded) {
      setModel(loaded.defaults.models[next]);
      setBaseUrl(loaded.defaults.base_urls[next]);
    }
    if (next === "ollama" || next === "vllm") {
      setAllowCrossBorder(false);
    }
  };

  const isCloud = provider === "openai" || provider === "gemini";
  const isReasoningModel =
    provider === "openai" && /^(gpt-5|gpt-6|o1|o3|o4)/i.test(model.trim());
  const sameProviderAsLoaded = loaded?.provider === provider;
  const savedKeyForProvider = Boolean(loaded?.configured_providers?.[provider]);

  const buildPayload = () => ({
    provider,
    model: model.trim(),
    base_url: baseUrl.trim(),
    reasoning_effort: reasoningEffort,
    max_tokens: Number(maxTokens) || 1024,
    allow_cross_border_llm: allowCrossBorder,
    redact_pii: redactPii,
    mask_ips: maskIps,
    api_key: apiKeyInput.trim() || undefined,
  });

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setNotice(null);
    try {
      const r = await fetch("/api/wardknox/llm/config", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const d = await r.json();
      if (!r.ok) {
        setNotice({ kind: "err", text: d.detail || d.error || "Failed to save LLM settings." });
        return;
      }
      applyConfig(d);
      setApiKeyInput("");
      setNotice({
        kind: "ok",
        text: `Saved ${d.provider}:${d.model}. Applied live to the LLM triage service (no restart needed).`,
      });
    } catch {
      setNotice({ kind: "err", text: "Network error saving LLM settings." });
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setNotice(null);
    try {
      const r = await fetch("/api/wardknox/llm/config/test", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(buildPayload()),
      });
      const d = await r.json();
      setTestResult(d);
    } catch {
      setTestResult({ ok: false, error: "Request failed or timed out calling the LLM test endpoint." });
    } finally {
      setTesting(false);
    }
  };

  const handleClearKey = async () => {
    if (!window.confirm(`Remove the UI-saved API key for ${provider}?`)) return;
    setNotice(null);
    const r = await fetch(`/api/wardknox/llm/config/key?provider=${provider}`, {
      method: "DELETE",
    });
    const d = await r.json();
    if (r.ok) {
      applyConfig(d);
      setApiKeyInput("");
      setNotice({ kind: "ok", text: `Cleared saved API key for ${provider}.` });
    } else {
      setNotice({ kind: "err", text: d.error || "Failed to clear key." });
    }
  };

  const handleReset = async () => {
    if (!window.confirm("Reset all UI overrides and revert to .env defaults?")) return;
    setNotice(null);
    const r = await fetch("/api/wardknox/llm/config/reset", { method: "POST" });
    const d = await r.json();
    if (r.ok) {
      applyConfig(d);
      setApiKeyInput("");
      setTestResult(null);
      setNotice({ kind: "ok", text: "Reverted to .env defaults." });
    } else {
      setNotice({ kind: "err", text: d.error || "Failed to reset settings." });
    }
  };

  const activeProviderMeta = PROVIDERS.find((p) => p.id === provider)!;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Admin Settings &amp; Integrations</h1>
          <p className="text-sm text-slate-400 mt-1">
            Configure LLM providers, PostgreSQL, alert channels, DPDP controls, and backend overrides directly from the dashboard — zero code changes required.
          </p>
        </div>
        {activeTab === "llm" && loaded && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="whitespace-nowrap px-2.5 py-1 rounded-full bg-obsidian-900 border border-slate-700 text-slate-300 font-mono">
              {loaded.provider}:{loaded.model}
            </span>
            <span className="whitespace-nowrap px-2.5 py-1 rounded-full bg-sky-500/10 border border-sky-500/30 text-sky-300">
              Source: {loaded.source === "ui" ? "Saved in UI" : ".env defaults"}
            </span>
            <span
              className={`whitespace-nowrap px-2.5 py-1 rounded-full border ${
                loaded.api_key_configured
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                  : "bg-amber-500/10 border-amber-500/30 text-amber-300"
              }`}
            >
              {loaded.api_key_configured
                ? `Key ready (${loaded.api_key_preview ?? "local"})`
                : "API key missing"}
            </span>
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {(
          [
            { id: "llm", label: "LLM Provider", icon: Cpu },
            { id: "usage", label: "Token Usage", icon: Coins },
            { id: "infra", label: "Database & Infra", icon: Database },
            { id: "alerts", label: "Alert Channels", icon: Bell },
            { id: "compliance", label: "DPDP & Compliance", icon: Scale },
            { id: "backend", label: "Backend & Overrides", icon: FileCode2 },
          ] as const
        ).map((t) => {
          const Icon = t.icon;
          const active = activeTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTab(t.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium border inline-flex items-center gap-2 transition whitespace-nowrap ${
                active
                  ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                  : "bg-obsidian-900 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {activeTab === "usage" ? (
        <LlmUsagePanel />
      ) : activeTab !== "llm" ? (
        <PlatformSettingsTabs tab={activeTab} />
      ) : (
        <>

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

      <form onSubmit={handleSave} className="space-y-6">
        <section className="space-y-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" /> Choose LLM Provider
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
            {PROVIDERS.map((p) => {
              const selected = provider === p.id;
              const configured = loaded?.configured_providers?.[p.id];
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => selectProvider(p.id)}
                  className={`text-left p-4 rounded-xl border transition min-w-0 ${
                    selected
                      ? "bg-emerald-500/10 border-emerald-500/50"
                      : "bg-obsidian-900 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white text-sm truncate">{p.name}</span>
                    {configured && p.id !== "ollama" && (
                      <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                        key saved
                      </span>
                    )}
                  </div>
                  <div className="mt-1 text-[11px] font-medium text-sky-300">{p.tag}</div>
                  <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">{p.desc}</p>
                </button>
              );
            })}
          </div>
        </section>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <section className="lg:col-span-7 rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-5">
            <h2 className="font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-amber-400" /> Model &amp; Credentials
            </h2>

            <div className="space-y-2">
              <label className="text-xs font-medium text-slate-300 block">Model Name</label>
              <input
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="e.g. gpt-5-nano"
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
              />
              <div className="flex flex-wrap gap-1.5">
                {activeProviderMeta.presets.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setModel(preset)}
                    className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                      model === preset
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        : "bg-obsidian-950 text-slate-400 border-slate-800 hover:border-slate-600"
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            {provider !== "gemini" && (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300 block">
                  Base URL (OpenAI-compatible)
                </label>
                <input
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder={loaded?.defaults.base_urls[provider] || "https://api.openai.com/v1"}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
                {provider === "ollama" && (
                  <p className="text-[11px] text-slate-500">
                    Use <code>http://127.0.0.1:11434/v1</code> locally, or{" "}
                    <code>http://host.docker.internal:11434/v1</code> inside Docker Compose.
                  </p>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-medium text-slate-300">
                  API Key {provider === "ollama" || provider === "vllm" ? "(optional for self-hosted)" : ""}
                </label>
                {sameProviderAsLoaded && loaded?.api_key_source === "ui" && (
                  <button
                    type="button"
                    onClick={handleClearKey}
                    className="text-[11px] text-rose-300 hover:text-rose-200 inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3 h-3" /> Clear saved key
                  </button>
                )}
              </div>
              <div className="relative">
                <input
                  type={showKey ? "text" : "password"}
                  autoComplete="off"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder={
                    savedKeyForProvider && provider !== "ollama"
                      ? `Saved (${sameProviderAsLoaded ? loaded?.api_key_preview ?? "configured" : "key stored"}) — leave blank to keep`
                      : provider === "openai"
                      ? "sk-..."
                      : provider === "gemini"
                      ? "AIza..."
                      : "Optional bearer token"
                  }
                  className="w-full pl-3 pr-10 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  title={showKey ? "Hide key" : "Show key"}
                >
                  {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <p className="text-[11px] text-slate-500">
                Stored server-side in <code>llm/.runtime_llm_config.json</code> (gitignored). Leave blank to keep your existing saved key.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300 block">Max Output Tokens</label>
                <input
                  type="number"
                  min={128}
                  max={16384}
                  value={maxTokens}
                  onChange={(e) => setMaxTokens(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>

              {isReasoningModel && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Reasoning Effort</label>
                  <select
                    value={reasoningEffort}
                    onChange={(e) => setReasoningEffort(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
                  >
                    <option value="minimal">Minimal (fastest)</option>
                    <option value="low">Low (recommended)</option>
                    <option value="medium">Medium</option>
                    <option value="high">High (slower)</option>
                  </select>
                </div>
              )}
            </div>
          </section>

          <section className="lg:col-span-5 rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-4">
            <h2 className="font-semibold text-white flex items-center gap-2">
              <Lock className="w-4 h-4 text-emerald-400" /> Privacy &amp; Residency Guardrails
            </h2>

            {isCloud && !allowCrossBorder && (
              <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300 leading-relaxed">
                <strong>Residency Guard Active:</strong> Cloud provider <code>{provider}</code> is blocked until you explicitly enable cross-border transfer below (DPDP Act Sec. 16 / GDPR Ch. V).
              </div>
            )}

            <label className="flex items-start gap-3 p-3 rounded-lg bg-obsidian-950 border border-slate-800 cursor-pointer text-xs">
              <input
                type="checkbox"
                checked={allowCrossBorder}
                onChange={(e) => setAllowCrossBorder(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <div>
                <div className="font-medium text-white">Allow Cross-Border Cloud LLM</div>
                <p className="text-slate-400 mt-0.5">
                  Required to send redacted telemetry to OpenAI or Gemini APIs outside your residency region ({loaded?.data_residency_region ?? "IN"}).
                </p>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-obsidian-950 border border-slate-800 cursor-pointer text-xs">
              <input
                type="checkbox"
                checked={redactPii}
                disabled={loaded?.production_locked_redaction}
                onChange={(e) => setRedactPii(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <div>
                <div className="font-medium text-white">
                  Redact PII &amp; Secrets Before LLM Call
                  {loaded?.production_locked_redaction && (
                    <span className="ml-1.5 text-[10px] text-emerald-400">(locked in prod)</span>
                  )}
                </div>
                <p className="text-slate-400 mt-0.5">
                  Strips Aadhaar, PAN, GSTIN, UPI, emails, phones, cards, JWTs, and passwords.
                </p>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-obsidian-950 border border-slate-800 cursor-pointer text-xs">
              <input
                type="checkbox"
                checked={maskIps}
                onChange={(e) => setMaskIps(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <div>
                <div className="font-medium text-white">Mask IPv4/IPv6 Addresses</div>
                <p className="text-slate-400 mt-0.5">
                  Replaces last octet (e.g. <code>203.0.113.xxx</code>) before sending to the LLM. Recommended for cloud APIs.
                </p>
              </div>
            </label>
          </section>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            disabled={saving}
            className="px-5 py-2.5 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2 disabled:opacity-50"
          >
            <Save className="w-4 h-4" />
            {saving ? "Saving…" : "Save Settings"}
          </button>
          <button
            type="button"
            onClick={handleTest}
            disabled={testing}
            className="px-4 py-2.5 rounded-lg text-sm font-medium bg-sky-500/15 text-sky-300 border border-sky-500/30 hover:bg-sky-500/25 inline-flex items-center gap-2 disabled:opacity-50"
          >
            <Zap className="w-4 h-4" />
            {testing ? "Testing Connection…" : "Test Connection"}
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="px-4 py-2.5 rounded-lg text-sm font-medium text-slate-400 border border-slate-700 hover:bg-slate-800 hover:text-slate-200 inline-flex items-center gap-2 ml-auto"
          >
            <RotateCcw className="w-4 h-4" /> Reset to .env
          </button>
        </div>
      </form>

      {testResult && (
        <div
          className={`rounded-xl border p-5 space-y-2 text-xs ${
            testResult.ok
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-200"
              : "bg-rose-500/10 border-rose-500/30 text-rose-200"
          }`}
        >
          <div className="flex flex-wrap items-center gap-2 font-semibold">
            {testResult.ok ? (
              <Sparkles className="w-4 h-4 text-emerald-300" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-rose-300" />
            )}
            <span>
              {testResult.ok
                ? `Connected to ${testResult.provider_used}`
                : "Connection test failed"}
            </span>
            {testResult.latency_ms !== undefined && (
              <span className="font-mono text-[11px] opacity-80">({testResult.latency_ms} ms)</span>
            )}
          </div>
          {testResult.ok ? (
            <div className="space-y-1.5">
              <p className="text-slate-200 leading-relaxed">{testResult.summary}</p>
              {testResult.token_usage && (
                <div className="text-[11px] font-mono text-emerald-300/90">
                  Tokens: {testResult.token_usage.total_tokens.toLocaleString()} total (
                  {testResult.token_usage.prompt_tokens.toLocaleString()} in ·{" "}
                  {testResult.token_usage.completion_tokens.toLocaleString()} out
                  {testResult.token_usage.reasoning_tokens > 0
                    ? ` · ${testResult.token_usage.reasoning_tokens.toLocaleString()} reasoning`
                    : ""}
                  ) · Est. ${testResult.token_usage.estimated_cost_usd.toFixed(6)}
                </div>
              )}
            </div>
          ) : (
            <p className="text-rose-200">{testResult.error}</p>
          )}
        </div>
      )}
        </>
      )}
    </div>
  );
}
