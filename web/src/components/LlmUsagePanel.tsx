"use client";

import { useEffect, useState } from "react";
import { Coins, RefreshCw, Sparkles, TrendingUp, Zap } from "lucide-react";

interface LlmUsageTotals {
  prompt_tokens: number;
  completion_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number;
  total_calls: number;
}

interface LlmUsageByModel {
  provider: string;
  model: string;
  calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number;
}

interface LlmUsageDaily {
  day: string;
  calls: number;
  total_tokens: number;
  estimated_cost_usd: number;
}

interface LlmUsageRecent {
  id: number;
  incident_id: string;
  agent_id: string;
  provider: string;
  model: string;
  call_kind: string;
  prompt_tokens: number;
  completion_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number;
  created_at: string;
}

interface LlmUsageResponse {
  totals: LlmUsageTotals;
  by_model: LlmUsageByModel[];
  daily: LlmUsageDaily[];
  recent: LlmUsageRecent[];
}

function fmtNum(n: number): string {
  return (n || 0).toLocaleString();
}

function fmtCost(usd: number): string {
  if (!usd) return "$0.0000";
  return usd < 0.01 ? `$${usd.toFixed(6)}` : `$${usd.toFixed(4)}`;
}

export function LlmUsagePanel() {
  const [data, setData] = useState<LlmUsageResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const r = await fetch("/api/wardknox/llm/usage", { cache: "no-store" });
      const d = await r.json();
      if (!r.ok) {
        setError(d.error || "Could not load LLM token usage.");
        return;
      }
      setData(d);
    } catch {
      setError("Failed to reach /api/wardknox/llm/usage.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading && !data) {
    return (
      <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 animate-pulse space-y-3">
        <div className="h-4 w-48 rounded bg-slate-800" />
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-20 rounded-lg bg-slate-800/70" />
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 p-5 text-sm text-rose-300 flex items-center justify-between gap-3">
        <span>{error}</span>
        <button
          onClick={load}
          className="px-3 py-1.5 rounded-lg text-xs border border-rose-500/40 hover:bg-rose-500/20 inline-flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Retry
        </button>
      </div>
    );
  }

  const totals = data?.totals ?? {
    prompt_tokens: 0,
    completion_tokens: 0,
    reasoning_tokens: 0,
    total_tokens: 0,
    estimated_cost_usd: 0,
    total_calls: 0,
  };
  const daily = data?.daily ?? [];
  const maxDailyTokens = Math.max(1, ...daily.map((d) => d.total_tokens));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">LLM Token Consumption &amp; Cost</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Tracks prompt, completion, and reasoning tokens across every AI triage call. Self-hosted Ollama/vLLM calls report $0.00 API cost.
          </p>
        </div>
        <button
          type="button"
          onClick={load}
          disabled={loading}
          className="px-3.5 py-2 rounded-lg text-xs font-medium bg-obsidian-900 border border-slate-700 text-slate-200 hover:bg-slate-800 inline-flex items-center gap-1.5 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Usage
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Tokens</span>
            <Sparkles className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono mt-2">
            {fmtNum(totals.total_tokens)}
          </div>
          <div className="text-xs text-slate-500 mt-1">{fmtNum(totals.total_calls)} triage calls</div>
        </div>

        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Prompt (Input)</span>
            <Zap className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono mt-2">
            {fmtNum(totals.prompt_tokens)}
          </div>
          <div className="text-xs text-slate-500 mt-1">Redacted telemetry tokens</div>
        </div>

        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Completion (Output)</span>
            <TrendingUp className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono mt-2">
            {fmtNum(totals.completion_tokens)}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Incl. {fmtNum(totals.reasoning_tokens)} reasoning tokens
          </div>
        </div>

        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Estimated Cost</span>
            <Coins className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-semibold text-amber-300 font-mono mt-2">
            {fmtCost(totals.estimated_cost_usd)}
          </div>
          <div className="text-xs text-slate-500 mt-1">Estimated USD (cloud APIs)</div>
        </div>
      </div>

      <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-5 space-y-4">
        <h3 className="text-sm font-semibold text-white">Daily Token Usage (Last 14 Days)</h3>
        {daily.length === 0 ? (
          <div className="text-xs text-slate-400 py-6 text-center border border-dashed border-slate-800 rounded-lg">
            No LLM usage recorded yet. Token counts will appear automatically as incidents are triaged.
          </div>
        ) : (
          <div className="space-y-2.5">
            {daily.map((d) => {
              const pct = Math.max(2, Math.round((d.total_tokens / maxDailyTokens) * 100));
              return (
                <div key={d.day} className="grid grid-cols-12 items-center gap-3 text-xs">
                  <div className="col-span-3 sm:col-span-2 font-mono text-slate-400">{d.day}</div>
                  <div className="col-span-5 sm:col-span-7 h-3 rounded-full bg-obsidian-950 border border-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-emerald-500/70 rounded-full"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <div className="col-span-4 sm:col-span-3 text-right font-mono text-slate-200">
                    {fmtNum(d.total_tokens)} <span className="text-slate-500">({fmtCost(d.estimated_cost_usd)})</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-white">Usage by Provider &amp; Model</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-obsidian-950 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Provider</th>
                <th className="px-4 py-2.5">Model</th>
                <th className="px-4 py-2.5 text-right">Calls</th>
                <th className="px-4 py-2.5 text-right">Prompt</th>
                <th className="px-4 py-2.5 text-right">Completion</th>
                <th className="px-4 py-2.5 text-right">Reasoning</th>
                <th className="px-4 py-2.5 text-right">Total</th>
                <th className="px-4 py-2.5 text-right">Est. Cost</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(data?.by_model ?? []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                    No model usage recorded yet.
                  </td>
                </tr>
              ) : (
                data!.by_model.map((row) => (
                  <tr key={`${row.provider}:${row.model}`} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-300 capitalize">{row.provider}</td>
                    <td className="px-4 py-2.5 font-mono text-emerald-300">{row.model}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-300">{fmtNum(row.calls)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-300">{fmtNum(row.prompt_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-300">{fmtNum(row.completion_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-400">{fmtNum(row.reasoning_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-white font-semibold">{fmtNum(row.total_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-amber-300">{fmtCost(row.estimated_cost_usd)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-white">Recent LLM Calls</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-obsidian-950 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Time</th>
                <th className="px-4 py-2.5">Incident</th>
                <th className="px-4 py-2.5">Model</th>
                <th className="px-4 py-2.5 text-right">Prompt</th>
                <th className="px-4 py-2.5 text-right">Output</th>
                <th className="px-4 py-2.5 text-right">Total</th>
                <th className="px-4 py-2.5 text-right">Est. Cost</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(data?.recent ?? []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                    No calls yet.
                  </td>
                </tr>
              ) : (
                data!.recent.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{r.incident_id || "—"}</td>
                    <td className="px-4 py-2.5 font-mono text-emerald-300">
                      {r.provider}:{r.model}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-300">{fmtNum(r.prompt_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-300">
                      {fmtNum(r.completion_tokens)}
                      {r.reasoning_tokens > 0 ? ` (+${fmtNum(r.reasoning_tokens)}r)` : ""}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-white">{fmtNum(r.total_tokens)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-amber-300">{fmtCost(r.estimated_cost_usd)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
