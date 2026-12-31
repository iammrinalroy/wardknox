"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  Coins,
  Server,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { StatCard } from "@/components/StatCard";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import type { Agent, AuditEntry, Contact, Incident, RuleState } from "@/lib/types";

interface OverviewData {
  mode: string;
  agents: Agent[];
  incidents: Incident[];
  contacts: Contact[];
  rules: RuleState[];
  audit: AuditEntry[];
  llm_usage_summary?: {
    total_tokens: number;
    estimated_cost_usd: number;
    total_calls: number;
  };
}

export default function OverviewPage() {
  const [data, setData] = useState<OverviewData | null>(null);

  useEffect(() => {
    fetch("/api/wardknox/overview")
      .then((r) => r.json())
      .then(setData)
      .catch(() => {});
  }, []);

  const agents = data?.agents ?? [];
  const incidents = data?.incidents ?? [];
  const openCount = incidents.filter((i) => i.status === "open" || i.status === "investigating").length;
  const criticalCount = incidents.filter((i) => i.severity === "critical" && i.status !== "resolved").length;
  const enforceCount = (data?.rules ?? []).filter((r) => r.status === "enforce").length;
  const linuxCount = agents.filter((a) => a.os === "linux").length;
  const winCount = agents.filter((a) => a.os === "windows").length;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Security Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time telemetry across Ubuntu &amp; Windows agents, deterministic rules, LLM incident triage, and alert delivery.
          </p>
        </div>
        <div className="flex gap-3">
          <Link
            href="/agents"
            className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/25 transition inline-flex items-center gap-2"
          >
            <Terminal className="w-4 h-4" />
            Add Ubuntu / Windows Agent
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        {data === null ? (
          Array.from({ length: 5 }).map((_, i) => (
            <div
              key={i}
              className="rounded-xl bg-obsidian-900 border border-slate-800/90 p-5 animate-pulse space-y-3"
            >
              <div className="h-3 w-24 rounded bg-slate-800" />
              <div className="h-7 w-16 rounded bg-slate-800" />
              <div className="h-3 w-36 rounded bg-slate-800/70" />
            </div>
          ))
        ) : (
          <>
            <StatCard
              label="Protected Servers"
              value={agents.length}
              sub={`${linuxCount} Ubuntu · ${winCount} Windows`}
              icon={Server}
              tone="emerald"
            />
            <StatCard
              label="Active Incidents"
              value={openCount}
              sub={`${criticalCount} critical requiring review`}
              icon={AlertTriangle}
              tone={criticalCount > 0 ? "danger" : "default"}
            />
            <StatCard
              label="Detection Rules"
              value={`${data.rules?.length ?? 0}`}
              sub={`${enforceCount} enforcing · ${(data.rules?.length ?? 0) - enforceCount} alert-only`}
              icon={ShieldCheck}
              tone="amber"
            />
            <StatCard
              label="Alert Contacts"
              value={data.contacts?.filter((c) => c.enabled).length ?? 0}
              sub="Email · Telegram · Slack · Webhook"
              icon={Bell}
              tone="default"
            />
            <Link href="/settings" className="block">
              <StatCard
                label="LLM Tokens Used"
                value={(data.llm_usage_summary?.total_tokens ?? 0).toLocaleString()}
                sub={`${data.llm_usage_summary?.total_calls ?? 0} calls · $${(data.llm_usage_summary?.estimated_cost_usd ?? 0).toFixed(4)} est.`}
                icon={Coins}
                tone="default"
              />
            </Link>
          </>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 rounded-xl bg-obsidian-900 border border-slate-800/90 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="font-semibold text-white">Recent Incidents &amp; AI Summaries</h2>
            <Link
              href="/incidents"
              className="text-xs text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1"
            >
              Open queue <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          <div className="divide-y divide-slate-800/70">
            {data === null
              ? Array.from({ length: 3 }).map((_, i) => (
                  <div key={i} className="p-5 animate-pulse space-y-2.5">
                    <div className="flex gap-2">
                      <div className="h-4 w-16 rounded bg-slate-800" />
                      <div className="h-4 w-32 rounded bg-slate-800/80" />
                    </div>
                    <div className="h-4 w-3/4 rounded bg-slate-800" />
                    <div className="h-3 w-full rounded bg-slate-800/70" />
                  </div>
                ))
              : incidents.length === 0 ? (
                  <div className="p-8 text-center text-sm text-slate-400">
                    No incidents recorded yet. Enroll a server under <Link href="/agents" className="text-emerald-400 hover:underline">Servers &amp; Diagnostics</Link> to start collecting live telemetry.
                  </div>
                )
              : incidents.slice(0, 5).map((inc) => (
                  <Link
                    key={inc.incident_id}
                    href={`/incidents/${inc.incident_id}`}
                    className="block p-5 hover:bg-slate-800/30 transition"
                  >
                    <div className="flex flex-wrap items-center gap-2 mb-1.5">
                      <SeverityBadge severity={inc.severity} />
                      <span className="text-xs font-mono text-slate-400">{inc.hostname}</span>
                      <span className="text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                        {inc.platform}
                      </span>
                      <span className="ml-auto">
                        <StatusBadge status={inc.status} />
                      </span>
                    </div>
                    <div className="font-medium text-slate-100">{inc.title}</div>
                    <p className="text-xs text-slate-400 mt-1.5 line-clamp-2">{inc.llm_summary}</p>
                  </Link>
                ))}
          </div>
        </section>

        <section className="rounded-xl bg-obsidian-900 border border-slate-800/90 overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="font-semibold text-white">Fleet Health</h2>
            <Link href="/agents" className="text-xs text-emerald-400 hover:text-emerald-300">
              Manage
            </Link>
          </div>
          <div className="p-5 space-y-4 flex-1">
            {data === null
              ? Array.from({ length: 3 }).map((_, i) => (
                  <div
                    key={i}
                    className="p-3.5 rounded-lg bg-obsidian-950/80 border border-slate-800 animate-pulse space-y-2.5"
                  >
                    <div className="h-4 w-32 rounded bg-slate-800" />
                    <div className="grid grid-cols-3 gap-2">
                      <div className="h-3 rounded bg-slate-800/70" />
                      <div className="h-3 rounded bg-slate-800/70" />
                      <div className="h-3 rounded bg-slate-800/70" />
                    </div>
                  </div>
                ))
              : agents.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-400 border border-dashed border-slate-800 rounded-lg">
                    No servers enrolled yet. Generate a token on <Link href="/agents" className="text-emerald-400 hover:underline">Servers &amp; Diagnostics</Link> to install your first agent.
                  </div>
                )
              : agents.map((a) => (
                  <div key={a.agent_id} className="p-3.5 rounded-lg bg-obsidian-950/80 border border-slate-800">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-medium text-sm text-white truncate">{a.hostname}</div>
                      <span className="shrink-0 text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                        {a.os}
                      </span>
                    </div>
                    <div className="mt-2 grid grid-cols-3 gap-2 text-xs text-slate-400">
                      <div>CPU <span className="text-slate-200 font-mono">{a.cpu_percent.toFixed(0)}%</span></div>
                      <div>RAM <span className="text-slate-200 font-mono">{a.memory_percent.toFixed(0)}%</span></div>
                      <div>Disk <span className="text-slate-200 font-mono">{a.disk_percent.toFixed(0)}%</span></div>
                    </div>
                  </div>
                ))}
          </div>
        </section>
      </div>
    </div>
  );
}
