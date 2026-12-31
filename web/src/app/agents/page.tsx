"use client";

import { useEffect, useState } from "react";
import { Copy, KeyRound, Play, Server, ShieldCheck, Trash2 } from "lucide-react";
import type { Agent, CommandResult } from "@/lib/types";

const DIAGNOSTIC_CHECKS: Array<{
  id: string;
  label: string;
  extra?: Record<string, unknown>;
}> = [
  { id: "list_processes", label: "List Processes", extra: { limit: 30 } },
  { id: "list_listening_ports", label: "Open Ports" },
  { id: "tail_auth_log", label: "Tail Auth Logs", extra: { lines: 50 } },
  { id: "check_persistence", label: "Check Persistence" },
  { id: "check_exposed_files", label: "Check .env / .git", extra: { web_roots: [] } },
  { id: "run_posture_scan", label: "Run Posture Scan" },
];

export default function AgentsPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [commands, setCommands] = useState<CommandResult[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string>("");
  const [token, setToken] = useState<string | null>(null);
  const [label, setLabel] = useState("prod-server-01");
  const [serverUrl, setServerUrl] = useState(
    process.env.NEXT_PUBLIC_API_URL || ""
  );
  const [running, setRunning] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const load = async () => {
    const r = await fetch("/api/wardknox/agents");
    const d = await r.json();
    setAgents(d.agents ?? []);
    setCommands(d.commands ?? []);
    if (d.agents?.length && !d.agents.some((a: Agent) => a.agent_id === selectedAgent)) {
      setSelectedAgent(d.agents[0].agent_id);
    }
  };

  useEffect(() => {
    // Auto-detect the real public domain (e.g. https://wardknox.example.com)
    // so open-source deployments never show a hardcoded http://localhost:8080 installer URL.
    if (typeof window !== "undefined") {
      const configured = (process.env.NEXT_PUBLIC_API_URL || "").trim();
      const isLocalDefault =
        !configured || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/?$/i.test(configured);
      if (isLocalDefault) {
        setServerUrl(window.location.origin);
      }
    }
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Auto-poll every 3s while any signed command is waiting for the agent
  useEffect(() => {
    const hasPending = commands.some((c) => c.status === "pending");
    if (!hasPending) return;
    const timer = setInterval(() => {
      load();
    }, 3000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [commands]);

  const createToken = async () => {
    const r = await fetch("/api/wardknox/agents/enrollment-tokens", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ label }),
    });
    const d = await r.json();
    setToken(d.token);
  };

  const runCheck = async (check: (typeof DIAGNOSTIC_CHECKS)[number]) => {
    setRunning(check.id);
    setFeedback(null);
    try {
      const r = await fetch(`/api/wardknox/agents/${selectedAgent}/commands`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          issued_by: "operator",
          payload: { kind: "diagnostic", check: check.id, ...(check.extra ?? {}) },
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setFeedback({ kind: "err", text: d.error || "Failed to queue diagnostic command." });
      } else {
        setFeedback({
          kind: "ok",
          text: `Signed command ${d.command_id} (${check.label}) queued for ${selectedAgent}. Waiting for agent heartbeat poll…`,
        });
      }
    } finally {
      setRunning(null);
      load();
    }
  };

  const removeAgent = async (e: React.MouseEvent, agent: Agent) => {
    e.stopPropagation();
    const ok = window.confirm(
      `Remove server "${agent.hostname}" (${agent.agent_id}) from the dashboard?\n\nThis deletes its record, command history, and open incidents from Wardknox. (To uninstall the binary from the host itself, stop wardknox-agent there.)`
    );
    if (!ok) return;
    setFeedback(null);
    const r = await fetch(`/api/wardknox/agents/${agent.agent_id}`, {
      method: "DELETE",
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setFeedback({ kind: "err", text: d.error || "Failed to remove server." });
      return;
    }
    setFeedback({ kind: "ok", text: `Removed server "${agent.hostname}" (${agent.agent_id}).` });
    if (selectedAgent === agent.agent_id) {
      setSelectedAgent("");
    }
    await load();
  };

  const copyCmd = (key: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(key);
    setTimeout(() => setCopied(null), 1500);
  };

  const base = serverUrl.trim().replace(/\/$/, "") || "http://localhost:8080";
  const tok = token ?? "<TOKEN>";
  const ubuntuCmd = `curl -fsSL ${base}/install/ubuntu.sh | sudo bash -s -- --server ${base} --token ${tok}`;
  const windowsCmd = `& ([scriptblock]::Create((irm '${base}/install/windows.ps1'))) -Server '${base}' -Token '${tok}'`;
  const ubuntuLocalCmd = `sudo ./scripts/install-ubuntu.sh --server ${base} --token ${tok}`;
  const windowsLocalCmd = `.\\scripts\\install-windows.ps1 -Server ${base} -Token ${tok}`;

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white">Servers &amp; Safe Diagnostics</h1>
        <p className="text-sm text-slate-400 mt-1">
          Enroll Ubuntu or Windows Server agents and trigger Ed25519-signed read-only diagnostic checks (no arbitrary remote shell access).
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        {agents.length === 0 ? (
          <div className="lg:col-span-2 xl:col-span-3 p-8 rounded-xl bg-obsidian-900 border border-dashed border-slate-800 text-center text-sm text-slate-400">
            No servers enrolled yet. Generate an enrollment token below and run the one-line installer on your Ubuntu or Windows server.
          </div>
        ) : agents.map((a) => (
          <button
            key={a.agent_id}
            onClick={() => setSelectedAgent(a.agent_id)}
            className={`text-left p-5 rounded-xl border transition min-w-0 ${
              selectedAgent === a.agent_id
                ? "bg-slate-800/70 border-emerald-500/50"
                : "bg-obsidian-900 border-slate-800 hover:border-slate-700"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-white min-w-0">
                <Server className="w-4 h-4 text-emerald-400 shrink-0" />
                <span className="truncate">{a.hostname}</span>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <span className="whitespace-nowrap text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                  {a.os}
                </span>
                <span
                  role="button"
                  tabIndex={0}
                  onClick={(e) => removeAgent(e, a)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") removeAgent(e as unknown as React.MouseEvent, a);
                  }}
                  title="Remove server from Wardknox"
                  className="p-1 rounded-md text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </span>
              </div>
            </div>
            <div className="text-xs text-slate-400 mt-1">
              {a.os_version} · {a.arch}
            </div>
            <div className="mt-4 space-y-2 text-xs">
              {[
                { k: "CPU", v: a.cpu_percent, warn: a.cpu_percent >= 85 },
                { k: "Memory", v: a.memory_percent, warn: a.memory_percent >= 90 },
                { k: "Disk", v: a.disk_percent, warn: a.disk_percent >= 90 },
              ].map((m) => (
                <div key={m.k} className="space-y-1">
                  <div className="flex justify-between text-slate-400">
                    <span>
                      {m.k}
                      {m.warn && (
                        <span className="ml-1.5 text-[10px] text-rose-400 font-semibold">HIGH</span>
                      )}
                    </span>
                    <span className={`font-mono ${m.warn ? "text-rose-300 font-semibold" : "text-slate-200"}`}>
                      {m.v.toFixed(1)}%
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${m.warn ? "bg-rose-500" : "bg-emerald-500/80"}`}
                      style={{ width: `${Math.min(100, m.v)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
              <span>Mode: <strong className="text-amber-300">{a.response_mode}</strong></span>
              <span className={a.status === "online" ? "text-emerald-400" : "text-rose-400"}>
                ● {a.status}
              </span>
            </div>
          </button>
        ))}
      </div>

      <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Run Read-Only Diagnostic Check on{" "}
              <code className="text-emerald-300">{selectedAgent || "selected server"}</code>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Each command is restricted to the compiled allowlist, signed with Ed25519, and expires in 120 seconds.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {DIAGNOSTIC_CHECKS.map((c) => (
            <button
              key={c.id}
              onClick={() => runCheck(c)}
              disabled={running !== null || !selectedAgent}
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-sky-500/15 text-sky-300 border border-sky-500/30 hover:bg-sky-500/25 inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {running === c.id ? "Running…" : c.label}
            </button>
          ))}
        </div>

        {feedback && (
          <div
            className={`px-3.5 py-2.5 rounded-lg border text-xs ${
              feedback.kind === "ok"
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                : "bg-rose-500/10 border-rose-500/30 text-rose-300"
            }`}
          >
            {feedback.text}
          </div>
        )}

        {commands.length > 0 && (
          <div className="space-y-3 pt-2">
            {commands.slice(0, 6).map((cmd) => (
              <div key={cmd.command_id} className="rounded-lg bg-obsidian-950 border border-slate-800 p-4">
                <div className="flex flex-wrap items-center gap-2 text-xs mb-2">
                  <span className="font-mono text-emerald-300">{cmd.command_type}</span>
                  <span className="text-slate-500">on {cmd.agent_id}</span>
                  <span className="font-mono text-[11px] text-slate-500">{cmd.signature_preview}</span>
                  <span
                    className={`ml-auto px-2 py-0.5 rounded ${
                      cmd.status === "completed"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : cmd.status === "pending"
                        ? "bg-amber-500/15 text-amber-300"
                        : "bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    {cmd.status}
                  </span>
                </div>
                {cmd.status === "pending" ? (
                  <p className="text-xs text-amber-200/80">
                    Waiting for agent <code>{cmd.agent_id}</code> to poll and execute (expires {new Date(cmd.expires_at).toLocaleTimeString()}).
                  </p>
                ) : cmd.status === "expired" ? (
                  <p className="text-xs text-slate-500">
                    Command expired before the agent polled it. Check that the agent service is running.
                  </p>
                ) : (
                  <pre className="text-xs text-slate-300 overflow-x-auto max-h-48">
                    {JSON.stringify(cmd.result, null, 2)}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-4">
        <div>
          <h2 className="font-semibold text-white flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-amber-400" />
            One-Line Remote Agent Installer (Ubuntu &amp; Windows)
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Downloads the signed agent binary, verifies SHA-256, pulls detection rules, enrolls with a one-time token, and starts the service in alert-only mode.
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          <input
            value={serverUrl}
            onChange={(e) => setServerUrl(e.target.value)}
            placeholder="Control plane URL (e.g. https://wardknox.example.com)"
            className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white font-mono flex-1 min-w-[240px]"
          />
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Server label (e.g. prod-web-03)"
            className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white min-w-[180px]"
          />
          <button
            onClick={createToken}
            className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 whitespace-nowrap"
          >
            Generate Enrollment Token
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {[
            { key: "ubuntu", title: "Ubuntu / Debian — One-Line Remote Install", cmd: ubuntuCmd },
            { key: "windows", title: "Windows Server (Admin PowerShell) — One-Line Install", cmd: windowsCmd },
          ].map((item) => (
            <div key={item.key} className="rounded-lg bg-obsidian-950 border border-slate-800 p-4 space-y-2">
              <div className="flex items-center justify-between gap-2 text-slate-300 font-medium">
                <span>{item.title}</span>
                <button
                  onClick={() => copyCmd(item.key, item.cmd)}
                  className="shrink-0 text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1"
                >
                  <Copy className="w-3.5 h-3.5" /> {copied === item.key ? "Copied" : "Copy"}
                </button>
              </div>
              <pre className="font-mono text-emerald-300/90 whitespace-pre-wrap break-all">{item.cmd}</pre>
            </div>
          ))}
        </div>

        <details className="text-xs text-slate-400">
          <summary className="cursor-pointer hover:text-slate-200 select-none">
            Offline / local repo install scripts (if binary is built locally)
          </summary>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mt-3">
            <pre className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 font-mono text-slate-300 whitespace-pre-wrap break-all">
              {ubuntuLocalCmd}
            </pre>
            <pre className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 font-mono text-slate-300 whitespace-pre-wrap break-all">
              {windowsLocalCmd}
            </pre>
          </div>
        </details>
      </section>
    </div>
  );
}
