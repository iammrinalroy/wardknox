"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Code2,
  Pencil,
  Plus,
  Shield,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { RuleCondition, RuleState, RuleStatus, Severity } from "@/lib/types";

const ACTIONS = [
  "observe",
  "block_ip",
  "kill_process",
  "quarantine_file",
  "isolate_host",
  "disable_user",
  "stop_service",
];
const CATEGORIES = ["auth", "process", "network", "fim", "log", "file", "posture", "rule_match"];
const NUMERIC_OPS = new Set(["gt", "gte", "lt", "lte"]);

interface RuleFormState {
  rule_id: string;
  title: string;
  severity: Severity;
  status: RuleStatus;
  response_level: number;
  default_action: string;
  description: string;
  platforms: string[];
  mitre_text: string;
  category: string;
  match_mode: "all" | "any";
  conditions: RuleCondition[];
  rate_group_by: string;
  rate_threshold: string;
  rate_window_secs: string;
  block_ttl_secs: string;
  remediation: string;
}

const EMPTY_FORM: RuleFormState = {
  rule_id: "",
  title: "",
  severity: "high",
  status: "alert_only",
  response_level: 1,
  default_action: "block_ip",
  description: "",
  platforms: ["linux", "windows"],
  mitre_text: "",
  category: "auth",
  match_mode: "all",
  conditions: [{ field: "outcome", op: "equals", value: "failure" }],
  rate_group_by: "",
  rate_threshold: "",
  rate_window_secs: "",
  block_ttl_secs: "3600",
  remediation: "",
};

function ruleToForm(r: RuleState): RuleFormState {
  const conds = Array.isArray(r.conditions) && r.conditions.length > 0
    ? r.conditions
    : [{ field: "summary", op: "contains" as const, value: r.rule_id }];
  return {
    rule_id: r.rule_id,
    title: r.title,
    severity: r.severity,
    status: r.status,
    response_level: r.response_level,
    default_action: r.default_action,
    description: r.description || "",
    platforms: Array.isArray(r.platforms) && r.platforms.length > 0 ? r.platforms : ["linux", "windows"],
    mitre_text: (r.mitre_attack ?? []).join(", "),
    category: r.category || "auth",
    match_mode: r.match_mode === "any" ? "any" : "all",
    conditions: conds.map((c) => ({ ...c })),
    rate_group_by: r.rate_group_by || "",
    rate_threshold: r.rate_threshold ? String(r.rate_threshold) : "",
    rate_window_secs: r.rate_window_secs ? String(r.rate_window_secs) : "",
    block_ttl_secs: r.block_ttl_secs ? String(r.block_ttl_secs) : "",
    remediation: r.remediation || "",
  };
}

function buildYamlPreview(f: RuleFormState): string {
  const lines = [
    `id: ${f.rule_id || "<rule-id>"}`,
    `title: ${f.title || "<title>"}`,
    `severity: ${f.severity}`,
    `status: ${f.status}`,
    `response_level: ${f.response_level}`,
    `default_action: ${f.default_action}`,
  ];
  const mitre = f.mitre_text.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
  if (mitre.length) {
    lines.push("mitre_attack:", ...mitre.map((m) => `  - ${m}`));
  }
  lines.push("platforms:", ...f.platforms.map((p) => `  - ${p}`));
  if (f.description) lines.push(`description: ${f.description}`);
  lines.push("detection:", `  category: ${f.category}`, "  match:", `    ${f.match_mode}:`);
  for (const c of f.conditions) {
    if (!c.field.trim() && !c.value.trim()) continue;
    lines.push(`      - field: ${c.field}`);
    if (c.op === "in") {
      lines.push("        in:");
      for (const v of c.value.split(",").map((s) => s.trim()).filter(Boolean)) {
        lines.push(`          - ${v}`);
      }
    } else if (NUMERIC_OPS.has(c.op)) {
      lines.push(`        ${c.op}: ${c.value}`);
    } else {
      lines.push(`        ${c.op}: "${c.value}"`);
    }
  }
  if (f.rate_group_by.trim()) {
    lines.push(
      "  rate:",
      `    group_by: ${f.rate_group_by.trim()}`,
      `    threshold: ${f.rate_threshold || 5}`,
      `    window_secs: ${f.rate_window_secs || 60}`
    );
  }
  if (f.block_ttl_secs.trim()) {
    lines.push("safety:", `  block_ttl_secs: ${f.block_ttl_secs.trim()}`);
  }
  if (f.remediation.trim()) lines.push(`remediation: ${f.remediation.trim()}`);
  return lines.join("\n");
}

export default function RulesPage() {
  const [rules, setRules] = useState<RuleState[]>([]);
  const [modalMode, setModalMode] = useState<"create" | "edit" | null>(null);
  const [form, setForm] = useState<RuleFormState>(EMPTY_FORM);
  const [showYaml, setShowYaml] = useState(false);
  const [saving, setSaving] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = async () => {
    const r = await fetch("/api/wardknox/rules", { cache: "no-store" });
    const d = await r.json();
    setRules(d.rules ?? []);
  };

  useEffect(() => {
    load();
  }, []);

  const setMode = async (ruleId: string, status: RuleStatus) => {
    setNotice(null);
    const r = await fetch(`/api/wardknox/rules/${ruleId}/mode`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (r.ok) {
      setNotice({ kind: "ok", text: `Rule '${ruleId}' set to ${status.replace("_", " ")} (synced to YAML).` });
      load();
    }
  };

  const openCreate = () => {
    setForm({ ...EMPTY_FORM, conditions: [{ field: "outcome", op: "equals", value: "failure" }] });
    setModalError(null);
    setShowYaml(false);
    setModalMode("create");
  };

  const openEdit = (rule: RuleState) => {
    setForm(ruleToForm(rule));
    setModalError(null);
    setShowYaml(false);
    setModalMode("edit");
  };

  const togglePlatform = (p: string) => {
    setForm((prev) => {
      const exists = prev.platforms.includes(p);
      const next = exists ? prev.platforms.filter((x) => x !== p) : [...prev.platforms, p];
      return { ...prev, platforms: next.length ? next : [p] };
    });
  };

  const updateCond = (idx: number, patch: Partial<RuleCondition>) => {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) => (i === idx ? { ...c, ...patch } : c)),
    }));
  };

  const addCond = () => {
    setForm((prev) => ({
      ...prev,
      conditions: [...prev.conditions, { field: "", op: "contains", value: "" }],
    }));
  };

  const removeCond = (idx: number) => {
    setForm((prev) => ({
      ...prev,
      conditions: prev.conditions.length > 1 ? prev.conditions.filter((_, i) => i !== idx) : prev.conditions,
    }));
  };

  const submitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setModalError(null);
    const payload = {
      rule_id: form.rule_id.trim().toLowerCase(),
      title: form.title.trim(),
      severity: form.severity,
      status: form.status,
      response_level: Number(form.response_level),
      default_action: form.default_action,
      description: form.description.trim(),
      platforms: form.platforms,
      mitre_attack: form.mitre_text
        .split(",")
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean),
      category: form.category,
      match_mode: form.match_mode,
      conditions: form.conditions,
      rate_group_by: form.rate_group_by.trim() || null,
      rate_threshold: form.rate_group_by.trim() && form.rate_threshold ? Number(form.rate_threshold) : null,
      rate_window_secs: form.rate_group_by.trim() && form.rate_window_secs ? Number(form.rate_window_secs) : null,
      block_ttl_secs: form.block_ttl_secs.trim() ? Number(form.block_ttl_secs) : null,
      remediation: form.remediation.trim(),
    };

    try {
      const isCreate = modalMode === "create";
      const r = await fetch(
        isCreate ? "/api/wardknox/rules" : `/api/wardknox/rules/${encodeURIComponent(payload.rule_id)}`,
        {
          method: isCreate ? "POST" : "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        }
      );
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setModalError(d.error || "Failed to save rule.");
        return;
      }
      setModalMode(null);
      setNotice({
        kind: "ok",
        text: isCreate
          ? `Created rule '${payload.rule_id}' and synced YAML automatically for agents.`
          : `Updated rule '${payload.rule_id}' and synced YAML automatically for agents.`,
      });
      load();
    } catch {
      setModalError("Network error saving rule.");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (rule: RuleState) => {
    const ok = window.confirm(
      `Delete rule "${rule.title}" (${rule.rule_id})? This also removes its YAML file from the server rules directory.`
    );
    if (!ok) return;
    setNotice(null);
    const r = await fetch(`/api/wardknox/rules/${encodeURIComponent(rule.rule_id)}`, {
      method: "DELETE",
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setNotice({ kind: "err", text: d.error || "Failed to delete rule." });
      return;
    }
    setNotice({ kind: "ok", text: `Deleted rule '${rule.rule_id}' and removed its YAML file.` });
    load();
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Detection Rules &amp; Safety Rails</h1>
          <p className="text-sm text-slate-400 mt-1">
            Add, edit, toggle, or delete detection rules directly from the UI — YAML files are generated and synced automatically for agents.
          </p>
        </div>
        <button
          onClick={openCreate}
          className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2 whitespace-nowrap"
        >
          <Plus className="w-4 h-4" /> Add Rule
        </button>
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

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
        {[
          { lvl: "Level 0", name: "Observe", desc: "Log & alert only (automatic)" },
          { lvl: "Level 1", name: "Contain lightly", desc: "Expiring IP block / rate limit" },
          { lvl: "Level 2", name: "Contain process", desc: "Kill PID / quarantine (opt-in)" },
          { lvl: "Level 3", name: "Disruptive", desc: "Isolate host / disable user (human)" },
        ].map((l) => (
          <div key={l.lvl} className="p-4 rounded-xl bg-obsidian-900 border border-slate-800">
            <div className="font-mono text-emerald-400 font-semibold">{l.lvl} · {l.name}</div>
            <div className="text-slate-400 mt-1">{l.desc}</div>
          </div>
        ))}
      </div>

      <div className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-x-auto">
        <table className="w-full min-w-[780px] text-sm">
          <thead className="bg-obsidian-950/70 text-xs uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="text-left px-5 py-3">Rule</th>
              <th className="text-left px-4 py-3">Severity</th>
              <th className="text-left px-4 py-3">Level</th>
              <th className="text-left px-4 py-3">Default Action</th>
              <th className="text-right px-4 py-3">Mode</th>
              <th className="text-right px-5 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {rules.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-5 py-8 text-center text-sm text-slate-400">
                  No detection rules configured yet. Click <strong className="text-emerald-300">Add Rule</strong> to create one.
                </td>
              </tr>
            ) : (
              rules.map((r) => (
                <tr key={r.rule_id} className="hover:bg-slate-800/30">
                  <td className="px-5 py-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-white">{r.title}</span>
                      {r.source === "ui" && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                          UI
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5">{r.description}</div>
                    <div className="flex flex-wrap gap-1.5 mt-1.5 text-[10px]">
                      <span className="font-mono text-slate-500">{r.rule_id}</span>
                      {(r.platforms ?? []).map((p) => (
                        <span key={p} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                          {p}
                        </span>
                      ))}
                      {(r.mitre_attack ?? []).map((m) => (
                        <span key={m} className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-300 font-mono border border-amber-500/20">
                          {m}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-4">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="px-4 py-4 font-mono text-xs text-slate-300">L{r.response_level}</td>
                  <td className="px-4 py-4 font-mono text-xs text-sky-300 whitespace-nowrap">{r.default_action}</td>
                  <td className="px-4 py-4 text-right whitespace-nowrap">
                    <div className="inline-flex rounded-lg border border-slate-700 overflow-hidden text-xs">
                      {(["alert_only", "enforce", "disabled"] as RuleStatus[]).map((st) => (
                        <button
                          key={st}
                          onClick={() => setMode(r.rule_id, st)}
                          className={`whitespace-nowrap px-2.5 py-1 capitalize transition ${
                            r.status === st
                              ? st === "enforce"
                                ? "bg-emerald-500/25 text-emerald-300"
                                : st === "alert_only"
                                ? "bg-amber-500/25 text-amber-300"
                                : "bg-slate-700 text-white"
                              : "text-slate-400 hover:bg-slate-800"
                          }`}
                        >
                          {st.replace("_", " ")}
                        </button>
                      ))}
                    </div>
                  </td>
                  <td className="px-5 py-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button
                        onClick={() => openEdit(r)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10 transition"
                        title="Edit rule"
                      >
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(r)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 transition"
                        title="Delete rule"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-5 flex items-start gap-3 text-xs text-slate-300">
        <Shield className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
        <div>
          <strong className="text-white">Hard-Coded Safety Rails:</strong>{" "}
          Never blocks management IPs, control plane, or loopback (`127.0.0.1` / `::1`).
          All firewall blocks default to a <code className="text-emerald-300">1h</code> expiry (`nftables inet wardknox` / Windows Firewall).
          Automated actions are capped at <code className="text-emerald-300">20/hour</code>, and creating <code className="text-amber-300">KILL_SWITCH</code> immediately pauses enforcement locally.
        </div>
      </div>

      {modalMode && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-start justify-center p-4 overflow-y-auto">
          <form
            onSubmit={submitForm}
            className="w-full max-w-3xl my-8 rounded-2xl bg-obsidian-900 border border-slate-700 p-6 space-y-5 shadow-2xl"
          >
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  {modalMode === "create" ? "Add Detection Rule" : `Edit Rule: ${form.rule_id}`}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Configure with structured fields — valid Sigma-subset YAML is generated and synced automatically.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {modalError && (
              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                {modalError}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Rule ID (slug)</label>
                <input
                  required
                  disabled={modalMode === "edit"}
                  value={form.rule_id}
                  onChange={(e) => setForm((p) => ({ ...p, rule_id: e.target.value }))}
                  placeholder="e.g. suspicious-curl-download"
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white font-mono disabled:opacity-60"
                />
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Title</label>
                <input
                  required
                  value={form.title}
                  onChange={(e) => setForm((p) => ({ ...p, title: e.target.value }))}
                  placeholder="e.g. Suspicious Outbound Payload Fetch"
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
                />
              </div>
              <div className="space-y-1 sm:col-span-2">
                <label className="text-slate-300 font-medium">Description</label>
                <input
                  value={form.description}
                  onChange={(e) => setForm((p) => ({ ...p, description: e.target.value }))}
                  placeholder="Short description shown to operators"
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
                />
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Severity</label>
                <select
                  value={form.severity}
                  onChange={(e) => setForm((p) => ({ ...p, severity: e.target.value as Severity }))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
                >
                  {(["info", "low", "medium", "high", "critical"] as Severity[]).map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Initial Mode</label>
                <select
                  value={form.status}
                  onChange={(e) => setForm((p) => ({ ...p, status: e.target.value as RuleStatus }))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
                >
                  <option value="alert_only">alert_only (recommended)</option>
                  <option value="enforce">enforce</option>
                  <option value="disabled">disabled</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Response Level (0–3)</label>
                <select
                  value={form.response_level}
                  onChange={(e) => setForm((p) => ({ ...p, response_level: Number(e.target.value) }))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
                >
                  <option value={0}>Level 0 — Observe</option>
                  <option value={1}>Level 1 — Contain lightly (IP block)</option>
                  <option value={2}>Level 2 — Contain process/file</option>
                  <option value={3}>Level 3 — Disruptive (human approval)</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Default Action</label>
                <select
                  value={form.default_action}
                  onChange={(e) => setForm((p) => ({ ...p, default_action: e.target.value }))}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white font-mono"
                >
                  {ACTIONS.map((a) => (
                    <option key={a} value={a}>{a}</option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">Platforms</label>
                <div className="flex items-center gap-4 py-2">
                  {["linux", "windows"].map((p) => (
                    <label key={p} className="inline-flex items-center gap-2 cursor-pointer text-slate-200 uppercase">
                      <input
                        type="checkbox"
                        checked={form.platforms.includes(p)}
                        onChange={() => togglePlatform(p)}
                        className="accent-emerald-500"
                      />
                      {p}
                    </label>
                  ))}
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-slate-300 font-medium">MITRE ATT&amp;CK (comma-separated)</label>
                <input
                  value={form.mitre_text}
                  onChange={(e) => setForm((p) => ({ ...p, mitre_text: e.target.value }))}
                  placeholder="e.g. T1110.001, T1059"
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
              </div>
            </div>

            <div className="rounded-xl bg-obsidian-950 border border-slate-800 p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-white">Detection Logic</div>
                <div className="flex items-center gap-2">
                  <select
                    value={form.category}
                    onChange={(e) => setForm((p) => ({ ...p, category: e.target.value }))}
                    className="px-2.5 py-1 rounded bg-obsidian-900 border border-slate-700 text-white font-mono"
                  >
                    {CATEGORIES.map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                  <select
                    value={form.match_mode}
                    onChange={(e) => setForm((p) => ({ ...p, match_mode: e.target.value as "all" | "any" }))}
                    className="px-2.5 py-1 rounded bg-obsidian-900 border border-slate-700 text-white"
                  >
                    <option value="all">Match ALL conditions</option>
                    <option value="any">Match ANY condition</option>
                  </select>
                </div>
              </div>

              <div className="space-y-2">
                {form.conditions.map((c, idx) => (
                  <div key={idx} className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                    <input
                      value={c.field}
                      onChange={(e) => updateCond(idx, { field: e.target.value })}
                      placeholder="field (e.g. process_name)"
                      className="sm:col-span-4 px-2.5 py-1.5 rounded bg-obsidian-900 border border-slate-700 text-white font-mono"
                    />
                    <select
                      value={c.op}
                      onChange={(e) => updateCond(idx, { op: e.target.value as RuleCondition["op"] })}
                      className="sm:col-span-3 px-2 py-1.5 rounded bg-obsidian-900 border border-slate-700 text-white"
                    >
                      <option value="equals">equals</option>
                      <option value="contains">contains</option>
                      <option value="starts_with">starts_with</option>
                      <option value="ends_with">ends_with</option>
                      <option value="regex">regex</option>
                      <option value="in">in (list)</option>
                      <option value="gt">gt (&gt;)</option>
                      <option value="gte">gte (&ge;)</option>
                      <option value="lt">lt (&lt;)</option>
                      <option value="lte">lte (&le;)</option>
                    </select>
                    <input
                      value={c.value}
                      onChange={(e) => updateCond(idx, { value: e.target.value })}
                      placeholder={
                        c.op === "in"
                          ? "sh, bash, cmd.exe"
                          : c.op === "regex"
                          ? "(?i)(stratum|xmrig)"
                          : NUMERIC_OPS.has(c.op)
                          ? "80"
                          : "value"
                      }
                      className="sm:col-span-4 px-2.5 py-1.5 rounded bg-obsidian-900 border border-slate-700 text-white font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => removeCond(idx)}
                      className="sm:col-span-1 p-1.5 text-slate-500 hover:text-rose-400 justify-self-center"
                      title="Remove condition"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
              <button
                type="button"
                onClick={addCond}
                className="text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" /> Add Condition
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs">
              <div className="space-y-1">
                <label className="text-slate-400">Rate Group By (opt.)</label>
                <input
                  value={form.rate_group_by}
                  onChange={(e) => setForm((p) => ({ ...p, rate_group_by: e.target.value }))}
                  placeholder="src_ip"
                  className="w-full px-2.5 py-1.5 rounded bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-slate-400">Threshold</label>
                <input
                  type="number"
                  min={1}
                  value={form.rate_threshold}
                  onChange={(e) => setForm((p) => ({ ...p, rate_threshold: e.target.value }))}
                  placeholder="6"
                  className="w-full px-2.5 py-1.5 rounded bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-slate-400">Window (secs)</label>
                <input
                  type="number"
                  min={1}
                  value={form.rate_window_secs}
                  onChange={(e) => setForm((p) => ({ ...p, rate_window_secs: e.target.value }))}
                  placeholder="120"
                  className="w-full px-2.5 py-1.5 rounded bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-slate-400">Block TTL (secs)</label>
                <input
                  type="number"
                  min={60}
                  value={form.block_ttl_secs}
                  onChange={(e) => setForm((p) => ({ ...p, block_ttl_secs: e.target.value }))}
                  placeholder="3600"
                  className="w-full px-2.5 py-1.5 rounded bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
              </div>
            </div>

            <div className="space-y-1 text-xs">
              <label className="text-slate-300 font-medium">Remediation Guidance</label>
              <textarea
                rows={2}
                value={form.remediation}
                onChange={(e) => setForm((p) => ({ ...p, remediation: e.target.value }))}
                placeholder="Recommended operator steps if this rule triggers..."
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              />
            </div>

            <div className="space-y-2 text-xs">
              <button
                type="button"
                onClick={() => setShowYaml((v) => !v)}
                className="text-sky-300 hover:text-sky-200 inline-flex items-center gap-1.5"
              >
                <Code2 className="w-3.5 h-3.5" />
                {showYaml ? "Hide auto-generated YAML preview" : "Preview auto-generated YAML (read-only)"}
              </button>
              {showYaml && (
                <pre className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 font-mono text-emerald-300/90 overflow-x-auto max-h-56">
                  {buildYamlPreview(form)}
                </pre>
              )}
            </div>

            <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="px-4 py-2 rounded-lg text-sm text-slate-300 border border-slate-700 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-5 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 disabled:opacity-50"
              >
                {saving ? "Saving…" : modalMode === "create" ? "Create Rule" : "Save Changes"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
