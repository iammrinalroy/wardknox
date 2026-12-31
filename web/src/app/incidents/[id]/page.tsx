"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  CheckCircle2,
  Clock,
  Download,
  RefreshCw,
  SearchCheck,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import type { CertInStatus, DpbiStatus, Incident, IncidentStatus } from "@/lib/types";

function formatRemaining(iso?: string | null): string {
  if (!iso) return "—";
  const diffMs = new Date(iso).getTime() - Date.now();
  if (diffMs <= 0) return "OVERDUE";
  const hrs = Math.floor(diffMs / 3600_000);
  const mins = Math.floor((diffMs % 3600_000) / 60_000);
  return `${hrs}h ${mins}m left`;
}

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = params?.id;
  const [inc, setInc] = useState<Incident | null>(null);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [startingInv, setStartingInv] = useState(false);

  const [pendingAction, setPendingAction] = useState<string | null>(null);
  const [targetValue, setTargetValue] = useState("");
  const [expectedName, setExpectedName] = useState("");
  const [verifiedCheck, setVerifiedCheck] = useState(false);

  const load = async (silent = false) => {
    if (!incidentId) return;
    if (!silent) setLoading(true);
    try {
      const r = await fetch(`/api/wardknox/incidents/${incidentId}`, { cache: "no-store" });
      if (r.status === 404) {
        setNotFound(true);
        setInc(null);
        return;
      }
      const d = await r.json();
      setInc(d.incident ?? null);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidentId]);

  useEffect(() => {
    if (inc?.investigation_status !== "in_progress") return;
    const t = setInterval(() => load(true), 3000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [inc?.investigation_status]);

  const updateStatus = async (status: IncidentStatus) => {
    if (!inc) return;
    await fetch(`/api/wardknox/incidents/${inc.incident_id}/status`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status, actor: "operator" }),
    });
    setFeedback(`Incident ${inc.incident_id} marked as ${status}. Logged to tamper-evident audit chain.`);
    load(true);
  };

  const startInvestigation = async () => {
    if (!inc) return;
    setStartingInv(true);
    setFeedback(null);
    try {
      const r = await fetch(`/api/wardknox/incidents/${inc.incident_id}/investigate`, {
        method: "POST",
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setFeedback(`Could not start investigation: ${d.error || "server error"}`);
      } else {
        setFeedback(`Automated read-only AI investigation started for ${inc.incident_id}. Timeline updates live below.`);
      }
      await load(true);
    } finally {
      setStartingInv(false);
    }
  };

  const updateBreachReport = async (
    patch: {
      personal_data_breach?: boolean;
      cert_in_status?: CertInStatus;
      dpbi_status?: DpbiStatus;
      mark_principals_notified?: boolean;
    },
    msg: string
  ) => {
    if (!inc) return;
    await fetch(`/api/wardknox/incidents/${inc.incident_id}/breach-report`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...patch, actor: "dpo" }),
    });
    setFeedback(msg);
    load(true);
  };

  const downloadRegulatoryReport = () => {
    if (!inc) return;
    const report = {
      schema: "wardknox-regulatory-breach-report/v1",
      frameworks: [
        "India DPDP Act 2023 & Rules 2025 (Rule 7)",
        "CERT-In Directions 2022 (6-Hour Window)",
        "GDPR Articles 33 & 34",
      ],
      generated_at: new Date().toISOString(),
      incident: {
        incident_id: inc.incident_id,
        title: inc.title,
        severity: inc.severity,
        status: inc.status,
        detected_at: inc.created_at,
        affected_host: inc.hostname,
        platform: inc.platform,
        rule_id: inc.rule_id,
        mitre_attack: inc.mitre_attack,
        evidence_event_ids: inc.evidence_event_ids,
        redacted_fields_count: inc.redacted_fields_count ?? 0,
      },
      summary_and_likely_impact: inc.llm_summary,
      investigation_report: inc.investigation_report?.report ?? null,
      containment_and_remediation: inc.recommended_actions,
      affected_data_categories: inc.affected_data_categories ?? [],
      reporting_status: {
        cert_in_deadline_at: inc.cert_in_deadline_at,
        cert_in_status: inc.cert_in_status ?? "not_applicable",
        cert_in_reported_at: inc.cert_in_reported_at ?? null,
        personal_data_breach: inc.personal_data_breach ?? false,
        dpbi_72h_deadline_at: inc.dpbi_deadline_at ?? null,
        dpbi_status: inc.dpbi_status ?? "not_applicable",
        dpbi_initial_intimation_at: inc.dpbi_initial_intimation_at ?? null,
        dpbi_detailed_report_at: inc.dpbi_reported_at ?? null,
        data_principal_notified_at: inc.data_principal_notified_at ?? null,
      },
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `breach-report-${inc.incident_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const openActionModal = (action: string) => {
    if (!inc) return;
    if (action === "observe") {
      submitAction("observe", { kind: "response", action: "observe", reason: inc.title }, false);
      return;
    }
    const targets = inc.investigation_report?.report?.action_targets;
    let prefill = "";
    if (action === "kill_process" && targets?.pid) prefill = String(targets.pid);
    else if (action === "block_ip" && targets?.ip) prefill = String(targets.ip);
    else if (action === "quarantine_file" && targets?.file_path) prefill = String(targets.file_path);
    else if (action === "disable_user" && targets?.username) prefill = String(targets.username);
    else if (action === "stop_service" && targets?.service_name) prefill = String(targets.service_name);

    setPendingAction(action);
    setTargetValue(prefill);
    setExpectedName(action === "kill_process" && targets?.expected_name ? String(targets.expected_name) : "");
    setVerifiedCheck(false);
  };

  const submitAction = async (
    action: string,
    payload: Record<string, unknown>,
    humanApproved: boolean
  ) => {
    if (!inc) return;
    const r = await fetch(`/api/wardknox/agents/${inc.agent_id}/commands`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        issued_by: "operator",
        human_approved: humanApproved,
        payload,
      }),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      setFeedback(`Failed to dispatch ${action}: ${data.error || "server rejected command"}`);
      return;
    }
    setFeedback(`Signed response command ${data.command_id} (${action}) dispatched to ${inc.hostname}.`);
    setPendingAction(null);
    if (action !== "observe") {
      await updateStatus("contained");
    }
  };

  const confirmPendingAction = async () => {
    if (!inc || !pendingAction || !verifiedCheck) return;
    const action = pendingAction;
    const t = targetValue.trim();
    const base: Record<string, unknown> = { kind: "response", action, reason: inc.title };
    if (action === "block_ip") {
      if (!t) return;
      base.ip = t;
      base.ttl_secs = 3600;
    } else if (action === "kill_process") {
      const pidNum = Number(t);
      if (!Number.isInteger(pidNum) || pidNum <= 1) return;
      base.pid = pidNum;
      base.expected_name = expectedName.trim() || null;
    } else if (action === "quarantine_file") {
      if (!t) return;
      base.path = t;
    } else if (action === "disable_user") {
      if (!t) return;
      base.username = t;
    } else if (action === "stop_service") {
      if (!t) return;
      base.service_name = t;
    }
    await submitAction(action, base, true);
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Link href="/incidents" className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1.5">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
        </Link>
        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-8 animate-pulse space-y-3">
          <div className="h-5 w-1/3 rounded bg-slate-800" />
          <div className="h-8 w-2/3 rounded bg-slate-800" />
          <div className="h-24 w-full rounded bg-slate-800/70" />
        </div>
      </div>
    );
  }

  if (notFound || !inc) {
    return (
      <div className="space-y-4">
        <Link href="/incidents" className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1.5">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
        </Link>
        <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-10 text-center text-sm text-slate-400">
          Incident not found. It may have been removed with its server.
        </div>
      </div>
    );
  }

  const isResolved = inc.status === "resolved";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/incidents"
          className="text-xs text-slate-400 hover:text-emerald-300 inline-flex items-center gap-1.5 transition"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
        </Link>
        <span className="text-xs font-mono text-slate-500">{inc.incident_id}</span>
      </div>

      {feedback && (
        <div className="px-4 py-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-sm text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      <div className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-6">
        {/* Header */}
        <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-800/80">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={inc.severity} />
              <StatusBadge status={inc.status} />
              <span className="whitespace-nowrap px-2 py-0.5 rounded bg-slate-800 text-xs text-slate-300 uppercase">
                {inc.platform}
              </span>
              <span className="whitespace-nowrap text-xs font-mono text-slate-300">{inc.hostname}</span>
              <span className="whitespace-nowrap text-xs font-mono text-slate-500">
                rule: {inc.rule_id}
              </span>
              {(inc.occurrence_count ?? 1) > 1 && (
                <span className="whitespace-nowrap text-[11px] px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-mono">
                  Seen {inc.occurrence_count}× · Last{" "}
                  {inc.last_seen_at ? new Date(inc.last_seen_at).toLocaleString() : "just now"}
                </span>
              )}
              {(inc.redacted_fields_count ?? 0) > 0 && (
                <span className="whitespace-nowrap text-[11px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                  {inc.redacted_fields_count} PII/secrets redacted
                </span>
              )}
            </div>
            <h1 className="text-xl font-semibold text-white break-words">{inc.title}</h1>
            <div className="text-xs text-slate-500">
              Detected {new Date(inc.created_at).toLocaleString()}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={startInvestigation}
              disabled={startingInv || inc.investigation_status === "in_progress"}
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-indigo-500/15 border border-indigo-500/40 text-indigo-300 hover:bg-indigo-500/25 inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              {inc.investigation_status === "in_progress" ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  Investigating (R{inc.investigation_rounds ?? 0})…
                </>
              ) : (
                <>
                  <SearchCheck className="w-3.5 h-3.5" />
                  {inc.investigation_status === "completed"
                    ? "Re-run AI Investigation"
                    : "Investigate with AI"}
                </>
              )}
            </button>
            {!isResolved && (
              <>
                {inc.status !== "investigating" && (
                  <button
                    onClick={() => updateStatus("investigating")}
                    className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-700 hover:bg-slate-800 text-slate-200"
                  >
                    Investigating
                  </button>
                )}
                <button
                  onClick={() => updateStatus("resolved")}
                  className="px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/30 inline-flex items-center gap-1.5"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Mark Resolved
                </button>
              </>
            )}
          </div>
        </div>

        {/* LLM Summary */}
        <div className="p-4 rounded-xl bg-obsidian-950 border border-indigo-500/30 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-indigo-300">
              <Sparkles className="w-3.5 h-3.5" /> LLM Analyst Explanation
            </span>
            <div className="flex flex-wrap items-center gap-3 text-slate-400">
              {(inc.llm_total_tokens ?? 0) > 0 && (
                <span className="font-mono text-[11px] text-amber-300">
                  {inc.llm_total_tokens!.toLocaleString()} tok · ${(inc.llm_estimated_cost_usd ?? 0).toFixed(5)}
                </span>
              )}
              <span>
                Confidence: <span className="text-white font-mono">{Math.round(inc.llm_confidence * 100)}%</span>
              </span>
            </div>
          </div>
          <p className="text-sm text-slate-200 leading-relaxed">{inc.llm_summary}</p>
        </div>

        {/* Automated POC Threat & Action Report */}
        {inc.investigation_report?.report && (
          <div className="p-5 rounded-xl bg-obsidian-950 border border-emerald-500/30 space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-sm text-emerald-300">
                <SearchCheck className="w-4 h-4" />
                Automated POC Threat &amp; Action Report
              </span>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                <span
                  className={`px-2 py-0.5 rounded uppercase border ${
                    inc.investigation_report.report.verdict === "likely_benign"
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                      : inc.investigation_report.report.verdict === "confirmed_threat" ||
                        inc.investigation_report.report.verdict === "likely_threat"
                      ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                      : "bg-amber-500/15 text-amber-300 border-amber-500/30"
                  }`}
                >
                  {inc.investigation_report.report.verdict.replace("_", " ")}
                </span>
                <span>
                  {inc.investigation_rounds ?? 0} round(s) · {inc.investigation_report.checks_executed ?? 0} check(s)
                </span>
              </div>
            </div>

            <div className="space-y-1">
              <div className="text-slate-400 uppercase tracking-wider text-[10px]">What Happened</div>
              <p className="text-slate-200 leading-relaxed whitespace-pre-line">
                {inc.investigation_report.report.what_happened}
              </p>
            </div>

            {(inc.investigation_report.report.root_cause_findings?.length ?? 0) > 0 && (
              <div className="space-y-1.5">
                <div className="text-slate-400 uppercase tracking-wider text-[10px]">Verified Root-Cause Findings</div>
                <ul className="list-disc list-inside space-y-1 text-slate-200">
                  {inc.investigation_report.report.root_cause_findings!.map((f, idx) => (
                    <li key={idx}>{f}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
              {(inc.investigation_report.report.poc_immediate_steps?.length ?? 0) > 0 && (
                <div className="p-3.5 rounded-lg bg-obsidian-900 border border-amber-500/25 space-y-1.5">
                  <div className="font-semibold text-amber-300">Immediate Steps for POC</div>
                  <ol className="list-decimal list-inside space-y-1 text-slate-200">
                    {inc.investigation_report.report.poc_immediate_steps!.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ol>
                </div>
              )}
              {(inc.investigation_report.report.poc_recovery_steps?.length ?? 0) > 0 && (
                <div className="p-3.5 rounded-lg bg-obsidian-900 border border-sky-500/25 space-y-1.5">
                  <div className="font-semibold text-sky-300">Recovery &amp; Hardening</div>
                  <ul className="list-disc list-inside space-y-1 text-slate-200">
                    {inc.investigation_report.report.poc_recovery_steps!.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {inc.investigation_report.report.risk_if_ignored && (
              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-200">
                <strong>Risk if ignored:</strong> {inc.investigation_report.report.risk_if_ignored}
              </div>
            )}
          </div>
        )}

        {/* Forensic Timeline */}
        {(inc.investigation_report?.timeline?.length ?? 0) > 0 && (
          <details
            className="rounded-xl bg-obsidian-950 border border-slate-800 p-4 text-xs"
            open={inc.investigation_status === "in_progress"}
          >
            <summary className="cursor-pointer font-semibold text-slate-200 select-none">
              Forensic Investigation Timeline ({inc.investigation_report!.timeline!.length} round(s))
            </summary>
            <div className="mt-3 space-y-3">
              {inc.investigation_report!.timeline!.map((step) => (
                <div key={step.round} className="p-3 rounded-lg bg-obsidian-900 border border-slate-800 space-y-2">
                  <div className="font-mono text-emerald-300">
                    Round {step.round} ·{" "}
                    {step.kind === "conclusion" ? "Final Verdict" : "Read-Only Evidence Gathering"}
                  </div>
                  {step.reasoning && <p className="text-slate-300">{step.reasoning}</p>}
                  {step.checks.map((c, ci) => (
                    <div key={ci} className="p-2.5 rounded bg-obsidian-950 border border-slate-800 space-y-1">
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className="text-sky-300">{c.check}</span>
                        <span className={c.status === "completed" ? "text-emerald-400" : "text-amber-300"}>
                          {c.status}
                        </span>
                      </div>
                      <pre className="text-[11px] text-slate-400 overflow-x-auto max-h-48">
                        {JSON.stringify(c.output, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </details>
        )}

        {/* Evidence + MITRE */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="p-3.5 rounded-lg bg-obsidian-950 border border-slate-800">
            <div className="text-slate-400 uppercase tracking-wider mb-2">Verified Evidence IDs</div>
            <div className="flex flex-wrap gap-1.5">
              {inc.evidence_event_ids.map((eid) => (
                <span key={eid} className="px-2 py-0.5 rounded bg-slate-800 font-mono text-emerald-300">
                  {eid}
                </span>
              ))}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-obsidian-950 border border-slate-800">
            <div className="text-slate-400 uppercase tracking-wider mb-2">MITRE ATT&amp;CK</div>
            <div className="flex flex-wrap gap-1.5 items-center">
              {inc.mitre_attack.length === 0 ? (
                <span className="text-slate-500">None mapped</span>
              ) : (
                inc.mitre_attack.map((m) => (
                  <span
                    key={m}
                    className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-mono"
                  >
                    {m}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Regulatory Breach Workflow */}
        <div className="p-4 rounded-xl bg-obsidian-950 border border-amber-500/30 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-amber-300">
              <Clock className="w-4 h-4" />
              Regulatory Breach Notification (CERT-In 6h · DPDP Rule 7 / GDPR 72h)
            </span>
            <button
              onClick={downloadRegulatoryReport}
              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 border border-slate-700"
            >
              <Download className="w-3.5 h-3.5" /> Export Breach JSON
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="p-3 rounded-lg bg-obsidian-900 border border-slate-800 space-y-2">
              <div className="flex justify-between">
                <span className="text-slate-400">CERT-In (6h Window)</span>
                <span className="font-mono text-amber-300">
                  {inc.cert_in_status === "reported"
                    ? "REPORTED"
                    : formatRemaining(inc.cert_in_deadline_at)}
                </span>
              </div>
              {inc.cert_in_status !== "reported" && inc.cert_in_deadline_at && (
                <button
                  onClick={() =>
                    updateBreachReport(
                      { cert_in_status: "reported" },
                      `CERT-In 6h report logged for ${inc.incident_id}.`
                    )
                  }
                  className="w-full py-1.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 hover:bg-amber-500/25"
                >
                  Mark CERT-In Reported
                </button>
              )}
            </div>
            <div className="p-3 rounded-lg bg-obsidian-900 border border-slate-800 space-y-2">
              <div className="flex justify-between">
                <span className="text-slate-400">DPBI / GDPR (72h)</span>
                <span className="font-mono text-rose-300">
                  {!inc.personal_data_breach
                    ? "Not classified"
                    : inc.dpbi_status === "detailed_sent"
                    ? "DETAILED SENT"
                    : formatRemaining(inc.dpbi_deadline_at)}
                </span>
              </div>
              {!inc.personal_data_breach ? (
                <button
                  onClick={() =>
                    updateBreachReport(
                      { personal_data_breach: true },
                      `Incident ${inc.incident_id} escalated as Personal Data Breach (72h DPBI/GDPR clock started).`
                    )
                  }
                  className="w-full py-1.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 hover:bg-rose-500/25"
                >
                  Flag Personal Data Breach (Start 72h)
                </button>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {inc.dpbi_status === "pending" && (
                    <button
                      onClick={() =>
                        updateBreachReport(
                          { dpbi_status: "initial_sent" },
                          `DPBI initial intimation recorded for ${inc.incident_id}.`
                        )
                      }
                      className="flex-1 py-1.5 px-2 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300"
                    >
                      Initial Intimation
                    </button>
                  )}
                  {inc.dpbi_status !== "detailed_sent" && (
                    <button
                      onClick={() =>
                        updateBreachReport(
                          { dpbi_status: "detailed_sent" },
                          `DPBI 72h detailed report recorded for ${inc.incident_id}.`
                        )
                      }
                      className="flex-1 py-1.5 px-2 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300"
                    >
                      72h Detailed Sent
                    </button>
                  )}
                  {!inc.data_principal_notified_at && (
                    <button
                      onClick={() =>
                        updateBreachReport(
                          { mark_principals_notified: true },
                          `Affected Data Principals notification timestamp logged for ${inc.incident_id}.`
                        )
                      }
                      className="w-full py-1.5 px-2 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300"
                    >
                      Mark Data Principals Notified
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Containment Actions */}
        {!isResolved && (
          <div className="space-y-2.5">
            <div className="text-xs font-medium uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
              Signed Typed Containment Actions (No Arbitrary Shell)
            </div>
            <div className="flex flex-wrap gap-2">
              {inc.recommended_actions.map((act) => (
                <button
                  key={act}
                  onClick={() => openActionModal(act)}
                  className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition ${
                    act === "isolate_host" || act === "stop_service" || act === "disable_user"
                      ? "bg-rose-500/15 border-rose-500/40 text-rose-300 hover:bg-rose-500/25"
                      : "bg-sky-500/15 border-sky-500/30 text-sky-300 hover:bg-sky-500/25"
                  }`}
                >
                  Approve &amp; Run: {act}
                </button>
              ))}
            </div>
          </div>
        )}

        {pendingAction && (
          <div className="p-4 rounded-xl bg-rose-950/30 border border-rose-500/40 space-y-3 text-xs">
            <div className="font-semibold text-rose-200">
              Confirm Target for <code className="font-mono">{pendingAction}</code> on{" "}
              <code className="font-mono">{inc.hostname}</code>
            </div>
            <p className="text-slate-300">
              Protected databases, core system services, root/Administrator accounts, and OS directories are blocked by agent safety rails.
            </p>
            {pendingAction !== "isolate_host" && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <input
                  value={targetValue}
                  onChange={(e) => setTargetValue(e.target.value)}
                  placeholder={
                    pendingAction === "block_ip"
                      ? "Attacker IP (e.g. 203.0.113.10)"
                      : pendingAction === "kill_process"
                      ? "Process PID (e.g. 4821)"
                      : pendingAction === "quarantine_file"
                      ? "Full file path"
                      : pendingAction === "disable_user"
                      ? "Username to disable"
                      : "Service name to stop"
                  }
                  className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white font-mono"
                />
                {pendingAction === "kill_process" && (
                  <input
                    value={expectedName}
                    onChange={(e) => setExpectedName(e.target.value)}
                    placeholder="Expected process name (e.g. xmrig)"
                    className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white font-mono"
                  />
                )}
              </div>
            )}
            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={verifiedCheck}
                onChange={(e) => setVerifiedCheck(e.target.checked)}
                className="accent-rose-500"
              />
              I have independently verified this target and approve executing this containment action.
            </label>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={confirmPendingAction}
                disabled={!verifiedCheck || (pendingAction !== "isolate_host" && !targetValue.trim())}
                className="px-3.5 py-1.5 rounded-lg bg-rose-500/25 border border-rose-500/50 text-rose-200 font-medium disabled:opacity-40"
              >
                Sign &amp; Execute
              </button>
              <button
                type="button"
                onClick={() => setPendingAction(null)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
