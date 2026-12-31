"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Database, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import type { AuditEntry } from "@/lib/types";

interface VerifyResult {
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  checked_at: string;
}

export default function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    fetch("/api/wardknox/audit")
      .then((r) => r.json())
      .then((d) => setEntries(d.entries ?? []))
      .catch(() => {});
  }, []);

  const runVerify = async () => {
    setChecking(true);
    try {
      const r = await fetch("/api/wardknox/audit/verify");
      setVerify(await r.json());
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Tamper-Evident Audit Log &amp; Integrity</h1>
          <p className="text-sm text-slate-400 mt-1">
            Every enrollment, consent grant/withdrawal, DSR, rule toggle, alert dispatch, diagnostic check, and containment action is SHA-256 hash-chained.
          </p>
        </div>
        <button
          onClick={runVerify}
          disabled={checking}
          className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2 disabled:opacity-50"
        >
          <ShieldCheck className="w-4 h-4" />
          {checking ? "Verifying Chain…" : "Verify Hash-Chain Integrity"}
        </button>
      </div>

      {verify && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center gap-3 ${
            verify.valid
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
              : "bg-rose-500/10 border-rose-500/30 text-rose-300"
          }`}
        >
          {verify.valid ? (
            <CheckCircle2 className="w-5 h-5 shrink-0" />
          ) : (
            <ShieldAlert className="w-5 h-5 shrink-0" />
          )}
          <div>
            <strong>
              {verify.valid
                ? `Hash chain intact — ${verify.total_entries} entries verified from GENESIS.`
                : `Chain integrity failure detected at entry #${verify.broken_at_id}!`}
            </strong>
            <div className="text-slate-400 mt-0.5">
              Checked at {new Date(verify.checked_at).toLocaleString()}
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1 min-w-0 break-words">
          <div className="flex items-center gap-2 text-emerald-400 font-semibold">
            <Lock className="w-4 h-4 shrink-0" /> Hash-Chain Integrity (SOC 2 / ISO 27001)
          </div>
          <p className="text-slate-400 leading-relaxed">
            Each row hashes <code className="break-all">prev_hash | actor | action | target | detail</code> with automatic PII redaction so historical edits are immediately detectable.
          </p>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1 min-w-0 break-words">
          <div className="flex items-center gap-2 text-sky-400 font-semibold">
            <Database className="w-4 h-4 shrink-0" /> DPDP Rules 2025 Rule 8 Retention
          </div>
          <p className="text-slate-400 leading-relaxed">
            ClickHouse events &amp; audit logs enforce a <strong>365-day minimum</strong> retention TTL (even after data principal erasure requests), plus Aadhaar, PAN, email, and secret redaction.
          </p>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1 min-w-0 break-words">
          <div className="flex items-center gap-2 text-amber-400 font-semibold">
            <Clock className="w-4 h-4 shrink-0" /> CERT-In 6h &amp; DPBI 72h Windows
          </div>
          <p className="text-slate-400 leading-relaxed">
            High/critical incidents attach a 6-hour CERT-In tracker. Personal data breaches additionally trigger the 72-hour DPBI / GDPR Art. 33 reporting workflow.
          </p>
        </div>
      </div>

      <div className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-x-auto">
        <table className="w-full min-w-[680px] text-xs">
          <thead className="bg-obsidian-950/70 uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="text-left px-4 py-3">#</th>
              <th className="text-left px-4 py-3">Actor</th>
              <th className="text-left px-4 py-3">Action</th>
              <th className="text-left px-4 py-3">Target</th>
              <th className="text-left px-4 py-3">Detail</th>
              <th className="text-left px-4 py-3">Chain Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 font-mono">
            {entries.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center font-sans text-sm text-slate-400">
                  No audit events logged yet. Actions like rule edits, enrollments, consents, and diagnostics will appear here.
                </td>
              </tr>
            ) : entries.map((e) => (
              <tr key={e.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-3 text-slate-500">{e.id}</td>
                <td className="px-4 py-3 text-sky-300">{e.actor}</td>
                <td className="px-4 py-3 text-emerald-300">{e.action}</td>
                <td className="px-4 py-3 text-slate-200">{e.target}</td>
                <td className="px-4 py-3 font-sans text-slate-300">{e.detail}</td>
                <td className="px-4 py-3 text-slate-500">{e.entry_hash.slice(0, 14)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
