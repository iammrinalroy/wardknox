"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  Download,
  FileText,
  Globe2,
  Languages,
  MessageSquareWarning,
  Scale,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import type {
  ComplianceStatus,
  ConsentRecord,
  DsrRequest,
  Grievance,
  RopaEntry,
} from "@/lib/types";

const STANDARDS_MATRIX = [
  {
    framework: "India DPDP Act 2023 & Rules 2025",
    controls:
      "Sec. 5-6 Notice & Consent Ledger, Sec. 11-14 DSR/Nomination, Rule 6 Safeguards, Rule 7 72h DPBI Breach Tracker, Rule 8 >=365d Log Retention, Rule 14(3) 90d Grievance SLA",
    status: "Implemented",
  },
  {
    framework: "CERT-In Directions 2022 (India)",
    controls:
      "6-hour high/critical incident reporting countdown, tamper-evident audit logs, structured JSON breach export",
    status: "Implemented",
  },
  {
    framework: "GDPR (EU 2016/679)",
    controls:
      "Art. 5 Data Minimization (PII Redaction), Art. 7 Consent, Art. 15-20 DSR & JSON Portability, Art. 30 RoPA, Art. 33-34 72h Breach Workflow, Ch. V Cross-Border LLM Guard",
    status: "Implemented",
  },
  {
    framework: "ISO/IEC 27001:2022 & 27701",
    controls:
      "Bearer/API key auth, constant-time token checks, Ed25519 signed commands, SHA-256 hash-chained audit log, SSRF & CORS controls",
    status: "Implemented",
  },
  {
    framework: "SOC 2 Type II & NIST CSF 2.0",
    controls:
      "Monitor-first safety rails, kill switch, reversible undo handles, least-privilege allowlist diagnostics, immutable audit verification",
    status: "Implemented",
  },
];

export default function CompliancePage() {
  const [status, setStatus] = useState<ComplianceStatus | null>(null);
  const [consents, setConsents] = useState<ConsentRecord[]>([]);
  const [dsr, setDsr] = useState<DsrRequest[]>([]);
  const [grievances, setGrievances] = useState<Grievance[]>([]);
  const [ropa, setRopa] = useState<RopaEntry[]>([]);
  const [noticeLang, setNoticeLang] = useState<"en" | "hi">("en");
  const [feedback, setFeedback] = useState<string | null>(null);

  // Forms
  const [dsrEmail, setDsrEmail] = useState("");
  const [dsrType, setDsrType] = useState<DsrRequest["request_type"]>("access");
  const [dsrDetail, setDsrDetail] = useState("");
  const [dsrNominee, setDsrNominee] = useState("");

  const [grvEmail, setGrvEmail] = useState("");
  const [grvCat, setGrvCat] = useState("privacy_notice");
  const [grvDesc, setGrvDesc] = useState("");

  const [exportEmail, setExportEmail] = useState("");

  const loadAll = async () => {
    const [st, cn, ds, gr, rp] = await Promise.all([
      fetch("/api/wardknox/compliance/status").then((r) => r.json()),
      fetch("/api/wardknox/compliance/consents").then((r) => r.json()),
      fetch("/api/wardknox/compliance/dsr").then((r) => r.json()),
      fetch("/api/wardknox/compliance/grievances").then((r) => r.json()),
      fetch("/api/wardknox/compliance/ropa").then((r) => r.json()),
    ]);
    setStatus(st);
    setConsents(cn.consents ?? []);
    setDsr(ds.requests ?? []);
    setGrievances(gr.grievances ?? []);
    setRopa(rp.entries ?? []);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const withdrawConsent = async (id: string) => {
    await fetch(`/api/wardknox/compliance/consents/${id}/withdraw`, {
      method: "POST",
    });
    setFeedback(`Consent record ${id} withdrawn (DPDP Sec. 6(4)).`);
    loadAll();
  };

  const submitDsr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dsrEmail.trim()) return;
    await fetch("/api/wardknox/compliance/dsr", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        principal_email: dsrEmail,
        request_type: dsrType,
        detail: dsrDetail,
        nominee_name: dsrType === "nomination" ? dsrNominee : undefined,
      }),
    });
    setDsrEmail("");
    setDsrDetail("");
    setDsrNominee("");
    setFeedback("Data Principal Rights Request logged with 30-day GDPR/DPDP internal SLA.");
    loadAll();
  };

  const updateDsrStatus = async (id: string, nextStatus: DsrRequest["status"]) => {
    await fetch(`/api/wardknox/compliance/dsr/${id}/status`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: nextStatus }),
    });
    setFeedback(`DSR ${id} updated to ${nextStatus}.`);
    loadAll();
  };

  const downloadExport = async () => {
    if (!exportEmail.trim()) return;
    const r = await fetch(
      `/api/wardknox/compliance/dsr/export/${encodeURIComponent(exportEmail.trim())}`
    );
    const data = await r.json();
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `dpdp-export-${exportEmail.trim()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setFeedback(`Data portability export downloaded for ${exportEmail.trim()}.`);
  };

  const submitGrievance = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!grvEmail.trim() || !grvDesc.trim()) return;
    await fetch("/api/wardknox/compliance/grievances", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        complainant_email: grvEmail,
        category: grvCat,
        description: grvDesc,
      }),
    });
    setGrvEmail("");
    setGrvDesc("");
    setFeedback("Grievance registered under DPDP Sec. 13 & Rule 14(3) SLA.");
    loadAll();
  };

  const resolveGrievance = async (id: string) => {
    await fetch(`/api/wardknox/compliance/grievances/${id}/status`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: "resolved" }),
    });
    setFeedback(`Grievance ${id} marked resolved.`);
    loadAll();
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">
            DPDP Act (India) &amp; Global Privacy Center
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Unified governance for India&apos;s DPDP Act 2023 &amp; Rules 2025, CERT-In 2022, GDPR, ISO/IEC 27001/27701, SOC 2, and NIST CSF 2.0.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-medium">
            Residency: {status?.residency_region ?? "IN"}
          </span>
          <span className="px-2.5 py-1 rounded-full bg-sky-500/10 border border-sky-500/30 text-sky-300 font-medium">
            Log Retention: {status?.security_log_retention_days ?? 365}d (Rule 8)
          </span>
        </div>
      </div>

      {feedback && (
        <div className="px-4 py-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-sm text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1">
          <div className="flex items-center gap-2 text-emerald-400 font-semibold">
            <Globe2 className="w-4 h-4" /> Cross-Border LLM Guard
          </div>
          <div className="text-lg font-semibold text-white">
            {status?.allow_cross_border_llm ? "Allowed (Consented)" : "Blocked (Local Only)"}
          </div>
          <div className="text-slate-400">DPDP Sec. 16 &amp; GDPR Ch. V</div>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1">
          <div className="flex items-center gap-2 text-sky-400 font-semibold">
            <Database className="w-4 h-4" /> Security Log Retention
          </div>
          <div className="text-lg font-semibold text-white">
            {status?.security_log_retention_days ?? 365} Days Min
          </div>
          <div className="text-slate-400">DPDP Rule 8 · Exempt from erasure</div>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1">
          <div className="flex items-center gap-2 text-amber-400 font-semibold">
            <UserCheck className="w-4 h-4" /> Pending Regulatory Items
          </div>
          <div className="text-lg font-semibold text-white">
            {status?.metrics.pending_cert_in ?? 0} CERT-In · {status?.metrics.pending_dpbi ?? 0} DPBI
          </div>
          <div className="text-slate-400">6h CERT-In / 72h DPBI &amp; GDPR</div>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800 space-y-1">
          <div className="flex items-center gap-2 text-indigo-400 font-semibold">
            <Scale className="w-4 h-4" /> Published DPO / Grievance
          </div>
          <div className="text-sm font-semibold text-white truncate">
            {status?.dpo.email ?? "dpo@company.example"}
          </div>
          <div className="text-slate-400">
            SLA: {status?.grievance_sla_days ?? 30}d (Rule 14 max 90d)
          </div>
        </div>
      </div>

      {/* Multilingual Privacy Notice (DPDP Rule 3) */}
      <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <Languages className="w-4 h-4 text-emerald-400" />
            Privacy Notice ({status?.privacy_notice_version ?? "v1.0-2026"}) — DPDP Rule 3 / GDPR Art. 13
          </h2>
          <div className="inline-flex rounded-lg border border-slate-700 overflow-hidden text-xs">
            <button
              onClick={() => setNoticeLang("en")}
              className={`px-3 py-1 ${noticeLang === "en" ? "bg-emerald-500/20 text-emerald-300" : "text-slate-400"}`}
            >
              English
            </button>
            <button
              onClick={() => setNoticeLang("hi")}
              className={`px-3 py-1 ${noticeLang === "hi" ? "bg-emerald-500/20 text-emerald-300" : "text-slate-400"}`}
            >
              हिन्दी
            </button>
          </div>
        </div>
        {noticeLang === "en" ? (
          <p className="text-xs text-slate-300 leading-relaxed">
            Wardknox processes (a) on-call contact details strictly with explicit consent to deliver security alerts and regulatory breach notifications, and (b) minimized server security telemetry (with automatic Aadhaar, PAN, GSTIN, phone, email, UPI, card, JWT, and secret redaction) to protect systems from cyberattacks. Security and audit logs are retained for at least 365 days under DPDP Rules 2025 Rule 8. Cross-border cloud LLM transfers are disabled by default. You may access, correct, erase, nominate (Sec. 14), withdraw consent anytime, or raise a grievance with our DPO ({status?.dpo.email ?? "dpo@company.example"}) or the Data Protection Board of India (DPBI).
          </p>
        ) : (
          <p className="text-xs text-slate-300 leading-relaxed">
            सेंटिनल (Wardknox) (क) सुरक्षा अलर्ट और नियामक उल्लंघन सूचनाएं भेजने के लिए स्पष्ट सहमति के साथ ऑन-कॉल संपर्क विवरण, और (ख) साइबर हमलों से सर्वरों की रक्षा के लिए न्यूनतम सुरक्षा टेलीमेट्री (आधार, पैन, जीएसटीआईएन, फोन, ईमेल, यूपीआई, कार्ड, और पासवर्ड की स्वतः गोपनीयता/रेडैक्शन के साथ) प्रोसेस करता है। DPDP नियम 2025 के नियम 8 के तहत सुरक्षा और ऑडिट लॉग कम से कम 365 दिनों तक सुरक्षित रखे जाते हैं। सीमा-पार क्लाउड LLM ट्रांसफ़र डिफ़ॉल्ट रूप से बंद है। आप किसी भी समय डेटा एक्सेस, सुधार, मिटाने (Erasure), नामांकन (धारा 14), सहमति वापसी, या हमारे DPO ({status?.dpo.email ?? "dpo@company.example"}) एवं भारतीय डेटा संरक्षण बोर्ड (DPBI) से शिकायत कर सकते हैं।
          </p>
        )}
      </section>

      {/* Consent Ledger */}
      <section className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            Verifiable Consent Ledger (DPDP Sec. 6 &amp; GDPR Art. 7)
          </h2>
          <span className="text-xs text-slate-400">
            {status?.metrics.active_consents ?? 0} active consents
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-obsidian-950/70 uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-4 py-3">Principal</th>
                <th className="text-left px-4 py-3">Purpose</th>
                <th className="text-left px-4 py-3">Basis / Notice</th>
                <th className="text-left px-4 py-3">Lang</th>
                <th className="text-left px-4 py-3">Status</th>
                <th className="text-right px-4 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {consents.map((c) => (
                <tr key={c.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3">
                    <div className="text-slate-100 font-medium">{c.principal_name}</div>
                    <div className="text-slate-500 font-mono">{c.principal_id}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-sky-300">{c.purpose}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {c.lawful_basis} · {c.notice_version}
                  </td>
                  <td className="px-4 py-3 uppercase text-slate-400">{c.language}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`px-2 py-0.5 rounded-full border ${
                        c.status === "granted"
                          ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                          : "bg-amber-500/10 text-amber-300 border-amber-500/30"
                      }`}
                    >
                      {c.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {c.status === "granted" && (
                      <button
                        onClick={() => withdrawConsent(c.id)}
                        className="px-2.5 py-1 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 hover:bg-amber-500/20"
                      >
                        Withdraw
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* DSR & Grievance Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-5 space-y-4">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <FileText className="w-4 h-4 text-sky-400" />
            Data Principal Rights Requests (DSR — DPDP Sec. 11–14)
          </h2>

          <div className="flex gap-2">
            <input
              value={exportEmail}
              onChange={(e) => setExportEmail(e.target.value)}
              placeholder="Principal email for JSON export"
              className="flex-1 px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
            />
            <button
              onClick={downloadExport}
              className="px-3 py-2 rounded-lg text-xs bg-sky-500/15 border border-sky-500/30 text-sky-300 hover:bg-sky-500/25 inline-flex items-center gap-1"
            >
              <Download className="w-3.5 h-3.5" /> Export JSON
            </button>
          </div>

          <form onSubmit={submitDsr} className="space-y-2 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                type="email"
                value={dsrEmail}
                onChange={(e) => setDsrEmail(e.target.value)}
                placeholder="Principal email"
                className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              />
              <select
                value={dsrType}
                onChange={(e) => setDsrType(e.target.value as DsrRequest["request_type"])}
                className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              >
                <option value="access">Access (Sec. 11)</option>
                <option value="correction">Correction (Sec. 12)</option>
                <option value="erasure">Erasure (Sec. 12)</option>
                <option value="nomination">Nomination (Sec. 14)</option>
                <option value="portability">Portability (GDPR Art. 20)</option>
              </select>
            </div>
            {dsrType === "nomination" && (
              <input
                value={dsrNominee}
                onChange={(e) => setDsrNominee(e.target.value)}
                placeholder="Nominee full name (DPDP Sec. 14)"
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              />
            )}
            <input
              value={dsrDetail}
              onChange={(e) => setDsrDetail(e.target.value)}
              placeholder="Request details"
              className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
            />
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-medium"
            >
              Log DSR Request (30-Day SLA)
            </button>
          </form>

          <div className="space-y-2 text-xs">
            {dsr.map((r) => (
              <div key={r.request_id} className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-sky-300">{r.request_id}</span>
                  <span className="uppercase text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                    {r.request_type}
                  </span>
                  <span className="ml-auto text-amber-300">{r.status}</span>
                </div>
                <div className="text-slate-200">{r.principal_email}</div>
                <div className="text-slate-400">{r.detail}</div>
                {r.status !== "completed" && (
                  <button
                    onClick={() => updateDsrStatus(r.request_id, "completed")}
                    className="mt-1 px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300"
                  >
                    Mark Completed
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl bg-obsidian-900 border border-slate-800 p-5 space-y-4">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <MessageSquareWarning className="w-4 h-4 text-amber-400" />
            Grievance Redressal (DPDP Sec. 13 &amp; Rule 14(3))
          </h2>

          <form onSubmit={submitGrievance} className="space-y-2 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                type="email"
                value={grvEmail}
                onChange={(e) => setGrvEmail(e.target.value)}
                placeholder="Complainant email"
                className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              />
              <select
                value={grvCat}
                onChange={(e) => setGrvCat(e.target.value)}
                className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
              >
                <option value="privacy_notice">Privacy Notice</option>
                <option value="consent">Consent / Withdrawal</option>
                <option value="breach_delay">Breach Notification Delay</option>
                <option value="retention">Log Retention</option>
                <option value="cross_border">Cross-Border Transfer</option>
                <option value="other">Other</option>
              </select>
            </div>
            <textarea
              required
              value={grvDesc}
              onChange={(e) => setGrvDesc(e.target.value)}
              rows={2}
              placeholder="Describe the privacy grievance"
              className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-white"
            />
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-300 font-medium"
            >
              Register Grievance (Max 90d Statutory SLA)
            </button>
          </form>

          <div className="space-y-2 text-xs">
            {grievances.map((g) => (
              <div key={g.ticket_id} className="p-3 rounded-lg bg-obsidian-950 border border-slate-800 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-amber-300">{g.ticket_id}</span>
                  <span className="text-slate-400">{g.category}</span>
                  <span className="ml-auto text-emerald-300">{g.status}</span>
                </div>
                <div className="text-slate-200">{g.complainant_email}</div>
                <div className="text-slate-400">{g.description}</div>
                <div className="text-[11px] text-slate-500">
                  Due: {new Date(g.due_at).toLocaleDateString()} · Assigned: {g.assigned_to}
                </div>
                {g.status !== "resolved" && (
                  <button
                    onClick={() => resolveGrievance(g.ticket_id)}
                    className="mt-1 px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300"
                  >
                    Mark Resolved
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Record of Processing Activities (GDPR Art. 30) */}
      <section className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="font-semibold text-white">
            Record of Processing Activities (RoPA — GDPR Art. 30 &amp; DPDP Transparency)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-obsidian-950/70 uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-4 py-3">Activity</th>
                <th className="text-left px-4 py-3">Role</th>
                <th className="text-left px-4 py-3">Residency</th>
                <th className="text-left px-4 py-3">Retention</th>
                <th className="text-left px-4 py-3">Safeguards</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ropa.map((e) => (
                <tr key={e.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3">
                    <div className="font-medium text-white">{e.activity_name}</div>
                    <div className="text-slate-400 mt-0.5">{e.lawful_basis}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-sky-300">{e.role}</td>
                  <td className="px-4 py-3 text-emerald-300">{e.residency_region}</td>
                  <td className="px-4 py-3 text-slate-300">{e.retention_policy}</td>
                  <td className="px-4 py-3 text-slate-400">{e.safeguards}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Global Standards Matrix */}
      <section className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="font-semibold text-white">Global Standards &amp; Regulatory Control Matrix</h2>
        </div>
        <div className="divide-y divide-slate-800/70 text-xs">
          {STANDARDS_MATRIX.map((row) => (
            <div key={row.framework} className="px-5 py-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-4xl">
                <div className="font-semibold text-white">{row.framework}</div>
                <div className="text-slate-400">{row.controls}</div>
              </div>
              <span className="px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-medium">
                {row.status}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
