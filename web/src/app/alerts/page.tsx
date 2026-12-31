"use client";

import { useEffect, useState } from "react";
import { Bell, Mail, Pencil, Plus, Save, Send, ShieldCheck, Trash2, UserX, X } from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { Contact, Severity } from "@/lib/types";

export default function AlertsPage() {
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [role, setRole] = useState("");
  const [email, setEmail] = useState("");
  const [whatsapp, setWhatsapp] = useState("");
  const [telegram, setTelegram] = useState("");
  const [slack, setSlack] = useState("");
  const [minSeverity, setMinSeverity] = useState<Severity>("high");
  const [consentAck, setConsentAck] = useState(false);
  const [consentLang, setConsentLang] = useState("en");
  const [error, setError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [testResults, setTestResults] = useState<
    Array<{ contact_id?: string; destination: string; channel: string; status: string; error?: string | null }> | null
  >(null);

  const load = async () => {
    const r = await fetch("/api/wardknox/contacts");
    const d = await r.json();
    setContacts(d.contacts ?? []);
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setRole("");
    setEmail("");
    setWhatsapp("");
    setTelegram("");
    setSlack("");
    setMinSeverity("high");
    setConsentAck(false);
    setError(null);
  };

  const startEdit = (c: Contact) => {
    setEditingId(c.contact_id);
    setName(c.name);
    setRole(c.role || "");
    setEmail(c.email || "");
    setWhatsapp(c.whatsapp_number || "");
    setTelegram(c.telegram_chat_id || "");
    setSlack(c.slack_webhook_url || "");
    setMinSeverity(c.min_severity);
    setConsentAck(true);
    setError(null);
  };

  const submitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!name.trim()) return;

    if (editingId) {
      const r = await fetch(`/api/wardknox/contacts/${editingId}`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          role: role.trim() || "On-Call",
          email: email.trim(),
          whatsapp_number: whatsapp.trim(),
          telegram_chat_id: telegram.trim(),
          slack_webhook_url: slack.trim(),
          min_severity: minSeverity,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setError(d.error || "Failed to update contact");
        return;
      }
      resetForm();
      load();
      return;
    }

    if (!consentAck) {
      setError("DPDP Sec. 6 requires explicit consent acknowledgment before storing contact details.");
      return;
    }
    const r = await fetch("/api/wardknox/contacts", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name,
        role,
        email: email || undefined,
        whatsapp_number: whatsapp || undefined,
        telegram_chat_id: telegram || undefined,
        slack_webhook_url: slack || undefined,
        min_severity: minSeverity,
        consent_acknowledged: consentAck,
        consent_language: consentLang,
      }),
    });
    const d = await r.json();
    if (!r.ok) {
      setError(d.error || "Failed to save contact");
      return;
    }
    resetForm();
    load();
  };

  const withdrawConsent = async (id: string) => {
    await fetch(`/api/wardknox/contacts/${id}/withdraw-consent`, { method: "POST" });
    load();
  };

  const remove = async (id: string) => {
    await fetch(`/api/wardknox/contacts/${id}`, { method: "DELETE" });
    load();
  };

  const testAlert = async () => {
    setTesting(true);
    setError(null);
    setTestResults(null);
    try {
      const r = await fetch("/api/wardknox/alerts/test", { method: "POST" });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setError(d.error || "Test alert request failed.");
        return;
      }
      setTestResults(d.deliveries ?? []);
    } catch {
      setError("Network error or timeout calling /api/wardknox/alerts/test.");
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Contact List &amp; Real-Time Alerts</h1>
          <p className="text-sm text-slate-400 mt-1">
            Only <strong className="text-emerald-300">consented</strong> contacts receive alerts. Outbound payloads redact Aadhaar, PAN, emails, phones, and secrets (DPDP Rule 6 / Sec. 6).
          </p>
        </div>
        <button
          onClick={testAlert}
          disabled={testing}
          className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2 disabled:opacity-50"
        >
          <Send className="w-4 h-4" />
          {testing ? "Sending Test Alert…" : "Send Test Alert to Consented Contacts"}
        </button>
      </div>

      {testResults && (
        <div
          className={`rounded-xl border p-4 space-y-2 text-xs ${
            testResults.length > 0 && testResults.every((d) => d.status === "sent")
              ? "bg-emerald-500/10 border-emerald-500/30"
              : "bg-amber-500/10 border-amber-500/30"
          }`}
        >
          <div className="font-semibold text-white">
            {testResults.length === 0
              ? "No enabled consented contacts found to deliver to."
              : `Test alert processed (${testResults.length} channel delivery result(s)):`}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {testResults.map((d, i) => (
              <div key={i} className="px-3 py-2 rounded bg-obsidian-950/70 border border-slate-800 space-y-1">
                <div className="flex justify-between gap-2">
                  <span className="truncate">
                    {d.destination} · <strong className="uppercase text-sky-300">{d.channel}</strong>
                  </span>
                  <span className={`font-mono ${d.status === "sent" ? "text-emerald-300" : "text-rose-300"}`}>
                    {d.status}
                  </span>
                </div>
                {d.error && <div className="text-[11px] text-rose-300 break-all">{d.error}</div>}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form
          onSubmit={submitForm}
          className="lg:col-span-4 rounded-xl bg-obsidian-900 border border-slate-800 p-5 space-y-3 h-fit"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold text-white flex items-center gap-2">
              {editingId ? (
                <>
                  <Pencil className="w-4 h-4 text-sky-400" /> Edit POC Contact
                </>
              ) : (
                <>
                  <Plus className="w-4 h-4 text-emerald-400" /> Add Alert Contact
                </>
              )}
            </h2>
            {editingId && (
              <button
                type="button"
                onClick={resetForm}
                className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1"
              >
                <X className="w-3.5 h-3.5" /> Cancel
              </button>
            )}
          </div>
          {error && (
            <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Full name or team"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <input
            value={role}
            onChange={(e) => setRole(e.target.value)}
            placeholder="Role (e.g. On-Call Engineer)"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="Email (SMTP)"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <input
            value={whatsapp}
            onChange={(e) => setWhatsapp(e.target.value)}
            placeholder="WhatsApp Number (e.g. +919876543210)"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <input
            value={telegram}
            onChange={(e) => setTelegram(e.target.value)}
            placeholder="Telegram Chat ID (optional)"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <input
            value={slack}
            onChange={(e) => setSlack(e.target.value)}
            placeholder="Slack Webhook URL (https:// only)"
            className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="text-xs text-slate-400 block mb-1">Min Severity</label>
              <select
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as Severity)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
              >
                <option value="info">Info+</option>
                <option value="low">Low+</option>
                <option value="medium">Medium+</option>
                <option value="high">High+</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Notice Language</label>
              <select
                value={consentLang}
                onChange={(e) => setConsentLang(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
              >
                <option value="en">English (en)</option>
                <option value="hi">हिन्दी (hi)</option>
              </select>
            </div>
          </div>

          {!editingId && (
            <label className="flex items-start gap-2 text-[11px] text-slate-300 bg-obsidian-950 border border-slate-800 rounded-lg p-3 cursor-pointer">
              <input
                type="checkbox"
                checked={consentAck}
                onChange={(e) => setConsentAck(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>DPDP Sec. 6 Consent:</strong> Principal received Privacy Notice{" "}
                <code className="text-emerald-300">v1.0-2026</code> and explicitly consented to storing contact details solely for security incident alerting. Consent may be withdrawn anytime.
              </span>
            </label>
          )}

          <button
            type="submit"
            className={`w-full py-2.5 rounded-lg text-sm font-medium border inline-flex items-center justify-center gap-2 ${
              editingId
                ? "bg-sky-500/20 text-sky-300 border-sky-500/40 hover:bg-sky-500/30"
                : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/30"
            }`}
          >
            {editingId ? (
              <>
                <Save className="w-4 h-4" /> Save Changes
              </>
            ) : (
              "Save Consented Contact"
            )}
          </button>
        </form>

        <div className="lg:col-span-8 space-y-3">
          {contacts.length === 0 ? (
            <div className="p-8 rounded-xl bg-obsidian-900 border border-dashed border-slate-800 text-center text-sm text-slate-400">
              No alert contacts configured yet. Add a consented responder on the left to receive real-time Email, Telegram, Slack, or Webhook alerts.
            </div>
          ) : contacts.map((c) => {
            const withdrawn = c.consent_status === "withdrawn" || !c.enabled;
            return (
              <div
                key={c.contact_id}
                className={`rounded-xl bg-obsidian-900 border p-5 flex flex-wrap items-start justify-between gap-4 ${
                  withdrawn ? "border-amber-500/40 opacity-75" : "border-slate-800"
                }`}
              >
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Bell className="w-4 h-4 text-emerald-400" />
                    <span className="font-semibold text-white">{c.name}</span>
                    <span className="text-xs text-slate-400">· {c.role}</span>
                    <SeverityBadge severity={c.min_severity} />
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-medium border inline-flex items-center gap-1 ${
                        withdrawn
                          ? "bg-amber-500/10 text-amber-300 border-amber-500/30"
                          : "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                      }`}
                    >
                      <ShieldCheck className="w-3 h-3" />
                      {withdrawn ? "Consent Withdrawn" : `Consented (${c.consent_notice_version ?? "v1.0-2026"})`}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-2 text-xs text-slate-300">
                    {c.email && (
                      <span className="px-2 py-1 rounded bg-obsidian-950 border border-slate-800 inline-flex items-center gap-1.5">
                        <Mail className="w-3.5 h-3.5 text-sky-400" /> {c.email}
                      </span>
                    )}
                    {c.whatsapp_number && (
                      <span className="px-2 py-1 rounded bg-obsidian-950 border border-emerald-500/30 text-emerald-300">
                        WhatsApp: {c.whatsapp_number}
                      </span>
                    )}
                    {c.telegram_chat_id && (
                      <span className="px-2 py-1 rounded bg-obsidian-950 border border-slate-800">
                        Telegram: {c.telegram_chat_id}
                      </span>
                    )}
                    {c.slack_webhook_url && (
                      <span className="px-2 py-1 rounded bg-obsidian-950 border border-slate-800">
                        Slack webhook configured
                      </span>
                    )}
                    {c.generic_webhook_url && (
                      <span className="px-2 py-1 rounded bg-obsidian-950 border border-slate-800">
                        HMAC Webhook configured
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => startEdit(c)}
                    className="px-2.5 py-1.5 rounded-lg text-xs text-sky-300 border border-sky-500/30 bg-sky-500/10 hover:bg-sky-500/20 inline-flex items-center gap-1"
                    title="Edit POC contact details"
                  >
                    <Pencil className="w-3.5 h-3.5" /> Edit
                  </button>
                  {!withdrawn && (
                    <button
                      onClick={() => withdrawConsent(c.contact_id)}
                      className="px-2.5 py-1.5 rounded-lg text-xs text-amber-300 border border-amber-500/30 bg-amber-500/10 hover:bg-amber-500/20 inline-flex items-center gap-1"
                      title="DPDP Sec. 6(4) — Withdraw consent"
                    >
                      <UserX className="w-3.5 h-3.5" /> Withdraw
                    </button>
                  )}
                  <button
                    onClick={() => remove(c.contact_id)}
                    className="p-2 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition"
                    title="Erase contact PII (DPDP Sec. 12 / GDPR Art. 17)"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
