"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, ChevronLeft, ChevronRight, RefreshCw, Search } from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import type { Incident, IncidentStatus, Severity } from "@/lib/types";

const PAGE_SIZE = 20;

export default function IncidentsListPage() {
  const router = useRouter();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | IncidentStatus>("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [page, setPage] = useState(1);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const r = await fetch("/api/wardknox/incidents", { cache: "no-store" });
      const d = await r.json();
      setIncidents(d.incidents ?? []);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    const anyRunning = incidents.some((i) => i.investigation_status === "in_progress");
    if (!anyRunning) return;
    const t = setInterval(() => load(true), 4000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidents]);

  const counts = useMemo(() => {
    const c = { total: incidents.length, open: 0, investigating: 0, contained: 0, resolved: 0 };
    for (const i of incidents) {
      if (i.status in c) c[i.status]++;
    }
    return c;
  }, [incidents]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter !== "all" && inc.status !== statusFilter) return false;
      if (severityFilter !== "all" && inc.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        inc.title.toLowerCase().includes(q) ||
        inc.incident_id.toLowerCase().includes(q) ||
        inc.hostname.toLowerCase().includes(q) ||
        inc.rule_id.toLowerCase().includes(q)
      );
    });
  }, [incidents, query, statusFilter, severityFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [query, statusFilter, severityFilter]);

  const verdictBadge = (inc: Incident) => {
    if (inc.investigation_status === "in_progress") {
      return (
        <span className="inline-flex items-center gap-1 whitespace-nowrap px-2 py-0.5 rounded-full text-[10px] font-medium bg-sky-500/15 text-sky-300 border border-sky-500/30 animate-pulse">
          Investigating (R{inc.investigation_rounds ?? 0})
        </span>
      );
    }
    const v = inc.investigation_verdict;
    if (!v) return <span className="text-slate-600 text-[11px]">—</span>;
    const cls =
      v === "confirmed_threat" || v === "likely_threat"
        ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
        : v === "likely_benign"
        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
        : "bg-amber-500/15 text-amber-300 border-amber-500/30";
    return (
      <span className={`whitespace-nowrap px-2 py-0.5 rounded-full text-[10px] font-medium uppercase border ${cls}`}>
        {v.replace("_", " ")}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Incidents &amp; AI Analyst Triage</h1>
          <p className="text-sm text-slate-400 mt-1">
            Click any incident row to view the full AI investigation report, forensic timeline, regulatory workflow, and containment actions.
          </p>
        </div>
        <button
          onClick={() => load()}
          className="px-3.5 py-2 rounded-lg text-xs font-medium bg-obsidian-900 border border-slate-700 text-slate-200 hover:bg-slate-800 inline-flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Quick status summary bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: "Total Incidents", val: counts.total, cls: "text-white", filter: "all" as const },
          { label: "Open", val: counts.open, cls: "text-rose-300", filter: "open" as const },
          { label: "Investigating", val: counts.investigating, cls: "text-sky-300", filter: "investigating" as const },
          { label: "Resolved", val: counts.resolved, cls: "text-emerald-300", filter: "resolved" as const },
        ].map((card) => (
          <button
            key={card.label}
            type="button"
            onClick={() => setStatusFilter(card.filter)}
            className={`text-left p-4 rounded-xl bg-obsidian-900 border transition ${
              statusFilter === card.filter ? "border-emerald-500/50" : "border-slate-800 hover:border-slate-700"
            }`}
          >
            <div className="text-xs text-slate-400">{card.label}</div>
            <div className={`text-2xl font-semibold font-mono mt-1 ${card.cls}`}>{card.val}</div>
          </button>
        ))}
      </div>

      {/* Search & Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-3 p-3.5 rounded-xl bg-obsidian-900 border border-slate-800">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by title, incident ID, server, or rule…"
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as "all" | IncidentStatus)}
          className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="contained">Contained</option>
          <option value="resolved">Resolved</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as "all" | Severity)}
          className="px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-white"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>

      {/* Professional Incidents Table */}
      <div className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Incident</th>
                <th className="px-4 py-3">Server</th>
                <th className="px-4 py-3">AI Verdict</th>
                <th className="px-4 py-3 text-center">Seen</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Last Seen</th>
                <th className="px-4 py-3 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading && incidents.length === 0 ? (
                Array.from({ length: 5 }).map((_, i) => (
                  <tr key={i} className="animate-pulse">
                    <td colSpan={8} className="px-4 py-4">
                      <div className="h-4 bg-slate-800 rounded w-3/4" />
                    </td>
                  </tr>
                ))
              ) : pageItems.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-400">
                    {incidents.length === 0
                      ? "No incidents recorded yet. Live alerts from enrolled servers will appear here."
                      : "No incidents match your current search or filters."}
                  </td>
                </tr>
              ) : (
                pageItems.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => router.push(`/incidents/${inc.incident_id}`)}
                    className="hover:bg-slate-800/40 cursor-pointer transition"
                  >
                    <td className="px-4 py-3.5 align-top">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="px-4 py-3.5 max-w-[380px]">
                      <div className="font-medium text-slate-100 line-clamp-1">{inc.title}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                        <span className="font-mono">{inc.incident_id}</span>
                        <span>·</span>
                        <span className="font-mono text-slate-400">{inc.rule_id}</span>
                        {inc.personal_data_breach && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[10px]">
                            DPDP Breach
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <div className="font-mono text-slate-200">{inc.hostname}</div>
                      <div className="text-[10px] text-slate-500 uppercase">{inc.platform}</div>
                    </td>
                    <td className="px-4 py-3.5">{verdictBadge(inc)}</td>
                    <td className="px-4 py-3.5 text-center font-mono">
                      {(inc.occurrence_count ?? 1) > 1 ? (
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                          ×{inc.occurrence_count}
                        </span>
                      ) : (
                        <span className="text-slate-500">1</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-slate-400">
                      {new Date(inc.last_seen_at || inc.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3.5 text-right whitespace-nowrap">
                      <Link
                        href={`/incidents/${inc.incident_id}`}
                        onClick={(e) => e.stopPropagation()}
                        className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300 font-medium"
                      >
                        View <ArrowRight className="w-3.5 h-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination footer */}
        <div className="px-4 py-3 border-t border-slate-800 bg-obsidian-950/60 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
          <div>
            Showing{" "}
            <strong className="text-slate-200">
              {filtered.length === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1}–
              {Math.min(safePage * PAGE_SIZE, filtered.length)}
            </strong>{" "}
            of <strong className="text-slate-200">{filtered.length}</strong> incident(s)
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <span className="font-mono text-slate-300">
              Page {safePage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
