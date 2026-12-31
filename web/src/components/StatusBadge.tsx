import { CheckCircle2 } from "lucide-react";
import type { IncidentStatus } from "@/lib/types";

const STYLES: Record<IncidentStatus, string> = {
  open: "bg-rose-500/15 text-rose-300 border-rose-500/35",
  investigating: "bg-sky-500/15 text-sky-300 border-sky-500/35",
  contained: "bg-indigo-500/15 text-indigo-300 border-indigo-500/35",
  resolved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
};

export function StatusBadge({ status }: { status: IncidentStatus | string }) {
  const key = (status || "open").toLowerCase() as IncidentStatus;
  const cls = STYLES[key] ?? "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap px-2 py-0.5 rounded-full text-[11px] font-medium uppercase tracking-wide border ${cls}`}
    >
      {key === "resolved" && <CheckCircle2 className="w-3 h-3" />}
      {key}
    </span>
  );
}
