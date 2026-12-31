import type { LucideIcon } from "lucide-react";

export function StatCard({
  label,
  value,
  sub,
  icon: Icon,
  tone = "default",
}: {
  label: string;
  value: string | number;
  sub: string;
  icon: LucideIcon;
  tone?: "default" | "danger" | "emerald" | "amber";
}) {
  const toneClass = {
    default: "text-sky-400 bg-sky-500/10 border-sky-500/20",
    danger: "text-rose-400 bg-rose-500/10 border-rose-500/20",
    emerald: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    amber: "text-amber-400 bg-amber-500/10 border-amber-500/20",
  }[tone];

  return (
    <div className="rounded-xl bg-obsidian-900 border border-slate-800/90 p-5 flex items-start justify-between">
      <div>
        <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
          {label}
        </div>
        <div className="mt-2 text-3xl font-semibold text-white tabular-nums">
          {value}
        </div>
        <div className="mt-1 text-xs text-slate-400">{sub}</div>
      </div>
      <div className={`p-2.5 rounded-lg border ${toneClass}`}>
        <Icon className="w-5 h-5" />
      </div>
    </div>
  );
}
