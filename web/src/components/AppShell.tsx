"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Bell,
  FileCheck2,
  LogOut,
  Scale,
  Server,
  Settings,
  Shield,
  Sliders,
  Users,
} from "lucide-react";

const navItems = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/incidents", label: "Incidents & AI Triage", icon: AlertTriangle },
  { href: "/agents", label: "Servers & Diagnostics", icon: Server },
  { href: "/alerts", label: "Contacts & Alerts", icon: Bell },
  { href: "/rules", label: "Rules & Safety Rails", icon: Sliders },
  { href: "/compliance", label: "DPDP & Privacy Center", icon: Scale },
  { href: "/audit", label: "Audit & Integrity", icon: FileCheck2 },
  { href: "/users", label: "Users & 2FA", icon: Users, adminOnly: true },
  { href: "/settings", label: "Admin Settings", icon: Settings, adminOnly: true },
];

interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst" | "viewer";
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const isAuthPage = pathname === "/login" || pathname === "/setup";
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [checked, setChecked] = useState(isAuthPage);

  useEffect(() => {
    if (isAuthPage) {
      setChecked(true);
      return;
    }
    let active = true;
    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => {
        if (!active) return;
        if (d.needs_setup) {
          router.replace("/setup");
          return;
        }
        if (!d.authenticated || !d.user) {
          router.replace("/login");
          return;
        }
        setUser(d.user);
        setChecked(true);
      })
      .catch(() => {
        if (active) setChecked(true);
      });
    return () => {
      active = false;
    };
  }, [isAuthPage, pathname, router]);

  if (isAuthPage) {
    return <>{children}</>;
  }

  if (!checked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-obsidian-950 text-slate-400 text-sm">
        Checking session…
      </div>
    );
  }

  const handleLogout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    window.location.href = "/login";
  };

  return (
    <div className="min-h-screen flex bg-obsidian-950 text-slate-200">
      <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-obsidian-900 flex flex-col sticky top-0 h-screen overflow-y-auto">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-slate-800/80">
          <div className="w-9 h-9 rounded-lg bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="font-semibold tracking-tight text-white">Wardknox</div>
            <div className="text-[11px] text-slate-400">Rust Agent + LLM Triage</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems
            .filter((item) => !item.adminOnly || !user || user.role === "admin")
            .map((item) => {
              const active =
                item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition ${
                    active
                      ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                      : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent"
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 text-xs space-y-3">
          {user && (
            <div className="p-2.5 rounded-lg bg-obsidian-950 border border-slate-800 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-medium text-white truncate">{user.full_name}</div>
                <div className="text-[10px] uppercase tracking-wider text-emerald-400">{user.role}</div>
              </div>
              <button
                onClick={handleLogout}
                title="Sign out"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 transition shrink-0"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          )}
          <div className="flex items-center gap-2 text-emerald-400 font-medium">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            LLM Outside Blocking Path
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="min-h-16 px-4 lg:px-8 py-2 border-b border-slate-800/80 bg-obsidian-900/60 backdrop-blur flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm text-slate-400 truncate hidden sm:block">
            Ubuntu &amp; Windows Server Security Control Plane
          </div>
          <div className="flex flex-wrap items-center gap-2 ml-auto">
            <span className="whitespace-nowrap px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
              DPDP Ready · IN
            </span>
            <span className="whitespace-nowrap px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/10 text-amber-300 border border-amber-500/30">
              Monitor-First Default
            </span>
            <span className="whitespace-nowrap px-2.5 py-1 rounded-full text-xs font-medium bg-sky-500/10 text-sky-300 border border-sky-500/30">
              Outbound-Only mTLS
            </span>
          </div>
        </header>
        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto min-w-0">{children}</main>
      </div>
    </div>
  );
}
