"use client";

import { useEffect, useState } from "react";
import { Lock, Shield, Smartphone } from "lucide-react";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [needs2fa, setNeeds2fa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => {
        if (d.authenticated) {
          window.location.href = "/";
        } else if (d.needs_setup) {
          window.location.href = "/setup";
        }
      })
      .catch(() => {});
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const r = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: email.trim(),
          password,
          totp_code: needs2fa ? totpCode.trim() : undefined,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (d.requires_2fa) {
          setNeeds2fa(true);
        }
        setError(d.error || "Sign-in failed");
        return;
      }
      window.location.href = "/";
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-obsidian-950 p-4">
      <form
        onSubmit={submit}
        className="w-full max-w-sm rounded-2xl bg-obsidian-900 border border-slate-800 p-7 space-y-5 shadow-2xl"
      >
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">Wardknox Sign In</h1>
            <p className="text-xs text-slate-400">
              {needs2fa ? "Two-factor verification required" : "Sign in with your operator account"}
            </p>
          </div>
        </div>

        {error && (
          <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        {!needs2fa ? (
          <>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@yourcompany.com"
                className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" /> Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>
          </>
        ) : (
          <div className="space-y-2">
            <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
              <Smartphone className="w-3.5 h-3.5 text-emerald-400" /> 6-Digit Authenticator Code
            </label>
            <input
              inputMode="numeric"
              required
              autoFocus
              maxLength={6}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              placeholder="123456"
              className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-center text-lg tracking-[0.4em] font-mono text-white"
            />
            <button
              type="button"
              onClick={() => { setNeeds2fa(false); setTotpCode(""); setError(null); }}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              ← Use a different account
            </button>
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="w-full py-2.5 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 disabled:opacity-50"
        >
          {loading ? "Verifying…" : needs2fa ? "Verify & Sign In" : "Sign In"}
        </button>
      </form>
    </div>
  );
}
