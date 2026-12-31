"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import QRCode from "qrcode";
import { CheckCircle2, Eye, EyeOff, KeyRound, Shield, ShieldCheck, Smartphone } from "lucide-react";

export default function SetupPage() {
  const router = useRouter();
  const [step, setStep] = useState<1 | 2>(1);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPw, setShowConfirmPw] = useState(false);

  const [totpSecret, setTotpSecret] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [totpCode, setTotpCode] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => {
        if (d.authenticated) {
          router.replace("/");
        } else if (d.backend_online && !d.needs_setup) {
          router.replace("/login");
        }
      })
      .catch(() => {});
  }, [router]);

  const goTo2faStep = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPw) {
      setError("Passwords do not match.");
      return;
    }
    setLoading(true);
    try {
      const r = await fetch("/api/auth/setup/totp-preview", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: email.trim() }),
      });
      const d = await r.json();
      if (!r.ok) {
        setError(d.error || "Could not prepare 2FA secret.");
        return;
      }
      setTotpSecret(d.secret);
      const dataUrl = await QRCode.toDataURL(d.otpauth_uri, {
        width: 192,
        margin: 1,
        color: { dark: "#020617", light: "#ffffff" },
      });
      setQrDataUrl(dataUrl);
      setStep(2);
    } catch {
      setError("Network error preparing 2FA setup.");
    } finally {
      setLoading(false);
    }
  };

  const finishSetup = async (enable2fa: boolean) => {
    setError(null);
    if (enable2fa && totpCode.trim().length !== 6) {
      setError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    setLoading(true);
    try {
      const r = await fetch("/api/auth/setup", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          full_name: fullName.trim(),
          email: email.trim(),
          password,
          enable_2fa: enable2fa,
          totp_secret: enable2fa ? totpSecret : undefined,
          totp_code: enable2fa ? totpCode.trim() : undefined,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        setError(d.error || "Setup failed.");
        return;
      }
      window.location.href = "/";
    } catch {
      setError("Network error completing setup.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-obsidian-950 p-4">
      <div className="w-full max-w-md rounded-2xl bg-obsidian-900 border border-slate-800 p-7 space-y-6 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white">Welcome to Wardknox</h1>
            <p className="text-xs text-slate-400">
              First-run setup — Step {step} of 2
            </p>
          </div>
        </div>

        <div className="flex gap-2">
          <div className={`h-1 flex-1 rounded-full ${step >= 1 ? "bg-emerald-500" : "bg-slate-800"}`} />
          <div className={`h-1 flex-1 rounded-full ${step >= 2 ? "bg-emerald-500" : "bg-slate-800"}`} />
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        {step === 1 ? (
          <form onSubmit={goTo2faStep} className="space-y-4">
            <div className="text-sm font-medium text-slate-200 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-emerald-400" />
              Create Administrator Account
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-300">Full Name</label>
              <input
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Your name"
                className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-300">Admin Email</label>
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@yourcompany.com"
                className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-300">Password (min 8 characters)</label>
              <div className="relative">
                <input
                  required
                  type={showPassword ? "text" : "password"}
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Strong password"
                  className="w-full pl-3 pr-10 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  title={showPassword ? "Hide password" : "Show password"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-300">Confirm Password</label>
              <div className="relative">
                <input
                  required
                  type={showConfirmPw ? "text" : "password"}
                  minLength={8}
                  value={confirmPw}
                  onChange={(e) => setConfirmPw(e.target.value)}
                  placeholder="Repeat password"
                  className="w-full pl-3 pr-10 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPw((v) => !v)}
                  aria-label={showConfirmPw ? "Hide confirm password" : "Show confirm password"}
                  title={showConfirmPw ? "Hide confirm password" : "Show confirm password"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                >
                  {showConfirmPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 disabled:opacity-50"
            >
              {loading ? "Preparing 2FA…" : "Continue to 2FA Setup"}
            </button>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="text-sm font-medium text-slate-200 flex items-center gap-2">
              <Smartphone className="w-4 h-4 text-emerald-400" />
              Protect With 2FA (Recommended)
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Scan this QR code with <strong>Google Authenticator</strong>, <strong>Authy</strong>, <strong>Microsoft Authenticator</strong>, or <strong>1Password</strong>.
            </p>
            {qrDataUrl && (
              <div className="flex justify-center p-3 rounded-xl bg-white w-fit mx-auto">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src={qrDataUrl} alt="2FA QR Code" className="w-44 h-44" />
              </div>
            )}
            <div className="p-2.5 rounded-lg bg-obsidian-950 border border-slate-800 text-center">
              <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                Manual Entry Key
              </div>
              <code className="text-xs font-mono text-emerald-300 break-all select-all">
                {totpSecret}
              </code>
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-slate-300">6-Digit Verification Code</label>
              <input
                inputMode="numeric"
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="123456"
                className="w-full px-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-center text-lg tracking-[0.4em] font-mono text-white"
              />
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={() => finishSetup(true)}
              className="w-full py-2.5 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <ShieldCheck className="w-4 h-4" />
              {loading ? "Creating Account…" : "Enable 2FA & Launch Dashboard"}
            </button>
            <div className="flex items-center justify-between pt-1 text-xs">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="text-slate-400 hover:text-slate-200"
              >
                ← Back
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => finishSetup(false)}
                className="text-amber-300 hover:text-amber-200 inline-flex items-center gap-1"
              >
                <CheckCircle2 className="w-3.5 h-3.5" /> Skip 2FA for now
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
