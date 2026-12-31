"use client";

import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  CheckCircle2,
  KeyRound,
  Pencil,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  Users,
  X,
} from "lucide-react";

type Role = "admin" | "analyst" | "viewer";

interface UserRow {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  totp_enabled: boolean;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

const ROLE_BADGE: Record<Role, string> = {
  admin: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  analyst: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  viewer: "bg-slate-700/40 text-slate-300 border-slate-600/40",
};

export default function UsersPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [createForm, setCreateForm] = useState({ full_name: "", email: "", role: "analyst" as Role, password: "" });

  const [editUser, setEditUser] = useState<UserRow | null>(null);
  const [editForm, setEditForm] = useState({ full_name: "", email: "", role: "analyst" as Role, is_active: true });

  const [pwUser, setPwUser] = useState<UserRow | null>(null);
  const [newPassword, setNewPassword] = useState("");

  const [totpUser, setTotpUser] = useState<UserRow | null>(null);
  const [totpSecret, setTotpSecret] = useState("");
  const [totpQr, setTotpQr] = useState("");
  const [totpCode, setTotpCode] = useState("");

  const load = async () => {
    const r = await fetch("/api/wardknox/users", { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      setUsers(d.users ?? []);
    } else {
      setNotice({ kind: "err", text: d.error || "Failed to load users (Admin role required)." });
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setModalError(null);
    const r = await fetch("/api/wardknox/users", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(createForm),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setModalError(d.error || "Failed to create user.");
      return;
    }
    setShowCreate(false);
    setCreateForm({ full_name: "", email: "", role: "analyst", password: "" });
    setNotice({ kind: "ok", text: `Created user ${d.user?.email} (${d.user?.role}).` });
    load();
  };

  const openEdit = (u: UserRow) => {
    setEditUser(u);
    setEditForm({ full_name: u.full_name, email: u.email, role: u.role, is_active: u.is_active });
    setModalError(null);
  };

  const handleUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editUser) return;
    setModalError(null);
    const r = await fetch(`/api/wardknox/users/${editUser.id}`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(editForm),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setModalError(d.error || "Failed to update user.");
      return;
    }
    setEditUser(null);
    setNotice({ kind: "ok", text: `Updated ${editForm.email}.` });
    load();
  };

  const handlePasswordReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwUser) return;
    setModalError(null);
    const r = await fetch(`/api/wardknox/users/${pwUser.id}/password`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ new_password: newPassword }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setModalError(d.error || "Failed to update password.");
      return;
    }
    setPwUser(null);
    setNewPassword("");
    setNotice({ kind: "ok", text: `Password updated for ${pwUser.email}.` });
  };

  const openTotp = async (u: UserRow) => {
    setTotpUser(u);
    setTotpCode("");
    setTotpSecret("");
    setTotpQr("");
    setModalError(null);
    if (!u.totp_enabled) {
      const r = await fetch(`/api/wardknox/users/${u.id}/totp/setup`, { method: "POST" });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.otpauth_uri) {
        setTotpSecret(d.secret);
        setTotpQr(await QRCode.toDataURL(d.otpauth_uri, { width: 180, margin: 1 }));
      } else {
        setModalError(d.error || "Could not initialize 2FA.");
      }
    }
  };

  const handleEnableTotp = async () => {
    if (!totpUser) return;
    setModalError(null);
    const r = await fetch(`/api/wardknox/users/${totpUser.id}/totp/enable`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ secret: totpSecret, code: totpCode }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setModalError(d.error || "Invalid authenticator code.");
      return;
    }
    setTotpUser(null);
    setNotice({ kind: "ok", text: `2FA enabled for ${totpUser.email}.` });
    load();
  };

  const handleDisableTotp = async () => {
    if (!totpUser) return;
    if (!window.confirm(`Disable 2FA for ${totpUser.email}?`)) return;
    const r = await fetch(`/api/wardknox/users/${totpUser.id}/totp/disable`, { method: "POST" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setModalError(d.error || "Failed to disable 2FA.");
      return;
    }
    setTotpUser(null);
    setNotice({ kind: "ok", text: `2FA disabled for ${totpUser.email}.` });
    load();
  };

  const handleDelete = async (u: UserRow) => {
    if (!window.confirm(`Delete user "${u.full_name}" (${u.email})?`)) return;
    const r = await fetch(`/api/wardknox/users/${u.id}`, { method: "DELETE" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      setNotice({ kind: "err", text: d.error || "Failed to delete user." });
      return;
    }
    setNotice({ kind: "ok", text: `Deleted user ${u.email}.` });
    load();
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Users, Roles &amp; 2FA</h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage dashboard operator accounts with role-based access control, PBKDF2 password hashing, and TOTP authenticator 2FA.
          </p>
        </div>
        <button
          onClick={() => { setModalError(null); setShowCreate(true); }}
          className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30 inline-flex items-center gap-2"
        >
          <Plus className="w-4 h-4" /> Add User
        </button>
      </div>

      {notice && (
        <div
          className={`px-4 py-3 rounded-xl border text-sm flex items-center gap-2.5 ${
            notice.kind === "ok"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
              : "bg-rose-500/10 border-rose-500/30 text-rose-300"
          }`}
        >
          {notice.kind === "ok" ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <ShieldAlert className="w-4 h-4 shrink-0" />}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800">
          <div className="font-semibold text-emerald-300">Admin</div>
          <p className="text-slate-400 mt-1">Full access: users, settings, API keys, rules, agents, alerts, and incidents.</p>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800">
          <div className="font-semibold text-sky-300">Analyst</div>
          <p className="text-slate-400 mt-1">Respond to incidents, run diagnostics, and manage alerts (no settings/user edits).</p>
        </div>
        <div className="p-4 rounded-xl bg-obsidian-900 border border-slate-800">
          <div className="font-semibold text-slate-200">Viewer</div>
          <p className="text-slate-400 mt-1">Read-only visibility across overview, incidents, agents, rules, and audit logs.</p>
        </div>
      </div>

      <div className="rounded-xl bg-obsidian-900 border border-slate-800 overflow-x-auto">
        <table className="w-full min-w-[720px] text-sm">
          <thead className="bg-obsidian-950/70 text-xs uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="text-left px-5 py-3">User</th>
              <th className="text-left px-4 py-3">Role</th>
              <th className="text-left px-4 py-3">2FA</th>
              <th className="text-left px-4 py-3">Status</th>
              <th className="text-right px-5 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {users.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-center text-slate-400 text-sm">
                  <Users className="w-5 h-5 mx-auto mb-2 text-slate-600" />
                  No users loaded.
                </td>
              </tr>
            ) : (
              users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-800/30">
                  <td className="px-5 py-4">
                    <div className="font-medium text-white">{u.full_name}</div>
                    <div className="text-xs font-mono text-slate-400">{u.email}</div>
                  </td>
                  <td className="px-4 py-4">
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-medium border uppercase ${ROLE_BADGE[u.role]}`}>
                      {u.role}
                    </span>
                  </td>
                  <td className="px-4 py-4 text-xs">
                    {u.totp_enabled ? (
                      <span className="inline-flex items-center gap-1 text-emerald-300">
                        <ShieldCheck className="w-3.5 h-3.5" /> Enabled
                      </span>
                    ) : (
                      <span className="text-amber-300">Not set</span>
                    )}
                  </td>
                  <td className="px-4 py-4 text-xs">
                    {u.is_active ? (
                      <span className="text-emerald-400">Active</span>
                    ) : (
                      <span className="text-rose-400">Disabled</span>
                    )}
                  </td>
                  <td className="px-5 py-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button onClick={() => openEdit(u)} title="Edit user" className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10">
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button onClick={() => { setPwUser(u); setNewPassword(""); setModalError(null); }} title="Reset password" className="p-1.5 rounded-lg text-slate-400 hover:text-sky-300 hover:bg-sky-500/10">
                        <KeyRound className="w-4 h-4" />
                      </button>
                      <button onClick={() => openTotp(u)} title="Manage 2FA" className="p-1.5 rounded-lg text-slate-400 hover:text-amber-300 hover:bg-amber-500/10">
                        <Smartphone className="w-4 h-4" />
                      </button>
                      <button onClick={() => handleDelete(u)} title="Delete user" className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10">
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Create User Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handleCreate} className="w-full max-w-md rounded-2xl bg-obsidian-900 border border-slate-700 p-6 space-y-4">
            <div className="flex justify-between items-center">
              <h2 className="text-lg font-semibold text-white">Add User</h2>
              <button type="button" onClick={() => setShowCreate(false)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
            </div>
            {modalError && <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{modalError}</div>}
            <input required value={createForm.full_name} onChange={(e) => setCreateForm((p) => ({ ...p, full_name: e.target.value }))} placeholder="Full name" className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <input required type="email" value={createForm.email} onChange={(e) => setCreateForm((p) => ({ ...p, email: e.target.value }))} placeholder="Email" className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <select value={createForm.role} onChange={(e) => setCreateForm((p) => ({ ...p, role: e.target.value as Role }))} className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white">
              <option value="admin">Admin (full access)</option>
              <option value="analyst">Analyst (respond &amp; alerts)</option>
              <option value="viewer">Viewer (read-only)</option>
            </select>
            <input required type="password" minLength={8} value={createForm.password} onChange={(e) => setCreateForm((p) => ({ ...p, password: e.target.value }))} placeholder="Initial password (min 8 chars)" className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowCreate(false)} className="px-4 py-2 rounded-lg text-sm text-slate-300 border border-slate-700">Cancel</button>
              <button type="submit" className="px-4 py-2 rounded-lg text-sm bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">Create User</button>
            </div>
          </form>
        </div>
      )}

      {/* Edit User Modal */}
      {editUser && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handleUpdate} className="w-full max-w-md rounded-2xl bg-obsidian-900 border border-slate-700 p-6 space-y-4">
            <div className="flex justify-between items-center">
              <h2 className="text-lg font-semibold text-white">Edit User</h2>
              <button type="button" onClick={() => setEditUser(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
            </div>
            {modalError && <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{modalError}</div>}
            <input required value={editForm.full_name} onChange={(e) => setEditForm((p) => ({ ...p, full_name: e.target.value }))} className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <input required type="email" value={editForm.email} onChange={(e) => setEditForm((p) => ({ ...p, email: e.target.value }))} className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <select value={editForm.role} onChange={(e) => setEditForm((p) => ({ ...p, role: e.target.value as Role }))} className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white">
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
            </select>
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input type="checkbox" checked={editForm.is_active} onChange={(e) => setEditForm((p) => ({ ...p, is_active: e.target.checked }))} className="accent-emerald-500" />
              Account Active
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setEditUser(null)} className="px-4 py-2 rounded-lg text-sm text-slate-300 border border-slate-700">Cancel</button>
              <button type="submit" className="px-4 py-2 rounded-lg text-sm bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">Save Changes</button>
            </div>
          </form>
        </div>
      )}

      {/* Password Modal */}
      {pwUser && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handlePasswordReset} className="w-full max-w-md rounded-2xl bg-obsidian-900 border border-slate-700 p-6 space-y-4">
            <div className="flex justify-between items-center">
              <h2 className="text-lg font-semibold text-white">Update Password</h2>
              <button type="button" onClick={() => setPwUser(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
            </div>
            <p className="text-xs text-slate-400">Account: <code className="text-slate-200">{pwUser.email}</code></p>
            {modalError && <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{modalError}</div>}
            <input required type="password" minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="New password (min 8 chars)" className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-white" />
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setPwUser(null)} className="px-4 py-2 rounded-lg text-sm text-slate-300 border border-slate-700">Cancel</button>
              <button type="submit" className="px-4 py-2 rounded-lg text-sm bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">Update Password</button>
            </div>
          </form>
        </div>
      )}

      {/* 2FA Modal */}
      {totpUser && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-2xl bg-obsidian-900 border border-slate-700 p-6 space-y-4">
            <div className="flex justify-between items-center">
              <h2 className="text-lg font-semibold text-white">Manage 2FA — {totpUser.full_name}</h2>
              <button type="button" onClick={() => setTotpUser(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
            </div>
            {modalError && <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{modalError}</div>}
            {totpUser.totp_enabled ? (
              <div className="space-y-4">
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4" /> TOTP 2FA is currently enabled for {totpUser.email}.
                </div>
                <button onClick={handleDisableTotp} className="w-full py-2.5 rounded-lg text-sm bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25">
                  Disable 2FA
                </button>
              </div>
            ) : (
              <div className="space-y-4">
                {totpQr && (
                  <div className="flex justify-center p-3 rounded-xl bg-white w-fit mx-auto">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={totpQr} alt="2FA QR Code" className="w-40 h-40" />
                  </div>
                )}
                {totpSecret && (
                  <div className="p-2 rounded bg-obsidian-950 border border-slate-800 text-center font-mono text-xs text-emerald-300 break-all select-all">
                    {totpSecret}
                  </div>
                )}
                <input
                  inputMode="numeric"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  placeholder="Enter 6-digit code"
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-950 border border-slate-700 text-center text-lg tracking-[0.4em] font-mono text-white"
                />
                <button onClick={handleEnableTotp} className="w-full py-2.5 rounded-lg text-sm bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30">
                  Verify &amp; Enable 2FA
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
