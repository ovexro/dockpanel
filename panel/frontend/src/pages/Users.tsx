import { useState, useEffect } from "react";
import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { api } from "../api";

interface UserLockoutInfo {
  locked_until: string;
  remaining_seconds: number;
  attempt_count: number;
  trigger_ip: string;
  last_user_agent?: string | null;
  active_lockouts: number;
}

interface User {
  id: string;
  email: string;
  role: string;
  created_at: string;
  site_count: number;
  database_count: number;
  mailbox_count: number;
  totp_enabled: boolean;
  last_login_at?: string | null;
  last_login_ip?: string | null;
  active_session_count: number;
  locked: boolean;
  lockout_info?: UserLockoutInfo | null;
  package_id?: string | null;
  package_name?: string | null;
  quota_max_sites?: number | null;
  quota_max_databases?: number | null;
  quota_max_mailboxes?: number | null;
  quota_max_disk_mb?: number | null;
  quota_default_cpu_percent?: number | null;
  quota_default_memory_mb?: number | null;
}

interface LockoutEntry {
  id: string;
  email: string;
  ip_address: string;
  user_id?: string | null;
  attempt_count: number;
  first_attempt_at: string;
  last_attempt_at: string;
  locked_until?: string | null;
  remaining_seconds: number;
  last_user_agent?: string | null;
}

interface UserSession {
  id: string;
  ip_address?: string | null;
  user_agent?: string | null;
  created_at: string;
  last_seen_at: string;
}

interface HostingPackage {
  id: string;
  name: string;
  description?: string | null;
  max_sites?: number | null;
  max_databases?: number | null;
  max_mailboxes?: number | null;
  max_disk_mb?: number | null;
  default_cpu_percent?: number | null;
  default_memory_mb?: number | null;
  user_count: number;
  created_at: string;
}

function formatRemaining(secs: number): string {
  const mins = Math.max(1, Math.ceil(secs / 60));
  return `${mins}m left`;
}

function parseOptInt(v: string): number | null {
  const t = v.trim();
  if (!t) return null;
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
}

export default function Users() {
  const { user: authUser, impersonateUser } = useAuth();
  if (authUser?.role !== "admin") return <Navigate to="/" replace />;

  const [tab, setTab] = useState<"users" | "packages">("users");
  const [users, setUsers] = useState<User[]>([]);
  const [lockouts, setLockouts] = useState<LockoutEntry[]>([]);
  const [packages, setPackages] = useState<HostingPackage[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState({ text: "", type: "" });
  const [search, setSearch] = useState("");

  // Create user modal
  const [showCreate, setShowCreate] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [sendInvite, setSendInvite] = useState(false);
  const [role, setRole] = useState("user");
  const [createPackageId, setCreatePackageId] = useState("");
  const [creating, setCreating] = useState(false);
  const [inviteModal, setInviteModal] = useState<{ email: string; url: string; emailSent: boolean } | null>(null);

  // User row states
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [editTarget, setEditTarget] = useState<string | null>(null);
  const [editRole, setEditRole] = useState("");
  const [suspendingId, setSuspendingId] = useState<string | null>(null);
  const [unlockingId, setUnlockingId] = useState<string | null>(null);
  const [impersonatingId, setImpersonatingId] = useState<string | null>(null);
  const [resetPwTarget, setResetPwTarget] = useState<string | null>(null);
  const [resetPwValue, setResetPwValue] = useState("");
  const [resettingPw, setResettingPw] = useState(false);
  const [reset2faTarget, setReset2faTarget] = useState<string | null>(null);
  const [resetting2fa, setResetting2fa] = useState(false);

  // Sessions modal
  const [sessionsTarget, setSessionsTarget] = useState<User | null>(null);
  const [sessionsList, setSessionsList] = useState<UserSession[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);

  // Quotas modal
  const [quotaTarget, setQuotaTarget] = useState<User | null>(null);
  const [qPkgId, setQPkgId] = useState("");
  const [qSites, setQSites] = useState("");
  const [qDbs, setQDbs] = useState("");
  const [qMail, setQMail] = useState("");
  const [qDisk, setQDisk] = useState("");
  const [qCpu, setQCpu] = useState("");
  const [qMem, setQMem] = useState("");
  const [savingQuotas, setSavingQuotas] = useState(false);

  // Package modal
  const [showPkgModal, setShowPkgModal] = useState(false);
  const [editingPkg, setEditingPkg] = useState<HostingPackage | null>(null);
  const [pkgName, setPkgName] = useState("");
  const [pkgDesc, setPkgDesc] = useState("");
  const [pkgSites, setPkgSites] = useState("");
  const [pkgDbs, setPkgDbs] = useState("");
  const [pkgMail, setPkgMail] = useState("");
  const [pkgDisk, setPkgDisk] = useState("");
  const [pkgCpu, setPkgCpu] = useState("");
  const [pkgMem, setPkgMem] = useState("");
  const [savingPkg, setSavingPkg] = useState(false);

  const loadAll = async () => {
    try {
      const [uData, lData, pData] = await Promise.all([
        api.get<User[]>("/users"),
        api.get<LockoutEntry[]>("/users/lockouts").catch(() => []),
        api.get<HostingPackage[]>("/packages").catch(() => []),
      ]);
      setUsers(uData);
      setLockouts(lData);
      setPackages(pData);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load users");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const isSelf = (id: string) => authUser?.id === id;

  const handleCreate = async () => {
    setCreating(true);
    setMessage({ text: "", type: "" });
    try {
      const res = await api.post<{ email: string; invite_url?: string | null; email_sent?: boolean }>("/users", {
        email,
        password: sendInvite ? undefined : password,
        send_invite: sendInvite,
        role,
        package_id: createPackageId || undefined,
      });
      setShowCreate(false);
      setEmail("");
      setPassword("");
      setSendInvite(false);
      setRole("user");
      setCreatePackageId("");
      if (res.invite_url) {
        setInviteModal({ email: res.email, url: res.invite_url, emailSent: !!res.email_sent });
      }
      setMessage({ text: "User created successfully", type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to create user", type: "error" });
    } finally {
      setCreating(false);
    }
  };

  const handleSendInvite = async (user: User) => {
    setMessage({ text: "", type: "" });
    try {
      const res = await api.post<{ email: string; invite_url: string; email_sent: boolean }>(`/users/${user.id}/send-invite`);
      setInviteModal({ email: res.email, url: res.invite_url, emailSent: res.email_sent });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to generate invite", type: "error" });
    }
  };

  const handleUnlockUser = async (user: User) => {
    setUnlockingId(user.id);
    setMessage({ text: "", type: "" });
    try {
      const res = await api.post<{ cleared_count: number; cleared_ips: string[] }>(`/users/${user.id}/unlock`);
      setMessage({
        text: `Unlocked ${user.email} (${res.cleared_count} lockout entry cleared${res.cleared_ips.length ? `: ${res.cleared_ips.join(", ")}` : ""})`,
        type: "success",
      });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to unlock user", type: "error" });
    } finally {
      setUnlockingId(null);
    }
  };

  const handleClearLockoutEntry = async (entry: LockoutEntry) => {
    setMessage({ text: "", type: "" });
    try {
      await api.delete(`/users/lockouts/${entry.id}`);
      setMessage({ text: `Cleared lockout for ${entry.email} (${entry.ip_address})`, type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to clear lockout", type: "error" });
    }
  };

  const handleImpersonate = async (user: User) => {
    setImpersonatingId(user.id);
    setMessage({ text: "", type: "" });
    try {
      await impersonateUser(user.id);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to impersonate user", type: "error" });
      setImpersonatingId(null);
    }
  };

  const openSessions = async (user: User) => {
    setSessionsTarget(user);
    setSessionsList([]);
    setLoadingSessions(true);
    try {
      const res = await api.get<{ sessions: UserSession[] }>(`/users/${user.id}/sessions`);
      setSessionsList(res.sessions);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to load sessions", type: "error" });
    } finally {
      setLoadingSessions(false);
    }
  };

  const handleRevokeSession = async (userId: string, sessionId: string) => {
    try {
      await api.delete(`/users/${userId}/sessions/${sessionId}`);
      setSessionsList((prev) => prev.filter((s) => s.id !== sessionId));
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to revoke session", type: "error" });
    }
  };

  const handleRevokeAllSessions = async (userId: string) => {
    try {
      await api.delete(`/users/${userId}/sessions`);
      setSessionsList([]);
      setMessage({ text: "All sessions revoked", type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to revoke sessions", type: "error" });
    }
  };

  const openQuotas = (user: User) => {
    setQuotaTarget(user);
    setQPkgId(user.package_id || "");
    setQSites(user.quota_max_sites != null ? String(user.quota_max_sites) : "");
    setQDbs(user.quota_max_databases != null ? String(user.quota_max_databases) : "");
    setQMail(user.quota_max_mailboxes != null ? String(user.quota_max_mailboxes) : "");
    setQDisk(user.quota_max_disk_mb != null ? String(user.quota_max_disk_mb) : "");
    setQCpu(user.quota_default_cpu_percent != null ? String(user.quota_default_cpu_percent) : "");
    setQMem(user.quota_default_memory_mb != null ? String(user.quota_default_memory_mb) : "");
  };

  const handleSaveQuotas = async () => {
    if (!quotaTarget) return;
    setSavingQuotas(true);
    setMessage({ text: "", type: "" });
    try {
      await api.put(`/users/${quotaTarget.id}/quotas`, {
        package_id: qPkgId || null,
        quota_max_sites: parseOptInt(qSites),
        quota_max_databases: parseOptInt(qDbs),
        quota_max_mailboxes: parseOptInt(qMail),
        quota_max_disk_mb: parseOptInt(qDisk),
        quota_default_cpu_percent: parseOptInt(qCpu),
        quota_default_memory_mb: parseOptInt(qMem),
      });
      setQuotaTarget(null);
      setMessage({ text: "Account quotas updated", type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to update quotas", type: "error" });
    } finally {
      setSavingQuotas(false);
    }
  };

  const openPackageModal = (pkg?: HostingPackage) => {
    setEditingPkg(pkg || null);
    setPkgName(pkg?.name || "");
    setPkgDesc(pkg?.description || "");
    setPkgSites(pkg?.max_sites != null ? String(pkg.max_sites) : "");
    setPkgDbs(pkg?.max_databases != null ? String(pkg.max_databases) : "");
    setPkgMail(pkg?.max_mailboxes != null ? String(pkg.max_mailboxes) : "");
    setPkgDisk(pkg?.max_disk_mb != null ? String(pkg.max_disk_mb) : "");
    setPkgCpu(pkg?.default_cpu_percent != null ? String(pkg.default_cpu_percent) : "");
    setPkgMem(pkg?.default_memory_mb != null ? String(pkg.default_memory_mb) : "");
    setShowPkgModal(true);
  };

  const handleSavePackage = async () => {
    setSavingPkg(true);
    setMessage({ text: "", type: "" });
    const payload = {
      name: pkgName,
      description: pkgDesc || null,
      max_sites: parseOptInt(pkgSites),
      max_databases: parseOptInt(pkgDbs),
      max_mailboxes: parseOptInt(pkgMail),
      max_disk_mb: parseOptInt(pkgDisk),
      default_cpu_percent: parseOptInt(pkgCpu),
      default_memory_mb: parseOptInt(pkgMem),
    };
    try {
      if (editingPkg) {
        await api.put(`/packages/${editingPkg.id}`, payload);
        setMessage({ text: `Package "${pkgName}" updated`, type: "success" });
      } else {
        await api.post("/packages", payload);
        setMessage({ text: `Package "${pkgName}" created`, type: "success" });
      }
      setShowPkgModal(false);
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to save package", type: "error" });
    } finally {
      setSavingPkg(false);
    }
  };

  const handleDeletePackage = async (pkg: HostingPackage) => {
    try {
      await api.delete(`/packages/${pkg.id}`);
      setMessage({ text: `Package "${pkg.name}" deleted`, type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to delete package", type: "error" });
    }
  };

  const handleUpdateRole = async (id: string, newRole: string) => {
    try {
      await api.put(`/users/${id}`, { role: newRole });
      setEditTarget(null);
      setMessage({ text: "Role updated", type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to update", type: "error" });
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.delete(`/users/${id}`);
      setDeleteTarget(null);
      setMessage({ text: "User deleted", type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to delete", type: "error" });
    }
  };

  const handleToggleSuspend = async (user: User) => {
    setSuspendingId(user.id);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.post<{ suspended: boolean; email: string }>(`/users/${user.id}/toggle-suspend`);
      setMessage({
        text: data.suspended ? `${user.email} has been suspended` : `${user.email} has been unsuspended`,
        type: "success",
      });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to update user", type: "error" });
    } finally {
      setSuspendingId(null);
    }
  };

  const handleResetPassword = async (id: string) => {
    if (resetPwValue.length < 8) {
      setMessage({ text: "Password must be at least 8 characters", type: "error" });
      return;
    }
    setResettingPw(true);
    setMessage({ text: "", type: "" });
    try {
      await api.post(`/users/${id}/reset-password`, { password: resetPwValue });
      setResetPwTarget(null);
      setResetPwValue("");
      setMessage({ text: "Password reset successfully", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to reset password", type: "error" });
    } finally {
      setResettingPw(false);
    }
  };

  const handleReset2fa = async (id: string) => {
    setResetting2fa(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.post<{ email: string }>(`/users/${id}/reset-2fa`);
      setReset2faTarget(null);
      setMessage({ text: `2FA reset for ${data.email}. They can sign in with their password and enrol again.`, type: "success" });
      loadAll();
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to reset 2FA", type: "error" });
    } finally {
      setResetting2fa(false);
    }
  };

  if (error) {
    return (
      <div>
        <div className="bg-danger-500/10 text-danger-400 px-4 py-3 rounded-lg border border-danger-500/20">
          {error}
        </div>
      </div>
    );
  }

  const filteredUsers = users.filter((u) => u.email.toLowerCase().includes(search.toLowerCase()));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-header-title">Users &amp; Packages</h1>
          <p className="page-header-subtitle">Manage accounts, lockouts, sessions, impersonation, and hosting packages</p>
        </div>
        <div className="flex items-center gap-2">
          {tab === "users" && users.length >= 2 && (
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search users..."
              className="px-3 py-1.5 bg-dark-800 border border-dark-600 rounded-lg text-sm text-dark-100 placeholder-dark-400 focus:outline-none focus:border-dark-400"
            />
          )}
          {tab === "users" ? (
            <button
              onClick={() => setShowCreate(true)}
              className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 transition-colors flex items-center gap-2"
            >
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 4.5v15m7.5-7.5h-15" />
              </svg>
              Add User
            </button>
          ) : (
            <button
              onClick={() => openPackageModal()}
              className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 transition-colors flex items-center gap-2"
            >
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 4.5v15m7.5-7.5h-15" />
              </svg>
              New Package
            </button>
          )}
        </div>
      </div>

      <div className="p-6 lg:p-8">
        {/* Tabs */}
        <div className="flex items-center gap-2 mb-5 border-b border-dark-600">
          <button
            onClick={() => setTab("users")}
            className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
              tab === "users"
                ? "border-rust-500 text-dark-50"
                : "border-transparent text-dark-300 hover:text-dark-100"
            }`}
          >
            Accounts ({users.length})
          </button>
          <button
            onClick={() => setTab("packages")}
            className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
              tab === "packages"
                ? "border-rust-500 text-dark-50"
                : "border-transparent text-dark-300 hover:text-dark-100"
            }`}
          >
            Hosting Packages ({packages.length})
          </button>
        </div>

        {message.text && (
          <div
            className={`mb-4 px-4 py-3 rounded-lg text-sm border ${
              message.type === "success"
                ? "bg-rust-500/10 text-rust-400 border-rust-500/20"
                : "bg-danger-500/10 text-danger-400 border-danger-500/20"
            }`}
          >
            {message.text}
          </div>
        )}

        {/* Active Lockouts alert */}
        {tab === "users" && lockouts.length > 0 && (
          <div className="mb-5 bg-danger-500/10 border border-danger-500/30 rounded-lg p-4">
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-xs font-mono uppercase tracking-widest text-danger-400 font-semibold">
                Active Login Lockouts ({lockouts.length})
              </h2>
            </div>
            <div className="space-y-2">
              {lockouts.map((lo) => (
                <div key={lo.id} className="flex flex-wrap items-center justify-between gap-2 text-xs bg-dark-900/70 rounded px-3 py-2 border border-danger-500/20">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className="font-mono text-dark-50 font-medium">{lo.email}</span>
                    <span className="text-dark-300">from</span>
                    <span className="font-mono text-warn-400">{lo.ip_address}</span>
                    <span className="text-danger-400">
                      {lo.attempt_count} attempts &middot; {formatRemaining(lo.remaining_seconds)}
                    </span>
                  </div>
                  <button
                    onClick={() => handleClearLockoutEntry(lo)}
                    className="px-2.5 py-1 bg-danger-500/20 hover:bg-danger-500/30 text-danger-300 rounded font-medium transition-colors"
                  >
                    Clear Lockout
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "users" ? (
          <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-x-auto">
            {loading ? (
              <div className="p-6 space-y-3 animate-pulse">
                {[...Array(4)].map((_, i) => (
                  <div key={i} className="h-12 bg-dark-700 rounded w-full" />
                ))}
              </div>
            ) : filteredUsers.length === 0 ? (
              <div className="p-12 text-center">
                <p className="text-dark-200 font-medium">No users</p>
              </div>
            ) : (
              <table className="w-full">
                <thead>
                  <tr className="bg-dark-900 border-b border-dark-500">
                    <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Account</th>
                    <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Role</th>
                    <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Resources / Plan</th>
                    <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Last Login</th>
                    <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Sessions</th>
                    <th scope="col" className="text-right text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-600">
                  {filteredUsers.map((user) => (
                    <tr key={user.id} className={`table-row-hover ${user.role === "suspended" ? "opacity-60" : ""}`}>
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-3">
                          <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-medium shrink-0 ${user.role === "suspended" ? "bg-dark-600 text-dark-400" : "bg-rust-500/15 text-rust-500"}`}>
                            {user.email[0].toUpperCase()}
                          </div>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-sm text-dark-50 font-mono">{user.email}</span>
                              {user.role === "suspended" && (
                                <span className="inline-flex px-2 py-0.5 rounded-full text-[11px] font-medium bg-danger-500/15 text-danger-400">Suspended</span>
                              )}
                              {user.locked && user.lockout_info && (
                                <span
                                  title={`Locked by ${user.lockout_info.trigger_ip} (${user.lockout_info.attempt_count} failed attempts)`}
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-danger-500/20 text-danger-300 border border-danger-500/30"
                                >
                                  Locked &middot; {formatRemaining(user.lockout_info.remaining_seconds)} &middot; {user.lockout_info.trigger_ip}
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-dark-400 font-mono">
                              Joined {new Date(user.created_at).toLocaleDateString()}
                              {user.totp_enabled && " · 2FA"}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        {user.role === "suspended" ? (
                          <span className="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium bg-danger-500/15 text-danger-400">suspended</span>
                        ) : user.role === "reseller" ? (
                          <Link to="/resellers" className="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium bg-rust-500/15 text-rust-400 hover:bg-rust-500/25">reseller</Link>
                        ) : editTarget === user.id ? (
                          <select
                            value={editRole}
                            onChange={(e) => setEditRole(e.target.value)}
                            onBlur={() => { if (editRole !== user.role) handleUpdateRole(user.id, editRole); else setEditTarget(null); }}
                            autoFocus
                            className="text-sm border border-dark-500 rounded px-2 py-1"
                          >
                            <option value="admin">admin</option>
                            <option value="user">user</option>
                            <option value="client">client</option>
                          </select>
                        ) : (
                          <button
                            onClick={() => { setEditTarget(user.id); setEditRole(user.role); }}
                            className={`inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium cursor-pointer ${user.role === "admin" ? "bg-accent-600/15 text-accent-400" : "bg-accent-500/15 text-accent-400"}`}
                          >
                            {user.role}
                          </button>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-xs text-dark-200">
                        <div className="font-mono">
                          {user.site_count} sites &middot; {user.database_count} DB &middot; {user.mailbox_count} mail
                        </div>
                        <div className="text-[11px] text-dark-400 mt-0.5">
                          {user.package_name ? (
                            <span className="text-rust-400">{user.package_name}</span>
                          ) : user.role === "admin" ? (
                            "Unlimited (admin)"
                          ) : (
                            "No package"
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-xs text-dark-200 font-mono">
                        {user.last_login_at ? (
                          <div>
                            <div>{new Date(user.last_login_at).toLocaleString()}</div>
                            {user.last_login_ip && <div className="text-[11px] text-dark-400">{user.last_login_ip}</div>}
                          </div>
                        ) : (
                          <span className="text-dark-400">Never</span>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-xs">
                        <button
                          onClick={() => openSessions(user)}
                          className="px-2 py-1 rounded bg-dark-700 hover:bg-dark-600 text-dark-100 font-mono transition-colors"
                          title="Inspect or revoke active sessions"
                        >
                          {user.active_session_count} active
                        </button>
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        {deleteTarget === user.id ? (
                          <div className="flex items-center justify-end gap-1">
                            <button onClick={() => handleDelete(user.id)} className="px-2 py-1 bg-danger-500 text-white rounded text-xs">Confirm</button>
                            <button onClick={() => setDeleteTarget(null)} className="px-2 py-1 bg-dark-600 text-dark-200 rounded text-xs">Cancel</button>
                          </div>
                        ) : (
                          <div className="flex flex-wrap items-center justify-end gap-1">
                            {user.locked && (
                              <button
                                onClick={() => handleUnlockUser(user)}
                                disabled={unlockingId === user.id}
                                className="px-2 py-1 text-xs rounded bg-danger-500 text-white hover:bg-danger-600 transition-colors disabled:opacity-50"
                                title="Clear login lockout"
                              >
                                {unlockingId === user.id ? "Unlocking..." : "Unlock"}
                              </button>
                            )}
                            {!isSelf(user.id) && user.role !== "admin" && user.role !== "suspended" && (
                              <button
                                onClick={() => handleImpersonate(user)}
                                disabled={impersonatingId === user.id}
                                className="px-2 py-1 text-xs rounded bg-accent-500/15 text-accent-300 hover:bg-accent-500/25 transition-colors disabled:opacity-50"
                                title="Sign in as this user (30m audited session)"
                              >
                                {impersonatingId === user.id ? "Switching..." : "Login As"}
                              </button>
                            )}
                            {user.role !== "admin" && (
                              <button
                                onClick={() => openQuotas(user)}
                                className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                                title="Assign package or quota limits"
                              >
                                Quotas
                              </button>
                            )}
                            {!isSelf(user.id) && (
                              <>
                                <button
                                  onClick={() => handleSendInvite(user)}
                                  className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                                  title="Generate one-time set-password invite link"
                                >
                                  Invite
                                </button>
                                <button
                                  onClick={() => handleToggleSuspend(user)}
                                  disabled={suspendingId === user.id}
                                  className={`px-2 py-1 text-xs rounded transition-colors disabled:opacity-50 ${
                                    user.role === "suspended"
                                      ? "text-rust-400 bg-rust-500/10 hover:bg-rust-500/20"
                                      : "text-warn-400 bg-warn-500/10 hover:bg-warn-500/20"
                                  }`}
                                >
                                  {user.role === "suspended" ? "Unsuspend" : "Suspend"}
                                </button>
                                <button
                                  onClick={() => { setResetPwTarget(user.id); setResetPwValue(""); }}
                                  className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                                >
                                  Reset PW
                                </button>
                                {user.totp_enabled && (
                                  <button
                                    onClick={() => setReset2faTarget(user.id)}
                                    className="px-2 py-1 text-xs text-warn-400 bg-warn-500/10 rounded hover:bg-warn-500/20 transition-colors"
                                  >
                                    Reset 2FA
                                  </button>
                                )}
                              </>
                            )}
                            {!isSelf(user.id) && (
                              <button onClick={() => setDeleteTarget(user.id)} className="p-1 text-dark-300 hover:text-danger-500 transition-colors" title="Delete user">
                                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        ) : (
          /* Hosting Packages Tab */
          <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-x-auto">
            {packages.length === 0 ? (
              <div className="p-12 text-center">
                <p className="text-dark-200 font-medium mb-1">No hosting packages yet</p>
                <p className="text-xs text-dark-400">Create reusable plans (sites, databases, mailboxes, disk, CPU/RAM defaults) to assign to client accounts.</p>
              </div>
            ) : (
              <table className="w-full">
                <thead>
                  <tr className="bg-dark-900 border-b border-dark-500">
                    <th className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Package</th>
                    <th className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Limits</th>
                    <th className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Defaults</th>
                    <th className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Accounts</th>
                    <th className="text-right text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-4 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-600">
                  {packages.map((pkg) => (
                    <tr key={pkg.id} className="table-row-hover">
                      <td className="px-4 py-3.5">
                        <div className="text-sm font-medium text-dark-50">{pkg.name}</div>
                        {pkg.description && <div className="text-xs text-dark-400">{pkg.description}</div>}
                      </td>
                      <td className="px-4 py-3.5 text-xs font-mono text-dark-200">
                        Sites: {pkg.max_sites ?? "∞"} &middot; DBs: {pkg.max_databases ?? "∞"} &middot; Mail: {pkg.max_mailboxes ?? "∞"} &middot; Disk: {pkg.max_disk_mb ? `${pkg.max_disk_mb} MB` : "∞"}
                      </td>
                      <td className="px-4 py-3.5 text-xs font-mono text-dark-200">
                        CPU: {pkg.default_cpu_percent ? `${pkg.default_cpu_percent}%` : "—"} &middot; RAM: {pkg.default_memory_mb ? `${pkg.default_memory_mb} MB` : "—"}
                      </td>
                      <td className="px-4 py-3.5 text-xs font-mono text-dark-200">{pkg.user_count}</td>
                      <td className="px-4 py-3.5 text-right space-x-1">
                        <button onClick={() => openPackageModal(pkg)} className="px-2.5 py-1 text-xs bg-dark-700 hover:bg-dark-600 text-dark-100 rounded">Edit</button>
                        <button onClick={() => handleDeletePackage(pkg)} className="px-2.5 py-1 text-xs bg-danger-500/15 hover:bg-danger-500/25 text-danger-400 rounded">Delete</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      {/* Create User dialog */}
      {showCreate && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[440px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">Create User</h3>
            <div className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Email</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm"
                  placeholder="user@example.com"
                  autoFocus
                />
              </div>
              <label className="flex items-center gap-2 text-sm text-dark-200 cursor-pointer">
                <input type="checkbox" checked={sendInvite} onChange={(e) => setSendInvite(e.target.checked)} />
                Send one-time invite link (user sets their own password)
              </label>
              {!sendInvite && (
                <div>
                  <label className="block text-sm font-medium text-dark-100 mb-1">Password</label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm"
                    placeholder="Minimum 8 characters"
                  />
                </div>
              )}
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Role</label>
                <select value={role} onChange={(e) => setRole(e.target.value)} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm">
                  <option value="user">User</option>
                  <option value="client">Client</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              {role !== "admin" && packages.length > 0 && (
                <div>
                  <label className="block text-sm font-medium text-dark-100 mb-1">Hosting Package (optional)</label>
                  <select value={createPackageId} onChange={(e) => setCreatePackageId(e.target.value)} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm">
                    <option value="">None (unlimited)</option>
                    {packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                  </select>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button onClick={() => setShowCreate(false)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Cancel</button>
              <button
                onClick={handleCreate}
                disabled={creating || !email || (!sendInvite && password.length < 8)}
                className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
              >
                {creating ? "Creating..." : "Create User"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Invite URL dialog */}
      {inviteModal && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[500px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-3">One-Time Invite Link</h3>
            <p className="text-sm text-dark-200 mb-3">
              {inviteModal.emailSent
                ? `Invite email sent to ${inviteModal.email}. You can also copy the 24-hour link below:`
                : `SMTP is not configured or send failed — share this 24-hour set-password link with ${inviteModal.email}:`}
            </p>
            <div className="flex gap-2">
              <input type="text" readOnly value={inviteModal.url} className="flex-1 px-3 py-2 bg-dark-900 border border-dark-600 rounded text-xs font-mono text-dark-100" />
              <button
                onClick={() => { navigator.clipboard.writeText(inviteModal.url); setMessage({ text: "Invite link copied", type: "success" }); }}
                className="px-3 py-2 bg-rust-500 text-white rounded text-xs font-medium hover:bg-rust-600"
              >
                Copy
              </button>
            </div>
            <div className="flex justify-end mt-5">
              <button onClick={() => setInviteModal(null)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Done</button>
            </div>
          </div>
        </div>
      )}

      {/* Active Sessions modal */}
      {sessionsTarget && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[560px] max-w-[95vw] dp-modal">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                Sessions &mdash; {sessionsTarget.email}
              </h3>
              {sessionsList.length > 0 && (
                <button
                  onClick={() => handleRevokeAllSessions(sessionsTarget.id)}
                  className="px-2.5 py-1 text-xs bg-danger-500/15 hover:bg-danger-500/25 text-danger-400 rounded"
                >
                  Revoke All
                </button>
              )}
            </div>
            {loadingSessions ? (
              <div className="py-6 text-center text-sm text-dark-300">Loading sessions...</div>
            ) : sessionsList.length === 0 ? (
              <div className="py-6 text-center text-sm text-dark-400">No active sessions.</div>
            ) : (
              <div className="space-y-2 max-h-80 overflow-y-auto">
                {sessionsList.map((s) => (
                  <div key={s.id} className="flex items-center justify-between gap-3 bg-dark-900 border border-dark-600 rounded p-3 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono text-dark-100">{s.ip_address || "unknown IP"}</div>
                      <div className="text-dark-400 truncate">{s.user_agent || "No user agent"}</div>
                      <div className="text-[11px] text-dark-400 mt-0.5">
                        Started {new Date(s.created_at).toLocaleString()} &middot; Seen {new Date(s.last_seen_at).toLocaleString()}
                      </div>
                    </div>
                    <button
                      onClick={() => handleRevokeSession(sessionsTarget.id, s.id)}
                      className="px-2.5 py-1 bg-danger-500/15 hover:bg-danger-500/25 text-danger-400 rounded shrink-0"
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end mt-5">
              <button onClick={() => setSessionsTarget(null)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Close</button>
            </div>
          </div>
        </div>
      )}

      {/* Quotas modal */}
      {quotaTarget && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              Account Quotas &mdash; {quotaTarget.email}
            </h3>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-dark-300 mb-1">Hosting Package</label>
                <select value={qPkgId} onChange={(e) => setQPkgId(e.target.value)} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm">
                  <option value="">None</option>
                  {packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              </div>
              <p className="text-[11px] text-dark-400">Leave fields blank to inherit from the hosting package (or unlimited if no package).</p>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Sites</label>
                  <input type="number" min={0} value={qSites} onChange={(e) => setQSites(e.target.value)} placeholder="inherit / ∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Databases</label>
                  <input type="number" min={0} value={qDbs} onChange={(e) => setQDbs(e.target.value)} placeholder="inherit / ∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Mailboxes</label>
                  <input type="number" min={0} value={qMail} onChange={(e) => setQMail(e.target.value)} placeholder="inherit / ∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Disk (MB)</label>
                  <input type="number" min={0} value={qDisk} onChange={(e) => setQDisk(e.target.value)} placeholder="inherit / ∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Default CPU %</label>
                  <input type="number" min={0} value={qCpu} onChange={(e) => setQCpu(e.target.value)} placeholder="inherit" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Default RAM (MB)</label>
                  <input type="number" min={0} value={qMem} onChange={(e) => setQMem(e.target.value)} placeholder="inherit" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button onClick={() => setQuotaTarget(null)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Cancel</button>
              <button onClick={handleSaveQuotas} disabled={savingQuotas} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                {savingQuotas ? "Saving..." : "Save Quotas"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Package modal */}
      {showPkgModal && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              {editingPkg ? "Edit Hosting Package" : "New Hosting Package"}
            </h3>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-dark-300 mb-1">Package Name</label>
                <input type="text" value={pkgName} onChange={(e) => setPkgName(e.target.value)} placeholder="Starter / Business / Agency" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm" autoFocus />
              </div>
              <div>
                <label className="block text-xs text-dark-300 mb-1">Description</label>
                <input type="text" value={pkgDesc} onChange={(e) => setPkgDesc(e.target.value)} placeholder="Optional description" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Sites</label>
                  <input type="number" min={0} value={pkgSites} onChange={(e) => setPkgSites(e.target.value)} placeholder="∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Databases</label>
                  <input type="number" min={0} value={pkgDbs} onChange={(e) => setPkgDbs(e.target.value)} placeholder="∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Mailboxes</label>
                  <input type="number" min={0} value={pkgMail} onChange={(e) => setPkgMail(e.target.value)} placeholder="∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Max Disk (MB)</label>
                  <input type="number" min={0} value={pkgDisk} onChange={(e) => setPkgDisk(e.target.value)} placeholder="∞" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Default CPU %</label>
                  <input type="number" min={0} value={pkgCpu} onChange={(e) => setPkgCpu(e.target.value)} placeholder="100" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
                <div>
                  <label className="block text-xs text-dark-300 mb-1">Default RAM (MB)</label>
                  <input type="number" min={0} value={pkgMem} onChange={(e) => setPkgMem(e.target.value)} placeholder="512" className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm" />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button onClick={() => setShowPkgModal(false)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Cancel</button>
              <button onClick={handleSavePackage} disabled={savingPkg || !pkgName.trim()} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                {savingPkg ? "Saving..." : "Save Package"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset Password dialog */}
      {resetPwTarget && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[420px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">Reset Password</h3>
            <p className="text-sm text-dark-200 mb-4">
              Set a new password for <span className="font-mono text-dark-50">{users.find((u) => u.id === resetPwTarget)?.email}</span>
            </p>
            <input
              type="password"
              value={resetPwValue}
              onChange={(e) => setResetPwValue(e.target.value)}
              className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm"
              placeholder="Minimum 8 characters"
              autoFocus
              onKeyDown={(e) => { if (e.key === "Enter" && resetPwValue.length >= 8) handleResetPassword(resetPwTarget); }}
            />
            <div className="flex justify-end gap-2 mt-6">
              <button onClick={() => { setResetPwTarget(null); setResetPwValue(""); }} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Cancel</button>
              <button onClick={() => handleResetPassword(resetPwTarget)} disabled={resettingPw || resetPwValue.length < 8} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                {resettingPw ? "Resetting..." : "Reset Password"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset 2FA dialog */}
      {reset2faTarget && (
        <div className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay" role="dialog">
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">Reset Two-Factor Authentication</h3>
            <p className="text-sm text-dark-200 mb-3">
              Turn off 2FA for <span className="font-mono text-dark-50">{users.find((u) => u.id === reset2faTarget)?.email}</span>.
            </p>
            <p className="text-xs text-warn-400 mb-4">
              Their authenticator enrolment and recovery codes will be erased and active sessions signed out.
            </p>
            <div className="flex justify-end gap-2">
              <button onClick={() => setReset2faTarget(null)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg">Cancel</button>
              <button onClick={() => handleReset2fa(reset2faTarget)} disabled={resetting2fa} className="px-4 py-2 bg-danger-500 text-white rounded-lg text-sm font-medium hover:bg-danger-600 disabled:opacity-50">
                {resetting2fa ? "Resetting..." : "Reset 2FA"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
