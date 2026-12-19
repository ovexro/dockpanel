import { useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../context/AuthContext";
import { formatDate, formatSize } from "../utils/format";
import ProvisionLog from "../components/ProvisionLog";

interface AccountBackupRow {
  id: string;
  user_id: string;
  owner_email: string | null;
  account_slug: string;
  filename: string;
  size_bytes: number;
  sha256_hash: string | null;
  sites_count: number;
  databases_count: number;
  mail_domains_count: number;
  dns_zones_count: number;
  crons_count: number;
  status: string;
  error_message: string | null;
  created_at: string;
}

interface UserSummary {
  id: string;
  email: string;
  role: string;
}

export default function AccountBackups() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [backups, setBackups] = useState<AccountBackupRow[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [selectedUserId, setSelectedUserId] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [backupSseId, setBackupSseId] = useState<string | null>(null);
  const [message, setMessage] = useState<{ text: string; type: string }>({ text: "", type: "" });

  const [manifestModal, setManifestModal] = useState<{ filename: string; data: unknown } | null>(null);
  const [restoreTarget, setRestoreTarget] = useState<AccountBackupRow | null>(null);
  const [restoreOpts, setRestoreOpts] = useState({
    restore_sites: true,
    restore_databases: true,
    restore_mail: true,
    restore_crons: true,
  });
  const [restoring, setRestoring] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);

  const loadBackups = async (uid?: string) => {
    setLoading(true);
    try {
      const qs = isAdmin && uid ? `?user_id=${encodeURIComponent(uid)}` : "";
      const rows = await api.get<AccountBackupRow[]>(`/account-backups${qs}`);
      setBackups(rows);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to load account backups", type: "error" });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadBackups(selectedUserId || undefined);
    if (isAdmin) {
      api.get<UserSummary[]>("/users").then(setUsers).catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin, selectedUserId]);

  const handleCreate = async () => {
    setCreating(true);
    setMessage({ text: "", type: "" });
    try {
      const body = isAdmin && selectedUserId ? { user_id: selectedUserId } : {};
      const res = await api.post<{ backup_id?: string }>("/account-backups", body);
      if (res.backup_id) {
        setBackupSseId(res.backup_id);
      } else {
        setCreating(false);
        loadBackups(selectedUserId || undefined);
      }
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to start account backup", type: "error" });
      setCreating(false);
    }
  };

  const handleInspect = async (row: AccountBackupRow) => {
    try {
      const data = await api.get<unknown>(`/account-backups/${row.id}/manifest`);
      setManifestModal({ filename: row.filename, data });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to load manifest", type: "error" });
    }
  };

  const handleRestore = async () => {
    if (!restoreTarget) return;
    setRestoring(true);
    setMessage({ text: "", type: "" });
    try {
      const res = await api.post<{
        sites_restored?: string[];
        databases_restored?: string[];
        mail_restored?: string[];
        crons_restored?: number;
      }>(`/account-backups/${restoreTarget.id}/restore`, restoreOpts);
      setMessage({
        text: `Restored ${res.sites_restored?.length ?? 0} site(s), ${res.databases_restored?.length ?? 0} database(s), ${res.mail_restored?.length ?? 0} mail domain(s), ${res.crons_restored ?? 0} cron(s).`,
        type: "success",
      });
      setRestoreTarget(null);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Restore failed", type: "error" });
    } finally {
      setRestoring(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.delete(`/account-backups/${id}`);
      setBackups((prev) => prev.filter((b) => b.id !== id));
      setDeleteTarget(null);
      setMessage({ text: "Account backup deleted", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Delete failed", type: "error" });
    }
  };

  return (
    <div className="p-6 lg:p-8 space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-4 pb-6 border-b border-dark-600">
        <div>
          <h1 className="text-sm font-medium text-dark-300 uppercase font-mono tracking-widest">
            Full Account Backups
          </h1>
          <p className="text-xs text-dark-300 mt-1">
            Package all sites, databases, mail domains, DNS zones, and cron jobs for an account into a single downloadable archive.
          </p>
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          {isAdmin && users.length > 0 && (
            <select
              value={selectedUserId}
              onChange={(e) => setSelectedUserId(e.target.value)}
              className="px-3 py-1.5 bg-dark-800 border border-dark-500 rounded-lg text-xs text-dark-100"
            >
              <option value="">All accounts (backup mine)</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.email} ({u.role})
                </option>
              ))}
            </select>
          )}
          <button
            onClick={handleCreate}
            disabled={creating}
            className="px-4 py-2 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50"
          >
            {creating ? "Packaging..." : "Create Full Account Backup"}
          </button>
        </div>
      </div>

      {message.text && (
        <div
          className={`px-4 py-3 rounded-lg text-xs border ${
            message.type === "error"
              ? "bg-danger-500/10 border-danger-500/30 text-danger-400"
              : "bg-rust-500/10 border-rust-500/30 text-rust-400"
          }`}
        >
          {message.text}
        </div>
      )}

      {backupSseId && (
        <ProvisionLog
          sseUrl={`/api/sites/provision/${backupSseId}/logs`}
          onComplete={() => {
            setCreating(false);
            setBackupSseId(null);
            loadBackups(selectedUserId || undefined);
          }}
        />
      )}

      <div className="bg-dark-800 border border-dark-500 rounded-lg overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-xs text-dark-300">Loading account backups...</div>
        ) : backups.length === 0 ? (
          <div className="p-8 text-center text-xs text-dark-300">
            No full account backups yet. Click &ldquo;Create Full Account Backup&rdquo; to generate a portable cPanel-style archive.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-dark-600 text-[11px] font-mono uppercase text-dark-300">
                  <th className="px-4 py-3">Archive</th>
                  {isAdmin && <th className="px-4 py-3">Account</th>}
                  <th className="px-4 py-3">Contents</th>
                  <th className="px-4 py-3">Size</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-600 text-xs">
                {backups.map((b) => (
                  <tr key={b.id} className="hover:bg-dark-700/40">
                    <td className="px-4 py-3 font-mono text-dark-50">{b.filename}</td>
                    {isAdmin && (
                      <td className="px-4 py-3 text-dark-200">{b.owner_email || b.account_slug}</td>
                    )}
                    <td className="px-4 py-3 text-dark-200">
                      {b.sites_count} sites · {b.databases_count} DBs · {b.mail_domains_count} mail · {b.dns_zones_count} DNS · {b.crons_count} crons
                    </td>
                    <td className="px-4 py-3 font-mono text-dark-200">{formatSize(b.size_bytes)}</td>
                    <td className="px-4 py-3">
                      <span
                        title={b.error_message || undefined}
                        className={`px-2 py-0.5 rounded font-mono text-[10px] uppercase ${
                          b.status === "completed"
                            ? "bg-rust-500/15 text-rust-400"
                            : "bg-warn-500/15 text-warn-400"
                        }`}
                      >
                        {b.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-dark-300">{formatDate(b.created_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          onClick={() => handleInspect(b)}
                          className="px-2 py-1 rounded border border-dark-600 text-dark-200 hover:text-dark-50"
                        >
                          Manifest
                        </button>
                        <a
                          href={`/api/account-backups/${b.id}/download`}
                          className="px-2 py-1 rounded border border-dark-600 text-dark-200 hover:text-dark-50"
                        >
                          Download
                        </a>
                        <button
                          onClick={() => setRestoreTarget(b)}
                          className="px-2 py-1 rounded border border-rust-500/40 text-rust-400 hover:bg-rust-500/10"
                        >
                          Restore
                        </button>
                        {deleteTarget === b.id ? (
                          <button
                            onClick={() => handleDelete(b.id)}
                            className="px-2 py-1 rounded bg-danger-600 text-white hover:bg-danger-500"
                          >
                            Confirm
                          </button>
                        ) : (
                          <button
                            onClick={() => setDeleteTarget(b.id)}
                            className="px-2 py-1 rounded border border-dark-600 text-danger-400 hover:border-danger-500/50"
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {manifestModal && (
        <div
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          onClick={() => setManifestModal(null)}
        >
          <div
            className="bg-dark-800 border border-dark-500 rounded-lg p-5 w-full max-w-2xl max-h-[80vh] flex flex-col gap-3"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-mono uppercase text-dark-100">{manifestModal.filename}</h3>
              <button onClick={() => setManifestModal(null)} className="text-xs text-dark-300 hover:text-dark-50">
                Close
              </button>
            </div>
            <pre className="flex-1 overflow-auto bg-dark-900 border border-dark-600 rounded p-3 text-[11px] font-mono text-dark-100">
              {JSON.stringify(manifestModal.data, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {restoreTarget && (
        <div
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          onClick={() => setRestoreTarget(null)}
        >
          <div
            className="bg-dark-800 border border-dark-500 rounded-lg p-5 w-full max-w-md space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <h3 className="text-sm font-medium text-dark-50">Selective Account Restore</h3>
              <p className="text-xs text-dark-300 mt-1">
                Choose which components from <span className="font-mono text-dark-100">{restoreTarget.filename}</span> to restore into currently owned resources.
              </p>
            </div>
            <div className="space-y-2 text-xs text-dark-100">
              {([
                ["restore_sites", "Site files (/var/www/{domain})"],
                ["restore_databases", "Databases (overwrites current DB content)"],
                ["restore_mail", "Maildir mailboxes (/var/vmail/{domain})"],
                ["restore_crons", "Recreate missing cron jobs"],
              ] as const).map(([key, label]) => (
                <label key={key} className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={restoreOpts[key]}
                    onChange={(e) => setRestoreOpts((prev) => ({ ...prev, [key]: e.target.checked }))}
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setRestoreTarget(null)}
                className="px-3 py-1.5 text-xs border border-dark-600 rounded-lg text-dark-200 hover:text-dark-50"
              >
                Cancel
              </button>
              <button
                disabled={restoring}
                onClick={handleRestore}
                className="px-3 py-1.5 text-xs bg-rust-500 text-white rounded-lg hover:bg-rust-600 disabled:opacity-50"
              >
                {restoring ? "Restoring..." : "Restore Selected"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
