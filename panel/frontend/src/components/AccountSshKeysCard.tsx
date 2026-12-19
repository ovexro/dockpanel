import { useState, useEffect, useCallback } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";

interface AccountSshKey {
  id: string;
  label: string;
  public_key: string;
  fingerprint: string;
  key_type: string;
  created_at: string;
}

interface SftpSiteRow {
  site_id: string;
  domain: string;
  sftp_enabled: boolean;
  sftp_username: string | null;
  ssh_shell_enabled: boolean;
  host: string;
}

export function AccountSshKeysCard() {
  const [keys, setKeys] = useState<AccountSshKey[]>([]);
  const [sites, setSites] = useState<SftpSiteRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [label, setLabel] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [saving, setSaving] = useState(false);
  const [busySite, setBusySite] = useState<string | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get<{ keys: AccountSshKey[]; sites: SftpSiteRow[] }>("/account/ssh-keys");
      setKeys(res.keys || []);
      setSites(res.sites || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SSH keys");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim() || !publicKey.trim()) return;
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const res = await api.post<{ synced_sites: number; sync_errors: string[] }>(
        "/account/ssh-keys",
        { label: label.trim(), public_key: publicKey.trim() }
      );
      setLabel("");
      setPublicKey("");
      setMessage(
        res.synced_sites > 0
          ? `SSH key added and synced to ${res.synced_sites} SFTP/SSH site${res.synced_sites === 1 ? "" : "s"}.`
          : "SSH key added. Enable SFTP on a site to start using it."
      );
      if (res.sync_errors?.length) {
        setError(`Partial sync warning: ${res.sync_errors.join("; ")}`);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add SSH key");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id: string) => {
    setError("");
    setMessage("");
    try {
      await api.delete(`/account/ssh-keys/${id}`);
      setMessage("SSH key removed and synced across your SFTP/SSH sites.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete SSH key");
    }
  };

  const handleToggleShell = async (site: SftpSiteRow) => {
    setBusySite(site.site_id);
    setError("");
    setMessage("");
    try {
      const next = !site.ssh_shell_enabled;
      await api.post(`/sites/${site.site_id}/ssh-shell`, { enabled: next });
      setMessage(
        next
          ? `Restricted SSH shell enabled for ${site.domain}.`
          : `Restricted SSH shell disabled for ${site.domain} (SFTP-only chroot restored).`
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle SSH shell");
    } finally {
      setBusySite(null);
    }
  };

  const copyCmd = (cmd: string) => {
    navigator.clipboard?.writeText(cmd).catch(() => {});
    setCopied(cmd);
    setTimeout(() => setCopied(null), 1500);
  };

  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
      <div className="px-5 py-4 border-b border-dark-600 flex items-center justify-between">
        <div>
          <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
            SSH Keys &amp; Jailed Site Access
          </h2>
          <p className="text-xs text-dark-300 mt-1">
            Keys added here are automatically synced to all SFTP-enabled sites owned by your account.
          </p>
        </div>
      </div>

      <div className="p-5 space-y-5">
        {error && (
          <div className="px-3 py-2 rounded-lg bg-danger-500/10 border border-danger-500/30 text-xs text-danger-400">
            {error}
          </div>
        )}
        {message && (
          <div className="px-3 py-2 rounded-lg bg-rust-500/10 border border-rust-500/30 text-xs text-rust-400">
            {message}
          </div>
        )}

        {/* Add key form */}
        <form onSubmit={handleAdd} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-dark-200 mb-1">Key Label</label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="MacBook Pro"
                className="w-full px-3 py-2 bg-dark-900 border border-dark-500 rounded-lg text-sm text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                required
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-dark-200 mb-1">Public Key (OpenSSH)</label>
              <textarea
                rows={2}
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@host"
                className="w-full px-3 py-2 bg-dark-900 border border-dark-500 rounded-lg text-xs font-mono text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                required
              />
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50 transition-colors"
            >
              {saving ? "Adding & Syncing..." : "Add SSH Key"}
            </button>
          </div>
        </form>

        {/* Existing keys */}
        <div className="space-y-2">
          <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-wider">
            Authorized Keys ({keys.length})
          </h3>
          {loading ? (
            <p className="text-xs text-dark-400">Loading keys...</p>
          ) : keys.length === 0 ? (
            <p className="text-xs text-dark-400">No SSH keys added yet.</p>
          ) : (
            <div className="space-y-2">
              {keys.map((k) => (
                <div
                  key={k.id}
                  className="flex items-center justify-between gap-3 bg-dark-900 border border-dark-600 rounded-lg px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium text-dark-100">{k.label}</span>
                      <span className="px-1.5 py-0.5 rounded bg-dark-700 text-[10px] font-mono text-dark-300">
                        {k.key_type}
                      </span>
                    </div>
                    <p className="text-xs font-mono text-dark-400 truncate mt-0.5">{k.fingerprint}</p>
                  </div>
                  <button
                    onClick={() => handleDelete(k.id)}
                    className="px-2.5 py-1 text-xs text-danger-400 hover:bg-danger-500/10 rounded transition-colors"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Sites SFTP / Jailed SSH summary */}
        {sites.length > 0 && (
          <div className="space-y-2 pt-2 border-t border-dark-600">
            <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-wider">
              Site SFTP &amp; Restricted SSH Access
            </h3>
            <div className="space-y-2">
              {sites.map((s) => {
                const cmd = s.sftp_username
                  ? `${s.ssh_shell_enabled ? "ssh" : "sftp"} ${s.sftp_username}@${s.host}`
                  : null;
                return (
                  <div
                    key={s.site_id}
                    className="flex flex-wrap items-center justify-between gap-3 bg-dark-900 border border-dark-600 rounded-lg px-4 py-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <Link
                          to={`/sites/${s.site_id}`}
                          className="text-sm font-mono text-dark-100 hover:text-accent-400"
                        >
                          {s.domain}
                        </Link>
                        {s.sftp_enabled ? (
                          <span className="px-1.5 py-0.5 rounded bg-rust-500/15 text-rust-400 text-[10px] font-mono">
                            {s.ssh_shell_enabled ? "SFTP + Restricted SSH" : "SFTP Chroot"}
                          </span>
                        ) : (
                          <span className="px-1.5 py-0.5 rounded bg-dark-700 text-dark-400 text-[10px] font-mono">
                            SFTP Disabled
                          </span>
                        )}
                      </div>
                      {cmd && (
                        <p className="text-xs font-mono text-dark-400 mt-0.5">{cmd}</p>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      {cmd && (
                        <button
                          onClick={() => copyCmd(cmd)}
                          className="px-2.5 py-1 bg-dark-700 hover:bg-dark-600 text-dark-100 rounded text-xs"
                        >
                          {copied === cmd ? "Copied" : "Copy command"}
                        </button>
                      )}
                      {s.sftp_enabled ? (
                        <button
                          onClick={() => handleToggleShell(s)}
                          disabled={busySite === s.site_id}
                          className="px-2.5 py-1 bg-accent-500/15 hover:bg-accent-500/25 text-accent-300 rounded text-xs disabled:opacity-50"
                        >
                          {busySite === s.site_id
                            ? "Updating..."
                            : s.ssh_shell_enabled
                            ? "Revert to SFTP-only"
                            : "Enable Restricted SSH"}
                        </button>
                      ) : (
                        <Link
                          to={`/sites/${s.site_id}`}
                          className="px-2.5 py-1 bg-dark-700 hover:bg-dark-600 text-dark-200 rounded text-xs"
                        >
                          Enable SFTP
                        </Link>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
