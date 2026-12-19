import { useEffect, useState, FormEvent } from "react";
import { api } from "../api";
import { formatDate } from "../utils/format";

// GH #225: database servers DockPanel did not create — a separate DB host or a
// managed service. Admin only, like the API behind it.

export interface ExternalDbServer {
  id: string;
  server_id: string | null;
  server_name: string | null;
  name: string;
  engine: string;
  host: string;
  port: number;
  tls_mode: string;
  admin_user: string | null;
  has_admin_credentials: boolean;
  maintenance_db: string;
  user_host: string;
  server_version: string | null;
  can_provision: boolean | null;
  last_checked_at: string | null;
  last_check_ok: boolean | null;
  last_check_message: string | null;
  database_count: number;
  is_local_mysql?: boolean;
}

interface ServerOption {
  id: string;
  name: string;
}

interface TestResult {
  ok: boolean;
  message: string;
  results: { server: string; ok: boolean; error?: string; report?: { message?: string } }[];
}

const MASK = "********";

const engineLabels: Record<string, string> = {
  postgres: "PostgreSQL",
  mysql: "MySQL",
  mariadb: "MariaDB",
};

const emptyForm = {
  name: "",
  engine: "postgres",
  host: "",
  port: "5432",
  tls_mode: "prefer",
  server_id: "",
  admin_user: "",
  admin_password: "",
  maintenance_db: "postgres",
  user_host: "%",
};

const inputCls =
  "w-full px-3 py-2 border border-dark-500 rounded-lg focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none text-sm bg-dark-800";

interface LocalMysqlStatus {
  installed?: boolean;
  running?: boolean;
  version?: string | null;
  port?: number;
  client_native?: boolean;
  mariadb_conflict?: boolean;
  registered_server_id?: string | null;
  registered_server_name?: string | null;
}

export default function ExternalDbServers({ onChanged }: { onChanged?: () => void }) {
  const [servers, setServers] = useState<ExternalDbServer[]>([]);
  const [hosts, setHosts] = useState<ServerOption[]>([]);
  const [localMysql, setLocalMysql] = useState<LocalMysqlStatus | null>(null);
  const [connectingLocalMysql, setConnectingLocalMysql] = useState(false);
  const [showLocalRootPw, setShowLocalRootPw] = useState(false);
  const [localRootPw, setLocalRootPw] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState({ ...emptyForm });
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<Record<string, TestResult>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const load = async () => {
    try {
      const [list, hostList, installStatus] = await Promise.all([
        api.get<ExternalDbServer[]>("/external-db-servers"),
        api.get<ServerOption[]>("/servers").catch(() => [] as ServerOption[]),
        api.get<{ mysql?: LocalMysqlStatus }>("/services/install-status").catch(() => null),
      ]);
      setServers(list);
      setHosts(hostList);
      setLocalMysql(installStatus?.mysql ?? null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load external servers");
    } finally {
      setLoading(false);
    }
  };

  const connectLocalMysql = async (rootPassword?: string) => {
    setConnectingLocalMysql(true);
    setError("");
    setNotice("");
    try {
      const res = await api.post<{ message?: string }>(
        "/services/mysql/connect",
        rootPassword ? { root_password: rootPassword } : {},
      );
      setNotice(res.message || "Local MySQL connected.");
      setShowLocalRootPw(false);
      setLocalRootPw("");
      await load();
      onChanged?.();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to connect Local MySQL";
      setError(msg);
      if (/root password|socket authentication|access denied/i.test(msg)) {
        setShowLocalRootPw(true);
      }
    } finally {
      setConnectingLocalMysql(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const set = (k: keyof typeof emptyForm, v: string) => setForm((f) => ({ ...f, [k]: v }));

  const startCreate = () => {
    setEditingId(null);
    setForm({ ...emptyForm });
    setShowForm(true);
  };

  const startEdit = (s: ExternalDbServer) => {
    setEditingId(s.id);
    setForm({
      name: s.name,
      engine: s.engine,
      host: s.host,
      port: String(s.port),
      tls_mode: s.tls_mode,
      server_id: s.server_id ?? "",
      admin_user: s.admin_user ?? "",
      admin_password: s.has_admin_credentials ? MASK : "",
      maintenance_db: s.maintenance_db,
      user_host: s.user_host,
    });
    setShowForm(true);
  };

  const test = async (id: string) => {
    setTestingId(id);
    setError("");
    try {
      const r = await api.post<TestResult>(`/external-db-servers/${id}/test`);
      setTestResult((t) => ({ ...t, [id]: r }));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Test failed");
    } finally {
      setTestingId(null);
      load();
    }
  };

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const adminUser = form.admin_user.trim();
      const common = {
        name: form.name.trim(),
        host: form.host.trim(),
        port: Number(form.port),
        tls_mode: form.tls_mode,
        maintenance_db: form.maintenance_db.trim() || "postgres",
        user_host: form.user_host.trim() || "%",
      };
      let id = editingId;
      if (editingId) {
        await api.put(`/external-db-servers/${editingId}`, {
          ...common,
          admin_user: adminUser || undefined,
          // The mask keeps the stored password; a cleared user and password
          // removes the login.
          admin_password: form.admin_password === MASK ? undefined : form.admin_password || undefined,
          clear_admin_credentials: !adminUser && !form.admin_password,
        });
      } else {
        const created = await api.post<ExternalDbServer>("/external-db-servers", {
          ...common,
          engine: form.engine,
          server_id: form.server_id || undefined,
          admin_user: adminUser || undefined,
          admin_password: form.admin_password || undefined,
        });
        id = created.id;
      }
      setShowForm(false);
      setNotice("Saved. Testing the connection…");
      await load();
      onChanged?.();
      if (id) await test(id);
      setNotice("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: string) => {
    if (confirmDeleteId !== id) {
      setConfirmDeleteId(id);
      return;
    }
    setError("");
    try {
      await api.delete(`/external-db-servers/${id}`);
      setConfirmDeleteId(null);
      await load();
      onChanged?.();
    } catch (e) {
      setConfirmDeleteId(null);
      setError(e instanceof Error ? e.message : "Delete failed");
    }
  };

  const editing = editingId ? servers.find((s) => s.id === editingId) : undefined;
  const addressLocked = !!editing && (editing.database_count > 0 || !!editing.is_local_mysql);

  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 p-5 mb-6 space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-dark-50">External & native database servers</h2>
          <p className="text-xs text-dark-300 mt-1">
            Database servers outside Docker containers — native host MySQL, a separate DB host, or a managed service.
            DockPanel checks them from the server that will use them. With an admin login it can create
            databases there; without one you can still link databases that already exist.
          </p>
        </div>
        {!showForm && (
          <button
            onClick={startCreate}
            className="shrink-0 px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600"
          >
            Add server
          </button>
        )}
      </div>

      {error && (
        <div role="alert" className="bg-danger-500/10 text-danger-400 text-sm px-4 py-3 rounded-lg border border-danger-500/20">
          {error}
          <button onClick={() => setError("")} className="float-right font-bold" aria-label="Close error">
            &times;
          </button>
        </div>
      )}
      {notice && <div className="text-xs text-dark-300">{notice}</div>}

      {localMysql?.installed && localMysql?.running && !localMysql?.registered_server_id && (
        <div className="border border-accent-500/30 bg-accent-500/5 rounded-lg px-4 py-3 flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
          <div className="text-xs text-dark-100">
            <span className="font-medium text-dark-50">
              Native MySQL{localMysql.version ? ` v${localMysql.version}` : ""} detected
            </span>{" "}
            on <span className="font-mono text-dark-200">127.0.0.1:{localMysql.port ?? 3306}</span>.
            Connect it to provision or link databases without Docker.
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            {showLocalRootPw && (
              <input
                type="password"
                autoComplete="current-password"
                value={localRootPw}
                onChange={(e) => setLocalRootPw(e.target.value)}
                placeholder="MySQL root password (one-time)"
                className="px-2.5 py-1 text-xs bg-dark-800 border border-dark-500 rounded-lg text-dark-100 w-52"
              />
            )}
            <button
              type="button"
              onClick={() => connectLocalMysql(showLocalRootPw ? localRootPw : undefined)}
              disabled={connectingLocalMysql || (showLocalRootPw && !localRootPw)}
              className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50"
            >
              {connectingLocalMysql ? "Connecting…" : "Connect Local MySQL"}
            </button>
          </div>
        </div>
      )}

      {showForm && (
        <form onSubmit={save} className="border border-dark-600 rounded-lg p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label htmlFor="eds-name" className="block text-xs font-medium text-dark-100 mb-1">Name</label>
              <input id="eds-name" required value={form.name} onChange={(e) => set("name", e.target.value)} placeholder="production-db" className={inputCls} />
            </div>
            <div>
              <label htmlFor="eds-engine" className="block text-xs font-medium text-dark-100 mb-1">Engine</label>
              <select
                id="eds-engine"
                value={form.engine}
                disabled={!!editingId}
                onChange={(e) => {
                  const v = e.target.value;
                  setForm((f) => ({ ...f, engine: v, port: v === "postgres" ? "5432" : "3306" }));
                }}
                className={inputCls}
              >
                <option value="postgres">PostgreSQL</option>
                <option value="mysql">MySQL</option>
                <option value="mariadb">MariaDB</option>
              </select>
            </div>
            <div>
              <label htmlFor="eds-pin" className="block text-xs font-medium text-dark-100 mb-1">Used from</label>
              <select
                id="eds-pin"
                value={form.server_id}
                disabled={!!editingId}
                onChange={(e) => set("server_id", e.target.value)}
                className={inputCls}
              >
                <option value="">Any server</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>Only {h.name}</option>
                ))}
              </select>
            </div>
            <div className="md:col-span-2">
              <label htmlFor="eds-host" className="block text-xs font-medium text-dark-100 mb-1">Host</label>
              <input id="eds-host" required disabled={addressLocked} value={form.host} onChange={(e) => set("host", e.target.value)} placeholder="db.example.com or 10.0.0.5" className={inputCls} />
            </div>
            <div>
              <label htmlFor="eds-port" className="block text-xs font-medium text-dark-100 mb-1">Port</label>
              <input id="eds-port" required type="number" min={1} max={65535} disabled={addressLocked} value={form.port} onChange={(e) => set("port", e.target.value)} className={inputCls} />
            </div>
            <div>
              <label htmlFor="eds-tls" className="block text-xs font-medium text-dark-100 mb-1">TLS</label>
              <select id="eds-tls" value={form.tls_mode} onChange={(e) => set("tls_mode", e.target.value)} className={inputCls}>
                <option value="disable">Off</option>
                <option value="prefer">Use if available</option>
                <option value="require">Required</option>
                <option value="verify-full">Required, verify certificate</option>
              </select>
            </div>
            <div>
              <label htmlFor="eds-admin-user" className="block text-xs font-medium text-dark-100 mb-1">Admin user (optional)</label>
              <input id="eds-admin-user" autoComplete="off" value={form.admin_user} onChange={(e) => set("admin_user", e.target.value)} placeholder={form.engine === "postgres" ? "postgres" : "admin"} className={inputCls} />
            </div>
            <div>
              <label htmlFor="eds-admin-pw" className="block text-xs font-medium text-dark-100 mb-1">Admin password</label>
              <input
                id="eds-admin-pw"
                type="password"
                autoComplete="new-password"
                value={form.admin_password}
                onFocus={() => form.admin_password === MASK && set("admin_password", "")}
                onChange={(e) => set("admin_password", e.target.value)}
                className={inputCls}
              />
            </div>
            {form.engine === "postgres" ? (
              <div>
                <label htmlFor="eds-maint" className="block text-xs font-medium text-dark-100 mb-1">Admin database</label>
                <input id="eds-maint" value={form.maintenance_db} onChange={(e) => set("maintenance_db", e.target.value)} className={inputCls} />
              </div>
            ) : (
              <div>
                <label htmlFor="eds-uhost" className="block text-xs font-medium text-dark-100 mb-1">New users connect from</label>
                <input id="eds-uhost" disabled={addressLocked} value={form.user_host} onChange={(e) => set("user_host", e.target.value)} placeholder="%" className={inputCls} />
              </div>
            )}
          </div>
          {addressLocked && (
            <p className="text-xs text-dark-300">
              {editing?.is_local_mysql
                ? "This server is managed as Local MySQL, so its host, port and login host are locked. Reconnect Local MySQL if the host port changed, or register a separate external server."
                : "Databases use this server, so its host, port and login host are locked. Register a new address as a separate server."}
            </p>
          )}
          <p className="text-xs text-dark-300">
            The admin login needs rights to create databases and users. DockPanel stores it encrypted and never shows it again.
          </p>
          <div className="flex gap-2">
            <button type="submit" disabled={saving} className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
              {saving ? "Saving…" : editingId ? "Save" : "Add and test"}
            </button>
            <button type="button" onClick={() => setShowForm(false)} className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100">
              Cancel
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="h-5 bg-dark-700 rounded w-48 animate-pulse" />
      ) : servers.length === 0 ? (
        !showForm && <p className="text-sm text-dark-300">No external servers yet.</p>
      ) : (
        <div className="divide-y divide-dark-600 border border-dark-600 rounded-lg">
          {servers.map((s) => {
            const result = testResult[s.id];
            return (
              <div key={s.id} className="px-4 py-3 flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-medium text-dark-50">{s.name}</span>
                    <span className="text-xs text-dark-300">{engineLabels[s.engine] ?? s.engine}</span>
                    <span className="text-xs font-mono text-dark-200">{s.host}:{s.port}</span>
                    <span className="text-xs text-dark-300">· {s.server_name ? `only ${s.server_name}` : "any server"}</span>
                    <span className="text-xs text-dark-300">· {s.database_count} database{s.database_count === 1 ? "" : "s"}</span>
                  </div>
                  <div className="text-xs mt-1">
                    {s.last_check_ok == null ? (
                      <span className="text-dark-300">Not tested yet</span>
                    ) : (
                      <span className={s.last_check_ok ? "text-rust-400" : "text-danger-400"}>
                        {s.last_check_ok ? "OK" : "Failed"}: {s.last_check_message}
                        {s.last_checked_at && <span className="text-dark-400"> ({formatDate(s.last_checked_at)})</span>}
                      </span>
                    )}
                    <span className="text-dark-300">
                      {" · "}
                      {!s.has_admin_credentials
                        ? "No admin login: link existing databases only"
                        : s.can_provision === true
                          ? "Can create databases"
                          : s.can_provision === false
                            ? "Admin login cannot create databases"
                            : "Admin login not verified yet"}
                    </span>
                  </div>
                  {result && result.results.length > 1 && (
                    <ul className="text-xs mt-1 space-y-0.5">
                      {result.results.map((r) => (
                        <li key={r.server} className={r.ok ? "text-dark-200" : "text-danger-400"}>
                          {r.server}: {r.ok ? "OK" : r.error ?? r.report?.message ?? "failed"}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button onClick={() => test(s.id)} disabled={testingId === s.id} className="px-2 py-1 rounded text-xs font-medium bg-dark-700 text-dark-200 hover:bg-dark-600 disabled:opacity-50">
                    {testingId === s.id ? "Testing…" : "Test"}
                  </button>
                  <button onClick={() => startEdit(s)} className="px-2 py-1 rounded text-xs font-medium bg-dark-700 text-dark-200 hover:bg-dark-600">
                    Edit
                  </button>
                  {confirmDeleteId === s.id ? (
                    <>
                      <span className="text-xs text-danger-400">Remove from DockPanel?</span>
                      <button onClick={() => remove(s.id)} className="px-2 py-1 bg-danger-600 text-white rounded text-xs hover:bg-danger-700">Yes</button>
                      <button onClick={() => setConfirmDeleteId(null)} className="px-2 py-1 bg-dark-600 text-dark-100 rounded text-xs">No</button>
                    </>
                  ) : (
                    <button onClick={() => remove(s.id)} className="text-xs text-danger-500">Remove</button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
