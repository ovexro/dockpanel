import { useCallback, useEffect, useState } from "react";
import { api } from "../api";

export interface ProxyRouteSite {
  id: string;
  domain: string;
  enabled: boolean;
}

interface SiteProxyRoute {
  id: string;
  site_id: string;
  path_prefix: string;
  target_type: "unix" | "tcp";
  target_socket: string | null;
  target_port: number | null;
  websocket: boolean;
  proxy_buffering: boolean;
  no_logs: boolean;
  no_store: boolean;
  max_body_kb: number;
  read_timeout_secs: number;
}

/** Structured same-origin sub-path reverse-proxy routes (e.g. PeerJS `/peerjs/` Unix socket). */
export default function SiteProxyRoutesCard({ site }: { site: ProxyRouteSite }) {
  const [routes, setRoutes] = useState<SiteProxyRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [pathPrefix, setPathPrefix] = useState("");
  const [targetType, setTargetType] = useState<"unix" | "tcp">("unix");
  const [targetSocket, setTargetSocket] = useState("");
  const [targetPort, setTargetPort] = useState("");
  const [websocket, setWebsocket] = useState(true);
  const [proxyBuffering, setProxyBuffering] = useState(false);
  const [noLogs, setNoLogs] = useState(false);
  const [noStore, setNoStore] = useState(false);
  const [maxBodyKb, setMaxBodyKb] = useState("1024");
  const [readTimeoutSecs, setReadTimeoutSecs] = useState("75");
  const [saving, setSaving] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const loadRoutes = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.get<SiteProxyRoute[]>(`/sites/${site.id}/proxy-routes`);
      setRoutes(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load sub-path proxy routes");
    } finally {
      setLoading(false);
    }
  }, [site.id]);

  useEffect(() => {
    loadRoutes();
  }, [loadRoutes]);

  const resetForm = () => {
    setEditingId(null);
    setPathPrefix("");
    setTargetType("unix");
    setTargetSocket("");
    setTargetPort("");
    setWebsocket(true);
    setProxyBuffering(false);
    setNoLogs(false);
    setNoStore(false);
    setMaxBodyKb("1024");
    setReadTimeoutSecs("75");
  };

  const openCreate = () => {
    resetForm();
    setShowForm(true);
    setError("");
    setNotice("");
  };

  const openEdit = (r: SiteProxyRoute) => {
    setEditingId(r.id);
    setPathPrefix(r.path_prefix);
    setTargetType(r.target_type);
    setTargetSocket(r.target_socket || "");
    setTargetPort(r.target_port ? String(r.target_port) : "");
    setWebsocket(r.websocket);
    setProxyBuffering(r.proxy_buffering);
    setNoLogs(r.no_logs);
    setNoStore(r.no_store);
    setMaxBodyKb(String(r.max_body_kb));
    setReadTimeoutSecs(String(r.read_timeout_secs));
    setShowForm(true);
    setError("");
    setNotice("");
  };

  const applyPeerJsPreset = () => {
    setPathPrefix("/peerjs/");
    setTargetType("unix");
    setTargetSocket("shared/run/peerjs.sock");
    setTargetPort("");
    setWebsocket(true);
    setProxyBuffering(false);
    setNoLogs(true);
    setNoStore(true);
    setMaxBodyKb("64");
    setReadTimeoutSecs("75");
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    const payload = {
      path_prefix: pathPrefix.trim(),
      target_type: targetType,
      target_socket: targetType === "unix" ? targetSocket.trim() : null,
      target_port: targetType === "tcp" ? Number(targetPort) || null : null,
      websocket,
      proxy_buffering: proxyBuffering,
      no_logs: noLogs,
      no_store: noStore,
      max_body_kb: Number(maxBodyKb) || 1024,
      read_timeout_secs: Number(readTimeoutSecs) || 75,
    };
    try {
      if (editingId) {
        await api.put<SiteProxyRoute>(`/sites/${site.id}/proxy-routes/${editingId}`, payload);
        setNotice(`Updated proxy route "${payload.path_prefix}"`);
      } else {
        await api.post<SiteProxyRoute>(`/sites/${site.id}/proxy-routes`, payload);
        setNotice(`Added proxy route "${payload.path_prefix}"`);
      }
      setShowForm(false);
      resetForm();
      await loadRoutes();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save proxy route");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (route: SiteProxyRoute) => {
    setBusyId(route.id);
    setError("");
    setNotice("");
    try {
      await api.delete(`/sites/${site.id}/proxy-routes/${route.id}`);
      setConfirmDeleteId(null);
      setNotice(`Removed proxy route "${route.path_prefix}"`);
      await loadRoutes();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove proxy route");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="mt-6 bg-dark-800 rounded-lg border border-dark-500 p-5">
      <div className="flex items-center justify-between gap-3 flex-wrap mb-3">
        <div className="flex items-center gap-2.5">
          <h3 className="text-sm font-medium text-dark-100">Sub-Path Proxy Routes</h3>
          {routes.length > 0 && (
            <span className="text-xs font-mono text-dark-300">
              {routes.length} route{routes.length !== 1 ? "s" : ""}
            </span>
          )}
        </div>
        <div className="flex items-center gap-3 text-xs">
          <button
            type="button"
            onClick={loadRoutes}
            disabled={loading}
            className="text-dark-300 hover:text-dark-100 disabled:opacity-50"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
          <button
            type="button"
            onClick={() => (showForm ? (setShowForm(false), resetForm()) : openCreate())}
            className="px-3 py-1.5 bg-rust-500 text-white rounded-md font-medium hover:bg-rust-600"
          >
            {showForm ? "Cancel" : "+ Add route"}
          </button>
        </div>
      </div>

      <p className="text-xs text-dark-400 mb-3">
        Forward same-origin sub-paths (like <code className="font-mono">/peerjs/</code> or WebSocket endpoints) to a private site-local Unix socket or local TCP port, surviving vhost re-renders.
      </p>

      {error && <p className="mb-3 text-sm text-danger-400">{error}</p>}
      {notice && <p className="mb-3 text-sm text-rust-400">{notice}</p>}

      {showForm && (
        <form onSubmit={handleSubmit} className="mb-4 p-4 rounded-lg bg-dark-900 border border-dark-600 space-y-3">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <span className="text-xs font-medium text-dark-200">
              {editingId ? "Edit proxy route" : "New sub-path proxy route"}
            </span>
            {!editingId && (
              <div className="flex items-center gap-1.5">
                <span className="text-xs text-dark-400">Presets:</span>
                <button
                  type="button"
                  onClick={applyPeerJsPreset}
                  className="px-2 py-0.5 text-xs rounded border border-dark-500 bg-dark-800 text-dark-200 hover:border-accent-400 hover:text-dark-50"
                >
                  PeerJS private socket (/peerjs/)
                </button>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <label className="text-xs text-dark-200">
              Path prefix
              <input
                type="text"
                value={pathPrefix}
                onChange={(e) => setPathPrefix(e.target.value)}
                required
                placeholder="/peerjs/"
                className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="text-xs text-dark-200">
              Target type
              <select
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as "unix" | "tcp")}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              >
                <option value="unix">Unix socket (site-local)</option>
                <option value="tcp">Local TCP (127.0.0.1)</option>
              </select>
            </label>
            {targetType === "unix" ? (
              <label className="sm:col-span-2 text-xs text-dark-200">
                Socket path (under /var/www/{site.domain}/)
                <input
                  type="text"
                  value={targetSocket}
                  onChange={(e) => setTargetSocket(e.target.value)}
                  required
                  placeholder="shared/run/peerjs.sock"
                  className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
                />
              </label>
            ) : (
              <label className="sm:col-span-2 text-xs text-dark-200">
                Localhost port (1024–65535)
                <input
                  type="number"
                  min={1024}
                  max={65535}
                  value={targetPort}
                  onChange={(e) => setTargetPort(e.target.value)}
                  required
                  placeholder="8090"
                  className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
                />
              </label>
            )}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <label className="text-xs text-dark-200">
              Max body (KB)
              <input
                type="number"
                min={1}
                max={1048576}
                value={maxBodyKb}
                onChange={(e) => setMaxBodyKb(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="text-xs text-dark-200">
              Read/Send timeout (s)
              <input
                type="number"
                min={5}
                max={86400}
                value={readTimeoutSecs}
                onChange={(e) => setReadTimeoutSecs(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
          </div>

          <div className="flex items-center justify-between flex-wrap gap-3 pt-1">
            <div className="flex items-center gap-4 flex-wrap text-xs text-dark-200">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={websocket}
                  onChange={(e) => setWebsocket(e.target.checked)}
                  className="rounded border-dark-500"
                />
                WebSocket upgrade
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={noLogs}
                  onChange={(e) => setNoLogs(e.target.checked)}
                  className="rounded border-dark-500"
                />
                Disable access &amp; error logs
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={noStore}
                  onChange={(e) => setNoStore(e.target.checked)}
                  className="rounded border-dark-500"
                />
                Cache-Control: no-store
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={proxyBuffering}
                  onChange={(e) => setProxyBuffering(e.target.checked)}
                  className="rounded border-dark-500"
                />
                Proxy buffering
              </label>
            </div>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-1.5 bg-rust-500 text-white rounded-md text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
            >
              {saving ? "Saving..." : editingId ? "Save route" : "Add route"}
            </button>
          </div>
        </form>
      )}

      {routes.length === 0 && !loading ? (
        <p className="text-xs text-dark-300 py-2">
          No sub-path proxy routes configured yet.
        </p>
      ) : (
        <div className="space-y-2">
          {routes.map((r) => {
            const isBusy = busyId === r.id;
            const targetLabel =
              r.target_type === "unix"
                ? `unix:${r.target_socket}`
                : `127.0.0.1:${r.target_port}`;
            return (
              <div key={r.id} className="rounded-lg border border-dark-600 bg-dark-900/60 p-3 flex items-center justify-between gap-3 flex-wrap">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap text-xs">
                    <span className="font-mono font-medium text-sm text-dark-50">{r.path_prefix}</span>
                    <span className="text-dark-400">→</span>
                    <span className="font-mono text-dark-200 break-all">{targetLabel}</span>
                    {r.websocket && <span className="px-1.5 py-0.5 rounded bg-dark-700 text-dark-200 font-mono text-[11px]">WS</span>}
                    {r.no_logs && <span className="px-1.5 py-0.5 rounded bg-rust-500/15 text-rust-400 font-mono text-[11px]">no-logs</span>}
                    {r.no_store && <span className="px-1.5 py-0.5 rounded bg-dark-700 text-dark-200 font-mono text-[11px]">no-store</span>}
                    {!r.proxy_buffering && <span className="px-1.5 py-0.5 rounded bg-dark-700 text-dark-300 font-mono text-[11px]">unbuffered</span>}
                  </div>
                  <p className="mt-1 text-[11px] text-dark-400">
                    max body {r.max_body_kb} KB · timeout {r.read_timeout_secs}s
                  </p>
                </div>
                <div className="flex items-center gap-2 text-xs shrink-0">
                  <button
                    type="button"
                    onClick={() => openEdit(r)}
                    disabled={isBusy}
                    className="px-2.5 py-1 rounded border border-dark-500 text-dark-200 hover:text-dark-50 disabled:opacity-50"
                  >
                    Edit
                  </button>
                  {confirmDeleteId === r.id ? (
                    <>
                      <button
                        type="button"
                        onClick={() => handleDelete(r)}
                        disabled={isBusy}
                        className="px-2.5 py-1 rounded bg-danger-500 text-white hover:bg-danger-600 disabled:opacity-50"
                      >
                        Confirm
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(null)}
                        className="px-2 py-1 text-dark-300 hover:text-dark-100"
                      >
                        Cancel
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(r.id)}
                      disabled={isBusy}
                      className="px-2.5 py-1 rounded border border-dark-500 text-dark-300 hover:text-danger-400 hover:border-danger-400/50 disabled:opacity-50"
                    >
                      Remove
                    </button>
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
