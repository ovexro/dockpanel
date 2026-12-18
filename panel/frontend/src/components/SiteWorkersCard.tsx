import { useCallback, useEffect, useState } from "react";
import { api } from "../api";

export interface WorkerSite {
  id: string;
  domain: string;
  runtime: string;
  app_command: string | null;
  enabled: boolean;
}

interface WorkerInstanceStatus {
  index: number;
  unit: string;
  active_state: string;
  sub_state: string;
  pid: number | null;
  memory_bytes: number | null;
  started_at: string | null;
}

interface SiteWorker {
  id: string;
  site_id: string;
  name: string;
  command: string;
  runtime: string;
  effective_runtime: string;
  numprocs: number;
  memory_mb: number;
  cpu_quota: number;
  stop_grace_secs: number;
  restart_on_deploy: boolean;
  enabled: boolean;
  socket_path: string | null;
  state: "running" | "degraded" | "stopped" | "disabled" | "none" | "unknown";
  running_count: number;
  total_count: number;
  instances: WorkerInstanceStatus[];
}

interface WorkerPreset {
  label: string;
  name: string;
  command: string;
  runtime: string;
  stopGraceSecs: number;
  socketPath?: string;
}

const STATE_META: Record<SiteWorker["state"], { label: string; badge: string }> = {
  running: { label: "Running", badge: "bg-rust-500/15 text-rust-400 border-rust-500/30" },
  degraded: { label: "Degraded", badge: "bg-warn-500/15 text-warn-400 border-warn-500/30" },
  stopped: { label: "Stopped", badge: "bg-danger-500/15 text-danger-400 border-danger-500/30" },
  disabled: { label: "Disabled", badge: "bg-dark-700 text-dark-300 border-dark-600" },
  none: { label: "Not installed", badge: "bg-warn-500/15 text-warn-400 border-warn-500/30" },
  unknown: { label: "Unknown", badge: "bg-dark-700 text-dark-300 border-dark-600" },
};

function rustBinaryPrefix(appCommand: string | null): string {
  if (!appCommand) return "./app";
  const first = appCommand.trim().split(/\s+/)[0] || "./app";
  return first.startsWith("./") ? first : `./${first}`;
}

function presetsForSite(site: WorkerSite): WorkerPreset[] {
  if (site.runtime === "rust") {
    const bin = rustBinaryPrefix(site.app_command);
    return [
      {
        label: "Queue worker",
        name: "queue",
        command: `${bin} queue:work database --queue=default,webpush --sleep=3`,
        runtime: "site",
        stopGraceSecs: 60,
      },
      {
        label: "Scheduler",
        name: "scheduler",
        command: `${bin} schedule:work`,
        runtime: "site",
        stopGraceSecs: 30,
      },
      {
        label: "Reverb WS",
        name: "reverb",
        command: `${bin} reverb:start`,
        runtime: "site",
        stopGraceSecs: 30,
      },
      {
        label: "PeerJS socket",
        name: "peerjs",
        command: "node ops/peerjs/server.cjs",
        runtime: "node",
        stopGraceSecs: 15,
        socketPath: "shared/run/peerjs.sock",
      },
    ];
  }
  if (site.runtime === "php") {
    return [
      {
        label: "Laravel queue",
        name: "queue",
        command: "php artisan queue:work --sleep=3 --tries=3",
        runtime: "site",
        stopGraceSecs: 60,
      },
      {
        label: "Laravel scheduler",
        name: "scheduler",
        command: "php artisan schedule:work",
        runtime: "site",
        stopGraceSecs: 30,
      },
      {
        label: "Horizon",
        name: "horizon",
        command: "php artisan horizon",
        runtime: "site",
        stopGraceSecs: 60,
      },
    ];
  }
  if (site.runtime === "python") {
    return [
      {
        label: "Celery worker",
        name: "celery",
        command: "celery -A app worker -l info",
        runtime: "site",
        stopGraceSecs: 60,
      },
      {
        label: "Python worker",
        name: "worker",
        command: "python3 worker.py",
        runtime: "site",
        stopGraceSecs: 30,
      },
    ];
  }
  return [
    {
      label: "Node worker",
      name: "worker",
      command: "node worker.js",
      runtime: "site",
      stopGraceSecs: 30,
    },
  ];
}

function formatMem(bytes: number | null): string | null {
  if (bytes === null || bytes <= 0) return null;
  const mb = bytes / (1024 * 1024);
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb.toFixed(1)} MB`;
}

/** Per-site managed background workers (queue workers, schedulers, daemons). */
export default function SiteWorkersCard({ site }: { site: WorkerSite }) {
  const [workers, setWorkers] = useState<SiteWorker[]>([]);
  const [loading, setLoading] = useState(true);
  const [restartingAll, setRestartingAll] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Form state
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [command, setCommand] = useState("");
  const [runtime, setRuntime] = useState("site");
  const [numprocs, setNumprocs] = useState("1");
  const [memoryMb, setMemoryMb] = useState("512");
  const [cpuQuota, setCpuQuota] = useState("100");
  const [stopGraceSecs, setStopGraceSecs] = useState("30");
  const [restartOnDeploy, setRestartOnDeploy] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [socketPath, setSocketPath] = useState("");
  const [saving, setSaving] = useState(false);

  // Delete confirm
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Logs state
  const [logsWorkerId, setLogsWorkerId] = useState<string | null>(null);
  const [logsInstance, setLogsInstance] = useState<string>("all");
  const [logLines, setLogLines] = useState<string[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);

  const loadWorkers = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.get<SiteWorker[]>(`/sites/${site.id}/workers`);
      setWorkers(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load background workers");
    } finally {
      setLoading(false);
    }
  }, [site.id]);

  useEffect(() => {
    loadWorkers();
  }, [loadWorkers]);

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setCommand("");
    setRuntime("site");
    setNumprocs("1");
    setMemoryMb("512");
    setCpuQuota("100");
    setStopGraceSecs("30");
    setRestartOnDeploy(true);
    setEnabled(true);
    setSocketPath("");
  };

  const openCreate = () => {
    resetForm();
    setShowForm(true);
    setError("");
    setNotice("");
  };

  const openEdit = (w: SiteWorker) => {
    setEditingId(w.id);
    setName(w.name);
    setCommand(w.command);
    setRuntime(w.runtime);
    setNumprocs(String(w.numprocs));
    setMemoryMb(String(w.memory_mb));
    setCpuQuota(String(w.cpu_quota));
    setStopGraceSecs(String(w.stop_grace_secs));
    setRestartOnDeploy(w.restart_on_deploy);
    setEnabled(w.enabled);
    setSocketPath(w.socket_path || "");
    setShowForm(true);
    setError("");
    setNotice("");
  };

  const applyPreset = (p: WorkerPreset) => {
    setName(p.name);
    setCommand(p.command);
    setRuntime(p.runtime);
    setStopGraceSecs(String(p.stopGraceSecs));
    setSocketPath(p.socketPath || "");
    if (p.socketPath) {
      setNumprocs("1");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    const cleanSocket = socketPath.trim();
    const payload = {
      name: name.trim(),
      command: command.trim(),
      runtime,
      numprocs: cleanSocket ? 1 : Number(numprocs) || 1,
      memory_mb: Number(memoryMb) || 512,
      cpu_quota: Number(cpuQuota) || 100,
      stop_grace_secs: Number(stopGraceSecs) || 30,
      restart_on_deploy: restartOnDeploy,
      enabled,
      socket_path: cleanSocket,
    };
    try {
      if (editingId) {
        await api.put<SiteWorker>(`/sites/${site.id}/workers/${editingId}`, payload);
        setNotice(`Updated worker "${payload.name}"`);
      } else {
        await api.post<SiteWorker>(`/sites/${site.id}/workers`, payload);
        setNotice(`Created worker "${payload.name}"`);
      }
      setShowForm(false);
      resetForm();
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save worker");
    } finally {
      setSaving(false);
    }
  };

  const runAction = async (worker: SiteWorker, action: "start" | "stop" | "restart") => {
    setBusyId(worker.id);
    setError("");
    setNotice("");
    try {
      await api.post<SiteWorker>(`/sites/${site.id}/workers/${worker.id}/action`, { action });
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Could not ${action} worker`);
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (worker: SiteWorker) => {
    setBusyId(worker.id);
    setError("");
    setNotice("");
    try {
      await api.delete(`/sites/${site.id}/workers/${worker.id}`);
      setConfirmDeleteId(null);
      if (logsWorkerId === worker.id) setLogsWorkerId(null);
      setNotice(`Removed worker "${worker.name}"`);
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove worker");
    } finally {
      setBusyId(null);
    }
  };

  const handleRestartAll = async () => {
    setRestartingAll(true);
    setError("");
    setNotice("");
    try {
      const res = await api.post<{ restarted?: number }>(`/sites/${site.id}/workers/restart-all`);
      setNotice(`Restarted ${res.restarted ?? 0} worker process(es)`);
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restart workers");
    } finally {
      setRestartingAll(false);
    }
  };

  const loadLogs = useCallback(
    async (workerId: string, inst: string) => {
      setLogsLoading(true);
      try {
        const qs = inst === "all" ? "lines=100" : `lines=100&instance=${inst}`;
        const res = await api.get<{ lines: string[] }>(`/sites/${site.id}/workers/${workerId}/logs?${qs}`);
        setLogLines(res.lines || []);
      } catch (err) {
        setLogLines([err instanceof Error ? err.message : "Could not load worker logs"]);
      } finally {
        setLogsLoading(false);
      }
    },
    [site.id],
  );

  const toggleLogs = (worker: SiteWorker) => {
    if (logsWorkerId === worker.id) {
      setLogsWorkerId(null);
      setLogLines([]);
      return;
    }
    setLogsWorkerId(worker.id);
    setLogsInstance("all");
    loadLogs(worker.id, "all");
  };

  const presets = presetsForSite(site);
  const runningWorkers = workers.filter((w) => w.state === "running").length;

  return (
    <div className="mt-6 bg-dark-800 rounded-lg border border-dark-500 p-5">
      <div className="flex items-center justify-between gap-3 flex-wrap mb-3">
        <div className="flex items-center gap-2.5">
          <h3 className="text-sm font-medium text-dark-100">Background Workers</h3>
          {workers.length > 0 && (
            <span className="text-xs font-mono text-dark-300">
              {runningWorkers}/{workers.length} running
            </span>
          )}
        </div>
        <div className="flex items-center gap-3 text-xs">
          {workers.length > 0 && site.enabled && (
            <button
              type="button"
              onClick={handleRestartAll}
              disabled={restartingAll || loading}
              className="text-dark-200 hover:text-dark-50 disabled:opacity-50"
            >
              {restartingAll ? "Restarting..." : "Restart all"}
            </button>
          )}
          <button
            type="button"
            onClick={loadWorkers}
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
            {showForm ? "Cancel" : "+ Add worker"}
          </button>
        </div>
      </div>

      <p className="text-xs text-dark-400 mb-3">
        Managed systemd background processes running as this site&apos;s user with its{" "}
        <code className="font-mono">.env</code> and active release directory. Workers with{" "}
        <span className="text-dark-200">Restart on deploy</span> automatically reload after deploys and rollbacks.
      </p>

      {error && <p className="mb-3 text-sm text-danger-400">{error}</p>}
      {notice && <p className="mb-3 text-sm text-rust-400">{notice}</p>}

      {showForm && (
        <form onSubmit={handleSubmit} className="mb-4 p-4 rounded-lg bg-dark-900 border border-dark-600 space-y-3">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <span className="text-xs font-medium text-dark-200">
              {editingId ? "Edit worker" : "New background worker"}
            </span>
            {!editingId && presets.length > 0 && (
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-xs text-dark-400">Presets:</span>
                {presets.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => applyPreset(p)}
                    className="px-2 py-0.5 text-xs rounded border border-dark-500 bg-dark-800 text-dark-200 hover:border-accent-400 hover:text-dark-50"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="text-xs text-dark-200">
              Worker name
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                placeholder="queue"
                className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="sm:col-span-2 text-xs text-dark-200">
              Command
              <input
                type="text"
                value={command}
                onChange={(e) => setCommand(e.target.value)}
                required
                placeholder={
                  site.runtime === "rust"
                    ? "./app queue:work database --queue=default,webpush --sleep=3"
                    : site.runtime === "php"
                      ? "php artisan queue:work --sleep=3 --tries=3"
                      : site.runtime === "python"
                        ? "celery -A app worker -l info"
                        : "node worker.js"
                }
                className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <label className="text-xs text-dark-200">
              Runtime
              <select
                value={runtime}
                onChange={(e) => setRuntime(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              >
                <option value="site">Site ({site.runtime})</option>
                <option value="rust">Rust</option>
                <option value="node">Node.js</option>
                <option value="python">Python</option>
                <option value="php">PHP</option>
              </select>
            </label>
            <label className="text-xs text-dark-200">
              Processes (1–8)
              <input
                type="number"
                min={1}
                max={8}
                value={numprocs}
                onChange={(e) => setNumprocs(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="text-xs text-dark-200">
              Memory (MB)
              <input
                type="number"
                min={64}
                max={4096}
                value={memoryMb}
                onChange={(e) => setMemoryMb(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="text-xs text-dark-200">
              CPU quota (%)
              <input
                type="number"
                min={10}
                max={400}
                value={cpuQuota}
                onChange={(e) => setCpuQuota(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <label className="text-xs text-dark-200">
              Stop grace (s)
              <input
                type="number"
                min={5}
                max={300}
                value={stopGraceSecs}
                onChange={(e) => setStopGraceSecs(e.target.value)}
                className="mt-1 w-full px-2.5 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
          </div>

          <div>
            <label className="block text-xs text-dark-200">
              Private Unix socket path (optional, relative to site root)
              <input
                type="text"
                value={socketPath}
                onChange={(e) => {
                  const val = e.target.value;
                  setSocketPath(val);
                  if (val.trim()) setNumprocs("1");
                }}
                placeholder="shared/run/peerjs.sock"
                className="mt-1 w-full px-3 py-1.5 border border-dark-500 rounded-md text-sm font-mono bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none"
              />
            </label>
            <p className="mt-1 text-[11px] text-dark-400">
              When set, DockPanel enforces 1 process, creates the socket directory with private permissions, unlinks stale sockets on restart, and passes <code className="font-mono">WORKER_SOCKET</code>.
            </p>
          </div>

          <div className="flex items-center justify-between flex-wrap gap-3 pt-1">
            <div className="flex items-center gap-4 text-xs text-dark-200">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={restartOnDeploy}
                  onChange={(e) => setRestartOnDeploy(e.target.checked)}
                  className="rounded border-dark-500"
                />
                Restart on deploy
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="rounded border-dark-500"
                />
                Enabled
              </label>
            </div>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-1.5 bg-rust-500 text-white rounded-md text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
            >
              {saving ? "Saving..." : editingId ? "Save & restart" : "Create worker"}
            </button>
          </div>
        </form>
      )}

      {workers.length === 0 && !loading ? (
        <p className="text-xs text-dark-300 py-2">
          No background workers configured yet. Add workers for queues, schedulers, or companion daemons.
        </p>
      ) : (
        <div className="space-y-2.5">
          {workers.map((w) => {
            const meta = STATE_META[w.state] || STATE_META.unknown;
            const isBusy = busyId === w.id;
            const totalMem = w.instances.reduce((acc, i) => acc + (i.memory_bytes || 0), 0);
            const memLabel = formatMem(totalMem > 0 ? totalMem : null);
            const showingLogs = logsWorkerId === w.id;

            return (
              <div key={w.id} className="rounded-lg border border-dark-600 bg-dark-900/60 p-3.5">
                <div className="flex items-start justify-between gap-3 flex-wrap">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-mono font-medium text-dark-50">{w.name}</span>
                      <span className={`inline-flex px-2 py-0.5 rounded-full text-[11px] font-medium border ${meta.badge}`}>
                        {meta.label} ({w.running_count}/{w.numprocs})
                      </span>
                      {w.runtime !== "site" && (
                        <span className="inline-flex px-2 py-0.5 rounded text-[11px] font-mono bg-dark-700 text-dark-200">
                          {w.effective_runtime}
                        </span>
                      )}
                      {w.restart_on_deploy && (
                        <span className="text-[11px] text-dark-400">auto-restart on deploy</span>
                      )}
                      {memLabel && <span className="text-[11px] font-mono text-dark-300">{memLabel}</span>}
                    </div>
                    <p className="mt-1 text-xs font-mono text-dark-200 break-all">{w.command}</p>
                    <p className="mt-1 text-[11px] text-dark-400">
                      {w.memory_mb} MB RAM · {w.cpu_quota}% CPU · {w.stop_grace_secs}s stop grace
                      {w.socket_path ? ` · unix:${w.socket_path}` : ""}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 text-xs shrink-0 flex-wrap">
                    {w.enabled ? (
                      <>
                        <button
                          type="button"
                          onClick={() => runAction(w, "restart")}
                          disabled={isBusy || !site.enabled}
                          className="px-2.5 py-1 rounded border border-dark-500 text-dark-200 hover:text-dark-50 hover:border-dark-300 disabled:opacity-50"
                        >
                          Restart
                        </button>
                        <button
                          type="button"
                          onClick={() => runAction(w, "stop")}
                          disabled={isBusy}
                          className="px-2.5 py-1 rounded border border-dark-500 text-dark-200 hover:text-warn-400 hover:border-warn-400/50 disabled:opacity-50"
                        >
                          Stop
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => runAction(w, "start")}
                        disabled={isBusy || !site.enabled}
                        className="px-2.5 py-1 rounded border border-rust-500/40 text-rust-400 hover:bg-rust-500/10 disabled:opacity-50"
                      >
                        Start
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => toggleLogs(w)}
                      className={`px-2.5 py-1 rounded border ${
                        showingLogs
                          ? "border-accent-400 text-accent-400"
                          : "border-dark-500 text-dark-200 hover:text-dark-50"
                      }`}
                    >
                      {showingLogs ? "Hide logs" : "Logs"}
                    </button>
                    <button
                      type="button"
                      onClick={() => openEdit(w)}
                      disabled={isBusy}
                      className="px-2.5 py-1 rounded border border-dark-500 text-dark-200 hover:text-dark-50 disabled:opacity-50"
                    >
                      Edit
                    </button>
                    {confirmDeleteId === w.id ? (
                      <>
                        <button
                          type="button"
                          onClick={() => handleDelete(w)}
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
                        onClick={() => setConfirmDeleteId(w.id)}
                        disabled={isBusy}
                        className="px-2.5 py-1 rounded border border-dark-500 text-danger-400 hover:border-danger-400/50 disabled:opacity-50"
                      >
                        Delete
                      </button>
                    )}
                  </div>
                </div>

                {showingLogs && (
                  <div className="mt-3 pt-3 border-t border-dark-600">
                    <div className="flex items-center justify-between gap-2 mb-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="text-dark-300 font-medium">Journal logs</span>
                        {w.numprocs > 1 && (
                          <select
                            value={logsInstance}
                            onChange={(e) => {
                              setLogsInstance(e.target.value);
                              loadLogs(w.id, e.target.value);
                            }}
                            className="px-2 py-0.5 rounded bg-dark-800 border border-dark-500 text-xs font-mono"
                          >
                            <option value="all">All instances</option>
                            {Array.from({ length: w.numprocs }, (_, i) => (
                              <option key={i} value={String(i)}>
                                #{i}
                              </option>
                            ))}
                          </select>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => loadLogs(w.id, logsInstance)}
                        disabled={logsLoading}
                        className="text-dark-300 hover:text-dark-100 disabled:opacity-50"
                      >
                        {logsLoading ? "Loading..." : "Refresh logs"}
                      </button>
                    </div>
                    <pre className="max-h-64 overflow-auto rounded bg-dark-950 border border-dark-700 p-3 text-xs font-mono text-dark-100 whitespace-pre-wrap">
                      {logsLoading
                        ? "Loading logs..."
                        : logLines.length > 0
                          ? logLines.join("\n")
                          : "No log entries yet."}
                    </pre>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
