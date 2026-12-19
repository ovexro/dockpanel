import { useCallback, useEffect, useState } from "react";
import { api } from "../api";

export interface AppSite {
  id: string;
  runtime: string;
  proxy_port: number | null;
  app_command: string | null;
  app_memory_mb: number;
  app_cpu_quota: number;
  enabled: boolean;
}

interface AppStatus {
  state: "unconfigured" | "none" | "running" | "not_listening" | "stopped" | "unknown";
  log: string[];
}

const STATE_TEXT: Record<AppStatus["state"], { label: string; tone: string }> = {
  unconfigured: { label: "Not configured", tone: "text-warn-400" },
  none: { label: "No service on this server", tone: "text-danger-400" },
  running: { label: "Running", tone: "text-rust-400" },
  not_listening: { label: "Started, but nothing answers on the port", tone: "text-warn-400" },
  stopped: { label: "Not running", tone: "text-danger-400" },
  unknown: { label: "Unknown: update the agent on this server, then save again", tone: "text-warn-400" },
};

/** The start command and port of a Node.js, Python, or Rust site, and what its app is doing. */
export default function SiteAppCard<S extends AppSite>({
  site,
  onSaved,
}: {
  site: S;
  onSaved: (site: S) => void;
}) {
  const [command, setCommand] = useState(site.app_command ?? "");
  const [port, setPort] = useState(site.proxy_port ? String(site.proxy_port) : "");
  const [memoryMb, setMemoryMb] = useState(String(site.app_memory_mb ?? 512));
  const [cpuQuota, setCpuQuota] = useState(String(site.app_cpu_quota ?? 100));
  const [saving, setSaving] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [checking, setChecking] = useState(false);

  const check = useCallback(
    async (wait: boolean) => {
      setChecking(true);
      try {
        setStatus(await api.get<AppStatus>(`/sites/${site.id}/app${wait ? "?wait=true" : ""}`));
      } catch (err) {
        setStatus(null);
        setError(err instanceof Error ? err.message : "Could not read the app's state");
      } finally {
        setChecking(false);
      }
    },
    [site.id],
  );

  useEffect(() => {
    check(false);
  }, [check]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      const updated = await api.put<S>(`/sites/${site.id}/app`, {
        app_command: command,
        proxy_port: port ? Number(port) : null,
        app_memory_mb: Number(memoryMb) || 512,
        app_cpu_quota: Number(cpuQuota) || 100,
      });
      onSaved(updated);
      setPort(updated.proxy_port ? String(updated.proxy_port) : "");
      setMemoryMb(String(updated.app_memory_mb ?? 512));
      setCpuQuota(String(updated.app_cpu_quota ?? 100));
      setStatus(null);
      await check(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  const restart = async () => {
    setRestarting(true);
    setError("");
    try {
      await api.post(`/sites/${site.id}/app/restart`);
      setStatus(null);
      await check(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restart");
    } finally {
      setRestarting(false);
    }
  };

  const isNode = site.runtime === "node";
  const isRust = site.runtime === "rust";
  const state = status && STATE_TEXT[status.state];

  return (
    <div className="mt-6 bg-dark-800 rounded-lg border border-dark-500 p-5">
      <div className="flex items-center justify-between gap-3 flex-wrap mb-3">
        <h3 className="text-sm font-medium text-dark-100">Application</h3>
        <div className="flex items-center gap-3 text-xs" role="status">
          {checking ? (
            <span className="text-dark-200">Checking...</span>
          ) : (
            state && <span className={state.tone}>{state.label}</span>
          )}
          {site.app_command && site.enabled && (
            <button
              type="button"
              onClick={restart}
              disabled={checking || saving || restarting}
              className="text-dark-200 hover:text-dark-50 disabled:opacity-50"
            >
              {restarting ? "Restarting..." : "Restart"}
            </button>
          )}
          {site.app_command && (
            <button
              type="button"
              onClick={() => check(false)}
              disabled={checking || saving || restarting}
              className="text-dark-300 hover:text-dark-100 disabled:opacity-50"
            >
              Refresh
            </button>
          )}
        </div>
      </div>

      {!site.app_command && (
        <p className="mb-3 text-sm text-warn-400">
          This site is not served yet: it has no start command. Set one to start the app.
        </p>
      )}

      <form onSubmit={save} className="flex items-end gap-3 flex-wrap">
        <label className="flex-1 min-w-[14rem] text-xs text-dark-200">
          Start command
          <input
            type="text"
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            required
            placeholder={isRust ? "./app serve" : isNode ? "npm start" : "gunicorn app:app"}
            className="mt-1 w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
          />
        </label>
        <label className="w-32 text-xs text-dark-200">
          Port
          <input
            type="number"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            min={1024}
            max={65535}
            placeholder="automatic"
            className="mt-1 w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
          />
        </label>
        <label className="w-28 text-xs text-dark-200">
          Memory (MB)
          <input
            type="number"
            value={memoryMb}
            onChange={(e) => setMemoryMb(e.target.value)}
            min={64}
            max={16384}
            className="mt-1 w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
          />
        </label>
        <label className="w-24 text-xs text-dark-200">
          CPU (%)
          <input
            type="number"
            value={cpuQuota}
            onChange={(e) => setCpuQuota(e.target.value)}
            min={10}
            max={800}
            className="mt-1 w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
          />
        </label>
        <button
          type="submit"
          disabled={saving || restarting || !site.enabled}
          className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
        >
          {saving ? "Starting..." : "Save and restart"}
        </button>
      </form>

      <p className="mt-2 text-xs text-dark-400">
        {!site.enabled && "Enable the site to change its app. "}
        {isRust ? (
          <>
            The binary runs as a managed systemd service bound to <code className="font-mono">127.0.0.1</code> with{" "}
            <code className="font-mono">PORT</code> and <code className="font-mono">SERVER_PORT</code> set automatically.{" "}
            Upload a prebuilt <code className="font-mono">.tar.gz</code> release on the Deploy page (or place the binary in the site directory), then restart.
          </>
        ) : (
          <>
            The app gets its port in the PORT variable and must listen on 127.0.0.1 or 0.0.0.0.
            Packages are not installed for you: after the first save, run in the site terminal{" "}
            {isNode ? (
              <>
                <code className="font-mono">npm install --no-save</code> (Node.js itself is installed
                from Settings → Services)
              </>
            ) : (
              <>
                <code className="font-mono">python3 -m venv venv</code> and then{" "}
                <code className="font-mono">venv/bin/pip install -r requirements.txt</code>
              </>
            )}
            , then save again. The site folder itself is not writable by the app: keep what it writes
            (a sqlite file, uploads) in <code className="font-mono">data/</code>.
          </>
        )}
      </p>

      {error && <p className="mt-3 text-sm text-danger-400">{error}</p>}

      {status && status.state !== "running" && status.log.length > 0 && (
        <pre className="mt-3 max-h-64 overflow-auto rounded-lg bg-dark-900 border border-dark-600 p-3 text-xs font-mono text-dark-100 whitespace-pre-wrap">
          {status.log.join("\n")}
        </pre>
      )}
    </div>
  );
}
