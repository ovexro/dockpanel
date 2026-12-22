import { useCallback, useEffect, useState } from "react";
import { api } from "../api";

interface Status {
  remaining: number;
  run: {
    running: boolean;
    total: number;
    done: number;
    failed: { domain: string; reason: string }[];
  };
}

/** Admin only: the sites of this server that are not isolated, and the run that isolates them all. */
export default function IsolationBanner() {
  const [status, setStatus] = useState<Status | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api
      .get<Status>("/admin/sites/isolate")
      .then(setStatus)
      .catch((e) => setError(e instanceof Error ? e.message : "Could not read the isolation status"));
  }, []);

  useEffect(load, [load]);

  const running = status?.run.running ?? false;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(load, 2000);
    return () => clearInterval(timer);
  }, [running, load]);

  const start = async () => {
    setConfirming(false);
    setError("");
    try {
      await api.post("/admin/sites/isolate");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start isolating");
    }
    load();
  };

  if (!status || (status.remaining === 0 && !running && status.run.failed.length === 0)) {
    return null;
  }
  const { remaining, run } = status;

  return (
    <div className="bg-warn-500/10 border border-warn-500/20 rounded-lg px-4 py-3 mb-4 text-sm space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-dark-100">
          {running
            ? `Isolating sites: ${run.done} of ${run.total} done`
            : `${remaining} ${remaining === 1 ? "site on this server is" : "sites on this server are"} not isolated from the others.`}
        </span>
        {!running && remaining > 0 && (
          <span className="flex items-center gap-3">
            {confirming ? (
              <>
                <button
                  onClick={start}
                  className="px-3 py-1.5 rounded-lg text-sm font-medium bg-rust-500 text-white hover:bg-rust-600 transition-colors"
                >
                  Confirm: isolate {remaining}
                </button>
                <button onClick={() => setConfirming(false)} className="text-dark-300 hover:text-dark-100">
                  Cancel
                </button>
              </>
            ) : (
              <button
                onClick={() => setConfirming(true)}
                className="px-3 py-1.5 rounded-lg text-sm font-medium bg-rust-500 text-white hover:bg-rust-600 transition-colors"
              >
                Isolate all
              </button>
            )}
          </span>
        )}
      </div>
      {confirming && (
        <p className="text-xs text-dark-200">
          Each site gets its own system account and its files move to it, one site after another. Anything set up
          outside the panel that writes into a site folder as the web server's user will lose access.
        </p>
      )}
      {run.failed.length > 0 && (
        <ul className="text-xs font-mono text-warn-400 space-y-1">
          {run.failed.map((f) => (
            <li key={f.domain}>
              {f.domain}: {f.reason}
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="text-xs text-danger-400">
          {error}
        </p>
      )}
    </div>
  );
}
