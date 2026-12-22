import { useState } from "react";
import { api } from "../api";

export interface IsolatableSite {
  id: string;
  isolated: boolean;
  isolation_note: string | null;
}

/** Whether a site is closed to the other sites of its server, and the button that closes it. */
export default function SiteIsolationCard<S extends IsolatableSite>({
  site,
  onChanged,
}: {
  site: S;
  onChanged: (site: S) => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  const isolate = async () => {
    setConfirming(false);
    setWorking(true);
    setError("");
    try {
      // A site that stays open answers 200 with the reason, which the fresh row carries.
      await api.post(`/sites/${site.id}/isolate`);
      onChanged(await api.get<S>(`/sites/${site.id}`));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Isolating the site failed");
    } finally {
      setWorking(false);
    }
  };

  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden mt-6">
      <div className="px-5 py-4 border-b border-dark-600 flex items-center justify-between">
        <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Isolation</h2>
        <span
          className={`inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium ${
            site.isolated ? "bg-rust-500/10 text-rust-400" : "bg-warn-500/10 text-warn-400"
          }`}
        >
          {site.isolated ? "Isolated" : "Not isolated"}
        </span>
      </div>
      <div className="p-5 space-y-4">
        {site.isolated ? (
          <p className="text-sm text-dark-200">
            This site runs as its own system account, and its folder is closed to every other account
            except the web server. On Debian and Ubuntu, sites on this server that are not isolated yet
            run as the web server's user and can still read it.
          </p>
        ) : (
          <p className="text-sm text-dark-200">
            This site is not closed to the other sites on this server. Isolating it gives it its own
            system account, moves its files to that account and closes the folder. Anything set up outside
            the panel that writes into the folder as the web server's user will lose access.
          </p>
        )}
        {!site.isolated && site.isolation_note && (
          <p className="text-xs font-mono text-warn-400">{site.isolation_note}</p>
        )}
        {!site.isolated && (
          <div className="flex items-center gap-3">
            {confirming ? (
              <>
                <button
                  onClick={isolate}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-rust-500 text-white hover:bg-rust-600 transition-colors"
                >
                  Confirm: isolate this site
                </button>
                <button onClick={() => setConfirming(false)} className="text-sm text-dark-300 hover:text-dark-100">
                  Cancel
                </button>
              </>
            ) : (
              <button
                disabled={working}
                onClick={() => setConfirming(true)}
                className="px-4 py-2 rounded-lg text-sm font-medium bg-rust-500 text-white hover:bg-rust-600 transition-colors disabled:opacity-50"
              >
                {working ? "Isolating..." : "Isolate site"}
              </button>
            )}
          </div>
        )}
        {error && (
          <p role="alert" className="text-xs text-danger-400">
            {error}
          </p>
        )}
      </div>
    </div>
  );
}
