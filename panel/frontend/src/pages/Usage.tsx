import { useState, useEffect, useCallback, useMemo } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useServer } from "../context/ServerContext";
import { formatSize } from "../utils/format";

interface UnitLiveMetric {
  domain: string;
  unit_name: string;
  unit_kind: string;
  active_state: string;
  cpu_pct: number;
  mem_bytes: number;
  tasks: number;
}

interface SiteUsageRow {
  site_id: string;
  domain: string;
  runtime: string;
  enabled: boolean;
  files_bytes: number;
  bandwidth_bytes: number;
  bandwidth_quota_mb: number | null;
  live_cpu_pct: number;
  live_mem_bytes: number;
  live_tasks: number;
  units: UnitLiveMetric[];
}

interface DbUsageRow {
  id: string;
  name: string;
  engine: string;
  site_id: string | null;
  bytes: number;
}

interface MailUsageRow {
  id: string;
  domain: string;
  bytes: number;
}

interface AccountUsageResponse {
  year_month: string;
  summary: {
    files_bytes: number;
    databases_bytes: number;
    mail_bytes: number;
    total_bytes: number;
    quota_disk_mb: number | null;
  };
  sites: SiteUsageRow[];
  databases: DbUsageRow[];
  mail_domains: MailUsageRow[];
}

interface MetricPoint {
  unit_name: string;
  unit_kind: string;
  cpu_pct: number;
  mem_bytes: number;
  tasks: number;
  created_at: string;
}

interface SiteHistoryResponse {
  site_id: string;
  domain: string;
  hours: number;
  live: UnitLiveMetric[];
  history: MetricPoint[];
}

function Sparkline({
  values,
  color,
  unit,
}: {
  values: number[];
  color: string;
  unit: string;
}) {
  if (values.length < 2) {
    return <p className="text-xs text-dark-400">Collecting samples...</p>;
  }
  const max = Math.max(...values, 1);
  const w = 320;
  const h = 72;
  const points = values
    .map((v, i) => {
      const x = (i / (values.length - 1)) * w;
      const y = h - (v / max) * (h - 8) - 4;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  const latest = values[values.length - 1];
  const peak = Math.max(...values);
  return (
    <div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-20 overflow-visible">
        <polyline
          fill="none"
          stroke={color}
          strokeWidth="2"
          strokeLinejoin="round"
          strokeLinecap="round"
          points={points}
        />
      </svg>
      <div className="flex justify-between text-[11px] font-mono text-dark-400 mt-1">
        <span>Latest: {latest.toFixed(1)}{unit}</span>
        <span>Peak: {peak.toFixed(1)}{unit}</span>
      </div>
    </div>
  );
}

export default function Usage() {
  const { activeServer } = useServer();
  const [data, setData] = useState<AccountUsageResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedSiteId, setSelectedSiteId] = useState<string>("");
  const [hours, setHours] = useState<number>(24);
  const [history, setHistory] = useState<SiteHistoryResponse | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);

  const loadUsage = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api.get<AccountUsageResponse>("/usage/account");
      setData(res);
      if (res.sites.length > 0) {
        setSelectedSiteId((prev) => prev || res.sites[0].site_id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load usage report");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUsage();
  }, [loadUsage, activeServer?.id]);

  useEffect(() => {
    if (!selectedSiteId) {
      setHistory(null);
      return;
    }
    setHistoryLoading(true);
    api
      .get<SiteHistoryResponse>(`/sites/${selectedSiteId}/resource-history?hours=${hours}`)
      .then(setHistory)
      .catch(() => setHistory(null))
      .finally(() => setHistoryLoading(false));
  }, [selectedSiteId, hours]);

  const groupedUnits = useMemo(() => {
    if (!history) return [];
    const byUnit = new Map<string, { unit_name: string; unit_kind: string; points: MetricPoint[] }>();
    for (const p of history.history) {
      let entry = byUnit.get(p.unit_name);
      if (!entry) {
        entry = { unit_name: p.unit_name, unit_kind: p.unit_kind, points: [] };
        byUnit.set(p.unit_name, entry);
      }
      entry.points.push(p);
    }
    return Array.from(byUnit.values());
  }, [history]);

  const total = data?.summary.total_bytes || 0;
  const pct = (part: number) => (total > 0 ? Math.min(100, (part / total) * 100) : 0);
  const quotaBytes = data?.summary.quota_disk_mb ? data.summary.quota_disk_mb * 1024 * 1024 : null;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-header-title">Resource Usage</h1>
          <p className="page-header-subtitle">
            Account disk breakdown (files, databases, mail) and per-site/worker CPU &amp; memory history
          </p>
        </div>
        <button
          onClick={loadUsage}
          disabled={loading}
          className="px-3 py-1.5 bg-dark-700 hover:bg-dark-600 text-dark-100 rounded-lg text-xs font-medium disabled:opacity-50"
        >
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      <div className="p-6 lg:p-8 space-y-6">
        {error && (
          <div className="px-4 py-3 bg-danger-500/10 border border-danger-500/30 rounded-lg text-sm text-danger-400">
            {error}
          </div>
        )}

        {/* Summary Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-dark-800 border border-dark-500 rounded-lg p-4">
            <div className="text-xs font-mono uppercase text-dark-400">Total Disk Used</div>
            <div className="text-2xl font-mono text-dark-50 mt-1">
              {loading ? "—" : formatSize(total)}
            </div>
            {quotaBytes && (
              <div className="text-xs text-dark-400 mt-1 font-mono">
                of {formatSize(quotaBytes)} quota ({((total / quotaBytes) * 100).toFixed(1)}%)
              </div>
            )}
          </div>
          <div className="bg-dark-800 border border-dark-500 rounded-lg p-4">
            <div className="text-xs font-mono uppercase text-dark-400">Site Files</div>
            <div className="text-2xl font-mono text-accent-400 mt-1">
              {loading ? "—" : formatSize(data?.summary.files_bytes || 0)}
            </div>
            <div className="text-xs text-dark-400 mt-1">{data?.sites.length || 0} site(s)</div>
          </div>
          <div className="bg-dark-800 border border-dark-500 rounded-lg p-4">
            <div className="text-xs font-mono uppercase text-dark-400">Databases</div>
            <div className="text-2xl font-mono text-rust-400 mt-1">
              {loading ? "—" : formatSize(data?.summary.databases_bytes || 0)}
            </div>
            <div className="text-xs text-dark-400 mt-1">{data?.databases.length || 0} database(s)</div>
          </div>
          <div className="bg-dark-800 border border-dark-500 rounded-lg p-4">
            <div className="text-xs font-mono uppercase text-dark-400">Mail Storage</div>
            <div className="text-2xl font-mono text-warn-400 mt-1">
              {loading ? "—" : formatSize(data?.summary.mail_bytes || 0)}
            </div>
            <div className="text-xs text-dark-400 mt-1">{data?.mail_domains.length || 0} mail domain(s)</div>
          </div>
        </div>

        {/* Stacked Breakdown Bar */}
        {data && total > 0 && (
          <div className="bg-dark-800 border border-dark-500 rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between text-xs text-dark-300 font-mono">
              <span>STORAGE DISTRIBUTION</span>
              <span>{formatSize(total)}</span>
            </div>
            <div className="h-3 rounded-full bg-dark-900 overflow-hidden flex">
              <div
                style={{ width: `${pct(data.summary.files_bytes)}%` }}
                className="bg-accent-500 h-full"
                title={`Files: ${formatSize(data.summary.files_bytes)}`}
              />
              <div
                style={{ width: `${pct(data.summary.databases_bytes)}%` }}
                className="bg-rust-500 h-full"
                title={`Databases: ${formatSize(data.summary.databases_bytes)}`}
              />
              <div
                style={{ width: `${pct(data.summary.mail_bytes)}%` }}
                className="bg-warn-500 h-full"
                title={`Mail: ${formatSize(data.summary.mail_bytes)}`}
              />
            </div>
            <div className="flex flex-wrap gap-4 text-xs text-dark-300">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-accent-500" />
                Files ({pct(data.summary.files_bytes).toFixed(1)}%)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-rust-500" />
                Databases ({pct(data.summary.databases_bytes).toFixed(1)}%)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-warn-500" />
                Mail ({pct(data.summary.mail_bytes).toFixed(1)}%)
              </span>
            </div>
          </div>
        )}

        {/* Per-Site Breakdown */}
        <div className="bg-dark-800 border border-dark-500 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-dark-600">
            <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
              Sites — Disk, Bandwidth &amp; Live App/Worker Load
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-dark-900 border-b border-dark-600 text-xs font-mono uppercase text-dark-300">
                <tr>
                  <th className="px-4 py-3">Site</th>
                  <th className="px-4 py-3">Runtime</th>
                  <th className="px-4 py-3">Files</th>
                  <th className="px-4 py-3">Bandwidth ({data?.year_month || ""})</th>
                  <th className="px-4 py-3">Live CPU</th>
                  <th className="px-4 py-3">Live RAM</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-600">
                {!data || data.sites.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-dark-400 text-xs">
                      {loading ? "Loading..." : "No sites on this server."}
                    </td>
                  </tr>
                ) : (
                  data.sites.map((s) => (
                    <tr key={s.site_id} className="hover:bg-dark-700/30">
                      <td className="px-4 py-3 font-mono text-dark-100">
                        <Link to={`/sites/${s.site_id}`} className="hover:text-accent-400">
                          {s.domain}
                        </Link>
                      </td>
                      <td className="px-4 py-3 text-xs font-mono text-dark-300">{s.runtime}</td>
                      <td className="px-4 py-3 font-mono text-dark-200">{formatSize(s.files_bytes)}</td>
                      <td className="px-4 py-3 font-mono text-dark-200">
                        {formatSize(s.bandwidth_bytes)}
                        {s.bandwidth_quota_mb ? ` / ${s.bandwidth_quota_mb} MB` : ""}
                      </td>
                      <td className="px-4 py-3 font-mono text-dark-200">{s.live_cpu_pct.toFixed(1)}%</td>
                      <td className="px-4 py-3 font-mono text-dark-200">
                        {s.live_mem_bytes > 0 ? formatSize(s.live_mem_bytes) : "—"}
                      </td>
                      <td className="px-4 py-3 text-right space-x-2">
                        <button
                          onClick={() => setSelectedSiteId(s.site_id)}
                          className={`px-2 py-1 rounded text-xs ${
                            selectedSiteId === s.site_id
                              ? "bg-accent-500/20 text-accent-300"
                              : "bg-dark-700 text-dark-200 hover:bg-dark-600"
                          }`}
                        >
                          History
                        </button>
                        <Link
                          to={`/sites/${s.site_id}/files`}
                          className="px-2 py-1 rounded text-xs bg-dark-700 text-dark-200 hover:bg-dark-600"
                        >
                          Files
                        </Link>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Per-Site / Worker CPU & RAM History */}
        {selectedSiteId && (
          <div className="bg-dark-800 border border-dark-500 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-dark-600 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                  CPU &amp; RAM History — {history?.domain || "Site"}
                </h2>
                <p className="text-xs text-dark-400 mt-0.5">
                  Managed app and background worker cgroup telemetry
                </p>
              </div>
              <div className="flex items-center gap-1.5">
                {[6, 24, 72, 168].map((h) => (
                  <button
                    key={h}
                    onClick={() => setHours(h)}
                    className={`px-2.5 py-1 rounded text-xs font-mono ${
                      hours === h
                        ? "bg-rust-500 text-white"
                        : "bg-dark-700 text-dark-300 hover:bg-dark-600"
                    }`}
                  >
                    {h >= 24 ? `${h / 24}d` : `${h}h`}
                  </button>
                ))}
              </div>
            </div>
            <div className="p-5 space-y-4">
              {historyLoading ? (
                <p className="text-xs text-dark-400">Loading telemetry...</p>
              ) : (
                <>
                  {history && history.live.length > 0 && (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                      {history.live.map((u) => (
                        <div key={u.unit_name} className="bg-dark-900 border border-dark-600 rounded-lg p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-mono text-dark-100 truncate">{u.unit_name}</span>
                            <span className="px-1.5 py-0.5 rounded bg-dark-700 text-[10px] font-mono uppercase text-dark-300">
                              {u.unit_kind}
                            </span>
                          </div>
                          <div className="grid grid-cols-3 gap-2 mt-2 text-xs font-mono">
                            <div>
                              <div className="text-dark-400 text-[10px]">CPU</div>
                              <div className="text-dark-100">{u.cpu_pct.toFixed(1)}%</div>
                            </div>
                            <div>
                              <div className="text-dark-400 text-[10px]">RAM</div>
                              <div className="text-dark-100">{formatSize(u.mem_bytes)}</div>
                            </div>
                            <div>
                              <div className="text-dark-400 text-[10px]">Tasks</div>
                              <div className="text-dark-100">{u.tasks}</div>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {groupedUnits.length === 0 ? (
                    <p className="text-xs text-dark-400">
                      No app or worker history recorded in the last {hours}h (static/PHP-only sites do not have dedicated systemd app units).
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      {groupedUnits.map((g) => (
                        <div key={g.unit_name} className="bg-dark-900 border border-dark-600 rounded-lg p-4 space-y-3">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-mono text-dark-100">{g.unit_name}</span>
                            <span className="text-[10px] font-mono uppercase text-dark-400">{g.unit_kind}</span>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                            <div>
                              <div className="text-[11px] font-mono text-dark-300 mb-1">CPU (%)</div>
                              <Sparkline
                                values={g.points.map((p) => p.cpu_pct)}
                                color="#60a5fa"
                                unit="%"
                              />
                            </div>
                            <div>
                              <div className="text-[11px] font-mono text-dark-300 mb-1">Memory (MB)</div>
                              <Sparkline
                                values={g.points.map((p) => p.mem_bytes / (1024 * 1024))}
                                color="#f97316"
                                unit=" MB"
                              />
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )}

        {/* Databases & Mail Breakdown */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-dark-800 border border-dark-500 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-dark-600">
              <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                Databases ({data?.databases.length || 0})
              </h2>
            </div>
            <div className="divide-y divide-dark-600">
              {!data || data.databases.length === 0 ? (
                <p className="px-5 py-6 text-xs text-dark-400">No databases attached to your sites.</p>
              ) : (
                data.databases.map((db) => (
                  <div key={db.id} className="px-5 py-3 flex items-center justify-between text-sm">
                    <div>
                      <span className="font-mono text-dark-100">{db.name}</span>
                      <span className="ml-2 text-xs font-mono text-dark-400">{db.engine}</span>
                    </div>
                    <span className="font-mono text-dark-200">{formatSize(db.bytes)}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bg-dark-800 border border-dark-500 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-dark-600">
              <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                Mail Domains ({data?.mail_domains.length || 0})
              </h2>
            </div>
            <div className="divide-y divide-dark-600">
              {!data || data.mail_domains.length === 0 ? (
                <p className="px-5 py-6 text-xs text-dark-400">No mail domains for your sites.</p>
              ) : (
                data.mail_domains.map((m) => (
                  <div key={m.id} className="px-5 py-3 flex items-center justify-between text-sm">
                    <span className="font-mono text-dark-100">{m.domain}</span>
                    <span className="font-mono text-dark-200">{formatSize(m.bytes)}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
