import { useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "../api";
import { useAuth } from "../context/AuthContext";
import { formatSize, timeAgo } from "../utils/format";
import AreaChart, { type ChartPoint } from "./AreaChart";

type Range = "24h" | "7d" | "30d" | "90d";
type Source = "log" | "script";
type Metric = "visitors" | "views" | "requests";
type Dimension = "path" | "referrer" | "country" | "browser" | "os" | "device";
type Filters = Partial<Record<Dimension, string>>;

interface Row {
  value: string;
  visitors: number;
  views: number;
}

interface Point {
  t: string;
  visitors: number;
  views: number;
  requests: number;
}

interface Totals {
  visitors: number;
  views: number;
  requests: number;
  bytes: number;
}

interface Analytics {
  enabled: true;
  range: Range;
  source: Source;
  bucket: "hour" | "day";
  totals: Totals;
  previous: Totals | null;
  series: Point[];
  previous_series: Point[] | null;
  pages: Row[];
  referrers: Row[];
  countries: Row[];
  browsers: Row[];
  systems: Row[];
  devices: Row[];
  statuses: Record<"2xx" | "3xx" | "4xx" | "5xx", number>;
  collected_at: string | null;
  problem: "agent_outdated" | "unavailable" | null;
  script: { enabled: boolean; last_seen: string | null };
}

/** What the API answers; off is the default, and then there is nothing to show. */
type Answer = Analytics | { enabled: false };

const RANGES: { id: Range; label: string }[] = [
  { id: "24h", label: "24 hours" },
  { id: "7d", label: "7 days" },
  { id: "30d", label: "30 days" },
  { id: "90d", label: "90 days" },
];

const METRICS: { id: Metric; label: string }[] = [
  { id: "visitors", label: "Visitors" },
  { id: "views", label: "Page views" },
  { id: "requests", label: "Requests" },
];

const DIMENSIONS: Record<Dimension, string> = {
  path: "Page",
  referrer: "Referrer",
  country: "Country",
  browser: "Browser",
  os: "OS",
  device: "Device",
};

const STATUSES = [
  { id: "2xx", label: "2xx Success" },
  { id: "3xx", label: "3xx Redirect" },
  { id: "4xx", label: "4xx Client error" },
  { id: "5xx", label: "5xx Server error" },
] as const;

const SNIPPET = '<script defer src="/_dockpanel/insights.js"></script>';

const countryNames = new Intl.DisplayNames(undefined, { type: "region" });

function describe(dimension: Dimension, value: string): string {
  if (dimension === "referrer") return value || "Direct";
  if (dimension !== "country") return value;
  if (!value) return "Unknown";
  const flag = String.fromCodePoint(...[...value].map((c) => 0x1f1a5 + c.charCodeAt(0)));
  return `${flag} ${countryNames.of(value) ?? value}`;
}

/** Days are UTC days, so they are named in UTC; hours are shown in local time. */
function toPoints(series: Point[], metric: Metric, bucket: "hour" | "day"): ChartPoint[] {
  const format = new Intl.DateTimeFormat(
    undefined,
    bucket === "hour" ? { hour: "2-digit", minute: "2-digit" } : { month: "short", day: "numeric", timeZone: "UTC" },
  );
  return series.map((p) => ({ label: format.format(new Date(p.t)), value: p[metric] }));
}

function Card({ title, note, children }: { title: ReactNode; note?: string; children: ReactNode }) {
  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden min-w-0">
      <div className="px-5 h-14 border-b border-dark-600 flex items-center justify-between gap-3">
        {typeof title === "string" ? <h2 className="text-sm font-medium text-dark-50">{title}</h2> : title}
        <span className="text-xs text-dark-200 shrink-0">{note ?? "Visitors"}</span>
      </div>
      <div className="p-3">{children}</div>
    </div>
  );
}

function Bar({ share }: { share: number }) {
  return <span aria-hidden className="absolute inset-y-0 left-0 rounded bg-rust-500/15" style={{ width: `${share * 100}%` }} />;
}

function Breakdown({
  dimension,
  rows,
  selected,
  onSelect,
}: {
  dimension: Dimension;
  rows: Row[];
  selected?: string;
  onSelect: (value: string | undefined) => void;
}) {
  if (rows.length === 0) return <p className="px-2 py-6 text-sm text-dark-200 text-center">No data for this period</p>;
  const max = Math.max(...rows.map((r) => r.visitors), 1);
  return (
    <ul className="space-y-1">
      {rows.map((row) => (
        <li key={row.value}>
          <button
            type="button"
            aria-pressed={selected === row.value}
            title={`${describe(dimension, row.value)} — ${row.visitors.toLocaleString()} visitors, ${row.views.toLocaleString()} page views`}
            onClick={() => onSelect(selected === row.value ? undefined : row.value)}
            className="relative w-full flex items-center justify-between gap-3 px-2 py-1.5 text-sm text-left rounded hover:bg-dark-600/30"
          >
            <Bar share={row.visitors / max} />
            <span className="relative truncate text-dark-50">{describe(dimension, row.value)}</span>
            <span className="relative shrink-0 text-dark-100 tabular-nums">{row.visitors.toLocaleString()}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Change({ now, before }: { now: number; before: number | undefined }) {
  if (before === undefined || (before === 0 && now === 0)) return null;
  if (before === 0) return <span className="text-xs text-rust-400">new</span>;
  const percent = Math.round(((now - before) / before) * 100);
  if (percent === 0) return <span className="text-xs text-dark-200">0%</span>;
  return (
    <span className={`text-xs tabular-nums ${percent < 0 ? "text-danger-400" : "text-rust-400"}`} title={`${before.toLocaleString()} in the previous period`}>
      {percent < 0 ? "↓" : "↑"} {Math.abs(percent)}%
    </span>
  );
}

function Segmented<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: { id: T; label: string }[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex rounded-lg border border-dark-500 overflow-hidden">
      {options.map((o) => (
        <button
          key={o.id}
          type="button"
          aria-pressed={value === o.id}
          onClick={() => onChange(o.id)}
          className={`px-3 py-1.5 text-xs font-medium transition-colors ${
            value === o.id ? "bg-dark-600 text-dark-50" : "text-dark-200 hover:text-dark-50"
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

function Notice({ data }: { data: Analytics }) {
  let text = "";
  if (data.problem === "agent_outdated") {
    text = "The agent on this site's server does not support analytics yet. Update it, and collection starts by itself.";
  } else if (data.problem === "unavailable") {
    text = `Analytics could not be collected from this site's server${data.collected_at ? ` since ${timeAgo(data.collected_at)}` : ""}. It is retried every 5 minutes.`;
  } else if (!data.collected_at) {
    text = "The first collection has not run yet. Data appears here within about 5 minutes.";
  }
  return text ? (
    <p className="px-4 py-3 rounded-lg text-sm bg-warn-500/10 text-warn-400 border border-warn-500/20">{text}</p>
  ) : null;
}

function SnippetPanel({ siteId, script, onChanged }: { siteId: string; script: Analytics["script"]; onChanged: () => void }) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  const toggle = async () => {
    setSaving(true);
    setError("");
    try {
      await api.put(`/sites/${siteId}/analytics/script`, { enabled: !script.enabled });
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not change the tracking script");
    } finally {
      setSaving(false);
    }
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(SNIPPET);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError("Copying is blocked by the browser. Select the line and copy it by hand.");
    }
  };

  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 p-5 space-y-3">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="max-w-2xl">
          <h2 className="text-sm font-medium text-dark-50">Tracking script</h2>
          <p className="text-sm text-dark-200 mt-1">
            Server logs miss page changes inside single-page apps and pages served from a CDN. This script counts
            them, from your own domain and without cookies. The two are reported separately.
          </p>
        </div>
        <button
          type="button"
          onClick={toggle}
          disabled={saving}
          className={`px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-50 ${
            script.enabled ? "bg-dark-700 text-dark-100 hover:bg-dark-600" : "bg-rust-500 text-white hover:bg-rust-600"
          }`}
        >
          {saving ? "Saving..." : script.enabled ? "Turn off" : "Turn on"}
        </button>
      </div>
      {script.enabled && (
        <>
          <p className="text-sm text-dark-200">Add this line to the <code className="text-dark-50">&lt;head&gt;</code> of every page:</p>
          <div className="flex items-center gap-2">
            <code className="flex-1 min-w-0 overflow-x-auto whitespace-nowrap px-3 py-2 rounded-lg bg-dark-900 border border-dark-500 text-xs text-dark-50">{SNIPPET}</code>
            <button type="button" onClick={copy} className="px-3 py-2 rounded-lg bg-dark-700 text-dark-100 text-xs font-medium hover:bg-dark-600">
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <p className="text-xs text-dark-200">
            {script.last_seen ? `Receiving data. Last page view ${timeAgo(script.last_seen)}.` : "Waiting for the first page view. It shows up within about 5 minutes."}
          </p>
        </>
      )}
      {error && <p role="alert" className="text-sm text-danger-400">{error}</p>}
    </div>
  );
}

/** Collection on or off. Only administrators may change it. */
function CollectionPanel({ siteId, enabled, onChanged }: { siteId: string; enabled: boolean; onChanged: () => void }) {
  const isAdmin = useAuth().user?.role === "admin";
  const [asking, setAsking] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      await api.put(`/sites/${siteId}/analytics`, { enabled: !enabled });
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not change analytics for this site");
    } finally {
      setSaving(false);
      setAsking(false);
    }
  };

  if (enabled && !isAdmin) return null;
  const quiet = "px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-50 bg-dark-700 text-dark-100 hover:bg-dark-600";
  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 p-5 space-y-3">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="max-w-2xl">
          <h2 className="text-sm font-medium text-dark-50">{enabled ? "Collection" : "Analytics are off for this site"}</h2>
          <p className="text-sm text-dark-200 mt-1">
            {enabled
              ? "Turning analytics off stops reading this site's log and deletes everything collected for it."
              : "When they are on, the panel reads this site's access log every 5 minutes and keeps its page views for 90 days, without visitor addresses. The site's server also downloads a country database from db-ip.com once a month."}
          </p>
          {!isAdmin && <p className="text-sm text-dark-200 mt-2">An administrator can turn them on.</p>}
        </div>
        {isAdmin && !enabled && (
          <button type="button" onClick={save} disabled={saving} className="px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-50 bg-rust-500 text-white hover:bg-rust-600">
            {saving ? "Saving..." : "Turn on analytics"}
          </button>
        )}
        {isAdmin && enabled && !asking && (
          <button type="button" onClick={() => setAsking(true)} className={quiet}>Turn off analytics</button>
        )}
        {asking && (
          <div className="flex items-center gap-2">
            <button type="button" onClick={save} disabled={saving} className="px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-50 bg-danger-600 text-white hover:bg-danger-700">
              {saving ? "Deleting..." : "Turn off and delete data"}
            </button>
            <button type="button" onClick={() => setAsking(false)} disabled={saving} className={quiet}>Cancel</button>
          </div>
        )}
      </div>
      {error && <p role="alert" className="text-sm text-danger-400">{error}</p>}
    </div>
  );
}

export default function SiteAnalytics({ siteId }: { siteId: string }) {
  const [range, setRange] = useState<Range>("7d");
  /** Unset until chosen: the server picks the script once it has data. */
  const [source, setSource] = useState<Source>();
  const [filters, setFilters] = useState<Filters>({});
  const [metric, setMetric] = useState<Metric>("visitors");
  const [client, setClient] = useState<"browser" | "os" | "device">("browser");
  const [data, setData] = useState<Answer | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const latest = useRef(0);

  useEffect(() => {
    // Only the last request may answer: a slow 90-day one must not replace it.
    const mine = ++latest.current;
    const query = new URLSearchParams({ range, ...filters });
    if (source) query.set("source", source);
    setLoading(true);
    api
      .get<Answer>(`/sites/${siteId}/analytics?${query}`)
      .then((d) => {
        if (mine !== latest.current) return;
        setData(d);
        setError("");
      })
      .catch((e) => {
        if (mine === latest.current) setError(e instanceof Error ? e.message : "Analytics could not be loaded");
      })
      .finally(() => {
        if (mine === latest.current) setLoading(false);
      });
  }, [siteId, range, source, filters, reload]);

  const setFilter = (dimension: Dimension) => (value: string | undefined) =>
    setFilters(({ [dimension]: _, ...rest }) => (value === undefined ? rest : { ...rest, [dimension]: value }));

  const active = (Object.keys(DIMENSIONS) as Dimension[]).filter((d) => filters[d] !== undefined);
  const metricLabel = METRICS.find((m) => m.id === metric)!.label;

  if (!data) {
    return error ? (
      <div className="mt-6 px-4 py-3 rounded-lg text-sm bg-danger-500/10 text-danger-400 border border-danger-500/20 flex items-center justify-between gap-3">
        <span role="alert">{error}</span>
        <button type="button" onClick={() => setReload(reload + 1)} className="underline shrink-0">Try again</button>
      </div>
    ) : (
      <div className="mt-6 animate-pulse space-y-4" aria-label="Loading analytics">
        <div className="h-8 w-64 bg-dark-700 rounded" />
        <div className="h-96 bg-dark-800 border border-dark-500 rounded-lg" />
      </div>
    );
  }

  if (!data.enabled) {
    return (
      <div className="mt-6">
        <CollectionPanel siteId={siteId} enabled={false} onChanged={() => setReload(reload + 1)} />
      </div>
    );
  }

  const statusMax = Math.max(...Object.values(data.statuses), 1);
  const clientRows = { browser: data.browsers, os: data.systems, device: data.devices }[client];

  return (
    <div className="mt-6 space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <Segmented label="Period" options={RANGES} value={range} onChange={setRange} />
        <Segmented
          label="Data source"
          options={[{ id: "log", label: "Server logs" }, { id: "script", label: "Tracking script" }]}
          value={source ?? data.source}
          onChange={setSource}
        />
      </div>

      {active.length > 0 && (
        <div className="flex items-center gap-2 flex-wrap">
          {active.map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => setFilter(d)(undefined)}
              aria-label={`Remove filter ${DIMENSIONS[d]}: ${describe(d, filters[d]!)}`}
              className="max-w-full truncate px-3 py-1 rounded-full bg-dark-700 text-xs text-dark-50 hover:bg-dark-600"
            >
              {DIMENSIONS[d]}: {describe(d, filters[d]!)} ×
            </button>
          ))}
          {active.length > 1 && (
            <button type="button" onClick={() => setFilters({})} className="text-xs text-dark-200 hover:text-dark-50 underline">Clear all</button>
          )}
        </div>
      )}

      <Notice data={data} />
      {error && <p role="alert" className="text-sm text-danger-400">{error}</p>}

      <div aria-busy={loading} className={`space-y-4 transition-opacity ${loading ? "opacity-60" : ""}`}>
        <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
          <div className="grid grid-cols-3 border-b border-dark-600 divide-x divide-dark-600">
            {METRICS.map((m) => (
              <button
                key={m.id}
                type="button"
                aria-pressed={metric === m.id}
                onClick={() => setMetric(m.id)}
                className={`relative flex flex-col items-start justify-start px-3 sm:px-5 py-4 text-left transition-colors ${
                  metric === m.id ? "" : "hover:bg-dark-600/20"
                }`}
              >
                {metric === m.id && <span aria-hidden className="absolute inset-x-0 bottom-0 h-0.5 bg-rust-400" />}
                <span className="block text-xs text-dark-200">{m.label}</span>
                <span className="flex items-baseline gap-2 flex-wrap mt-1">
                  <span className="text-xl sm:text-2xl font-semibold text-dark-50 tabular-nums">{data.totals[m.id].toLocaleString()}</span>
                  <Change now={data.totals[m.id]} before={data.previous?.[m.id]} />
                </span>
                {m.id === "requests" && (
                  <span className="hidden sm:block text-xs text-dark-200 mt-1">
                    {formatSize(data.totals.bytes)} sent{active.length > 0 && " · not filtered"}
                  </span>
                )}
              </button>
            ))}
          </div>
          <div className="p-3 sm:p-5">
            <AreaChart
              name={metricLabel}
              points={toPoints(data.series, metric, data.bucket)}
              previous={data.previous_series && toPoints(data.previous_series, metric, data.bucket)}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card title="Pages">
            <Breakdown dimension="path" rows={data.pages} selected={filters.path} onSelect={setFilter("path")} />
          </Card>
          <Card title="Referrers">
            <Breakdown dimension="referrer" rows={data.referrers} selected={filters.referrer} onSelect={setFilter("referrer")} />
          </Card>
          <Card title="Countries">
            <Breakdown dimension="country" rows={data.countries} selected={filters.country} onSelect={setFilter("country")} />
            {/* Required by the database's licence (CC BY 4.0). */}
            <p className="px-2 pt-3 text-xs text-dark-200">
              <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" className="underline hover:text-dark-50">IP Geolocation by DB-IP</a>
            </p>
          </Card>
          <Card
            title={
              <Segmented
                label="Visitor's device"
                options={[{ id: "browser", label: "Browsers" }, { id: "os", label: "OS" }, { id: "device", label: "Devices" }]}
                value={client}
                onChange={setClient}
              />
            }
          >
            <Breakdown dimension={client} rows={clientRows} selected={filters[client]} onSelect={setFilter(client)} />
          </Card>
          <Card title="Status codes" note="All requests, bots included">
            <ul className="space-y-1">
              {STATUSES.map((s) => (
                <li key={s.id} className="relative flex items-center justify-between gap-3 px-2 py-1.5 text-sm">
                  <Bar share={data.statuses[s.id] / statusMax} />
                  <span className="relative text-dark-50">{s.label}</span>
                  <span className="relative text-dark-100 tabular-nums">{data.statuses[s.id].toLocaleString()}</span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>

      <SnippetPanel siteId={siteId} script={data.script} onChanged={() => setReload(reload + 1)} />
      <CollectionPanel siteId={siteId} enabled onChanged={() => setReload(reload + 1)} />

      <p className="text-xs text-dark-200">
        {data.collected_at && `Updated ${timeAgo(data.collected_at)}. `}
        Visitors are counted per day (UTC) and added up over longer periods. Known bots are left out of visitors and page
        views. Addresses are never stored.
      </p>
    </div>
  );
}

/** The last seven days in one row, for the overview of a site with analytics on. */
export function SiteTrafficSummary({ siteId, onOpen }: { siteId: string; onOpen: () => void }) {
  const [data, setData] = useState<Answer | null>(null);

  useEffect(() => {
    let current = true;
    api
      .get<Answer>(`/sites/${siteId}/analytics?range=7d`)
      .then((d) => current && setData(d))
      .catch(() => current && setData(null));
    return () => {
      current = false;
    };
  }, [siteId]);

  if (!data?.enabled) return null;
  return (
    <div className="mt-6 bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
      <div className="px-5 py-4 border-b border-dark-600 flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-dark-50">Traffic, last 7 days</h2>
        <button type="button" onClick={onOpen} className="text-xs text-dark-200 hover:text-dark-50 underline underline-offset-2">
          View analytics
        </button>
      </div>
      <div className="grid grid-cols-3">
        {METRICS.map((m) => (
          <div key={m.id} className="px-5 py-4">
            <span className="block text-xs text-dark-200">{m.label}</span>
            <span className="flex items-baseline gap-2 flex-wrap mt-1">
              <span className="text-xl font-semibold text-dark-50 tabular-nums">{data.totals[m.id].toLocaleString()}</span>
              <Change now={data.totals[m.id]} before={data.previous?.[m.id]} />
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
