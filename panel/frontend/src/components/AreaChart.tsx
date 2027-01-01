import { useEffect, useId, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";

export interface ChartPoint {
  label: string;
  value: number;
}

const HEIGHT = 240;
const PAD = { top: 12, right: 12, bottom: 28, left: 44 };

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

/** A round axis top at or above `max`, and whole-number ticks up to it. */
function axis(max: number): number[] {
  const rough = Math.max(max, 4) / 4;
  const magnitude = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * magnitude).find((s) => s >= rough && Number.isInteger(s)) ?? Math.ceil(rough);
  return [0, 1, 2, 3, 4].map((i) => i * step);
}

/** One measure over time, with the period before it as a dashed line. */
export default function AreaChart({
  name,
  points,
  previous,
}: {
  name: string;
  points: ChartPoint[];
  previous?: ChartPoint[] | null;
}) {
  const box = useRef<HTMLDivElement>(null);
  const gradient = useId();
  const [width, setWidth] = useState(720);
  const [active, setActive] = useState<number | null>(null);
  const [asTable, setAsTable] = useState(false);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(240, entry.contentRect.width)));
    observer.observe(el);
    return () => observer.disconnect();
  }, [asTable]);

  const ticks = axis(Math.max(...points.map((p) => p.value), ...(previous ?? []).map((p) => p.value), 0));
  const top = ticks[ticks.length - 1];
  const plotWidth = width - PAD.left - PAD.right;
  const plotHeight = HEIGHT - PAD.top - PAD.bottom;
  const x = (i: number) => PAD.left + (points.length > 1 ? (i / (points.length - 1)) * plotWidth : plotWidth / 2);
  const y = (v: number) => PAD.top + plotHeight * (1 - v / top);
  const line = (series: ChartPoint[]) => series.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join("");

  // As many time labels as fit without touching, always counted back from the latest.
  const every = Math.max(1, Math.ceil(points.length / Math.max(2, Math.floor(plotWidth / 76))));
  const hovered = active !== null && active < points.length ? active : null;

  const onPointer = (e: PointerEvent<SVGSVGElement>) => {
    const at = e.clientX - e.currentTarget.getBoundingClientRect().left - PAD.left;
    const i = Math.round((at / plotWidth) * (points.length - 1));
    setActive(Math.min(points.length - 1, Math.max(0, i)));
  };
  const onKey = (e: KeyboardEvent) => {
    const last = points.length - 1;
    const from = hovered ?? last;
    const to = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: last }[e.key];
    if (e.key === "Escape") setActive(null);
    if (to === undefined) return;
    e.preventDefault();
    setActive(Math.min(last, Math.max(0, to)));
  };

  return (
    <div>
      <div className="flex items-center justify-between gap-3 mb-2 text-xs text-dark-200">
        <div className="flex items-center gap-4">
          {previous && (
            <>
              <span className="flex items-center gap-1.5">
                <svg width="16" height="4" aria-hidden><line x1="0" x2="16" y1="2" y2="2" strokeWidth="2" className="stroke-rust-400" /></svg>
                This period
              </span>
              <span className="flex items-center gap-1.5">
                <svg width="16" height="4" aria-hidden><line x1="0" x2="16" y1="2" y2="2" strokeWidth="2" strokeDasharray="4 3" className="stroke-dark-400" /></svg>
                Previous period
              </span>
            </>
          )}
        </div>
        <button type="button" onClick={() => setAsTable(!asTable)} className="text-dark-200 hover:text-dark-50 underline underline-offset-2">
          {asTable ? "Show chart" : "Show table"}
        </button>
      </div>

      {asTable ? (
        <div className="max-h-60 overflow-y-auto">
          <table className="w-full text-sm">
            <thead className="text-xs text-dark-200 text-left">
              <tr>
                <th className="py-1 font-medium">Time</th>
                <th className="py-1 font-medium text-right">{name}</th>
                {previous && <th className="py-1 font-medium text-right">Previous</th>}
              </tr>
            </thead>
            <tbody className="text-dark-100 tabular-nums">
              {points.map((p, i) => (
                <tr key={i} className="border-t border-dark-600">
                  <td className="py-1">{p.label}</td>
                  <td className="py-1 text-right">{p.value.toLocaleString()}</td>
                  {previous && <td className="py-1 text-right">{previous[i]?.value.toLocaleString() ?? "–"}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div ref={box} className="relative">
          <svg
            width={width}
            height={HEIGHT}
            role="img"
            aria-label={`${name} over time. Use the arrow keys to read each point.`}
            tabIndex={0}
            className="block max-w-full touch-pan-y outline-none focus-visible:ring-2 focus-visible:ring-accent-500"
            onPointerMove={onPointer}
            onPointerDown={onPointer}
            onPointerLeave={() => setActive(null)}
            onKeyDown={onKey}
            onBlur={() => setActive(null)}
          >
            <defs>
              <linearGradient id={gradient} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0" stopColor="var(--color-rust-400)" stopOpacity="0.25" />
                <stop offset="1" stopColor="var(--color-rust-400)" stopOpacity="0" />
              </linearGradient>
            </defs>
            {ticks.map((t) => (
              <g key={t}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y(t)} y2={y(t)} className="stroke-dark-600" />
                <text x={PAD.left - 8} y={y(t)} textAnchor="end" dominantBaseline="middle" className="fill-dark-300 text-[11px] tabular-nums">
                  {compact.format(t)}
                </text>
              </g>
            ))}
            {points.map((p, i) =>
              (points.length - 1 - i) % every === 0 ? (
                <text
                  key={i}
                  x={x(i)}
                  y={HEIGHT - 8}
                  textAnchor={i === points.length - 1 ? "end" : i === 0 ? "start" : "middle"}
                  className="fill-dark-300 text-[11px]"
                >
                  {p.label}
                </text>
              ) : null,
            )}
            <path d={`${line(points)}L${x(points.length - 1)},${y(0)}L${x(0)},${y(0)}Z`} fill={`url(#${gradient})`} />
            {previous && <path d={line(previous)} fill="none" strokeWidth="2" strokeDasharray="4 4" className="stroke-dark-400" />}
            <path d={line(points)} fill="none" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" className="stroke-rust-400" />
            {hovered !== null && (
              <>
                <line x1={x(hovered)} x2={x(hovered)} y1={PAD.top} y2={y(0)} className="stroke-dark-400" />
                <circle cx={x(hovered)} cy={y(points[hovered].value)} r="5" strokeWidth="2" className="fill-rust-400 stroke-dark-800" />
              </>
            )}
          </svg>
          {hovered !== null && (
            <div
              role="status"
              className="absolute top-2 z-10 pointer-events-none px-3 py-2 rounded-lg border border-dark-500 bg-dark-900 text-xs whitespace-nowrap shadow-lg"
              style={x(hovered) > width / 2 ? { right: width - x(hovered) + 12 } : { left: x(hovered) + 12 }}
            >
              <p className="text-dark-200">{points[hovered].label}</p>
              <p className="text-dark-50 font-medium tabular-nums">
                {points[hovered].value.toLocaleString()} {name.toLowerCase()}
              </p>
              {previous?.[hovered] && (
                <p className="text-dark-200 tabular-nums">
                  {previous[hovered].value.toLocaleString()} on {previous[hovered].label}
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
