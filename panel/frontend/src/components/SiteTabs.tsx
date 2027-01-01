import { useCallback, useEffect, useRef, type KeyboardEvent } from "react";
import { useSearchParams } from "react-router-dom";

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "analytics", label: "Analytics" },
  { id: "domains", label: "Domains & SSL" },
  { id: "performance", label: "Performance" },
  { id: "security", label: "Security" },
  { id: "logs", label: "Logs" },
  { id: "settings", label: "Settings" },
] as const;

export type SiteTab = (typeof TABS)[number]["id"];

/** The open tab, kept in `?tab=` so a link and the back button lead to it. */
export function useSiteTab(): [SiteTab, (tab: SiteTab) => void] {
  const [params, setParams] = useSearchParams();
  const tab = TABS.find((t) => t.id === params.get("tab"))?.id ?? "overview";
  const select = useCallback(
    (next: SiteTab) =>
      setParams((current) => {
        const changed = new URLSearchParams(current);
        if (next === "overview") changed.delete("tab");
        else changed.set("tab", next);
        return changed;
      }),
    [setParams],
  );
  return [tab, select];
}

export default function SiteTabs({ current, onSelect }: { current: SiteTab; onSelect: (tab: SiteTab) => void }) {
  const list = useRef<HTMLDivElement>(null);

  // On a phone the bar scrolls; a tab opened from a link must be in view.
  useEffect(() => {
    const bar = list.current;
    const tab = bar?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (bar && tab) bar.scrollLeft = tab.offsetLeft - (bar.clientWidth - tab.offsetWidth) / 2;
  }, [current]);

  const onKey = (e: KeyboardEvent) => {
    const at = TABS.findIndex((t) => t.id === current);
    const to = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: TABS.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const next = TABS[(to + TABS.length) % TABS.length];
    onSelect(next.id);
    list.current?.querySelector<HTMLElement>(`[data-tab="${next.id}"]`)?.focus();
  };

  return (
    <div ref={list} role="tablist" aria-label="Site sections" onKeyDown={onKey} className="relative flex overflow-x-auto rounded-none! border-b border-dark-600">
      {TABS.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          data-tab={t.id}
          aria-selected={t.id === current}
          tabIndex={t.id === current ? 0 : -1}
          onClick={() => onSelect(t.id)}
          className={`relative px-4 py-2.5 text-sm whitespace-nowrap transition-colors ${
            t.id === current ? "text-dark-50 font-medium" : "text-dark-200 hover:text-dark-50"
          }`}
        >
          {t.id === current && <span aria-hidden className="absolute inset-x-0 bottom-0 h-0.5 bg-rust-400" />}
          {t.label}
        </button>
      ))}
    </div>
  );
}
