import { useState, useEffect, lazy, Suspense } from "react";
import CommandLayout from "./CommandLayout";
import { useAuth } from "../context/AuthContext";

const GlassLayout = lazy(() => import("./GlassLayout"));
const AtlasLayout = lazy(() => import("./AtlasLayout"));

const fallback = (
  <div className="flex items-center justify-center h-screen bg-dark-900">
    <div className="w-8 h-8 border-4 border-rust-500 border-t-transparent rounded-full animate-spin" />
  </div>
);

export default function LayoutShell() {
  const { user, stopImpersonating } = useAuth();
  const [stoppingImp, setStoppingImp] = useState(false);
  const [layout, setLayout] = useState(() => {
    const stored = localStorage.getItem("dp-layout") || "command";
    // Migrate Nexus layout → Command with header + flat nav
    if (stored === "nexus") {
      localStorage.setItem("dp-layout", "command");
      localStorage.setItem("dp-show-header", "true");
      localStorage.setItem("dp-flat-nav", "true");
      return "command";
    }
    return stored;
  });

  useEffect(() => {
    const handler = () => setLayout(localStorage.getItem("dp-layout") || "command");
    window.addEventListener("dp-layout-change", handler);
    return () => window.removeEventListener("dp-layout-change", handler);
  }, []);

  const inner = layout === "glass"
    ? <Suspense fallback={fallback}><GlassLayout /></Suspense>
    : layout === "atlas"
      ? <Suspense fallback={fallback}><AtlasLayout /></Suspense>
      : <CommandLayout />;

  if (!user?.impersonating) return inner;

  return (
    <div className="min-h-screen flex flex-col">
      <div className="sticky top-0 z-[60] bg-warn-500/20 border-b border-warn-500/40 backdrop-blur px-4 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-warn-200">
        <div className="flex items-center gap-2 min-w-0">
          <span className="inline-flex px-2 py-0.5 rounded bg-warn-500 text-dark-950 font-semibold uppercase tracking-wide shrink-0">
            Impersonating
          </span>
          <span className="truncate">
            Viewing as <strong className="font-mono text-dark-50">{user.email}</strong> ({user.role})
            {user.impersonator_email && <> &middot; signed in as <span className="font-mono">{user.impersonator_email}</span></>}
            <span className="hidden md:inline text-warn-300/80"> &mdash; password, 2FA, passkey &amp; API key changes disabled</span>
          </span>
        </div>
        <button
          onClick={async () => {
            setStoppingImp(true);
            try { await stopImpersonating(); } finally { setStoppingImp(false); }
          }}
          disabled={stoppingImp}
          className="px-3 py-1 rounded bg-warn-500 text-dark-950 font-semibold hover:bg-warn-400 transition-colors disabled:opacity-50 shrink-0"
        >
          {stoppingImp ? "Returning..." : "Return to Admin"}
        </button>
      </div>
      <div className="flex-1 min-h-0">{inner}</div>
    </div>
  );
}
