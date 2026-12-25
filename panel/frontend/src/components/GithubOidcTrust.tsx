import { useEffect, useState } from "react";
import { api } from "../api";
import ConfirmDialog from "./ConfirmDialog";

interface OidcTrust {
  git_deploy_id: string;
  repository: string;
  repository_id: string | null;
  ref_pattern: string | null;
  environment: string | null;
  audience: string;
  enabled: boolean;
  last_used_at: string | null;
  created_at: string;
  updated_at: string;
}

interface OidcResponse {
  trust: OidcTrust | null;
  issuer: string;
  /** What a workflow's `uses:` names: the action released with this panel. */
  action: string;
  default_audience: string;
}

const INPUT_CLASS =
  "w-full px-3 py-2 border border-dark-500 rounded-lg text-sm font-mono focus:ring-2 focus:ring-accent-500 outline-none";

/** A double-quoted YAML scalar: `prod #1` unquoted would be read as `prod`. */
const quote = (s: string) => JSON.stringify(s);

/** The `on:` trigger whose refs the trust policy accepts, or null when no event has any. */
function trigger(refPattern: string | null, branch: string): string[] | null {
  const ref = refPattern ?? `refs/heads/${branch}`;
  const isPrefix = ref.endsWith("*");
  const covers = (space: string) => ref.startsWith(space) || (isPrefix && space.startsWith(ref.slice(0, -1)));
  const filter = (space: string) => {
    if (!ref.startsWith(space)) return quote("**");
    // `+` and a leading `!` are operators in a filter. The policy's `*` also matches `/`, which is `**` there.
    const name = ref.slice(space.length, isPrefix ? -1 : undefined).replace(/\+|^!/g, "\\$&");
    return quote(isPrefix ? `${name}**` : name);
  };
  if (covers("refs/tags/")) return ["  push:", `    tags: [${filter("refs/tags/")}]`];
  if (covers("refs/heads/")) return ["  push:", `    branches: [${filter("refs/heads/")}]`];
  if (covers("refs/pull/")) return ["  pull_request:"];
  return null;
}

function buildWorkflow(trust: OidcTrust, action: string, branch: string, origin: string): string | null {
  const on = trigger(trust.ref_pattern, branch);
  if (!on) return null;
  const lines = [
    "name: Deploy",
    "on:",
    ...on,
    "permissions:",
    "  id-token: write",
    "  contents: read",
    "jobs:",
    "  deploy:",
    "    runs-on: ubuntu-latest",
  ];
  if (trust.environment) lines.push(`    environment: ${quote(trust.environment)}`);
  lines.push(
    "    steps:",
    `      - uses: ${action}`,
    "        with:",
    `          panel-url: ${quote(origin)}`,
    `          deploy-id: ${quote(trust.git_deploy_id)}`,
  );
  if (trust.audience && trust.audience !== origin) lines.push(`          audience: ${quote(trust.audience)}`);
  return lines.join("\n") + "\n";
}

export default function GithubOidcTrust({
  deployId,
  deployName,
  branch,
}: {
  deployId: string;
  deployName: string;
  branch: string;
}) {
  const [data, setData] = useState<OidcResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [message, setMessage] = useState({ text: "", type: "" });
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);

  const [repository, setRepository] = useState("");
  const [refPattern, setRefPattern] = useState("");
  const [environment, setEnvironment] = useState("");
  const [audience, setAudience] = useState("");
  const [enabled, setEnabled] = useState(true);

  const fillForm = (trust: OidcTrust | null) => {
    setRepository(trust?.repository ?? "");
    setRefPattern(trust?.ref_pattern ?? "");
    setEnvironment(trust?.environment ?? "");
    // Show the audience blank when it is the default, so "blank = default" holds.
    // The default is this page's origin: the snippet hands the action that as
    // `panel-url`, and the action uses it as its audience unless told otherwise.
    setAudience(trust && trust.audience !== window.location.origin ? trust.audience : "");
    setEnabled(trust?.enabled ?? true);
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError("");
    setMessage({ text: "", type: "" });
    setConfirmRemove(false);
    api
      .get<OidcResponse>(`/git-deploys/${deployId}/oidc`)
      .then((res) => {
        if (cancelled) return;
        setData(res);
        fillForm(res.trust);
      })
      .catch((e) => {
        if (!cancelled) setLoadError(e instanceof Error ? e.message : "Failed to load GitHub Actions settings");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [deployId]);

  const handleSave = async () => {
    if (!data) return;
    setSaving(true);
    setMessage({ text: "", type: "" });
    try {
      const trust = await api.put<OidcTrust>(`/git-deploys/${deployId}/oidc`, {
        repository: repository.trim(),
        ref_pattern: refPattern.trim() || null,
        environment: environment.trim() || null,
        audience: audience.trim() || window.location.origin,
        enabled,
      });
      setData({ ...data, trust });
      fillForm(trust);
      setMessage({ text: "GitHub Actions trust saved.", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to save GitHub Actions trust", type: "error" });
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    if (!data) return;
    setConfirmRemove(false);
    setRemoving(true);
    setMessage({ text: "", type: "" });
    try {
      await api.delete(`/git-deploys/${deployId}/oidc`);
      setData({ ...data, trust: null });
      fillForm(null);
      setMessage({ text: "GitHub Actions trust removed.", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to remove GitHub Actions trust", type: "error" });
    } finally {
      setRemoving(false);
    }
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setMessage({ text: "Copied to clipboard.", type: "success" });
      setTimeout(() => setMessage((m) => (m.text === "Copied to clipboard." ? { text: "", type: "" } : m)), 2000);
    } catch {
      setMessage({ text: "Could not copy to the clipboard.", type: "error" });
    }
  };

  const trust = data?.trust ?? null;
  const origin = window.location.origin;
  const workflow = data && trust ? buildWorkflow(trust, data.action, branch, origin) : null;

  return (
    <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
      <div className="px-5 py-4 border-b border-dark-600">
        <h2 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">GitHub Actions (OIDC)</h2>
        <p className="text-xs text-dark-200 mt-1">
          Let a GitHub Actions workflow deploy this app with a short-lived OIDC token — no secrets stored in GitHub.
        </p>
      </div>
      <div className="p-5 space-y-4">
        {message.text && (
          <div
            className={`px-4 py-3 rounded-lg text-sm border ${
              message.type === "success"
                ? "bg-rust-500/10 text-rust-400 border-rust-500/20"
                : "bg-danger-500/10 text-danger-400 border-danger-500/20"
            }`}
          >
            {message.text}
            <button onClick={() => setMessage({ text: "", type: "" })} className="ml-2 font-medium hover:underline">Dismiss</button>
          </div>
        )}

        {loading ? (
          <p className="text-sm text-dark-300">Loading...</p>
        ) : loadError ? (
          <div className="bg-danger-500/10 text-danger-400 text-sm px-4 py-3 rounded-lg border border-danger-500/20">
            {loadError}
          </div>
        ) : data ? (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Repository</label>
                <input
                  value={repository}
                  onChange={(e) => setRepository(e.target.value)}
                  placeholder="owner/repo"
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
                <p className="text-xs text-dark-300 mt-1">The GitHub repository whose workflows may deploy this app.</p>
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Ref</label>
                <input
                  value={refPattern}
                  onChange={(e) => setRefPattern(e.target.value)}
                  placeholder={`refs/heads/${branch}`}
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
                <p className="text-xs text-dark-300 mt-1">
                  Blank = this deploy's branch. A full ref, or a prefix ending in <code className="font-mono">*</code> such as{" "}
                  <code className="font-mono">refs/tags/v*</code>.
                </p>
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Environment <span className="text-dark-300 font-normal">(optional)</span></label>
                <input
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value)}
                  placeholder="production"
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
                <p className="text-xs text-dark-300 mt-1">When set, only jobs running in this GitHub environment may deploy.</p>
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-100 mb-1">Audience</label>
                <input
                  value={audience}
                  onChange={(e) => setAudience(e.target.value)}
                  placeholder={window.location.origin}
                  spellCheck={false}
                  className={INPUT_CLASS}
                />
                <p className="text-xs text-dark-300 mt-1">Blank = this panel's address, which is what the action sends by default.</p>
              </div>
            </div>

            <label className="flex items-center gap-2 text-sm text-dark-100">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="w-4 h-4 text-rust-500 border-dark-500 rounded focus:ring-accent-500"
              />
              Enabled
            </label>

            {trust?.repository_id && (
              <div>
                <p className="text-sm font-medium text-dark-100 mb-1">Pinned repository id</p>
                <p className="text-sm font-mono text-dark-200">{trust.repository_id}</p>
                <p className="text-xs text-dark-300 mt-1">
                  Pinned on the first successful deploy. A repository deleted and re-created under the same name will be refused.
                </p>
              </div>
            )}

            {trust && (
              <p className="text-xs text-dark-300">
                Last used: {trust.last_used_at ? new Date(trust.last_used_at).toLocaleString() : "never"}
              </p>
            )}

            <p className="text-xs text-dark-300">
              Issuer <code className="font-mono">{data.issuer}</code>. Deploys that require approval cannot be deployed via OIDC.
            </p>

            <div className="flex items-center gap-2">
              <button
                onClick={handleSave}
                disabled={saving || removing || !repository.trim()}
                className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 transition-colors disabled:opacity-50 flex items-center gap-2"
              >
                {saving && <span className="w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {saving ? "Saving..." : "Save"}
              </button>
              {trust && (
                <button
                  onClick={() => setConfirmRemove(true)}
                  disabled={saving || removing}
                  className="px-4 py-2 bg-dark-700 text-dark-200 rounded-lg text-sm font-medium hover:text-danger-400 hover:bg-dark-600 transition-colors disabled:opacity-50"
                >
                  {removing ? "Removing..." : "Remove"}
                </button>
              )}
            </div>

            {trust && !workflow && (
              <p className="text-xs text-dark-300">
                No GitHub event runs on <code className="font-mono">{trust.ref_pattern}</code>, so there is no workflow to suggest.
                Use a ref under <code className="font-mono">refs/heads/</code> or <code className="font-mono">refs/tags/</code>.
              </p>
            )}

            {trust && workflow && (
              <div>
                <p className="text-sm font-medium text-dark-100 mb-1">Workflow</p>
                <p className="text-xs text-dark-300 mb-2">Save as <code className="font-mono">.github/workflows/deploy.yml</code> in {trust.repository}.</p>
                <div className="relative">
                  <pre className="bg-dark-900 border border-dark-500 rounded-lg p-3 text-xs font-mono text-dark-100 overflow-x-auto pr-20">
                    {workflow}
                  </pre>
                  <div className="absolute top-2 right-2">
                    <button
                      onClick={() => copy(workflow)}
                      className="px-2 py-1 bg-dark-800 border border-dark-500 rounded text-xs text-dark-200 hover:text-dark-50 transition-colors"
                    >
                      Copy
                    </button>
                  </div>
                </div>
              </div>
            )}
          </>
        ) : null}
      </div>

      {confirmRemove && (
        <ConfirmDialog
          label={`Remove GitHub Actions trust for "${deployName}"? Workflows in ${trust?.repository ?? "the repository"} will no longer be able to deploy it.`}
          confirmLabel="Remove"
          onConfirm={handleRemove}
          onCancel={() => setConfirmRemove(false)}
        />
      )}
    </div>
  );
}
