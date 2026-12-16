import { FormEvent, useState } from "react";
import { createPortal } from "react-dom";
import { api } from "../api";

/** Docker's own rule for a tag. */
const TAG = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;

/**
 * Split `repo:tag`, `host:port/repo` or `repo:tag@sha256:…`.
 * The last colon starts a tag only when no slash follows it, otherwise it is a
 * registry port.
 */
function splitImageRef(ref: string) {
  const at = ref.indexOf("@");
  const name = at === -1 ? ref : ref.slice(0, at);
  const colon = name.lastIndexOf(":");
  const tagged = colon > name.lastIndexOf("/");
  return {
    repository: tagged ? name.slice(0, colon) : name,
    // No tag and no digest means Docker is running `latest`.
    tag: tagged ? name.slice(colon + 1) : at === -1 ? "latest" : "",
    pinned: at !== -1,
  };
}

/**
 * Move an app to another tag of the image it already runs.
 *
 * Only the tag is editable: the app keeps its data, so pointing it at a
 * different repository would start another program on top of that data.
 */
export default function ImageVersionDialog({
  appName,
  containerId,
  image,
  onDone,
  onClose,
}: {
  appName: string;
  containerId: string;
  image: string;
  onDone: (image: string) => void;
  onClose: () => void;
}) {
  const current = splitImageRef(image);
  const [tag, setTag] = useState(current.tag);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const next = tag.trim();
  const target = `${current.repository}:${next}`;
  // Re-submitting the running tag is what Update does. A digest-pinned app is
  // different: the same tag without the digest is a real change.
  const canSubmit = !saving && TAG.test(next) && (current.pinned || next !== current.tag);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setSaving(true);
    setError("");
    try {
      await api.put(`/apps/${containerId}/image`, { image: target });
      onDone(target);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Version change failed");
      setSaving(false);
    }
  };

  return createPortal(
    <div
      className="fixed inset-0 bg-black/40 flex items-center justify-center z-50 p-4 dp-modal-overlay"
      // Closing mid-change would not stop it, only hide how it ended.
      onKeyDown={(e) => { if (e.key === "Escape" && !saving) onClose(); }}
    >
      <form
        onSubmit={submit}
        role="dialog"
        aria-modal="true"
        aria-labelledby="version-dialog-title"
        className="bg-dark-800 border border-dark-500 rounded-lg shadow-xl p-6 w-full max-w-md dp-modal"
      >
        <h3 id="version-dialog-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
          Change version: {appName}
        </h3>
        <p className="text-xs text-dark-300 font-mono break-all mb-3">{image}</p>

        <label htmlFor="version-tag" className="block text-sm font-medium text-dark-100 mb-1">Tag</label>
        <div className="flex items-center gap-1 mb-4">
          <span className="text-xs text-dark-300 font-mono truncate max-w-[60%]" title={current.repository}>{current.repository}:</span>
          <input
            id="version-tag"
            type="text"
            value={tag}
            onChange={(e) => setTag(e.target.value)}
            disabled={saving}
            autoFocus
            spellCheck={false}
            autoCapitalize="none"
            className="flex-1 min-w-0 px-2 py-1.5 bg-dark-900 border border-dark-500 rounded text-sm font-mono text-dark-100"
          />
        </div>

        <p className="text-xs text-warn-400 mb-4">
          Back up the app's data first. A new major version may refuse to start on the old data, or convert it so that the
          old version cannot read it again. Scheduled backups do not include template app data. The container is recreated,
          so the app is offline while that happens.
        </p>

        {error && <p role="alert" className="text-xs text-danger-400 mb-4 break-words">{error}</p>}

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            className="px-4 py-2 bg-dark-600 text-dark-200 text-xs font-bold uppercase tracking-wider rounded hover:bg-dark-500 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!canSubmit}
            className="px-4 py-2 bg-warn-500 hover:bg-warn-600 text-white text-xs font-bold uppercase tracking-wider rounded disabled:opacity-50"
          >
            {saving ? "Changing..." : "Change version"}
          </button>
        </div>
      </form>
    </div>,
    document.body,
  );
}
