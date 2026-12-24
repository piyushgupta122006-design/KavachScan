import { useState } from "react";

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ApkScannerTab({
  apiBase,
  maxApkMb = 50,
  onScanStart,
  onScanSuccess,
}) {
  const maxApkBytes = maxApkMb * 1024 * 1024;
  const [selectedFile, setSelectedFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null;
    setError("");
    onScanStart?.();

    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (!file.name.toLowerCase().endsWith(".apk")) {
      setSelectedFile(null);
      setError("Invalid file type. Please choose a .apk file.");
      event.target.value = "";
      return;
    }

    if (file.size === 0) {
      setSelectedFile(null);
      setError("Selected APK file is empty.");
      event.target.value = "";
      return;
    }

    if (file.size > maxApkBytes) {
      setSelectedFile(null);
      setError(
        `APK exceeds the ${maxApkMb}MB limit (${formatBytes(file.size)} selected).`
      );
      event.target.value = "";
      return;
    }

    setSelectedFile(file);
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (!selectedFile || loading) return;

    if (selectedFile.size > maxApkBytes) {
      setError(`APK exceeds the ${maxApkMb}MB limit.`);
      return;
    }

    setError("");
    onScanStart?.();
    setLoading(true);

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const res = await fetch(`${apiBase}/api/scan/apk`, {
        method: "POST",
        body: formData,
      });

      let data = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }

      if (!res.ok) {
        throw new Error(
          data?.detail || `APK scan failed with HTTP ${res.status}.`
        );
      }

      await onScanSuccess?.(data, res.headers.get("X-Kavach-Stateless"));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Network error reaching backend."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-5">
      <div>
        <h2 className="text-base font-semibold text-white">
          1. APK Static Inspector
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Parses AndroidManifest.xml and DEX URLs statically without execution
          (max {maxApkMb}MB).
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="space-y-2">
          <label
            htmlFor="apk-file-input"
            className="block text-sm font-medium text-slate-300"
          >
            Select Android Package (.apk)
          </label>
          <input
            id="apk-file-input"
            type="file"
            accept=".apk,application/vnd.android.package-archive"
            disabled={loading}
            onChange={handleFileChange}
            className="block w-full text-sm text-slate-300 file:mr-3 file:py-2 file:px-3.5 file:rounded file:border file:border-slate-700 file:text-sm file:font-medium file:bg-slate-800 file:text-slate-100 hover:file:bg-slate-700 file:cursor-pointer disabled:opacity-50"
          />
        </div>

        {selectedFile && (
          <div className="text-xs bg-slate-950 border border-slate-800 rounded p-2.5 font-mono text-slate-300 flex items-center justify-between gap-2">
            <span className="truncate">{selectedFile.name}</span>
            <span className="text-slate-400 shrink-0">
              {formatBytes(selectedFile.size)}
            </span>
          </div>
        )}

        <button
          type="submit"
          disabled={!selectedFile || loading}
          className="px-4 py-2 text-sm font-medium rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white cursor-pointer disabled:cursor-not-allowed"
        >
          {loading ? "Inspecting APK..." : "Inspect APK"}
        </button>
      </form>

      {error && (
        <div className="rounded border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-200">
          {error}
        </div>
      )}
    </section>
  );
}
