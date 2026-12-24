import { useEffect, useState } from "react";
import { normalizeAndValidateUrl } from "../utils/urlValidation";

export default function UrlScannerTab({
  apiBase,
  syncedUrl,
  onScanStart,
  onScanSuccess,
}) {
  const [urlInput, setUrlInput] = useState(syncedUrl?.value || "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!syncedUrl) return;
    setUrlInput(syncedUrl.value || "");
    setError("");
  }, [syncedUrl]);

  async function handleSubmit(event) {
    event.preventDefault();
    if (loading) return;

    const urlCheck = normalizeAndValidateUrl(urlInput, {
      allowBareDomain: true,
    });
    if (!urlCheck.valid) {
      setError(urlCheck.error);
      return;
    }

    setUrlInput(urlCheck.url);
    setError("");
    onScanStart?.();
    setLoading(true);

    try {
      const res = await fetch(`${apiBase}/api/scan/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlCheck.url }),
      });

      let data = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }

      if (!res.ok) {
        throw new Error(
          data?.detail || `URL scan failed with HTTP ${res.status}.`
        );
      }

      await onScanSuccess?.(
        data,
        urlCheck.url,
        res.headers.get("X-Kavach-Stateless")
      );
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
          1. URL Redirect &amp; Phishing Inspector
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Traces up to 10 HTTP redirects without JS, checks Indian brand
          typosquatting, APK/EXE traps, HTML credential forms, and WHOIS age.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-3">
        <label
          htmlFor="url-scanner-input"
          className="block text-sm font-medium text-slate-300"
        >
          Enter Suspicious URL
        </label>
        <input
          id="url-scanner-input"
          type="text"
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          placeholder="https://sbi-kyc-update.xyz/login or github.com/login"
          disabled={loading}
          className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-indigo-500 disabled:opacity-50"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2 text-sm font-medium rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white cursor-pointer disabled:cursor-not-allowed"
        >
          {loading ? "Inspecting URL..." : "Inspect URL"}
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
