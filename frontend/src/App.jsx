import { useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode";
import ApkScannerTab from "./components/ApkScannerTab";
import HistoryPanel from "./components/HistoryPanel";
import ResultPanel from "./components/ResultPanel";
import UrlScannerTab from "./components/UrlScannerTab";
import { FALLBACK_DEMO_PRESETS } from "./data/fallbackDemoPresets";
import { decodeQrImageFile } from "./utils/qrImageDecoder";
import { VERDICT_STYLES } from "./utils/styles";
import { normalizeAndValidateUrl } from "./utils/urlValidation";

const API_BASE = (import.meta.env.VITE_API_BASE || "http://localhost:8000").replace(/\/+$/, "");
const CAMERA_CONTAINER_ID = "qr-camera-reader";
const FILE_CONTAINER_ID = "qr-file-reader";
const HEALTH_TIMEOUT_MS = 5000;
const HEALTH_RETRY_INTERVAL_MS = 10000;
const MAX_HEALTH_RETRIES = 5;
const LOCAL_HISTORY_KEY = "kavachscan_local_history_v1";
const MAX_LOCAL_HISTORY = 30;

function readLocalHistory() {
  try {
    const raw = localStorage.getItem(LOCAL_HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, MAX_LOCAL_HISTORY) : [];
  } catch {
    return [];
  }
}

function writeLocalHistory(items) {
  let candidate = items.slice(0, MAX_LOCAL_HISTORY);
  while (candidate.length > 0) {
    try {
      localStorage.setItem(LOCAL_HISTORY_KEY, JSON.stringify(candidate));
      return candidate;
    } catch {
      // Handle QuotaExceededError cleanly by dropping oldest entries.
      candidate = candidate.slice(0, candidate.length - 1);
    }
  }
  return items.slice(0, MAX_LOCAL_HISTORY);
}

function clearLocalHistory() {
  try {
    localStorage.removeItem(LOCAL_HISTORY_KEY);
  } catch {
    // Ignore storage access errors.
  }
}

function deriveScanTarget(scanData, fallbackTarget) {
  const extracted = scanData?.extracted_data || {};
  if (scanData?.category === "UPI") {
    return String(extracted.pa || fallbackTarget || "UPI QR");
  }
  if (scanData?.category === "URL") {
    return String(extracted.final_url || fallbackTarget || "URL");
  }
  if (scanData?.category === "APK") {
    if (extracted.filename && extracted.package_name) {
      return `${extracted.filename} (${extracted.package_name})`;
    }
    return String(extracted.filename || extracted.package_name || fallbackTarget || "upload.apk");
  }
  return String(fallbackTarget || "unknown");
}

async function fetchWithTimeout(url, options = {}, timeoutMs = HEALTH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timerId = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    window.clearTimeout(timerId);
  }
}

async function parseJsonSafe(res) {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState("upi");
  const [manualInput, setManualInput] = useState("");
  const [urlSyncState, setUrlSyncState] = useState({ value: "", seq: 0 });
  const [decodedText, setDecodedText] = useState("");
  const [cameraActive, setCameraActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [activeHistoryId, setActiveHistoryId] = useState(null);
  const [backendStatus, setBackendStatus] = useState("checking");
  const [healthRetrying, setHealthRetrying] = useState(false);
  const [statelessMode, setStatelessMode] = useState(null);
  const [maxApkMb, setMaxApkMb] = useState(50);
  const [demoMode, setDemoMode] = useState(false);
  const [demoPresets, setDemoPresets] = useState([]);
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState("");
  const [activePresetId, setActivePresetId] = useState(null);

  const mountedRef = useRef(true);
  const cameraScannerRef = useRef(null);
  const cameraLockRef = useRef(false);
  const scanSequenceRef = useRef(0);
  const backendStatusRef = useRef("checking");
  const statelessModeRef = useRef(null);
  const healthSeqRef = useRef(0);
  const wakingRetriesRef = useRef(0);

  function clearScanState() {
    setDecodedText("");
    setResult(null);
    setError("");
    setActivePresetId(null);
    setActiveHistoryId(null);
  }

  async function switchTab(tab) {
    if (tab === activeTab) return;
    if (activeTab === "upi") {
      await stopCamera();
    }
    clearScanState();
    setActiveTab(tab);
  }

  async function fetchHistory(useStateless = statelessModeRef.current) {
    if (useStateless === null) {
      return;
    }
    if (useStateless === true) {
      if (mountedRef.current) {
        setHistory(readLocalHistory());
      }
      return;
    }
    try {
      const res = await fetch(`${API_BASE}/api/history?limit=15`);
      if (!res.ok) return;
      const data = await res.json();
      if (mountedRef.current && statelessModeRef.current === false) {
        setHistory(Array.isArray(data) ? data : []);
      }
    } catch {
      // Backend may not be running yet; keep UI usable.
    }
  }

  async function recordScanResult(scanData, fallbackTarget, useStateless = statelessModeRef.current) {
    if (useStateless === null) {
      return;
    }
    if (useStateless === true) {
      const record = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        created_at: new Date().toISOString(),
        category: scanData.category,
        target: deriveScanTarget(scanData, fallbackTarget),
        verdict: scanData.verdict,
        risk_score: scanData.risk_score,
        report: scanData,
      };
      const next = [record, ...readLocalHistory()].slice(0, MAX_LOCAL_HISTORY);
      writeLocalHistory(next);
      if (mountedRef.current) {
        setHistory(next);
      }
      return;
    }
    await fetchHistory(false);
  }

  function handleClearHistory() {
    clearLocalHistory();
    setHistory([]);
    setActiveHistoryId(null);
  }

  async function checkBackendHealth({ silent = false } = {}) {
    const seq = ++healthSeqRef.current;
    if (!silent && mountedRef.current) {
      setHealthRetrying(true);
    }
    try {
      const res = await fetchWithTimeout(`${API_BASE}/api/health`, {}, HEALTH_TIMEOUT_MS);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data?.status !== "ok") throw new Error("Unexpected health response");
      if (!mountedRef.current || seq !== healthSeqRef.current) return true;

      const nextStateless = data.stateless_mode === true;
      const rawMaxMb = Number(data.max_apk_mb);
      const nextMaxMb = Number.isFinite(rawMaxMb)
        ? Math.max(1, Math.min(50, Math.round(rawMaxMb)))
        : 50;

      backendStatusRef.current = "online";
      statelessModeRef.current = nextStateless;
      wakingRetriesRef.current = 0;

      setBackendStatus("online");
      setStatelessMode(nextStateless);
      setMaxApkMb(nextMaxMb);

      await fetchHistory(nextStateless);
      return true;
    } catch {
      if (mountedRef.current && seq === healthSeqRef.current) {
        backendStatusRef.current = "waking";
        setBackendStatus("waking");
      }
      return false;
    } finally {
      if (!silent && mountedRef.current && seq === healthSeqRef.current) {
        setHealthRetrying(false);
      }
    }
  }

  function syncStatelessFromScan(statelessHeader) {
    if (statelessHeader === "true" || statelessHeader === "false") {
      const nextStateless = statelessHeader === "true";
      const wasOffline = backendStatusRef.current !== "online";
      const modeChanged = nextStateless !== statelessModeRef.current;

      statelessModeRef.current = nextStateless;
      if (modeChanged) {
        setStatelessMode(nextStateless);
      }

      if (wasOffline) {
        healthSeqRef.current += 1;
        backendStatusRef.current = "online";
        wakingRetriesRef.current = 0;
        setBackendStatus("online");
        setHealthRetrying(false);
        // Sync maxApkMb in background once the waking backend responds to a scan.
        checkBackendHealth({ silent: true });
      }
      return nextStateless;
    }
    return statelessModeRef.current;
  }

  async function toggleDemoMode() {
    const nextMode = !demoMode;
    setDemoMode(nextMode);
    if (!nextMode) {
      setDemoError("");
      clearScanState();
      setManualInput("");
      setUrlSyncState((prev) => ({ value: "", seq: prev.seq + 1 }));
      return;
    }
    if (demoPresets.length > 0 || demoLoading) {
      return;
    }
    if (backendStatusRef.current === "waking") {
      setDemoError("");
      setDemoPresets(FALLBACK_DEMO_PRESETS);
      return;
    }
    setDemoLoading(true);
    setDemoError("");
    try {
      const res = await fetchWithTimeout(
        `${API_BASE}/api/demo/presets`,
        {},
        HEALTH_TIMEOUT_MS
      );
      if (!res.ok) {
        throw new Error(`Failed to load demo presets (HTTP ${res.status}).`);
      }
      const data = await res.json();
      if (mountedRef.current) {
        setDemoPresets(
          Array.isArray(data) && data.length > 0 ? data : FALLBACK_DEMO_PRESETS
        );
      }
    } catch {
      if (mountedRef.current) {
        setDemoPresets(FALLBACK_DEMO_PRESETS);
        setDemoError("");
      }
    } finally {
      if (mountedRef.current) {
        setDemoLoading(false);
      }
    }
  }

  async function replayDemoPreset(preset) {
    await stopCamera();
    clearScanState();
    setActivePresetId(preset.id);

    const nextTab = preset.category.toLowerCase();
    setActiveTab(nextTab);

    if (nextTab === "upi") {
      const upiPayload = preset.extracted_data?.raw_uri || preset.target || "";
      setManualInput(upiPayload);
      setDecodedText(upiPayload);
    } else if (nextTab === "url") {
      const urlTarget = preset.target || "";
      setUrlSyncState((prev) => ({ value: urlTarget, seq: prev.seq + 1 }));
      setDecodedText(urlTarget);
    } else {
      setDecodedText(preset.target || "");
    }

    setResult({
      risk_score: preset.risk_score,
      verdict: preset.verdict,
      category: preset.category,
      extracted_data: preset.extracted_data,
      flags: preset.flags,
    });
  }

  async function handleSelectHistory(item) {
    await stopCamera();
    setError("");
    setActivePresetId(null);
    setActiveHistoryId(item.id);

    if (item.report) {
      setResult(item.report);
      return;
    }

    setResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/history/${item.id}`);
      if (!res.ok) return;
      const detail = await res.json();
      if (mountedRef.current && detail?.report) {
        setResult(detail.report);
      }
    } catch {
      // Keep UI responsive if history detail fetch fails.
    }
  }

  async function safeStopAndClear(scanner) {
    if (!scanner) return;
    try {
      if (scanner.isScanning) {
        await scanner.stop();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.toLowerCase().includes("not running")) {
        console.error("Webcam stop error:", err);
      }
    }
    try {
      scanner.clear();
    } catch {
      // Ignore DOM clear errors when container already emptied.
    }
  }

  async function stopCamera() {
    if (cameraLockRef.current && !cameraScannerRef.current) {
      return;
    }
    const scanner = cameraScannerRef.current;
    cameraScannerRef.current = null;
    if (mountedRef.current) {
      setCameraActive(false);
    }
    if (!scanner) return;
    await safeStopAndClear(scanner);
  }

  useEffect(() => {
    mountedRef.current = true;
    checkBackendHealth({ silent: true });
    return () => {
      mountedRef.current = false;
      stopCamera();
    };
  }, []);

  useEffect(() => {
    if (backendStatus !== "waking") return undefined;
    let cancelled = false;
    let timerId = null;

    const scheduleNext = () => {
      if (cancelled || wakingRetriesRef.current >= MAX_HEALTH_RETRIES) return;
      timerId = window.setTimeout(async () => {
        if (cancelled) return;
        wakingRetriesRef.current += 1;
        const online = await checkBackendHealth({ silent: true });
        if (!cancelled && !online) {
          scheduleNext();
        }
      }, HEALTH_RETRY_INTERVAL_MS);
    };

    scheduleNext();
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [backendStatus]);

  async function handleDecodedPayload(rawPayload) {
    const seq = ++scanSequenceRef.current;
    const trimmed = (rawPayload || "").trim();
    clearScanState();
    setDecodedText(trimmed);

    if (!trimmed) {
      setError("Payload is empty. Scan a QR code or paste a UPI URI.");
      return;
    }

    const lowered = trimmed.toLowerCase();

    if (lowered.startsWith("http://") || lowered.startsWith("https://")) {
      const urlCheck = normalizeAndValidateUrl(trimmed, { allowBareDomain: false });
      if (!urlCheck.valid) {
        setError(urlCheck.error);
        return;
      }

      setLoading(true);
      try {
        const res = await fetch(`${API_BASE}/api/scan/url`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: urlCheck.url }),
        });
        const data = await parseJsonSafe(res);
        if (!res.ok) {
          throw new Error(data?.detail || `Failed to inspect URL payload (HTTP ${res.status}).`);
        }
        if (!data) {
          throw new Error(`Invalid response from server (HTTP ${res.status}).`);
        }
        if (mountedRef.current && seq === scanSequenceRef.current) {
          const effectiveStateless = syncStatelessFromScan(
            res.headers.get("X-Kavach-Stateless")
          );
          setResult(data);
          await recordScanResult(data, urlCheck.url, effectiveStateless);
        }
      } catch (err) {
        if (mountedRef.current && seq === scanSequenceRef.current) {
          setResult(null);
          setError(err instanceof Error ? err.message : "Network error reaching backend.");
        }
      } finally {
        if (mountedRef.current && seq === scanSequenceRef.current) {
          setLoading(false);
        }
      }
      return;
    }

    if (!lowered.startsWith("upi://")) {
      setError("Unsupported QR scheme. Expected 'upi://' or 'http(s)://'.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/scan/upi`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: trimmed }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        throw new Error(data?.detail || `Failed to inspect UPI payload (HTTP ${res.status}).`);
      }
      if (!data) {
        throw new Error(`Invalid response from server (HTTP ${res.status}).`);
      }
      if (mountedRef.current && seq === scanSequenceRef.current) {
        const effectiveStateless = syncStatelessFromScan(
          res.headers.get("X-Kavach-Stateless")
        );
        setResult(data);
        await recordScanResult(data, trimmed, effectiveStateless);
      }
    } catch (err) {
      if (mountedRef.current && seq === scanSequenceRef.current) {
        setResult(null);
        setError(err instanceof Error ? err.message : "Network error reaching backend.");
      }
    } finally {
      if (mountedRef.current && seq === scanSequenceRef.current) {
        setLoading(false);
      }
    }
  }

  async function startCamera() {
    if (cameraLockRef.current || cameraScannerRef.current) {
      return;
    }
    cameraLockRef.current = true;
    clearScanState();
    setCameraActive(true);

    const scanner = new Html5Qrcode(CAMERA_CONTAINER_ID);
    cameraScannerRef.current = scanner;
    let decodedHandled = false;

    try {
      await scanner.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: 240, height: 240 } },
        async (decoded) => {
          if (decodedHandled || !mountedRef.current) return;
          decodedHandled = true;
          await stopCamera();
          if (mountedRef.current) {
            setManualInput(decoded);
            await handleDecodedPayload(decoded);
          }
        },
        () => {}
      );
      if (!mountedRef.current || cameraScannerRef.current !== scanner) {
        if (cameraScannerRef.current === scanner) {
          cameraScannerRef.current = null;
        }
        await safeStopAndClear(scanner);
        return;
      }
    } catch (err) {
      console.error("Webcam QR start error:", err);
      cameraScannerRef.current = null;
      await safeStopAndClear(scanner);
      if (mountedRef.current) {
        setCameraActive(false);
        setError(
          err instanceof Error
            ? `Camera start failed: ${err.message}`
            : "Unable to access webcam. Use QR image upload or manual paste."
        );
      }
    } finally {
      cameraLockRef.current = false;
    }
  }

  async function handleFileUpload(event) {
    const inputEl = event.target;
    const file = inputEl.files?.[0];
    clearScanState();

    if (!file) {
      inputEl.value = "";
      return;
    }

    try {
      await stopCamera();
      const decoded = await decodeQrImageFile(file, FILE_CONTAINER_ID);
      if (mountedRef.current) {
        setManualInput(decoded);
        await handleDecodedPayload(decoded);
      }
    } catch (err) {
      console.error("QR image upload failed:", err);
      if (mountedRef.current) {
        setResult(null);
        setError(
          err instanceof Error
            ? err.message
            : "Could not decode a QR code from the selected image."
        );
      }
    } finally {
      inputEl.value = "";
    }
  }

  function handleManualSubmit(event) {
    event.preventDefault();
    clearScanState();
    handleDecodedPayload(manualInput);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-4 md:p-8">
      <div className="max-w-5xl mx-auto space-y-6">
        <header className="border-b border-slate-800 pb-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">KavachScan</h1>
            <p className="text-sm text-slate-400">
              Pre-Click UPI, URL &amp; APK Static Risk Triage Platform
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={toggleDemoMode}
              className={`text-xs font-medium px-3 py-1.5 rounded border cursor-pointer ${
                demoMode
                  ? "bg-amber-600/20 border-amber-500 text-amber-200"
                  : "bg-slate-900 border-slate-700 text-slate-300 hover:bg-slate-800"
              }`}
            >
              Demo Replay Mode: {demoMode ? "ON" : "OFF"}
            </button>
            <span className="text-xs font-mono px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-300 w-fit">
              API: {API_BASE}
            </span>
          </div>
        </header>

        {backendStatus === "waking" && (
          <div
            role="status"
            className="bg-amber-950/50 border border-amber-700/70 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-100"
          >
            <span>Backend waking up — Offline Demo Replay is available now</span>
            <button
              type="button"
              onClick={() => {
                wakingRetriesRef.current = 0;
                checkBackendHealth();
              }}
              disabled={healthRetrying}
              className="px-2.5 py-1 rounded bg-amber-900/70 hover:bg-amber-800/80 border border-amber-600/70 text-amber-100 font-medium cursor-pointer disabled:opacity-50"
            >
              {healthRetrying ? "Checking..." : "Retry"}
            </button>
          </div>
        )}

        {demoMode && (
          <section className="bg-slate-900 border border-amber-700/60 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-amber-200">
                  Offline Demo Replay Presets (Zero Internet Required)
                </h2>
                <p className="text-xs text-slate-400">
                  Select any Indian scam or safe baseline preset to replay its forensic breakdown immediately.
                </p>
              </div>
              <span className="text-xs font-mono text-amber-300">
                {demoPresets.length} presets
              </span>
            </div>

            {demoLoading && <p className="text-xs text-slate-400">Loading presets...</p>}

            {demoError && (
              <div className="rounded border border-rose-700 bg-rose-950/60 p-2.5 text-xs text-rose-200">
                {demoError}
              </div>
            )}

            {demoPresets.length > 0 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {demoPresets.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => replayDemoPreset(preset)}
                    className={`text-left rounded border p-3 space-y-1.5 cursor-pointer transition-colors ${
                      activePresetId === preset.id
                        ? "bg-slate-950 border-amber-500"
                        : "bg-slate-950 border-slate-800 hover:border-slate-600"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                        {preset.category}
                      </span>
                      <span
                        className={`text-[11px] px-2 py-0.5 rounded border font-semibold ${
                          VERDICT_STYLES[preset.verdict] ||
                          "bg-slate-800 text-slate-200 border-slate-700"
                        }`}
                      >
                        {preset.verdict} ({preset.risk_score})
                      </span>
                    </div>
                    <div className="text-sm font-medium text-slate-100 truncate">
                      {preset.title}
                    </div>
                    <div className="text-xs text-slate-400 line-clamp-2">
                      {preset.description}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        )}

        <nav aria-label="Scanner tabs" className="flex flex-wrap gap-2">
          {[
            { id: "upi", label: "QR / UPI" },
            { id: "url", label: "URL Inspector" },
            { id: "apk", label: "APK Static" },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => switchTab(tab.id)}
              className={`px-4 py-2 text-sm font-medium rounded border cursor-pointer ${
                activeTab === tab.id
                  ? "bg-indigo-600 text-white border-indigo-500"
                  : "bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </nav>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {activeTab === "upi" ? (
            <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-5 min-w-0">
              <h2 className="text-base font-semibold text-white">1. QR Decode &amp; UPI Input</h2>

              <div className="space-y-3">
                <div className="flex flex-wrap gap-2">
                  {!cameraActive ? (
                    <button
                      type="button"
                      onClick={startCamera}
                      className="px-3.5 py-2 text-sm font-medium rounded bg-indigo-600 hover:bg-indigo-500 text-white cursor-pointer"
                    >
                      Start Webcam QR Scan
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={stopCamera}
                      className="px-3.5 py-2 text-sm font-medium rounded bg-rose-600 hover:bg-rose-500 text-white cursor-pointer"
                    >
                      Stop Webcam
                    </button>
                  )}

                  <label className="px-3.5 py-2 text-sm font-medium rounded bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 cursor-pointer">
                    Upload QR Image
                    <input
                      type="file"
                      accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                </div>

                <div
                  id={CAMERA_CONTAINER_ID}
                  className={
                    cameraActive
                      ? "rounded border border-slate-700 overflow-hidden bg-black min-h-56"
                      : "h-0 overflow-hidden pointer-events-none"
                  }
                />
                <div
                  id={FILE_CONTAINER_ID}
                  aria-hidden="true"
                  className="fixed -left-[9999px] top-0 w-64 h-64 overflow-hidden pointer-events-none opacity-0"
                />
              </div>

              <form onSubmit={handleManualSubmit} className="space-y-3">
                <label htmlFor="upi-input" className="block text-sm font-medium text-slate-300">
                  Or Paste Decoded UPI / QR String
                </label>
                <textarea
                  id="upi-input"
                  rows={3}
                  value={manualInput}
                  onChange={(e) => setManualInput(e.target.value)}
                  placeholder="upi://pay?pa=merchant@okicici&pn=Swiggy&am=249&mc=5812"
                  className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-indigo-500"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 text-sm font-medium rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white cursor-pointer"
                >
                  {loading ? "Inspecting..." : "Inspect Payload"}
                </button>
              </form>

              {decodedText && (
                <div className="text-xs bg-slate-950 border border-slate-800 rounded p-2.5 font-mono break-all text-slate-300">
                  <span className="text-slate-500">Decoded: </span>
                  {decodedText}
                </div>
              )}

              {error && (
                <div className="rounded border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-200">
                  {error}
                </div>
              )}
            </section>
          ) : activeTab === "url" ? (
            <UrlScannerTab
              apiBase={API_BASE}
              syncedUrl={urlSyncState}
              onScanStart={clearScanState}
              onScanSuccess={async (data, targetUrl, statelessHeader) => {
                if (mountedRef.current) {
                  const effectiveStateless = syncStatelessFromScan(statelessHeader);
                  setDecodedText(data?.extracted_data?.final_url || targetUrl || "");
                  setResult(data);
                  await recordScanResult(data, targetUrl, effectiveStateless);
                }
              }}
            />
          ) : (
            <ApkScannerTab
              apiBase={API_BASE}
              maxApkMb={maxApkMb}
              onScanStart={clearScanState}
              onScanSuccess={async (data, statelessHeader) => {
                if (mountedRef.current) {
                  const effectiveStateless = syncStatelessFromScan(statelessHeader);
                  setResult(data);
                  await recordScanResult(data, data?.extracted_data?.filename, effectiveStateless);
                }
              }}
            />
          )}

          <ResultPanel result={result} activeTab={activeTab} />
        </div>

        <HistoryPanel
          history={history}
          activeHistoryId={activeHistoryId}
          statelessMode={statelessMode}
          onSelectHistory={handleSelectHistory}
          onRefresh={() =>
            statelessModeRef.current === null
              ? checkBackendHealth()
              : fetchHistory(statelessModeRef.current)
          }
          onClearHistory={handleClearHistory}
        />
      </div>
    </div>
  );
}
