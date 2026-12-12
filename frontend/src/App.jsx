import { useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode";
import ApkScannerTab from "./components/ApkScannerTab";
import UrlScannerTab from "./components/UrlScannerTab";
import { decodeQrImageFile } from "./utils/qrImageDecoder";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";
const CAMERA_CONTAINER_ID = "qr-camera-reader";
const FILE_CONTAINER_ID = "qr-file-reader";

const VERDICT_STYLES = {
  SAFE: "bg-emerald-950/70 text-emerald-300 border-emerald-700",
  SUSPICIOUS: "bg-amber-950/70 text-amber-300 border-amber-700",
  DANGER: "bg-rose-950/70 text-rose-300 border-rose-700",
};

const SEVERITY_STYLES = {
  LOW: "bg-slate-800 text-slate-300",
  MEDIUM: "bg-amber-900/60 text-amber-200",
  HIGH: "bg-orange-900/60 text-orange-200",
  CRITICAL: "bg-rose-900/70 text-rose-200",
};

const INVALID_URL_CHARS = /[\s[\]()]/;
const IPV4_HOST_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

function isValidHostname(hostname) {
  const host = (hostname || "").toLowerCase();
  if (!host || host.length > 253 || host.startsWith(".") || host.endsWith(".")) {
    return false;
  }
  if (IPV4_HOST_RE.test(host)) {
    return host.split(".").every((octet) => Number(octet) <= 255);
  }
  const labels = host.split(".");
  if (labels.length < 2) {
    return false;
  }
  return (
    labels.every((label) => DOMAIN_LABEL_RE.test(label)) &&
    TLD_RE.test(labels[labels.length - 1])
  );
}

function validateHttpUrl(rawValue) {
  if (INVALID_URL_CHARS.test(rawValue)) {
    return { valid: false, error: "Invalid URL: whitespace and brackets '[]()' are not allowed." };
  }
  let parsed;
  try {
    parsed = new URL(rawValue);
  } catch {
    return { valid: false, error: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { valid: false, error: "Invalid URL scheme: only http:// and https:// are allowed." };
  }
  if (!isValidHostname(parsed.hostname)) {
    return { valid: false, error: "Invalid URL hostname." };
  }
  return { valid: true, url: parsed.href };
}

export default function App() {
  const [activeTab, setActiveTab] = useState("upi");
  const [manualInput, setManualInput] = useState("");
  const [decodedText, setDecodedText] = useState("");
  const [cameraActive, setCameraActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [demoMode, setDemoMode] = useState(false);
  const [demoPresets, setDemoPresets] = useState([]);
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState("");
  const [activePresetId, setActivePresetId] = useState(null);

  const mountedRef = useRef(true);
  const cameraScannerRef = useRef(null);
  const cameraLockRef = useRef(false);
  const scanSequenceRef = useRef(0);

  function clearScanState() {
    setDecodedText("");
    setResult(null);
    setError("");
    setActivePresetId(null);
  }

  async function switchTab(tab) {
    if (tab === activeTab) return;
    if (activeTab === "upi") {
      await stopCamera();
    }
    clearScanState();
    setActiveTab(tab);
  }

  async function fetchHistory() {
    try {
      const res = await fetch(`${API_BASE}/api/history?limit=15`);
      if (!res.ok) return;
      const data = await res.json();
      if (mountedRef.current) {
        setHistory(Array.isArray(data) ? data : []);
      }
    } catch {
      // Backend may not be running yet; keep UI usable.
    }
  }

  async function toggleDemoMode() {
    const nextMode = !demoMode;
    setDemoMode(nextMode);
    if (!nextMode) {
      setDemoError("");
      return;
    }
    if (demoPresets.length > 0 || demoLoading) {
      return;
    }
    setDemoLoading(true);
    setDemoError("");
    try {
      const res = await fetch(`${API_BASE}/api/demo/presets`);
      if (!res.ok) {
        throw new Error(`Failed to load demo presets (HTTP ${res.status}).`);
      }
      const data = await res.json();
      if (mountedRef.current) {
        setDemoPresets(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      if (mountedRef.current) {
        setDemoError(
          err instanceof Error ? err.message : "Failed to load demo presets."
        );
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
    setActiveTab(preset.category.toLowerCase());
    setDecodedText(preset.target);
    setResult({
      risk_score: preset.risk_score,
      verdict: preset.verdict,
      category: preset.category,
      extracted_data: preset.extracted_data,
      flags: preset.flags,
    });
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
    fetchHistory();
    return () => {
      mountedRef.current = false;
      stopCamera();
    };
  }, []);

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
      const urlCheck = validateHttpUrl(trimmed);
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
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Failed to inspect URL payload.");
        }
        if (mountedRef.current && seq === scanSequenceRef.current) {
          setResult(data);
          await fetchHistory();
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
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Failed to inspect UPI payload.");
      }
      if (mountedRef.current && seq === scanSequenceRef.current) {
        setResult(data);
        await fetchHistory();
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
              Local-First QR/UPI, URL &amp; APK Static Fraud Inspector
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

            {demoLoading && (
              <p className="text-xs text-slate-400">Loading presets...</p>
            )}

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
                          VERDICT_STYLES[preset.verdict] || "bg-slate-800 text-slate-200 border-slate-700"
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

        <nav aria-label="Scanner tabs" className="flex gap-2">
          <button
            type="button"
            onClick={() => switchTab("upi")}
            className={`px-4 py-2 text-sm font-medium rounded border cursor-pointer ${
              activeTab === "upi"
                ? "bg-indigo-600 text-white border-indigo-500"
                : "bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800"
            }`}
          >
            QR / UPI
          </button>
          <button
            type="button"
            onClick={() => switchTab("url")}
            className={`px-4 py-2 text-sm font-medium rounded border cursor-pointer ${
              activeTab === "url"
                ? "bg-indigo-600 text-white border-indigo-500"
                : "bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800"
            }`}
          >
            URL Inspector
          </button>
          <button
            type="button"
            onClick={() => switchTab("apk")}
            className={`px-4 py-2 text-sm font-medium rounded border cursor-pointer ${
              activeTab === "apk"
                ? "bg-indigo-600 text-white border-indigo-500"
                : "bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800"
            }`}
          >
            APK Static
          </button>
        </nav>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {activeTab === "upi" ? (
            <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-5">
            <h2 className="text-base font-semibold text-white">1. QR Decode & UPI Input</h2>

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
                placeholder="upi://pay?pa=merchant@okicici&pn=Demo%20Store&am=499&mc=5411"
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
              onScanStart={clearScanState}
              onScanSuccess={async (data, targetUrl) => {
                if (mountedRef.current) {
                  setDecodedText(data?.extracted_data?.final_url || targetUrl || "");
                  setResult(data);
                  await fetchHistory();
                }
              }}
            />
          ) : (
            <ApkScannerTab
              apiBase={API_BASE}
              onScanStart={clearScanState}
              onScanSuccess={async (data) => {
                if (mountedRef.current) {
                  setResult(data);
                  await fetchHistory();
                }
              }}
            />
          )}

          <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-4">
            <h2 className="text-base font-semibold text-white">2. Inspection Result</h2>

            {!result ? (
              <p className="text-sm text-slate-400">
                {activeTab === "upi" ? (
                  <>
                    Scan a QR code or submit a <code className="text-slate-300">upi://</code> or{" "}
                    <code className="text-slate-300">http(s)://</code> string to view risk score,
                    verdict, extracted parameters, and triggered flags.
                  </>
                ) : activeTab === "url" ? (
                  <>
                    Submit an <code className="text-slate-300">http(s)://</code> URL to inspect
                    redirects, Indian brand typosquatting, download traps, HTML forms, and WHOIS age.
                  </>
                ) : (
                  <>
                    Upload a <code className="text-slate-300">.apk</code> package to inspect its
                    manifest permissions, spoofing indicators, SHA-256, and DEX URLs.
                  </>
                )}
              </p>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4 border border-slate-800 bg-slate-950 rounded p-4">
                  <div>
                    <div className="text-xs uppercase tracking-wider text-slate-400">
                      risk_score ({result.category})
                    </div>
                    <div className="text-3xl font-bold text-white">{result.risk_score} / 100</div>
                  </div>
                  <span
                    className={`px-3 py-1 rounded border text-sm font-semibold ${
                      VERDICT_STYLES[result.verdict] || "bg-slate-800 text-slate-200 border-slate-700"
                    }`}
                  >
                    {result.verdict}
                  </span>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    flags ({result.flags.length})
                  </h3>
                  {result.flags.length === 0 ? (
                    <div className="text-sm text-emerald-300 bg-emerald-950/40 border border-emerald-900 rounded p-3">
                      No fraud flags triggered.
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {result.flags.map((flag, idx) => (
                        <li
                          key={`${flag.rule}-${idx}`}
                          className="border border-slate-800 bg-slate-950 rounded p-3 text-sm space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-slate-100">
                              {flag.rule}
                            </span>
                            <div className="flex items-center gap-2">
                              <span
                                className={`text-xs px-2 py-0.5 rounded font-medium ${
                                  SEVERITY_STYLES[flag.severity] || "bg-slate-800 text-slate-200"
                                }`}
                              >
                                {flag.severity}
                              </span>
                              <span className="text-xs font-mono text-slate-300">
                                +{flag.points} pts
                              </span>
                            </div>
                          </div>
                          <p className="text-xs text-slate-400">{flag.evidence}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    extracted_data
                  </h3>
                  <pre className="text-xs font-mono bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto text-slate-300">
                    {JSON.stringify(result.extracted_data, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </section>
        </div>

        <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">3. Recent Local SQLite History</h2>
            <button
              type="button"
              onClick={fetchHistory}
              className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
            >
              Refresh
            </button>
          </div>

          {history.length === 0 ? (
            <p className="text-sm text-slate-400">No scans stored yet.</p>
          ) : (
            <div className="divide-y divide-slate-800 border border-slate-800 rounded bg-slate-950">
              {history.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    clearScanState();
                    setDecodedText(item.target);
                    setResult(item.report);
                  }}
                  className="w-full text-left px-3 py-2.5 hover:bg-slate-900 flex items-center justify-between gap-4 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-mono text-slate-200 truncate">{item.target}</div>
                    <div className="text-xs text-slate-500">
                      {item.category} • {new Date(item.created_at).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-xs font-mono text-slate-300">{item.risk_score}/100</span>
                    <span
                      className={`text-xs px-2 py-0.5 rounded border font-semibold ${
                        VERDICT_STYLES[item.verdict] || "bg-slate-800 text-slate-200 border-slate-700"
                      }`}
                    >
                      {item.verdict}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
