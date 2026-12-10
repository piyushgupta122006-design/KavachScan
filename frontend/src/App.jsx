import { useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode";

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

export default function App() {
  const [manualInput, setManualInput] = useState("");
  const [decodedText, setDecodedText] = useState("");
  const [cameraActive, setCameraActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);

  const cameraScannerRef = useRef(null);

  async function fetchHistory() {
    try {
      const res = await fetch(`${API_BASE}/api/history?limit=15`);
      if (!res.ok) return;
      const data = await res.json();
      setHistory(Array.isArray(data) ? data : []);
    } catch {
      // Backend may not be running yet; keep UI usable.
    }
  }

  useEffect(() => {
    fetchHistory();
    return () => {
      stopCamera();
    };
  }, []);

  async function stopCamera() {
    const scanner = cameraScannerRef.current;
    cameraScannerRef.current = null;
    setCameraActive(false);
    if (!scanner) return;
    try {
      if (scanner.isScanning) {
        await scanner.stop();
      }
      scanner.clear();
    } catch {
      // Ignore cleanup errors if stream already closed.
    }
  }

  async function handleDecodedPayload(rawPayload) {
    const trimmed = (rawPayload || "").trim();
    setDecodedText(trimmed);
    setError("");
    setNotice("");

    if (!trimmed) {
      setError("Payload is empty. Scan a QR code or paste a UPI URI.");
      return;
    }

    const lowered = trimmed.toLowerCase();

    if (lowered.startsWith("http://") || lowered.startsWith("https://")) {
      setResult(null);
      setNotice(
        `Detected URL QR (${trimmed}). Auto-routing to POST /api/scan/url will be enabled in Phase 3; Phase 1 only scans upi:// payloads.`
      );
      return;
    }

    if (!lowered.startsWith("upi://")) {
      setResult(null);
      setError("Unsupported QR scheme. Expected 'upi://' (or 'http(s)://' in Phase 3).");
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
      setResult(data);
      await fetchHistory();
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Network error reaching backend.");
    } finally {
      setLoading(false);
    }
  }

  async function startCamera() {
    setError("");
    setNotice("");
    await stopCamera();

    const scanner = new Html5Qrcode(CAMERA_CONTAINER_ID);
    cameraScannerRef.current = scanner;
    try {
      await scanner.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: 240, height: 240 } },
        async (decoded) => {
          await stopCamera();
          setManualInput(decoded);
          await handleDecodedPayload(decoded);
        },
        () => {}
      );
      setCameraActive(true);
    } catch (err) {
      cameraScannerRef.current = null;
      setCameraActive(false);
      setError(
        err instanceof Error
          ? `Camera start failed: ${err.message}`
          : "Unable to access webcam. Use QR image upload or manual paste."
      );
    }
  }

  async function handleFileUpload(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;

    setError("");
    setNotice("");
    await stopCamera();

    const fileScanner = new Html5Qrcode(FILE_CONTAINER_ID);
    try {
      const decoded = await fileScanner.scanFile(file, false);
      setManualInput(decoded);
      await handleDecodedPayload(decoded);
    } catch {
      setResult(null);
      setError("Could not decode a QR code from the selected image.");
    } finally {
      try {
        fileScanner.clear();
      } catch {
        // Ignore clear error.
      }
    }
  }

  function handleManualSubmit(event) {
    event.preventDefault();
    handleDecodedPayload(manualInput);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-4 md:p-8">
      <div className="max-w-5xl mx-auto space-y-6">
        <header className="border-b border-slate-800 pb-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">KavachScan</h1>
            <p className="text-sm text-slate-400">
              Local-First QR/UPI Pre-Click Fraud Inspector (Phase 1)
            </p>
          </div>
          <span className="text-xs font-mono px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-300 w-fit">
            API: {API_BASE}
          </span>
        </header>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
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
                    accept="image/*"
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
                    : "hidden"
                }
              />
              <div id={FILE_CONTAINER_ID} className="hidden" />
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

            {notice && (
              <div className="rounded border border-amber-700 bg-amber-950/60 p-3 text-sm text-amber-200">
                {notice}
              </div>
            )}

            {error && (
              <div className="rounded border border-rose-700 bg-rose-950/60 p-3 text-sm text-rose-200">
                {error}
              </div>
            )}
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-4">
            <h2 className="text-base font-semibold text-white">2. Inspection Result</h2>

            {!result ? (
              <p className="text-sm text-slate-400">
                Scan a QR code or submit a <code className="text-slate-300">upi://</code> string to
                view risk score, verdict, extracted parameters, and triggered flags.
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
                  onClick={() => setResult(item.report)}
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
