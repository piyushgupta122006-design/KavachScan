import {
  PROGRESS_BAR_STYLES,
  SEVERITY_STYLES,
  VERDICT_STYLES,
} from "../utils/styles";

const FIELD_LABELS = {
  action: "Intent Action",
  pa: "Payee VPA (pa)",
  pa_user: "VPA Handle",
  pa_psp: "PSP Handle",
  pn: "Payee Name (pn)",
  am: "Amount (am)",
  mc: "Merchant Code (mc)",
  cu: "Currency (cu)",
  tn: "Transaction Note (tn)",
  mam: "Min Amount (mam)",
  has_valid_mc: "Verified MCC",
  raw_uri: "Raw UPI URI",
  initial_url: "Initial URL",
  final_url: "Final URL",
  redirect_hops: "Redirect Hops",
  redirect_chain: "Redirect Chain",
  redirect_limit_exceeded: "Redirect Limit Exceeded",
  registered_domain: "Registered Domain",
  subdomain: "Subdomain",
  tld: "TLD",
  resolved_ips: "Resolved IPs",
  is_official_domain: "Official Domain",
  matched_brand: "Matched Brand",
  status_code: "HTTP Status",
  content_type: "Content-Type",
  content_disposition: "Content-Disposition",
  page_title: "Page Title",
  detected_form_fields: "Sensitive Form Fields",
  whois_status: "WHOIS Status",
  domain_created_at: "Domain Created",
  domain_age_days: "Domain Age",
  fetch_status: "Fetch Status",
  filename: "Filename",
  file_size: "File Size",
  file_size_bytes: "File Size",
  sha256: "SHA-256",
  package_name: "Package ID",
  app_name: "App Label",
  version_name: "Version",
  permissions: "Manifest Permissions",
  high_risk_permissions: "High-Risk Permissions",
  dex_files_scanned: "DEX Files Scanned",
  telegram_urls: "Telegram Bot API Hits",
  discord_webhooks: "Discord Webhook Hits",
  suspicious_urls: "Embedded URLs",
  dex_urls: "Embedded URLs",
};

const WIDE_KEYS = new Set([
  "sha256",
  "raw_uri",
  "initial_url",
  "final_url",
  "redirect_chain",
  "permissions",
  "high_risk_permissions",
  "detected_form_fields",
  "dex_files_scanned",
  "resolved_ips",
  "telegram_urls",
  "discord_webhooks",
  "suspicious_urls",
  "dex_urls",
  "page_title",
  "content_type",
  "content_disposition",
]);

const URL_ARRAY_KEYS = new Set([
  "telegram_urls",
  "discord_webhooks",
  "suspicious_urls",
  "dex_urls",
]);

function formatLabel(key) {
  return FIELD_LABELS[key] || key.replace(/_/g, " ");
}

function formatBytes(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes)) return String(bytes);
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB (${bytes.toLocaleString()} B)`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB (${bytes.toLocaleString()} B)`;
}

function renderExtractedValue(key, value, extractedData) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-xs text-slate-500">—</span>;
  }

  if (typeof value === "boolean") {
    return (
      <span
        className={`inline-block text-xs font-mono px-2 py-0.5 rounded border ${
          value
            ? "bg-indigo-950/60 text-indigo-200 border-indigo-800"
            : "bg-slate-900 text-slate-400 border-slate-800"
        }`}
      >
        {value ? "Yes" : "No"}
      </span>
    );
  }

  if (key === "redirect_chain" && Array.isArray(value)) {
    if (value.length === 0) {
      return <span className="text-xs text-slate-500">None (direct response)</span>;
    }
    return (
      <ol className="space-y-1.5">
        {value.map((hop, idx) => (
          <li
            key={`${hop.status}-${idx}`}
            className="text-xs font-mono bg-slate-900 border border-slate-800 rounded p-2 space-y-1 break-all"
          >
            <div className="text-slate-400">
              Hop #{idx + 1} · HTTP {hop.status}
            </div>
            <div className="text-slate-300">{hop.from}</div>
            <div className="text-indigo-300">→ {hop.to}</div>
          </li>
        ))}
      </ol>
    );
  }

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return <span className="text-xs text-slate-500">None</span>;
    }

    if (URL_ARRAY_KEYS.has(key)) {
      return (
        <ul className="space-y-1">
          {value.map((item, idx) => (
            <li
              key={`${item}-${idx}`}
              className="text-xs font-mono bg-slate-900 border border-slate-800 rounded px-2 py-1 text-slate-200 break-all"
            >
              {String(item)}
            </li>
          ))}
        </ul>
      );
    }

    const highRiskSet = new Set(
      Array.isArray(extractedData?.high_risk_permissions)
        ? extractedData.high_risk_permissions.map((p) => String(p).toUpperCase())
        : []
    );

    return (
      <div className="flex flex-wrap gap-1.5">
        {value.map((item, idx) => {
          const text = String(item);
          const shortName = text.split(".").pop()?.toUpperCase() || "";
          const isHighRisk =
            key === "high_risk_permissions" ||
            (key === "permissions" && highRiskSet.has(shortName));
          return (
            <span
              key={`${text}-${idx}`}
              className={`text-[11px] font-mono px-2 py-0.5 rounded border break-all ${
                isHighRisk
                  ? "bg-rose-950/70 text-rose-200 border-rose-700/70"
                  : "bg-slate-900 text-slate-200 border-slate-700"
              }`}
            >
              {text}
            </span>
          );
        })}
      </div>
    );
  }

  if (key === "file_size" || key === "file_size_bytes") {
    return (
      <span className="text-xs font-mono text-slate-200 break-all">
        {formatBytes(value)}
      </span>
    );
  }

  if (key === "domain_age_days" && typeof value === "number") {
    return (
      <span className="text-xs font-mono text-slate-200">
        {value.toLocaleString()} days
      </span>
    );
  }

  return (
    <span className="text-xs font-mono text-slate-200 break-all">
      {typeof value === "object" ? JSON.stringify(value) : String(value)}
    </span>
  );
}

export default function ResultPanel({ result, activeTab }) {
  return (
    <section className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-4 min-w-0">
      <h2 className="text-base font-semibold text-white">2. Inspection Result</h2>

      {!result ? (
        <p className="text-sm text-slate-400">
          {activeTab === "upi" ? (
            <>
              Scan a QR code or submit a{" "}
              <code className="text-slate-300">upi://</code> or{" "}
              <code className="text-slate-300">http(s)://</code> string to view risk
              score, verdict, extracted parameters, and triggered flags.
            </>
          ) : activeTab === "url" ? (
            <>
              Submit an <code className="text-slate-300">http(s)://</code> URL or
              domain to inspect redirects, Indian brand typosquatting, download
              traps, HTML forms, and WHOIS age.
            </>
          ) : (
            <>
              Upload a <code className="text-slate-300">.apk</code> package to
              inspect its manifest permissions, spoofing indicators, SHA-256, and
              DEX URLs.
            </>
          )}
        </p>
      ) : (
        <div className="space-y-4">
          <div className="border border-slate-800 bg-slate-950 rounded p-4 space-y-3">
            <div className="flex items-center justify-between gap-4">
              <div>
                <div className="text-xs uppercase tracking-wider text-slate-400">
                  Risk Score ({result.category})
                </div>
                <div className="text-3xl font-bold text-white">
                  {result.risk_score} <span className="text-base font-normal text-slate-400">/ 100</span>
                </div>
              </div>
              <span
                className={`px-3 py-1 rounded border text-sm font-semibold shrink-0 ${
                  VERDICT_STYLES[result.verdict] ||
                  "bg-slate-800 text-slate-200 border-slate-700"
                }`}
              >
                {result.verdict}
              </span>
            </div>

            <div
              className="w-full h-2 rounded-full bg-slate-800 overflow-hidden"
              role="progressbar"
              aria-valuenow={result.risk_score}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Risk score"
            >
              <div
                className={`h-full rounded-full ${
                  PROGRESS_BAR_STYLES[result.verdict] || "bg-indigo-500"
                }`}
                style={{ width: `${Math.max(0, Math.min(100, result.risk_score))}%` }}
              />
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Evidence Flags ({result.flags.length})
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
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-100 break-all">
                        {flag.rule}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={`text-xs px-2 py-0.5 rounded font-medium ${
                            SEVERITY_STYLES[flag.severity] ||
                            "bg-slate-800 text-slate-200"
                          }`}
                        >
                          {flag.severity}
                        </span>
                        <span className="text-xs font-mono text-slate-300">
                          +{flag.points} pts
                        </span>
                      </div>
                    </div>
                    <p className="text-xs text-slate-400 break-words">
                      {flag.evidence}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Extracted Data
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {Object.entries(result.extracted_data || {}).map(([key, value]) => (
                <div
                  key={key}
                  className={`border border-slate-800 bg-slate-950 rounded p-2.5 space-y-1 min-w-0 ${
                    WIDE_KEYS.has(key) ? "sm:col-span-2" : ""
                  }`}
                >
                  <div className="text-[11px] uppercase tracking-wider text-slate-500">
                    {formatLabel(key)}
                  </div>
                  <div className="min-w-0">
                    {renderExtractedValue(key, value, result.extracted_data)}
                  </div>
                </div>
              ))}
            </div>

            <details className="border border-slate-800 bg-slate-950 rounded p-2.5">
              <summary className="text-xs font-medium text-slate-400 cursor-pointer select-none">
                Raw JSON
              </summary>
              <pre className="mt-2 text-xs font-mono whitespace-pre-wrap break-all text-slate-300">
                {JSON.stringify(result.extracted_data, null, 2)}
              </pre>
            </details>
          </div>
        </div>
      )}
    </section>
  );
}
