const INVALID_URL_CHARS = /[\s[\]()]/;
const IPV4_HOST_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const EXPLICIT_SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const DANGEROUS_SCHEME_RE = /^(?:javascript|data|vbscript|file|about|blob|mailto|tel):/i;
const COLON_SCHEME_RE = /^[a-z][a-z0-9+-]*:(?!\d)/i;

export function isValidHostname(hostname) {
  const host = (hostname || "").toLowerCase();
  if (!host || host.length > 253 || host.startsWith(".") || host.endsWith(".")) {
    return false;
  }
  if (host === "localhost") {
    return true;
  }
  if (host.startsWith("[") && host.endsWith("]") && host.includes(":")) {
    return true;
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

export function normalizeAndValidateUrl(
  rawValue,
  { allowBareDomain = false } = {}
) {
  const trimmed = (rawValue || "").trim();
  if (!trimmed) {
    return {
      valid: false,
      error: allowBareDomain
        ? "Please enter a URL (e.g., https://example.com or github.com/login)."
        : "Invalid URL format.",
    };
  }

  if (INVALID_URL_CHARS.test(trimmed)) {
    return {
      valid: false,
      error: "Invalid URL: whitespace and brackets '[]()' are not allowed.",
    };
  }

  const lower = trimmed.toLowerCase();
  let candidate = trimmed;

  if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
    if (
      EXPLICIT_SCHEME_RE.test(trimmed) ||
      DANGEROUS_SCHEME_RE.test(trimmed) ||
      !allowBareDomain ||
      (COLON_SCHEME_RE.test(trimmed) && !lower.startsWith("localhost:"))
    ) {
      return {
        valid: false,
        error: "Invalid URL scheme: only http:// and https:// are allowed.",
      };
    }
    candidate = `https://${trimmed}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: "Invalid URL format." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      error: "Invalid URL scheme: only http:// and https:// are allowed.",
    };
  }

  if (!isValidHostname(parsed.hostname)) {
    return { valid: false, error: "Invalid URL hostname." };
  }

  return { valid: true, url: parsed.href };
}
