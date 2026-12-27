from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import date, datetime, timezone
import ipaddress
import re
import socket
import threading
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import httpx
from rapidfuzz import fuzz
import tldextract
import whois

from app.schemas import ScanFlag, ScanResult, Severity, score_to_verdict

MAX_REDIRECT_HOPS = 10
FETCH_TIMEOUT_SECONDS = 3.0
WHOIS_TIMEOUT_SECONDS = 3.0
MAX_HTML_BYTES = 512 * 1024  # 512 KB
_WHOIS_MAX_WORKERS = 4
_WHOIS_SLOTS = threading.Semaphore(_WHOIS_MAX_WORKERS)
_WHOIS_EXECUTOR = ThreadPoolExecutor(
    max_workers=_WHOIS_MAX_WORKERS,
    thread_name_prefix="kavach-whois",
)
NEW_DOMAIN_THRESHOLD_DAYS = 90
TYPOSQUAT_FUZZ_THRESHOLD = 80.0

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

# Bundled Public Suffix List snapshot only (never performs network fetches).
TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

TOP_INDIAN_BRANDS: tuple[str, ...] = (
    "sbi",
    "hdfcbank",
    "icicibank",
    "axisbank",
    "kotak",
    "paytm",
    "phonepe",
    "googlepay",
    "bhimupi",
    "npci",
    "irctc",
    "indiapost",
    "epfindia",
    "uidai",
    "incometax",
    "parivahan",
    "echallan",
    "bescom",
    "mahavitaran",
    "jio",
    "airtel",
    "vi",
    "flipkart",
    "amazon",
    "myntra",
    "meesho",
    "zomato",
    "swiggy",
    "bluedart",
    "delhivery",
)

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "statebankofindia.com"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net.in"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "googlepay": {"google.com", "google.co.in"},
    "bhimupi": {"bhimupi.org.in", "npci.org.in"},
    "npci": {"npci.org.in"},
    "irctc": {"irctc.co.in", "irctc.com"},
    "indiapost": {"indiapost.gov.in"},
    "epfindia": {"epfindia.gov.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in", "incometaxindiaefiling.gov.in"},
    "parivahan": {"parivahan.gov.in"},
    "echallan": {"parivahan.gov.in"},
    "bescom": {"bescom.karnataka.gov.in", "bescom.co.in", "bescom.org"},
    "mahavitaran": {"mahadiscom.in", "mahavitaran.in"},
    "jio": {"jio.com", "ril.com"},
    "airtel": {"airtel.in", "airtel.com"},
    "vi": {"myvi.in", "vodafoneidea.com"},
    "flipkart": {"flipkart.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "myntra": {"myntra.com"},
    "meesho": {"meesho.com"},
    "zomato": {"zomato.com"},
    "swiggy": {"swiggy.com"},
    "bluedart": {"bluedart.com"},
    "delhivery": {"delhivery.com"},
}

ALL_OFFICIAL_DOMAINS: set[str] = {
    dom for domains in OFFICIAL_BRAND_DOMAINS.values() for dom in domains
}

SUSPICIOUS_TLDS: set[str] = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".loan",
    ".win",
    ".icu",
}

URL_SHORTENER_DOMAINS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "clk.sh",
    "s.id",
}

PHISHING_URL_TERMS: set[str] = {
    "kyc",
    "verify",
    "update",
    "refund",
    "reward",
    "cashback",
    "blocked",
    "suspend",
    "suspended",
    "unblock",
    "challan",
    "aadhaar",
    "aadhar",
    "pan",
    "yono",
    "netbanking",
    "prize",
    "claim",
}

CRITICAL_DOWNLOAD_CONTENT_TYPES: set[str] = {
    "application/vnd.android.package-archive",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-msi",
}

SUSPICIOUS_DOWNLOAD_CONTENT_TYPES: set[str] = {
    "application/octet-stream",
    "application/zip",
    "application/x-zip-compressed",
}

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".msi", ".bat", ".scr")
ARCHIVE_EXTENSIONS = (".zip",)

SENSITIVE_INPUT_RE = re.compile(
    r"(otp|mpin|tpin|cvv|cvc|aadhaar|aadhar|passcode|password|netbanking|"
    r"card_?no|card_?number|atm_?pin|pan_?no|pan_?number|(?:^|[_\-\s])(?:pin|pan)(?:$|[_\-\s]))",
    re.IGNORECASE,
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}
LEET_TRANS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


class SsrfBlockedError(ValueError):
    """Raised when a URL fails scheme validation or resolves to a disallowed address."""


def _add_flag(
    flags: list[ScanFlag], rule: str, points: int, severity: Severity, evidence: str
) -> None:
    flags.append(ScanFlag(rule=rule, points=points, severity=severity, evidence=evidence))


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True
    return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _validate_url_ssrf(raw_url: str) -> tuple[str, list[str]]:
    """Validate http(s) scheme and ensure host does not resolve to private/reserved IPs."""
    candidate = raw_url.strip()
    if not candidate or any(ch.isspace() for ch in candidate):
        raise ValueError("Invalid URL: empty or contains whitespace.")

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SsrfBlockedError(
            f"Blocked URL scheme '{parsed.scheme or 'none'}': only http:// and https:// are allowed."
        )

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid URL: missing hostname.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("Invalid URL port.") from exc

    host_lower = hostname.lower().rstrip(".")
    if (
        host_lower in BLOCKED_HOSTNAMES
        or host_lower.endswith(".localhost")
        or host_lower.endswith(".local")
    ):
        raise SsrfBlockedError(f"Blocked internal/localhost hostname '{hostname}'.")

    if _is_ip_literal(host_lower):
        ip_obj = ipaddress.ip_address(host_lower)
        if _is_disallowed_ip(ip_obj):
            raise SsrfBlockedError(f"Blocked restricted IP address '{ip_obj}'.")
        return candidate, [str(ip_obj)]

    resolved_ips: list[str] = []
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        # DNS may be unavailable offline or domain may be unregistered; static checks still run.
        return candidate, []

    for _, _, _, _, sockaddr in addr_info:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_disallowed_ip(ip_obj):
            raise SsrfBlockedError(
                f"Blocked SSRF target '{hostname}' resolving to restricted IP '{ip_obj}'."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    return candidate, resolved_ips


def _extract_filename_from_disposition(header_val: str | None) -> str | None:
    if not header_val:
        return None
    match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', header_val, re.IGNORECASE)
    return match.group(1).strip() if match else None


def _detect_brand_typosquatting(
    domain_label: str, subdomain: str, registered_domain: str
) -> tuple[str, float, str] | None:
    if not domain_label:
        return None

    host_tokens = [t for t in re.split(r"[^a-z0-9]+", f"{subdomain}.{domain_label}") if t]
    domain_tokens = [t for t in re.split(r"[^a-z0-9]+", domain_label) if t]
    norm_domain_label = domain_label.translate(LEET_TRANS)

    best_match: tuple[str, float, str] | None = None

    for brand in TOP_INDIAN_BRANDS:
        # 1. Exact token match inside domain/subdomain (e.g. sbi-kyc-update, hdfcbank-login)
        if brand in host_tokens:
            if len(brand) == 2 and not any(t in PHISHING_URL_TERMS for t in host_tokens):
                continue
            return brand, 100.0, f"Exact brand token '{brand}' used on non-official domain '{registered_domain}'"

        if len(brand) < 3:
            continue

        # 2. Compound domain containing brand + lure/digits (e.g. sbikyc, paytmrefund, sbi99)
        if brand in norm_domain_label and norm_domain_label != brand:
            if len(brand) >= 4 or any(term in norm_domain_label for term in PHISHING_URL_TERMS):
                return (
                    brand,
                    95.0,
                    f"Brand name '{brand}' embedded in non-official domain '{registered_domain}'",
                )

        # 3. Fuzzy similarity against domain label and individual tokens
        candidates = [domain_label, norm_domain_label, *domain_tokens, *(t.translate(LEET_TRANS) for t in domain_tokens)]
        for cand in candidates:
            if len(cand) < 3:
                continue
            score = float(fuzz.ratio(cand, brand))
            if score >= TYPOSQUAT_FUZZ_THRESHOLD:
                if best_match is None or score > best_match[1]:
                    best_match = (
                        brand,
                        score,
                        f"Domain '{registered_domain}' closely mimics '{brand}' ({score:.0f}% similarity)",
                    )

    return best_match


def _inspect_html_forms(html_text: str) -> tuple[str | None, list[str], bool]:
    soup = BeautifulSoup(html_text, "html.parser")
    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True)[:200] if title_tag else None

    sensitive_fields: list[str] = []
    seen: set[str] = set()

    for inp in soup.find_all("input"):
        input_type = str(inp.get("type") or "").strip().lower()
        attrs_text = " ".join(
            str(inp.get(attr) or "")
            for attr in ("name", "id", "placeholder", "aria-label", "autocomplete")
        )
        if input_type == "password":
            field_name = inp.get("name")
            label = f"input[type=password] ({field_name})" if field_name else "input[type=password]"
            if label not in seen:
                seen.add(label)
                sensitive_fields.append(label)
            continue

        match = SENSITIVE_INPUT_RE.search(attrs_text)
        if match:
            field_desc = f"{match.group(1).lower()} ({inp.get('name') or inp.get('id') or input_type or 'input'})"
            if field_desc not in seen:
                seen.add(field_desc)
                sensitive_fields.append(field_desc)

    has_meta_refresh = bool(
        soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.IGNORECASE)})
    )
    return title, sensitive_fields, has_meta_refresh


def _normalize_creation_date(raw_date: Any) -> datetime | None:
    if isinstance(raw_date, list):
        candidates = [_normalize_creation_date(item) for item in raw_date]
        valid = [c for c in candidates if c is not None]
        return min(valid) if valid else None
    if isinstance(raw_date, datetime):
        return raw_date if raw_date.tzinfo else raw_date.replace(tzinfo=timezone.utc)
    if isinstance(raw_date, date):
        return datetime(raw_date.year, raw_date.month, raw_date.day, tzinfo=timezone.utc)
    if isinstance(raw_date, str):
        try:
            dt = datetime.fromisoformat(raw_date.strip())
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _lookup_whois_with_timeout(domain: str) -> tuple[str, datetime | None, int | None]:
    if not _WHOIS_SLOTS.acquire(blocking=False):
        return "timeout_or_unavailable", None, None

    def _run_whois() -> Any:
        try:
            return whois.whois(domain)
        finally:
            _WHOIS_SLOTS.release()

    try:
        future = _WHOIS_EXECUTOR.submit(_run_whois)
    except Exception:
        _WHOIS_SLOTS.release()
        return "timeout_or_unavailable", None, None

    try:
        record = future.result(timeout=WHOIS_TIMEOUT_SECONDS)
    except (FuturesTimeoutError, TimeoutError, Exception):
        return "timeout_or_unavailable", None, None

    creation_raw = getattr(record, "creation_date", None)
    if creation_raw is None and isinstance(record, dict):
        creation_raw = record.get("creation_date")

    created_dt = _normalize_creation_date(creation_raw)
    if created_dt is None:
        return "timeout_or_unavailable", None, None

    age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
    return "ok", created_dt, age_days


def _fetch_with_redirect_guard(
    initial_url: str,
    initial_ips: list[str],
    client: httpx.Client | None,
) -> dict[str, Any]:
    redirect_chain: list[dict[str, Any]] = []
    redirect_limit_exceeded = False
    current_url = initial_url
    current_ips = initial_ips
    status_code: int | None = None
    content_type: str | None = None
    content_disposition: str | None = None
    html_text = ""
    fetch_status = "ok"

    owned_client: httpx.Client | None = None
    active_client = client
    if active_client is None:
        owned_client = httpx.Client(follow_redirects=False, timeout=FETCH_TIMEOUT_SECONDS)
        active_client = owned_client

    try:
        for _ in range(MAX_REDIRECT_HOPS + 1):
            try:
                with active_client.stream(
                    "GET",
                    current_url,
                    headers={"User-Agent": "KavachScan/1.0"},
                ) as resp:
                    status_code = resp.status_code
                    content_type = resp.headers.get("content-type")
                    content_disposition = resp.headers.get("content-disposition")

                    if status_code in REDIRECT_STATUS_CODES and "location" in resp.headers:
                        raw_location = resp.headers["location"].strip()
                        next_url = urljoin(current_url, raw_location)
                        next_url, next_ips = _validate_url_ssrf(next_url)

                        if len(redirect_chain) >= MAX_REDIRECT_HOPS:
                            redirect_limit_exceeded = True
                            fetch_status = "redirect_limit_exceeded"
                            break

                        redirect_chain.append(
                            {"status": status_code, "from": current_url, "to": next_url}
                        )
                        current_url = next_url
                        if next_ips:
                            current_ips = next_ips
                        continue

                    ct_lower = (content_type or "").split(";", 1)[0].strip().lower()
                    disp_filename = (_extract_filename_from_disposition(content_disposition) or "").lower()
                    path_lower = urlsplit(current_url).path.lower()
                    is_binary_trap = (
                        ct_lower in CRITICAL_DOWNLOAD_CONTENT_TYPES
                        or ct_lower in SUSPICIOUS_DOWNLOAD_CONTENT_TYPES
                        or disp_filename.endswith(DANGEROUS_EXTENSIONS + ARCHIVE_EXTENSIONS)
                        or path_lower.endswith(DANGEROUS_EXTENSIONS)
                    )
                    if is_binary_trap:
                        fetch_status = "binary_download"
                        break

                    should_read_html = (
                        not ct_lower
                        or "html" in ct_lower
                        or ct_lower.startswith("text/")
                        or "xhtml" in ct_lower
                    )
                    if should_read_html:
                        chunks: list[bytes] = []
                        total_read = 0
                        for chunk in resp.iter_bytes():
                            remaining = MAX_HTML_BYTES - total_read
                            if remaining <= 0:
                                break
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                total_read += remaining
                                break
                            chunks.append(chunk)
                            total_read += len(chunk)
                        encoding = resp.encoding or "utf-8"
                        html_text = b"".join(chunks).decode(encoding, errors="replace")
                    break
            except SsrfBlockedError:
                raise
            except ValueError:
                raise
            except httpx.TimeoutException:
                fetch_status = "timeout"
                break
            except httpx.RequestError:
                fetch_status = "network_error"
                break
    finally:
        if owned_client is not None:
            owned_client.close()

    return {
        "final_url": current_url,
        "resolved_ips": current_ips,
        "redirect_chain": redirect_chain,
        "redirect_limit_exceeded": redirect_limit_exceeded,
        "status_code": status_code,
        "content_type": content_type,
        "content_disposition": content_disposition,
        "html_text": html_text,
        "fetch_status": fetch_status,
    }


def scan_url(url: str, client: httpx.Client | None = None) -> ScanResult:
    """Inspect a URL for SSRF, redirect loops, typosquatting, download traps, and phishing forms."""
    initial_url, initial_ips = _validate_url_ssrf(url)
    fetch_res = _fetch_with_redirect_guard(initial_url, initial_ips, client=client)

    final_url = fetch_res["final_url"]
    final_split = urlsplit(final_url)
    final_host = (final_split.hostname or "").lower().rstrip(".")
    is_ip_host = _is_ip_literal(final_host)

    ext = TLD_EXTRACTOR(final_host) if not is_ip_host else None
    domain_label = ext.domain.lower() if ext else ""
    subdomain = ext.subdomain.lower() if ext else ""
    suffix = ext.suffix.lower() if ext else ""
    registered_domain = (
        f"{domain_label}.{suffix}" if (domain_label and suffix) else (final_host if not is_ip_host else "")
    )
    is_official = bool(
        registered_domain in ALL_OFFICIAL_DOMAINS
        or suffix in {"gov.in", "nic.in"}
        or suffix.endswith((".gov.in", ".nic.in"))
    )

    flags: list[ScanFlag] = []

    # 1. Redirect loop / excessive redirect hops
    redirect_chain = fetch_res["redirect_chain"]
    if fetch_res["redirect_limit_exceeded"]:
        _add_flag(
            flags,
            "EXCESSIVE_REDIRECTS",
            35,
            "HIGH",
            f"Redirect chain exceeded maximum {MAX_REDIRECT_HOPS} hops (possible redirect loop).",
        )
    elif len(redirect_chain) >= 3:
        initial_ext = TLD_EXTRACTOR((urlsplit(initial_url).hostname or "").lower())
        initial_reg = f"{initial_ext.domain}.{initial_ext.suffix}".lower() if initial_ext.suffix else ""
        if initial_reg and registered_domain and initial_reg != registered_domain:
            _add_flag(
                flags,
                "MULTI_HOP_CROSS_DOMAIN_REDIRECT",
                15,
                "MEDIUM",
                f"URL bounced across {len(redirect_chain)} redirects from '{initial_reg}' to '{registered_domain}'.",
            )

    # 2. IP-literal host check
    if is_ip_host:
        _add_flag(
            flags,
            "IP_LITERAL_HOST",
            35,
            "HIGH",
            f"URL targets raw IP address '{final_host}' instead of a registered domain.",
        )

    # 3. URL shortener check (initial or any redirect hop)
    hop_hosts = {(urlsplit(initial_url).hostname or "").lower().rstrip(".")}
    hop_hosts.update((urlsplit(h["to"]).hostname or "").lower().rstrip(".") for h in redirect_chain)
    used_shorteners = sorted(h for h in hop_hosts if h in URL_SHORTENER_DOMAINS)
    if used_shorteners:
        _add_flag(
            flags,
            "URL_SHORTENER",
            15,
            "MEDIUM",
            f"Uses URL shortener ({', '.join(used_shorteners)}) that masks destination.",
        )

    # 4. Unencrypted HTTP check
    if final_split.scheme.lower() == "http" or urlsplit(initial_url).scheme.lower() == "http":
        _add_flag(
            flags,
            "NO_HTTPS_TLS",
            15,
            "MEDIUM",
            "Connection uses unencrypted http:// without TLS protection.",
        )

    # 5. Suspicious TLD check
    dot_suffix = f".{suffix}" if suffix else ""
    if dot_suffix in SUSPICIOUS_TLDS or any(dot_suffix.endswith(tld) for tld in SUSPICIOUS_TLDS):
        _add_flag(
            flags,
            "SUSPICIOUS_TLD",
            25,
            "HIGH",
            f"High-abuse top-level domain '{dot_suffix}' detected on '{registered_domain}'.",
        )

    # 6. Excessive subdomains check
    sub_parts = [p for p in subdomain.split(".") if p and p != "www"]
    if len(sub_parts) >= 3:
        _add_flag(
            flags,
            "EXCESSIVE_SUBDOMAINS",
            20,
            "MEDIUM",
            f"Deeply nested subdomains ('{subdomain}') often used to spoof trusted domains.",
        )

    # 7. Top-30 Indian brand typosquatting check
    matched_brand: str | None = None
    if not is_ip_host and not is_official:
        typo_hit = _detect_brand_typosquatting(domain_label, subdomain, registered_domain)
        if typo_hit:
            matched_brand, _, evidence = typo_hit
            _add_flag(flags, "BRAND_TYPOSQUATTING", 40, "CRITICAL", evidence)

    # 8. Phishing lure keywords in URL path/host/query on non-official domains
    if not is_official:
        url_tokens = set(re.findall(r"[a-z0-9]+", f"{final_host}{final_split.path}{final_split.query}".lower()))
        lure_hits = sorted(url_tokens & PHISHING_URL_TERMS)
        if lure_hits:
            _add_flag(
                flags,
                "PHISHING_URL_KEYWORDS",
                15,
                "MEDIUM",
                f"Deceptive lure keywords ({', '.join(lure_hits)}) found in non-official URL.",
            )

    # 9. APK / EXE / ZIP Content-Type or Content-Disposition download trap
    content_type = fetch_res["content_type"]
    content_disposition = fetch_res["content_disposition"]
    ct_base = (content_type or "").split(";", 1)[0].strip().lower()
    disp_filename = _extract_filename_from_disposition(content_disposition)
    disp_lower = (disp_filename or "").lower()
    path_lower = final_split.path.lower()

    if (
        ct_base in CRITICAL_DOWNLOAD_CONTENT_TYPES
        or disp_lower.endswith(DANGEROUS_EXTENSIONS)
        or path_lower.endswith(DANGEROUS_EXTENSIONS)
    ):
        _add_flag(
            flags,
            "EXECUTABLE_DOWNLOAD_TRAP",
            65,
            "CRITICAL",
            f"URL serves executable/APK download (Content-Type='{ct_base or 'unknown'}', filename='{disp_filename or final_split.path.rsplit('/', 1)[-1] or 'unknown'}').",
        )
    elif ct_base in SUSPICIOUS_DOWNLOAD_CONTENT_TYPES or disp_lower.endswith(ARCHIVE_EXTENSIONS):
        _add_flag(
            flags,
            "BINARY_ARCHIVE_DOWNLOAD_TRAP",
            45,
            "HIGH",
            f"URL serves binary/archive attachment (Content-Type='{ct_base or 'unknown'}', filename='{disp_filename or 'unknown'}').",
        )

    # 10. WHOIS age check (capped at 3s timeout, graceful fallback)
    if is_ip_host or not registered_domain:
        whois_status, created_dt, domain_age_days = "skipped_ip", None, None
    else:
        whois_status, created_dt, domain_age_days = _lookup_whois_with_timeout(registered_domain)
        if (
            whois_status == "ok"
            and domain_age_days is not None
            and domain_age_days < NEW_DOMAIN_THRESHOLD_DAYS
            and not is_official
        ):
            _add_flag(
                flags,
                "NEWLY_REGISTERED_DOMAIN",
                25,
                "HIGH",
                f"Domain '{registered_domain}' was registered only {domain_age_days} days ago (< {NEW_DOMAIN_THRESHOLD_DAYS} days).",
            )

    # 11. HTML credential / OTP harvesting form detection
    page_title: str | None = None
    detected_form_fields: list[str] = []
    has_meta_refresh = False
    if fetch_res["html_text"]:
        page_title, detected_form_fields, has_meta_refresh = _inspect_html_forms(fetch_res["html_text"])
        if has_meta_refresh:
            _add_flag(
                flags,
                "META_REFRESH_REDIRECT",
                15,
                "MEDIUM",
                "Page uses HTML <meta http-equiv='refresh'> client redirect.",
            )
        if detected_form_fields and not is_official:
            untrusted_risk_rules = {
                "NO_HTTPS_TLS",
                "IP_LITERAL_HOST",
                "SUSPICIOUS_TLD",
                "BRAND_TYPOSQUATTING",
                "URL_SHORTENER",
                "EXCESSIVE_REDIRECTS",
                "MULTI_HOP_CROSS_DOMAIN_REDIRECT",
                "EXCESSIVE_SUBDOMAINS",
                "META_REFRESH_REDIRECT",
            }
            is_newly_registered = domain_age_days is not None and domain_age_days < 180
            has_untrusted_risk_flag = any(flag.rule in untrusted_risk_rules for flag in flags)
            if is_newly_registered or has_untrusted_risk_flag:
                _add_flag(
                    flags,
                    "CREDENTIAL_HARVESTING_FORM",
                    45,
                    "CRITICAL",
                    f"Sensitive credential/OTP/banking inputs detected on untrusted domain: {', '.join(detected_form_fields[:6])}.",
                )

    total_points = sum(flag.points for flag in flags)
    risk_score, verdict = score_to_verdict(total_points)

    extracted_data: dict[str, Any] = {
        "initial_url": initial_url,
        "final_url": final_url,
        "redirect_hops": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "redirect_limit_exceeded": fetch_res["redirect_limit_exceeded"],
        "registered_domain": registered_domain or None,
        "subdomain": subdomain or None,
        "tld": dot_suffix or None,
        "resolved_ips": fetch_res["resolved_ips"],
        "is_official_domain": is_official,
        "matched_brand": matched_brand,
        "status_code": fetch_res["status_code"],
        "content_type": content_type,
        "content_disposition": content_disposition,
        "page_title": page_title,
        "detected_form_fields": detected_form_fields,
        "whois_status": whois_status,
        "domain_created_at": created_dt.isoformat() if created_dt else None,
        "domain_age_days": domain_age_days,
        "fetch_status": fetch_res["fetch_status"],
    }

    return ScanResult(
        risk_score=risk_score,
        verdict=verdict,
        category="URL",
        extracted_data=extracted_data,
        flags=flags,
    )
