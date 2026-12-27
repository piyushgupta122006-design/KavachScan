import hashlib
import os
from pathlib import Path
import re
import uuid
import zipfile
import zlib
from urllib.parse import urlsplit

from fastapi import UploadFile
from pyaxmlparser.arscparser import ARSCParser
from pyaxmlparser.arscutil import ARSCResTableConfig
from pyaxmlparser.axmlprinter import AXMLPrinter
from pyaxmlparser.core import NS_ANDROID

from app.schemas import ScanFlag, ScanResult, Severity, score_to_verdict

CHUNK_SIZE = 1024 * 1024  # 1 MB
MAX_APK_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB (default local cap)
MAX_TOTAL_UNCOMPRESSED_BYTES = 150 * 1024 * 1024  # 150 MB
MAX_MANIFEST_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_DEX_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_TOTAL_DEX_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_DEX_FILES = 10
MAX_RESOURCES_BYTES = 30 * 1024 * 1024  # 30 MB

TEMP_UPLOADS_DIR = Path(__file__).resolve().parent.parent.parent / "temp_uploads"
DEX_NAME_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)

HIGH_RISK_PERMISSIONS: dict[str, tuple[int, Severity, str]] = {
    "BIND_ACCESSIBILITY_SERVICE": (
        35,
        "CRITICAL",
        "Requests Accessibility Service binding, enabling screen scraping and automated UI clicks.",
    ),
    "READ_SMS": (
        25,
        "HIGH",
        "Requests READ_SMS, allowing interception of banking OTPs and alerts.",
    ),
    "RECEIVE_SMS": (
        25,
        "HIGH",
        "Requests RECEIVE_SMS, allowing silent background interception of incoming SMS.",
    ),
    "REQUEST_INSTALL_PACKAGES": (
        20,
        "HIGH",
        "Requests REQUEST_INSTALL_PACKAGES, enabling installation of secondary dropper APKs.",
    ),
    "SYSTEM_ALERT_WINDOW": (
        15,
        "MEDIUM",
        "Requests SYSTEM_ALERT_WINDOW, enabling fake screen overlays over banking or UPI apps.",
    ),
    "READ_CONTACTS": (
        15,
        "MEDIUM",
        "Requests READ_CONTACTS, enabling contact harvesting for scam propagation or extortion.",
    ),
}

SPOOF_KEYWORDS = {
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "pnb",
    "rto",
    "challan",
    "wedding",
    "kisan",
    "kyc",
    "bank",
    "aadhaar",
    "aadhar",
    "pm",
    "parivahan",
    "pmkisan",
    "uidai",
    "epfo",
    "paytm",
    "phonepe",
    "gpay",
    "bhim",
}

COMPOUND_SPOOF_KEYWORDS = {
    kw for kw in SPOOF_KEYWORDS if kw not in {"pm", "rto", "pnb"}
}

GENERIC_PACKAGE_PREFIXES = (
    "com.example.",
    "org.example.",
    "net.example.",
    "com.android.example.",
    "com.test.",
    "com.demo.",
    "com.sample.",
    "com.myapp.",
    "com.company.",
)

BENIGN_URL_ROOTS = (
    "schemas.android.com",
    "developer.android.com",
    "source.android.com",
    "android.googlesource.com",
    "play.google.com",
    "issuetracker.google.com",
    "market.android.com",
    "googleapis.com",
    "www.googleapis.com",
    "gstatic.com",
    "accounts.google.com",
    "firebase.google.com",
    "firebaseio.com",
    "crashlytics.com",
    "w3.org",
    "xml.org",
    "xmlpull.org",
    "apache.org",
    "ns.adobe.com",
    "purl.org",
    "xmlns.com",
    "java.sun.com",
    "kotlinlang.org",
    "jetbrains.com",
    "opensource.org",
    "creativecommons.org",
)

TELEGRAM_API_RE = re.compile(
    rb"(?:https?://)?api\.telegram\.org(?:/[^\x00-\x1f\x7f\"'<>\\`{}\s]*)?",
    re.IGNORECASE,
)
DISCORD_WEBHOOK_RE = re.compile(
    rb"(?:https?://)?(?:ptb\.|canary\.)?(?:discord\.com|discordapp\.com)/api/webhooks/[^\x00-\x1f\x7f\"'<>\\`{}\s]*",
    re.IGNORECASE,
)
HTTP_URL_RE = re.compile(rb"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}")
IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SUSPICIOUS_URL_HINT_RE = re.compile(
    r"(?:\.(?:xyz|top|tk|ml|ga|cf|gq|pw|apk)(?:[/?#:]|$)|ngrok|duckdns|workers\.dev|pastebin)",
    re.IGNORECASE,
)


class ApkSizeLimitError(ValueError):
    """Raised when an APK upload exceeds the configured streaming limit."""


def get_max_apk_upload_mb() -> int:
    """Read MAX_APK_UPLOAD_MB env var, defaulting to 50 and clamped to 1..50."""
    raw = os.getenv("MAX_APK_UPLOAD_MB", "50").strip()
    try:
        value = int(raw)
    except ValueError:
        value = 50
    return max(1, min(50, value))


def get_max_apk_upload_bytes() -> int:
    """Return active APK upload cap in bytes."""
    return get_max_apk_upload_mb() * 1024 * 1024


def _sanitize_filename(filename: str | None) -> str:
    if not filename:
        return "upload.apk"
    cleaned = os.path.basename(filename.replace("\\", "/")).strip()
    return cleaned or "upload.apk"


def _add_flag(
    flags: list[ScanFlag], rule: str, points: int, severity: Severity, evidence: str
) -> None:
    flags.append(ScanFlag(rule=rule, points=points, severity=severity, evidence=evidence))


def _split_tokens(text: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.findall(r"[a-z0-9]+", spaced.lower())


def _find_spoof_keywords(text: str) -> set[str]:
    if not text:
        return set()
    tokens = _split_tokens(text)
    hits = set(tokens) & SPOOF_KEYWORDS
    compact = re.sub(r"[^a-z0-9]", "", text.lower())
    for kw in COMPOUND_SPOOF_KEYWORDS:
        if kw in compact:
            hits.add(kw)
    if re.search(r"(?:pmkisan|pmyojana|rtochallan)", compact):
        hits.update(kw for kw in ("pm", "kisan", "rto", "challan") if kw in compact)
    return hits


def _safe_read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    if info.file_size < 0 or info.file_size > max_bytes:
        raise ValueError(
            f"Zip-bomb guard: '{info.filename}' uncompressed size ({info.file_size} bytes) exceeds {max_bytes} byte limit."
        )
    try:
        with zf.open(info, "r") as entry:
            data = entry.read(max_bytes + 1)
    except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, OSError) as exc:
        raise ValueError(f"Corrupted or encrypted APK entry '{info.filename}': {exc}") from exc

    if len(data) > max_bytes:
        raise ValueError(
            f"Zip-bomb guard: '{info.filename}' decompressed stream exceeds {max_bytes} byte limit."
        )
    return data


def _get_android_attr(elem, attr_name: str) -> str | None:
    val = elem.get(f"{NS_ANDROID}{attr_name}")
    if val is None:
        val = elem.get(attr_name)
    return val


def _resolve_resource_label(
    label: str | None, package_name: str, resources_bytes: bytes | None
) -> str | None:
    if not label:
        return None
    if not label.startswith("@") or not resources_bytes:
        return label
    try:
        arsc = ARSCParser(resources_bytes)
        res_id, res_pkg = arsc.parse_id(label)
        if res_pkg and res_pkg != package_name:
            return label
        resolved = arsc.get_resolved_res_configs(res_id, ARSCResTableConfig.default_config())
        if resolved and resolved[0][1]:
            return str(resolved[0][1])
    except Exception:
        return label
    return label


def _extract_manifest_metadata(
    manifest_bytes: bytes, resources_bytes: bytes | None
) -> dict[str, object]:
    try:
        printer = AXMLPrinter(manifest_bytes)
    except Exception as exc:
        raise ValueError(f"Invalid or corrupted AndroidManifest.xml: {exc}") from exc

    if not printer.is_valid():
        raise ValueError("Invalid or corrupted AndroidManifest.xml binary structure.")

    root = printer.get_xml_obj()
    if root is None or root.tag != "manifest":
        raise ValueError("AndroidManifest.xml does not contain a valid <manifest> root element.")

    package_name = (root.get("package") or "").strip()
    version_name = (_get_android_attr(root, "versionName") or "").strip() or None

    raw_label = None
    app_el = root.find("application")
    if app_el is not None:
        raw_label = _get_android_attr(app_el, "label")
    if not raw_label:
        for activity in root.findall(".//activity") + root.findall(".//activity-alias"):
            has_main = any(
                _get_android_attr(action, "name") == "android.intent.action.MAIN"
                for action in activity.findall(".//action")
            )
            if has_main:
                raw_label = _get_android_attr(activity, "label")
                if raw_label:
                    break

    app_name = _resolve_resource_label(raw_label, package_name, resources_bytes)
    if isinstance(app_name, str):
        app_name = app_name.strip() or None

    permissions: list[str] = []
    seen_perms: set[str] = set()
    for tag_name in (".//uses-permission", ".//uses-permission-sdk-23"):
        for elem in root.findall(tag_name):
            perm_name = (_get_android_attr(elem, "name") or "").strip()
            if perm_name and perm_name not in seen_perms:
                seen_perms.add(perm_name)
                permissions.append(perm_name)

    service_permissions: list[str] = []
    for elem in root.findall(".//service"):
        svc_perm = (_get_android_attr(elem, "permission") or "").strip()
        if svc_perm and svc_perm not in seen_perms:
            service_permissions.append(svc_perm)

    return {
        "package_name": package_name,
        "app_name": app_name,
        "version_name": version_name,
        "permissions": permissions,
        "service_permissions": service_permissions,
    }


def _safe_hostname(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _dex_sort_key(filename: str) -> tuple[int, str]:
    match = DEX_NAME_RE.match(filename)
    index = int(match.group(1)) if (match and match.group(1)) else 1
    return (index, filename.lower())


def _is_benign_url(url: str) -> bool:
    host = (_safe_hostname(url) or "").lower()
    if not host or ("." not in host and host != "localhost"):
        return True
    return any(host == root or host.endswith(f".{root}") for root in BENIGN_URL_ROOTS)


def _scan_dex_bytes(
    dex_bytes: bytes,
    telegram_hits: list[str],
    discord_hits: list[str],
    suspicious_urls: list[str],
    seen_telegram: set[str],
    seen_discord: set[str],
    seen_urls: set[str],
) -> None:
    for match in TELEGRAM_API_RE.findall(dex_bytes):
        val = match.decode("utf-8", errors="ignore").rstrip(".,;)")
        if val and val not in seen_telegram:
            seen_telegram.add(val)
            telegram_hits.append(val)

    for match in DISCORD_WEBHOOK_RE.findall(dex_bytes):
        val = match.decode("utf-8", errors="ignore").rstrip(".,;)")
        if val and val not in seen_discord:
            seen_discord.add(val)
            discord_hits.append(val)

    for match in HTTP_URL_RE.findall(dex_bytes):
        url = match.decode("utf-8", errors="ignore").rstrip(".,;)")
        if not url or url in seen_urls or _is_benign_url(url):
            continue
        lowered = url.lower()
        if "api.telegram.org" in lowered or "/api/webhooks/" in lowered:
            continue
        seen_urls.add(url)
        suspicious_urls.append(url)


def _compute_file_sha256(file_path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), total


def scan_apk_file(
    apk_path: Path,
    filename: str | None = None,
    sha256: str | None = None,
    file_size: int | None = None,
) -> ScanResult:
    """Inspect an APK archive statically via zipfile and pyaxmlparser."""
    safe_filename = _sanitize_filename(filename or apk_path.name)
    if sha256 is None or file_size is None:
        computed_sha, computed_size = _compute_file_sha256(apk_path)
        sha256 = sha256 or computed_sha
        file_size = computed_size if file_size is None else file_size

    try:
        zf_ctx = zipfile.ZipFile(apk_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Uploaded file is not a valid APK/ZIP archive: {exc}") from exc

    with zf_ctx as zf:
        infos = zf.infolist()
        total_uncompressed = 0
        manifest_info: zipfile.ZipInfo | None = None
        resources_info: zipfile.ZipInfo | None = None
        dex_infos: dict[str, zipfile.ZipInfo] = {}

        # Zip-bomb guard: inspect infolist sizes BEFORE calling .read()/.open()
        for info in infos:
            if info.file_size < 0:
                raise ValueError(f"Invalid negative entry size for '{info.filename}'.")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    "Zip-bomb guard: total uncompressed APK size exceeds 150MB limit."
                )

            if info.filename == "AndroidManifest.xml":
                if info.file_size > MAX_MANIFEST_BYTES:
                    raise ValueError(
                        "Zip-bomb guard: AndroidManifest.xml exceeds 5MB uncompressed limit."
                    )
                if manifest_info is None:
                    manifest_info = info
            elif info.filename == "resources.arsc":
                if info.file_size <= MAX_RESOURCES_BYTES and resources_info is None:
                    resources_info = info
            elif info.filename.lower().endswith(".dex"):
                if info.file_size > MAX_DEX_BYTES:
                    raise ValueError(
                        f"Zip-bomb guard: '{info.filename}' exceeds 50MB uncompressed DEX limit."
                    )
                if DEX_NAME_RE.match(info.filename) and info.filename not in dex_infos:
                    dex_infos[info.filename] = info

        if manifest_info is None:
            raise ValueError("Missing AndroidManifest.xml in uploaded APK.")

        manifest_bytes = _safe_read_entry(zf, manifest_info, MAX_MANIFEST_BYTES)
        resources_bytes = (
            _safe_read_entry(zf, resources_info, MAX_RESOURCES_BYTES)
            if resources_info is not None
            else None
        )
        metadata = _extract_manifest_metadata(manifest_bytes, resources_bytes)

        telegram_hits: list[str] = []
        discord_hits: list[str] = []
        suspicious_urls: list[str] = []
        seen_telegram: set[str] = set()
        seen_discord: set[str] = set()
        seen_urls: set[str] = set()
        dex_files_scanned: list[str] = []
        total_dex_bytes = 0

        for dex_name in sorted(dex_infos.keys(), key=_dex_sort_key)[:MAX_DEX_FILES]:
            dex_info = dex_infos.get(dex_name)
            if dex_info is None:
                continue
            if total_dex_bytes + dex_info.file_size > MAX_TOTAL_DEX_BYTES:
                break
            dex_bytes = _safe_read_entry(zf, dex_info, MAX_DEX_BYTES)
            total_dex_bytes += len(dex_bytes)
            dex_files_scanned.append(dex_name)
            _scan_dex_bytes(
                dex_bytes,
                telegram_hits,
                discord_hits,
                suspicious_urls,
                seen_telegram,
                seen_discord,
                seen_urls,
            )

    flags: list[ScanFlag] = []
    package_name = str(metadata["package_name"] or "")
    app_name = metadata["app_name"]
    version_name = metadata["version_name"]
    permissions: list[str] = list(metadata["permissions"])
    service_permissions: list[str] = list(metadata["service_permissions"])

    # 1. High-risk permissions
    matched_high_risk: list[str] = []
    seen_high_risk: set[str] = set()
    for perm in permissions + service_permissions:
        short_perm = perm.rsplit(".", 1)[-1].upper()
        if short_perm in HIGH_RISK_PERMISSIONS and short_perm not in seen_high_risk:
            seen_high_risk.add(short_perm)
            matched_high_risk.append(short_perm)
            points, severity, reason = HIGH_RISK_PERMISSIONS[short_perm]
            _add_flag(
                flags,
                f"PERMISSION_{short_perm}",
                points,
                severity,
                f"{reason} (declared '{perm}').",
            )

    # 2. Filename / app-name vs package ID spoofing
    pkg_lower = package_name.lower()
    is_generic_pkg = (
        not pkg_lower
        or "." not in pkg_lower
        or pkg_lower.startswith(GENERIC_PACKAGE_PREFIXES)
    )
    filename_hits = _find_spoof_keywords(Path(safe_filename).stem)
    appname_hits = _find_spoof_keywords(str(app_name or ""))
    claimed_keywords = sorted(filename_hits | appname_hits)

    if claimed_keywords and (
        is_generic_pkg or not any(kw in pkg_lower for kw in claimed_keywords)
    ):
        reasons = [f"claims brand/lure terms ({', '.join(claimed_keywords)})"]
        if is_generic_pkg:
            reasons.append(f"uses generic/invalid package '{package_name or 'missing'}'")
        else:
            reasons.append(f"package '{package_name}' does not match claimed brand/lure")
        if filename_hits and app_name and not (filename_hits & appname_hits):
            reasons.append(f"app label '{app_name}' differs from filename '{safe_filename}'")
        _add_flag(
            flags,
            "FILENAME_PACKAGE_SPOOFING",
            35,
            "HIGH",
            f"Possible APK spoofing: {'; '.join(reasons)}.",
        )

    # 3. DEX C2 / exfiltration & suspicious URL checks
    if telegram_hits:
        sample = ", ".join(telegram_hits[:3])
        _add_flag(
            flags,
            "DEX_TELEGRAM_API",
            40,
            "CRITICAL",
            f"Hardcoded Telegram Bot API reference(s) in DEX ({', '.join(dex_files_scanned)}): {sample}.",
        )

    if discord_hits:
        sample = ", ".join(discord_hits[:3])
        _add_flag(
            flags,
            "DEX_DISCORD_WEBHOOK",
            40,
            "CRITICAL",
            f"Hardcoded Discord webhook URL(s) in DEX ({', '.join(dex_files_scanned)}): {sample}.",
        )

    if suspicious_urls:
        high_risk_urls = [
            url
            for url in suspicious_urls
            if url.lower().startswith("http://")
            or bool(IPV4_HOST_RE.match(_safe_hostname(url) or ""))
            or bool(SUSPICIOUS_URL_HINT_RE.search(url))
        ]
        if high_risk_urls:
            _add_flag(
                flags,
                "DEX_SUSPICIOUS_URLS",
                25,
                "HIGH",
                f"Suspicious/cleartext URL(s) embedded in DEX: {', '.join(high_risk_urls[:3])}.",
            )
        else:
            _add_flag(
                flags,
                "DEX_HARDCODED_URLS",
                15,
                "MEDIUM",
                f"External hardcoded URL(s) embedded in DEX: {', '.join(suspicious_urls[:3])}.",
            )

    total_points = sum(flag.points for flag in flags)
    risk_score, verdict = score_to_verdict(total_points)

    extracted_data = {
        "filename": safe_filename,
        "file_size": file_size,
        "sha256": sha256,
        "package_name": package_name or None,
        "app_name": app_name,
        "version_name": version_name,
        "permissions": permissions,
        "high_risk_permissions": matched_high_risk,
        "dex_files_scanned": dex_files_scanned,
        "telegram_urls": telegram_hits[:10],
        "discord_webhooks": discord_hits[:10],
        "suspicious_urls": suspicious_urls[:20],
    }

    return ScanResult(
        risk_score=risk_score,
        verdict=verdict,
        category="APK",
        extracted_data=extracted_data,
        flags=flags,
    )


async def save_upload_and_scan(
    upload: UploadFile, temp_dir: Path | None = None
) -> ScanResult:
    """Stream multipart APK upload in 1MB chunks to UUID temp file and always delete it."""
    max_mb = get_max_apk_upload_mb()
    max_bytes = max_mb * 1024 * 1024
    target_dir = temp_dir or TEMP_UPLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    temp_path = target_dir / f"{uuid.uuid4().hex}.apk"
    safe_name = _sanitize_filename(upload.filename)
    sha256 = hashlib.sha256()
    total_bytes = 0

    try:
        with open(temp_path, "wb") as out_file:
            while True:
                chunk = await upload.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ApkSizeLimitError(
                        f"APK upload exceeds the {max_mb}MB maximum file size limit."
                    )
                sha256.update(chunk)
                out_file.write(chunk)

        if total_bytes == 0:
            raise ValueError("Uploaded APK file is empty.")

        return scan_apk_file(
            temp_path,
            filename=safe_name,
            sha256=sha256.hexdigest(),
            file_size=total_bytes,
        )
    finally:
        await upload.close()
        if os.path.exists(temp_path):
            os.remove(temp_path)
