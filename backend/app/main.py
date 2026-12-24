from collections import deque
from contextlib import asynccontextmanager
import math
import os
import threading
import time

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.db import get_history, get_history_item, init_db, save_scan
from app.demo_presets import get_demo_presets
from app.scanners.apk_scanner import (
    ApkSizeLimitError,
    get_max_apk_upload_mb,
    save_upload_and_scan,
)
from app.scanners.upi_scanner import scan_upi
from app.scanners.url_scanner import scan_url
from app.schemas import DemoPreset, HistoryRecord, ScanResult, UpiScanRequest, UrlScanRequest

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
RATE_LIMIT_WINDOW_SECONDS = 60.0
RATE_LIMIT_MAX_TRACKED_IPS = 1024

_rate_limit_lock = threading.Lock()
_rate_limit_hits: dict[str, deque[float]] = {}


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def is_stateless_mode() -> bool:
    """Return True when cloud stateless mode disables server-side SQLite persistence."""
    return _parse_bool_env("STATELESS_MODE", default=False)


def trust_proxy_headers() -> bool:
    """Return True when running behind a trusted reverse proxy that appends X-Forwarded-For."""
    return _parse_bool_env("TRUST_PROXY_HEADERS", default=False)


def _parse_cors_origins() -> list[str]:
    raw = os.getenv("CORS_ORIGINS", "")
    origins = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
    return origins or list(DEFAULT_CORS_ORIGINS)


def get_rate_limit_per_min() -> int:
    """Read RATE_LIMIT_PER_MIN env var, defaulting to 20 on missing or invalid values."""
    raw = os.getenv("RATE_LIMIT_PER_MIN", "20").strip()
    try:
        value = int(raw)
    except ValueError:
        return 20
    return value if value > 0 else 20


def reset_rate_limiter() -> None:
    """Clear in-memory sliding-window rate-limit state (used by unit tests)."""
    with _rate_limit_lock:
        _rate_limit_hits.clear()


def _get_client_ip(request: Request) -> str:
    if trust_proxy_headers():
        forwarded_for = request.headers.get("x-forwarded-for", "")
        hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
        if hops:
            return hops[-1]
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _check_rate_limit(client_ip: str, limit: int) -> int | None:
    """Record a scan request; return Retry-After seconds if rate-limited, else None."""
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS

    with _rate_limit_lock:
        if len(_rate_limit_hits) > RATE_LIMIT_MAX_TRACKED_IPS:
            stale_ips = [
                ip for ip, timestamps in _rate_limit_hits.items()
                if not timestamps or timestamps[-1] <= cutoff
            ]
            for ip in stale_ips:
                del _rate_limit_hits[ip]

        timestamps = _rate_limit_hits.get(client_ip)
        if timestamps is None:
            timestamps = deque()
            _rate_limit_hits[client_ip] = timestamps

        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        if len(timestamps) >= limit:
            retry_after = max(1, int(math.ceil(RATE_LIMIT_WINDOW_SECONDS - (now - timestamps[0]))))
            return retry_after

        timestamps.append(now)
        return None


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not is_stateless_mode():
        init_db()
    yield


app = FastAPI(title="KavachScan API", version="0.1.0", lifespan=lifespan)


@app.middleware("http")
async def scan_rate_limit_and_headers_middleware(request: Request, call_next):
    if request.method == "POST" and request.url.path.startswith("/api/scan/"):
        stateless_header = "true" if is_stateless_mode() else "false"
        limit = get_rate_limit_per_min()
        retry_after = _check_rate_limit(_get_client_ip(request), limit)
        if retry_after is not None:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": f"Rate limit exceeded ({limit} scans per minute). Please retry shortly."
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-Kavach-Stateless": stateless_header,
                },
            )
        response = await call_next(request)
        response.headers["X-Kavach-Stateless"] = stateless_header
        return response

    return await call_next(request)


# Register CORSMiddleware after the HTTP middleware so it runs outermost (including 429s).
app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_cors_origins(),
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
    expose_headers=["X-Kavach-Stateless", "Retry-After"],
)


@app.get("/api/health")
def health_endpoint() -> dict[str, str | bool | int]:
    """Return runtime health status and active dual-mode limits."""
    return {
        "status": "ok",
        "stateless_mode": is_stateless_mode(),
        "max_apk_mb": get_max_apk_upload_mb(),
    }


@app.post("/api/scan/upi", response_model=ScanResult)
def scan_upi_endpoint(request: UpiScanRequest) -> ScanResult:
    """Inspect a decoded UPI URI and persist the report to local SQLite when stateful."""
    try:
        result = scan_upi(request.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = result.extracted_data.get("pa") or request.payload
    if not is_stateless_mode():
        save_scan(target=str(target), result=result)
    return result


@app.post("/api/scan/apk", response_model=ScanResult)
async def scan_apk_endpoint(file: UploadFile = File(...)) -> ScanResult:
    """Inspect a multipart-uploaded APK statically and persist the report when stateful."""
    try:
        result = await save_upload_and_scan(file)
    except ApkSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    filename = result.extracted_data.get("filename")
    package_name = result.extracted_data.get("package_name")
    target = f"{filename} ({package_name})" if filename and package_name else (filename or package_name or "upload.apk")
    if not is_stateless_mode():
        save_scan(target=str(target), result=result)
    return result


@app.post("/api/scan/url", response_model=ScanResult)
def scan_url_endpoint(request: UrlScanRequest) -> ScanResult:
    """Inspect a URL for redirects, typosquatting, download traps, and credential forms."""
    try:
        result = scan_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = result.extracted_data.get("final_url") or request.url
    if not is_stateless_mode():
        save_scan(target=str(target), result=result)
    return result


@app.get("/api/demo/presets", response_model=list[DemoPreset])
def demo_presets_endpoint() -> list[DemoPreset]:
    """Return 6 precomputed offline Indian scam and safe presets for Demo Replay Mode."""
    return get_demo_presets()


@app.get("/api/history", response_model=list[HistoryRecord])
def history_endpoint(limit: int = Query(default=25, ge=1, le=100)) -> list[HistoryRecord]:
    """Return recent scan history entries from SQLite (empty list in stateless mode)."""
    if is_stateless_mode():
        return []
    return [HistoryRecord(**item) for item in get_history(limit=limit)]


@app.get("/api/history/{scan_id}", response_model=HistoryRecord)
def history_detail_endpoint(scan_id: int) -> HistoryRecord:
    """Return a single stored scan history entry with full breakdown."""
    if is_stateless_mode():
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    item = get_history_item(scan_id=scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    return HistoryRecord(**item)
