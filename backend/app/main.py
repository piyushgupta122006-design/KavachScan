from contextlib import asynccontextmanager
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.db import get_history, get_history_item, init_db, save_scan
from app.demo_presets import get_demo_presets
from app.scanners.apk_scanner import ApkSizeLimitError, save_upload_and_scan
from app.scanners.upi_scanner import scan_upi
from app.scanners.url_scanner import scan_url
from app.schemas import DemoPreset, HistoryRecord, ScanResult, UpiScanRequest, UrlScanRequest


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="KavachScan API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.post("/api/scan/upi", response_model=ScanResult)
def scan_upi_endpoint(request: UpiScanRequest) -> ScanResult:
    """Inspect a decoded UPI URI and persist the report to local SQLite."""
    try:
        result = scan_upi(request.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = result.extracted_data.get("pa") or request.payload
    save_scan(target=str(target), result=result)
    return result


@app.post("/api/scan/apk", response_model=ScanResult)
async def scan_apk_endpoint(file: UploadFile = File(...)) -> ScanResult:
    """Inspect a multipart-uploaded APK statically and persist the report to local SQLite."""
    try:
        result = await save_upload_and_scan(file)
    except ApkSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    filename = result.extracted_data.get("filename")
    package_name = result.extracted_data.get("package_name")
    target = f"{filename} ({package_name})" if filename and package_name else (filename or package_name or "upload.apk")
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
    save_scan(target=str(target), result=result)
    return result


@app.get("/api/demo/presets", response_model=list[DemoPreset])
def demo_presets_endpoint() -> list[DemoPreset]:
    """Return 6 precomputed offline Indian scam and safe presets for Demo Replay Mode."""
    return get_demo_presets()


@app.get("/api/history", response_model=list[HistoryRecord])
def history_endpoint(limit: int = Query(default=25, ge=1, le=100)) -> list[HistoryRecord]:
    """Return recent scan history entries from SQLite."""
    return [HistoryRecord(**item) for item in get_history(limit=limit)]


@app.get("/api/history/{scan_id}", response_model=HistoryRecord)
def history_detail_endpoint(scan_id: int) -> HistoryRecord:
    """Return a single stored scan history entry with full breakdown."""
    item = get_history_item(scan_id=scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    return HistoryRecord(**item)
