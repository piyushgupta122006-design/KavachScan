import asyncio
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

from fastapi import HTTPException, UploadFile
import httpx

from app.db import get_history, get_history_item, init_db, save_scan
from app.main import (
    app,
    demo_presets_endpoint,
    history_detail_endpoint,
    history_endpoint,
    scan_apk_endpoint,
    scan_upi_endpoint,
    scan_url_endpoint,
)
from app.scanners.apk_scanner import (
    HIGH_RISK_PERMISSIONS,
    MAX_APK_UPLOAD_BYTES,
    TEMP_UPLOADS_DIR,
    scan_apk_file,
)
from app.scanners.upi_scanner import scan_upi
from app.scanners.url_scanner import (
    MAX_REDIRECT_HOPS,
    SsrfBlockedError,
    scan_url,
)
from app.schemas import ScanResult, UpiScanRequest, UrlScanRequest
from tests.test_phase2 import _StreamingChunkUploadFile, _build_mock_apk_bytes


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        timeout=3.0,
    )


async def _asgi_post_json(path: str, payload: dict) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    sent = False
    status_code = 0
    resp_body = bytearray()

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            resp_body.extend(message.get("body", b""))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    await app(scope, receive, send)
    return status_code, json.loads(resp_body.decode("utf-8"))


class Phase4EdgeCaseTests(unittest.TestCase):
    def test_malformed_upi_strings_handled_without_500(self) -> None:
        malformed_cases = [
            ("upi://pay?pa=&pn=Merchant&am=100", {"MISSING_VPA"}),
            ("upi://pay?pa=user@okicici&pn=User&am=not_a_number", {"INVALID_AMOUNT"}),
            (
                "upi://pay?pa=broken_vpa&&&am=-99&mc=12ab&mam=nan===",
                {
                    "INVALID_VPA_FORMAT",
                    "MISSING_PAYEE_NAME",
                    "INVALID_MCC",
                    "INVALID_AMOUNT",
                    "INVALID_MINIMUM_AMOUNT",
                },
            ),
            ("upi://pay", {"MISSING_VPA", "MISSING_PAYEE_NAME"}),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "upi_edge.db"
            init_db(db_path)

            def _save(target: str, result: ScanResult) -> int:
                return save_scan(target=target, result=result, db_path=db_path)

            with patch("app.main.save_scan", side_effect=_save):
                for uri, expected_rules in malformed_cases:
                    with self.subTest(uri=uri):
                        res = scan_upi(uri)
                        self.assertGreaterEqual(res.risk_score, 0)
                        self.assertLessEqual(res.risk_score, 100)
                        actual_rules = {f.rule for f in res.flags}
                        self.assertTrue(expected_rules.issubset(actual_rules))

                        status, data = asyncio.run(
                            _asgi_post_json("/api/scan/upi", {"payload": uri})
                        )
                        self.assertEqual(status, 200)
                        self.assertIn(data["verdict"], {"SAFE", "SUSPICIOUS", "DANGER"})

                bad_status, bad_data = asyncio.run(
                    _asgi_post_json("/api/scan/upi", {"payload": "not-a-upi-uri"})
                )
                self.assertEqual(bad_status, 400)
                self.assertIn("detail", bad_data)

    def test_oversized_apk_and_zip_bomb_leave_zero_temp_files(self) -> None:
        TEMP_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        before_files = set(TEMP_UPLOADS_DIR.iterdir())

        oversized = _StreamingChunkUploadFile(
            filename="oversized_51mb.apk", total_size=MAX_APK_UPLOAD_BYTES + 4096
        )
        with self.assertRaises(HTTPException) as ctx_413:
            asyncio.run(scan_apk_endpoint(file=oversized))
        self.assertEqual(ctx_413.exception.status_code, 413)
        self.assertTrue(oversized.closed)
        self.assertEqual(set(TEMP_UPLOADS_DIR.iterdir()), before_files)
        self.assertEqual(list(TEMP_UPLOADS_DIR.iterdir()), [])

        bomb_apk = _build_mock_apk_bytes(
            package_name="com.edge.zipbomb",
            app_name="Bomb",
            version_name="1.0",
            permissions=[],
            extra_entries={"assets/huge.bin": b"\x00" * (152 * 1024 * 1024)},
            compression=zipfile.ZIP_DEFLATED,
        )
        bomb_upload = UploadFile(file=io.BytesIO(bomb_apk), filename="zipbomb.apk")
        with patch(
            "zipfile.ZipFile.open",
            side_effect=AssertionError("Zip-bomb entry should never be opened"),
        ):
            with self.assertRaises(HTTPException) as ctx_400:
                asyncio.run(scan_apk_endpoint(file=bomb_upload))
        self.assertEqual(ctx_400.exception.status_code, 400)
        self.assertIn("Zip-bomb guard", ctx_400.exception.detail)
        self.assertEqual(list(TEMP_UPLOADS_DIR.iterdir()), [])

    def test_redirect_loop_ssrf_blocks_and_whois_timeout_fallback(self) -> None:
        ssrf_targets = [
            "http://localhost/admin",
            "http://127.0.0.1/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/router",
            "file:///etc/passwd",
        ]
        for target in ssrf_targets:
            with self.subTest(target=target):
                with self.assertRaises(SsrfBlockedError):
                    scan_url(target)
                with self.assertRaises(HTTPException) as ctx:
                    scan_url_endpoint(UrlScanRequest(url=target))
                self.assertEqual(ctx.exception.status_code, 400)

        def infinite_loop(request: httpx.Request) -> httpx.Response:
            hop = int(request.url.params.get("hop", "0"))
            return httpx.Response(
                302,
                headers={"Location": f"https://loop.example/next?hop={hop + 1}"},
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(infinite_loop) as client:
            loop_res = scan_url("https://loop.example/next?hop=0", client=client)

        self.assertEqual(loop_res.extracted_data["redirect_hops"], MAX_REDIRECT_HOPS)
        self.assertTrue(loop_res.extracted_data["redirect_limit_exceeded"])
        self.assertIn("EXCESSIVE_REDIRECTS", {f.rule for f in loop_res.flags})

        def slow_whois(_: str):
            time.sleep(3.5)
            return {"creation_date": datetime.now(timezone.utc)}

        def ok_html(_: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html></html>")

        started = time.monotonic()
        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=slow_whois
        ), _mock_client(ok_html) as client:
            whois_res = scan_url("https://whois-timeout.example/", client=client)
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 3.45)
        self.assertEqual(whois_res.extracted_data["whois_status"], "timeout_or_unavailable")
        self.assertIsNone(whois_res.extracted_data["domain_age_days"])

    def test_demo_presets_match_live_scanner_conventions_and_history_roundtrip(self) -> None:
        presets = demo_presets_endpoint()
        self.assertEqual(len(presets), 6)

        swiggy = next(p for p in presets if p.id == "upi-safe-swiggy")
        self.assertEqual(swiggy.extracted_data["pn"], "Swiggy")
        self.assertIn("pn=Swiggy", swiggy.extracted_data["raw_uri"])
        live_swiggy = scan_upi(swiggy.extracted_data["raw_uri"])
        self.assertEqual(
            [f.rule for f in swiggy.flags],
            [f.rule for f in live_swiggy.flags],
        )
        self.assertEqual(swiggy.risk_score, live_swiggy.risk_score)
        self.assertEqual(swiggy.verdict, live_swiggy.verdict)

        apk_danger = next(p for p in presets if p.id == "apk-danger-rto-challan")
        dex_bytes = (
            b"dex\n035\x00"
            b"https://api.telegram.org/bot7123456:AAFakeToken/sendMessage\x00"
            b"http://185.220.101.4/collect\x00"
        )
        mock_apk = _build_mock_apk_bytes(
            package_name=apk_danger.extracted_data["package_name"],
            app_name=apk_danger.extracted_data["app_name"],
            version_name=apk_danger.extracted_data["version_name"],
            permissions=apk_danger.extracted_data["permissions"],
            dex_bytes=dex_bytes,
        )
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / apk_danger.extracted_data["filename"]
            apk_path.write_bytes(mock_apk)
            live_apk = scan_apk_file(apk_path, filename=apk_path.name)

        self.assertEqual(
            {f.rule for f in apk_danger.flags},
            {f.rule for f in live_apk.flags},
        )
        valid_apk_rules = (
            {f"PERMISSION_{perm}" for perm in HIGH_RISK_PERMISSIONS}
            | {
                "FILENAME_PACKAGE_SPOOFING",
                "DEX_TELEGRAM_API",
                "DEX_DISCORD_WEBHOOK",
                "DEX_SUSPICIOUS_URLS",
                "DEX_HARDCODED_URLS",
            }
        )
        for flag in apk_danger.flags:
            self.assertIn(flag.rule, valid_apk_rules)

        # History round-trip returns full flags and extracted_data
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "history_roundtrip.db"
            init_db(db_path)

            def _save(target: str, result: ScanResult) -> int:
                return save_scan(target=target, result=result, db_path=db_path)

            with patch("app.main.save_scan", side_effect=_save):
                saved_res = scan_upi_endpoint(
                    UpiScanRequest(
                        payload="upi://collect?pa=sbi.kyc.help@ybl&pn=SBI%20KYC%20Refund&am=4999"
                    )
                )

            with patch("app.main.get_history", side_effect=lambda limit=25: get_history(limit=limit, db_path=db_path)):
                records = history_endpoint(limit=10)
            self.assertEqual(len(records), 1)
            rec = records[0]
            self.assertEqual(rec.report.risk_score, saved_res.risk_score)
            self.assertEqual(rec.report.verdict, saved_res.verdict)
            self.assertEqual(
                [f.rule for f in rec.report.flags],
                [f.rule for f in saved_res.flags],
            )
            self.assertEqual(rec.report.extracted_data, saved_res.extracted_data)

            with patch(
                "app.main.get_history_item",
                side_effect=lambda scan_id: get_history_item(scan_id=scan_id, db_path=db_path),
            ):
                detail = history_detail_endpoint(scan_id=rec.id)
                self.assertEqual(detail.id, rec.id)
                self.assertEqual(detail.report.extracted_data, saved_res.extracted_data)
                with self.assertRaises(HTTPException) as ctx_404:
                    history_detail_endpoint(scan_id=999999)
                self.assertEqual(ctx_404.exception.status_code, 404)

    def test_benign_androidx_jetpack_dex_urls_score_safe_zero(self) -> None:
        dex_bytes = (
            b"dex\n035\x00"
            b"https://issuetracker.google.com/issues/new?component=413107&template=1096568\x00"
            b"https://developer.android.com/jetpack/androidx\x00"
            b"https://source.android.com/security\x00"
            b"https://android.googlesource.com/platform/frameworks/support\x00"
            b"https://play.google.com/store/apps\x00"
            b"https://www.googleapis.com/auth/userinfo.profile\x00"
        )
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.kavachscan.jetpackapp",
            app_name="Jetpack Demo",
            version_name="1.0.0",
            permissions=["android.permission.INTERNET"],
            dex_bytes=dex_bytes,
        )
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "jetpack_app.apk"
            apk_path.write_bytes(apk_bytes)
            res = scan_apk_file(apk_path, filename="jetpack_app.apk")

        self.assertEqual(res.risk_score, 0)
        self.assertEqual(res.verdict, "SAFE")
        self.assertEqual(res.flags, [])
        self.assertEqual(res.extracted_data["suspicious_urls"], [])
        rules = {f.rule for f in res.flags}
        self.assertNotIn("DEX_HARDCODED_URLS", rules)
        self.assertNotIn("DEX_EMBEDDED_URLS", rules)


if __name__ == "__main__":
    unittest.main()
