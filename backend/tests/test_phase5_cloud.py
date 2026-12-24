import asyncio
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import httpx

from app.db import get_history, init_db
from app.main import (
    _parse_cors_origins,
    app,
    health_endpoint,
    reset_rate_limiter,
)
from app.scanners.apk_scanner import TEMP_UPLOADS_DIR
from tests.test_phase2 import _StreamingChunkUploadFile, _build_mock_apk_bytes


async def _asgi_request(
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
    client_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], dict | list]:
    sent = False
    status_code = 0
    resp_headers: dict[str, str] = {}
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
            resp_headers.update(
                {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in message.get("headers", [])}
            )
        elif message["type"] == "http.response.body":
            resp_body.extend(message.get("body", b""))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [],
        "client": (client_host, 12345),
        "server": ("127.0.0.1", 8000),
    }
    await app(scope, receive, send)
    return status_code, resp_headers, json.loads(resp_body.decode("utf-8"))


async def _asgi_post_json(
    path: str,
    payload: dict,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    client_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], dict]:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    status, resp_headers, data = await _asgi_request(
        "POST", path, body=body, headers=headers, client_host=client_host
    )
    return status, resp_headers, data  # type: ignore[return-value]


async def _asgi_post_apk(
    filename: str,
    apk_bytes: bytes,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    client_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], dict]:
    boundary = "KavachPhase5Boundary"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: application/vnd.android.package-archive\r\n\r\n"
    ).encode("utf-8") + apk_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
    headers = [
        (b"content-type", f"multipart/form-data; boundary={boundary}".encode("ascii")),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    status, resp_headers, data = await _asgi_request(
        "POST", "/api/scan/apk", body=body, headers=headers, client_host=client_host
    )
    return status, resp_headers, data  # type: ignore[return-value]


def _mock_html_client() -> httpx.Client:
    def _handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><title>OK</title><body>Hello</body></html>",
        )

    return httpx.Client(
        transport=httpx.MockTransport(_handler),
        follow_redirects=False,
        timeout=3.0,
    )


class Phase5CloudTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_rate_limiter()

    def tearDown(self) -> None:
        reset_rate_limiter()

    def test_health_endpoint_defaults_overrides_and_clamping(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in {"STATELESS_MODE", "MAX_APK_UPLOAD_MB"}}
        with patch.dict(os.environ, clean_env, clear=True):
            status, _, data = asyncio.run(_asgi_request("GET", "/api/health"))
            self.assertEqual(status, 200)
            self.assertEqual(data, {"status": "ok", "stateless_mode": False, "max_apk_mb": 50})
            self.assertEqual(health_endpoint(), {"status": "ok", "stateless_mode": False, "max_apk_mb": 50})

        with patch.dict(os.environ, {"STATELESS_MODE": "true", "MAX_APK_UPLOAD_MB": "20"}):
            status, _, data = asyncio.run(_asgi_request("GET", "/api/health"))
            self.assertEqual(status, 200)
            self.assertEqual(data, {"status": "ok", "stateless_mode": True, "max_apk_mb": 20})

        for raw_mb, expected_mb in (("99", 50), ("0", 1), ("-5", 1), ("not-an-int", 50)):
            with self.subTest(raw_mb=raw_mb):
                with patch.dict(os.environ, {"MAX_APK_UPLOAD_MB": raw_mb}):
                    self.assertEqual(health_endpoint()["max_apk_mb"], expected_mb)

    def test_stateless_mode_skips_sqlite_writes_and_hides_history(self) -> None:
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.kavachscan.stateless",
            app_name="Stateless App",
            version_name="1.0",
            permissions=["android.permission.INTERNET"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "stateless.db"
            temp_dir = Path(tmp) / "uploads"
            init_db(db_path)

            with (
                patch.dict(os.environ, {"STATELESS_MODE": "true"}),
                patch("app.main.save_scan", side_effect=AssertionError("save_scan must not be called")),
                patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir),
                patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror),
                patch("app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")),
                patch("app.scanners.url_scanner.httpx.Client", return_value=_mock_html_client()),
            ):
                upi_status, upi_headers, upi_data = asyncio.run(
                    _asgi_post_json(
                        "/api/scan/upi",
                        {"payload": "upi://pay?pa=swiggy@icici&pn=Swiggy&am=249&cu=INR&mc=5812"},
                        extra_headers=[(b"origin", b"http://localhost:5173")],
                    )
                )
                self.assertEqual(upi_status, 200)
                self.assertEqual(upi_data["category"], "UPI")
                self.assertEqual(upi_headers.get("x-kavach-stateless"), "true")
                self.assertIn(
                    "x-kavach-stateless",
                    upi_headers.get("access-control-expose-headers", "").lower(),
                )
                self.assertIn(
                    "retry-after",
                    upi_headers.get("access-control-expose-headers", "").lower(),
                )

                url_status, url_headers, url_data = asyncio.run(
                    _asgi_post_json("/api/scan/url", {"url": "https://example.org/"})
                )
                self.assertEqual(url_status, 200)
                self.assertEqual(url_data["category"], "URL")
                self.assertEqual(url_headers.get("x-kavach-stateless"), "true")

                apk_status, apk_headers, apk_data = asyncio.run(
                    _asgi_post_apk("Stateless.apk", apk_bytes)
                )
                self.assertEqual(apk_status, 200)
                self.assertEqual(apk_data["category"], "APK")
                self.assertEqual(apk_headers.get("x-kavach-stateless"), "true")
                self.assertEqual(list(temp_dir.iterdir()), [])

                hist_status, _, hist_data = asyncio.run(_asgi_request("GET", "/api/history"))
                self.assertEqual(hist_status, 200)
                self.assertEqual(hist_data, [])

                detail_status, _, detail_data = asyncio.run(_asgi_request("GET", "/api/history/1"))
                self.assertEqual(detail_status, 404)
                self.assertIn("detail", detail_data)

            self.assertEqual(get_history(limit=10, db_path=db_path), [])

    def test_max_apk_upload_mb_env_override_enforced_with_413(self) -> None:
        from app.main import scan_apk_endpoint
        from fastapi import HTTPException

        oversized_2mb = _StreamingChunkUploadFile(
            filename="over_1mb.apk", total_size=(1024 * 1024) + 1024
        )
        small_apk = _build_mock_apk_bytes(
            package_name="com.kavachscan.small",
            app_name="Small App",
            version_name="1.0",
            permissions=["android.permission.INTERNET"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            with (
                patch.dict(os.environ, {"MAX_APK_UPLOAD_MB": "1", "STATELESS_MODE": "true"}),
                patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir),
            ):
                with self.assertRaises(HTTPException) as ctx:
                    asyncio.run(scan_apk_endpoint(file=oversized_2mb))
                self.assertEqual(ctx.exception.status_code, 413)
                self.assertIn("1MB", ctx.exception.detail)
                self.assertTrue(oversized_2mb.closed)
                self.assertEqual(list(temp_dir.iterdir()), [])

                ok_status, _, ok_data = asyncio.run(_asgi_post_apk("small.apk", small_apk))
                self.assertEqual(ok_status, 200)
                self.assertEqual(ok_data["verdict"], "SAFE")
                self.assertEqual(list(temp_dir.iterdir()), [])

        self.assertIsNotNone(TEMP_UPLOADS_DIR)

    def test_rate_limiter_untrusted_proxy_ignores_spoofed_xff(self) -> None:
        payload = {"payload": "upi://pay?pa=rahul.verma@okicici&pn=Rahul%20Verma&cu=INR"}
        with patch.dict(
            os.environ,
            {
                "RATE_LIMIT_PER_MIN": "2",
                "STATELESS_MODE": "true",
                "TRUST_PROXY_HEADERS": "false",
            },
        ):
            s1, h1, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[
                        (b"origin", b"http://localhost:5173"),
                        (b"x-forwarded-for", b"1.1.1.1"),
                    ],
                    client_host="203.0.113.5",
                )
            )
            s2, _, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[
                        (b"origin", b"http://localhost:5173"),
                        (b"x-forwarded-for", b"2.2.2.2"),
                    ],
                    client_host="203.0.113.5",
                )
            )
            s3, h3, d3 = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[
                        (b"origin", b"http://localhost:5173"),
                        (b"x-forwarded-for", b"3.3.3.3"),
                    ],
                    client_host="203.0.113.5",
                )
            )

        self.assertEqual(s1, 200)
        self.assertEqual(h1.get("x-kavach-stateless"), "true")
        self.assertEqual(s2, 200)
        self.assertEqual(s3, 429)
        self.assertIn("Rate limit exceeded", d3["detail"])
        self.assertIn("retry-after", h3)
        self.assertEqual(h3.get("x-kavach-stateless"), "true")
        self.assertEqual(h3.get("access-control-allow-origin"), "http://localhost:5173")

    def test_rate_limiter_trusted_proxy_uses_rightmost_xff(self) -> None:
        payload = {"payload": "upi://pay?pa=rahul.verma@okicici&pn=Rahul%20Verma&cu=INR"}
        with patch.dict(
            os.environ,
            {
                "RATE_LIMIT_PER_MIN": "2",
                "STATELESS_MODE": "true",
                "TRUST_PROXY_HEADERS": "true",
            },
        ):
            # Attacker spoofs leftmost IP, but proxy appends same rightmost IP -> shared bucket.
            s1, _, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[(b"x-forwarded-for", b"9.9.9.1, 203.0.113.10")],
                    client_host="10.0.0.1",
                )
            )
            s2, _, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[(b"x-forwarded-for", b"9.9.9.2, 203.0.113.10")],
                    client_host="10.0.0.1",
                )
            )
            s3, _, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[(b"x-forwarded-for", b"9.9.9.3, 203.0.113.10")],
                    client_host="10.0.0.1",
                )
            )
            # Different rightmost real IP gets its own bucket even with same spoofed prefix.
            s_other, _, _ = asyncio.run(
                _asgi_post_json(
                    "/api/scan/upi",
                    payload,
                    extra_headers=[(b"x-forwarded-for", b"9.9.9.3, 198.51.100.7")],
                    client_host="10.0.0.1",
                )
            )

        self.assertEqual((s1, s2, s3, s_other), (200, 200, 429, 200))

    def test_cors_origins_parsing(self) -> None:
        with patch.dict(
            os.environ,
            {"CORS_ORIGINS": " https://kavachscan.vercel.app/ , http://localhost:5173 , "},
        ):
            self.assertEqual(
                _parse_cors_origins(),
                ["https://kavachscan.vercel.app", "http://localhost:5173"],
            )
        with patch.dict(os.environ, {"CORS_ORIGINS": "   ,  "}):
            self.assertEqual(
                _parse_cors_origins(),
                ["http://localhost:5173", "http://127.0.0.1:5173"],
            )


if __name__ == "__main__":
    unittest.main()
