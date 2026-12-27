import asyncio
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from fastapi import HTTPException, UploadFile

from app.db import get_history, init_db, save_scan
from app.main import app, scan_apk_endpoint
from app.scanners.apk_scanner import (
    MAX_APK_UPLOAD_BYTES,
    save_upload_and_scan,
    scan_apk_file,
)
from app.schemas import ScanResult

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _encode_utf8_axml_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    u16_len = len(value.encode("utf-16-le")) // 2
    u8_len = len(raw)

    def _len_bytes(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        return bytes([0x80 | (n >> 8), n & 0xFF])

    return _len_bytes(u16_len) + _len_bytes(u8_len) + raw + b"\x00"


def _build_binary_manifest(
    package_name: str,
    app_name: str,
    version_name: str,
    permissions: list[str],
    service_permission: str | None = None,
) -> bytes:
    """Construct a valid Android binary XML (AXML) manifest parsed by pyaxmlparser."""
    strings: list[str] = []
    idx_map: dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in idx_map:
            idx_map[s] = len(strings)
            strings.append(s)
        return idx_map[s]

    ns_prefix_idx = intern("android")
    ns_uri_idx = intern(ANDROID_NS)
    for key in (
        "manifest",
        "package",
        "versionName",
        "application",
        "label",
        "uses-permission",
        "name",
        "service",
        "permission",
        package_name,
        app_name,
        version_name,
    ):
        intern(key)
    for perm in permissions:
        intern(perm)
    if service_permission:
        intern(service_permission)
        intern(".EvilAccessibilityService")

    # Build String Pool chunk (type=0x0001, header=0x001C)
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        blob.extend(_encode_utf8_axml_str(s))
    while len(blob) % 4 != 0:
        blob.append(0)

    strings_offset = 0x1C + 4 * len(strings)
    sp_size = strings_offset + len(blob)
    sp_chunk = bytearray()
    sp_chunk.extend(struct.pack("<HHL", 0x0001, 0x001C, sp_size))
    sp_chunk.extend(struct.pack("<IIIII", len(strings), 0, 0x0100, strings_offset, 0))
    for off in offsets:
        sp_chunk.extend(struct.pack("<I", off))
    sp_chunk.extend(blob)

    def start_tag(
        tag: str, attrs: list[tuple[int, str, str]], line: int = 1
    ) -> bytes:
        chunk_size = 36 + 20 * len(attrs)
        buf = bytearray()
        buf.extend(struct.pack("<HHL", 0x0102, 0x0010, chunk_size))
        buf.extend(struct.pack("<LLLL", line, 0xFFFFFFFF, 0xFFFFFFFF, intern(tag)))
        buf.extend(struct.pack("<HHLL", 0x0014, 0x0014, len(attrs), 0))
        for attr_ns, attr_name, attr_val in attrs:
            val_idx = intern(attr_val)
            buf.extend(
                struct.pack(
                    "<LLLLL",
                    attr_ns,
                    intern(attr_name),
                    val_idx,
                    0x03 << 24,
                    val_idx,
                )
            )
        return bytes(buf)

    def end_tag(tag: str, line: int = 1) -> bytes:
        return struct.pack(
            "<HHLLLLL", 0x0103, 0x0010, 24, line, 0xFFFFFFFF, 0xFFFFFFFF, intern(tag)
        )

    body = bytearray()
    body.extend(sp_chunk)
    body.extend(
        struct.pack("<HHLLLLL", 0x0100, 0x0010, 24, 1, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx)
    )
    body.extend(
        start_tag(
            "manifest",
            [
                (0xFFFFFFFF, "package", package_name),
                (ns_uri_idx, "versionName", version_name),
            ],
            line=2,
        )
    )
    for line_no, perm in enumerate(permissions, start=3):
        body.extend(start_tag("uses-permission", [(ns_uri_idx, "name", perm)], line=line_no))
        body.extend(end_tag("uses-permission", line=line_no))

    body.extend(start_tag("application", [(ns_uri_idx, "label", app_name)], line=20))
    if service_permission:
        body.extend(
            start_tag(
                "service",
                [
                    (ns_uri_idx, "name", ".EvilAccessibilityService"),
                    (ns_uri_idx, "permission", service_permission),
                ],
                line=21,
            )
        )
        body.extend(end_tag("service", line=21))
    body.extend(end_tag("application", line=22))
    body.extend(end_tag("manifest", line=23))
    body.extend(
        struct.pack("<HHLLLLL", 0x0101, 0x0010, 24, 24, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx)
    )

    total_size = 8 + len(body)
    return struct.pack("<HHL", 0x0003, 0x0008, total_size) + bytes(body)


def _build_mock_apk_bytes(
    package_name: str,
    app_name: str,
    version_name: str,
    permissions: list[str],
    dex_bytes: bytes = b"dex\n035\x00",
    dex2_bytes: bytes | None = None,
    extra_entries: dict[str, bytes] | None = None,
    include_manifest: bool = True,
    manifest_override: bytes | None = None,
    service_permission: str | None = None,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        if include_manifest:
            manifest = manifest_override or _build_binary_manifest(
                package_name=package_name,
                app_name=app_name,
                version_name=version_name,
                permissions=permissions,
                service_permission=service_permission,
            )
            zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_bytes)
        if dex2_bytes is not None:
            zf.writestr("classes2.dex", dex2_bytes)
        if extra_entries:
            for name, content in extra_entries.items():
                zf.writestr(name, content)
    return buf.getvalue()


class _StreamingChunkUploadFile:
    """Minimal async UploadFile-compatible stream yielding chunks without allocating 51MB in RAM."""

    def __init__(self, filename: str, total_size: int, chunk_size: int = 1024 * 1024) -> None:
        self.filename = filename
        self._remaining = total_size
        self._chunk = b"A" * chunk_size
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        to_read = self._remaining if size < 0 else min(size, self._remaining)
        self._remaining -= to_read
        if to_read == len(self._chunk):
            return self._chunk
        return b"A" * to_read

    async def close(self) -> None:
        self.closed = True


class Phase2ApkTests(unittest.TestCase):
    def test_valid_mock_apk_is_safe_and_schemas_filtered(self) -> None:
        dex_payload = (
            b"dex\n035\x00"
            b"http://schemas.android.com/apk/res/android\x00"
            b"https://www.w3.org/2001/XMLSchema\x00"
            b"https://developer.android.com/guide\x00"
            b"https://www.googleapis.com/auth/userinfo.email\x00"
        )
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.kavachscan.safenotes",
            app_name="Safe Notes",
            version_name="1.2.3",
            permissions=["android.permission.INTERNET"],
            dex_bytes=dex_payload,
        )
        expected_sha256 = hashlib.sha256(apk_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            upload = UploadFile(file=io.BytesIO(apk_bytes), filename="SafeNotes.apk")
            result = asyncio.run(save_upload_and_scan(upload, temp_dir=temp_dir))

            self.assertEqual(result.category, "APK")
            self.assertEqual(result.verdict, "SAFE")
            self.assertEqual(result.risk_score, 0)
            self.assertEqual(result.flags, [])
            self.assertEqual(result.extracted_data["package_name"], "com.kavachscan.safenotes")
            self.assertEqual(result.extracted_data["app_name"], "Safe Notes")
            self.assertEqual(result.extracted_data["version_name"], "1.2.3")
            self.assertEqual(result.extracted_data["sha256"], expected_sha256)
            self.assertEqual(result.extracted_data["suspicious_urls"], [])
            self.assertEqual(result.extracted_data["dex_files_scanned"], ["classes.dex"])
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_dangerous_sms_accessibility_spoof_and_telegram_dex_is_danger(self) -> None:
        dex1 = (
            b"dex\n035\x00"
            b"https://api.telegram.org/bot123456:ABC-DEF/sendMessage\x00"
            b"http://185.220.101.55/drop.apk\x00"
        )
        dex2 = (
            b"dex\n035\x00"
            b"https://discord.com/api/webhooks/11223344/secret_token\x00"
        )
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.example.dropper",
            app_name="System Update",
            version_name="9.9",
            permissions=[
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.READ_CONTACTS",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
            service_permission="android.permission.BIND_ACCESSIBILITY_SERVICE",
            dex_bytes=dex1,
            dex2_bytes=dex2,
        )

        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "SBI_KYC_Update.apk"
            apk_path.write_bytes(apk_bytes)
            result = scan_apk_file(apk_path, filename="SBI_KYC_Update.apk")

        self.assertEqual(result.verdict, "DANGER")
        self.assertEqual(result.risk_score, 100)
        rules = {flag.rule for flag in result.flags}
        self.assertIn("PERMISSION_READ_SMS", rules)
        self.assertIn("PERMISSION_RECEIVE_SMS", rules)
        self.assertIn("PERMISSION_BIND_ACCESSIBILITY_SERVICE", rules)
        self.assertIn("PERMISSION_REQUEST_INSTALL_PACKAGES", rules)
        self.assertIn("PERMISSION_READ_CONTACTS", rules)
        self.assertIn("PERMISSION_SYSTEM_ALERT_WINDOW", rules)
        self.assertIn("FILENAME_PACKAGE_SPOOFING", rules)
        self.assertIn("DEX_TELEGRAM_API", rules)
        self.assertIn("DEX_DISCORD_WEBHOOK", rules)
        self.assertIn("DEX_SUSPICIOUS_URLS", rules)
        self.assertEqual(result.extracted_data["dex_files_scanned"], ["classes.dex", "classes2.dex"])

    def test_oversized_upload_rejected_413_and_temp_deleted(self) -> None:
        oversized_stream = _StreamingChunkUploadFile(
            filename="huge.apk", total_size=MAX_APK_UPLOAD_BYTES + 1024
        )
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            with patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir):
                with self.assertRaises(HTTPException) as ctx:
                    asyncio.run(scan_apk_endpoint(file=oversized_stream))

            self.assertEqual(ctx.exception.status_code, 413)
            self.assertTrue(oversized_stream.closed)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_corrupted_non_zip_rejected_400_and_temp_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            upload = UploadFile(file=io.BytesIO(b"NOT_A_ZIP_PAYLOAD_12345"), filename="broken.apk")
            with patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir):
                with self.assertRaises(HTTPException) as ctx:
                    asyncio.run(scan_apk_endpoint(file=upload))

            self.assertEqual(ctx.exception.status_code, 400)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_missing_manifest_rejected_400_and_temp_deleted(self) -> None:
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.test.app",
            app_name="Test",
            version_name="1.0",
            permissions=[],
            include_manifest=False,
        )
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            upload = UploadFile(file=io.BytesIO(apk_bytes), filename="no_manifest.apk")
            with patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir):
                with self.assertRaises(HTTPException) as ctx:
                    asyncio.run(scan_apk_endpoint(file=upload))

            self.assertEqual(ctx.exception.status_code, 400)
            self.assertIn("AndroidManifest.xml", ctx.exception.detail)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_zip_bomb_total_uncompressed_rejected_before_read(self) -> None:
        bomb_apk = _build_mock_apk_bytes(
            package_name="com.test.bomb",
            app_name="Bomb",
            version_name="1.0",
            permissions=[],
            extra_entries={"assets/bomb.bin": b"\x00" * (151 * 1024 * 1024)},
            compression=zipfile.ZIP_DEFLATED,
        )
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            upload = UploadFile(file=io.BytesIO(bomb_apk), filename="bomb.apk")
            with patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir):
                with patch("zipfile.ZipFile.open", side_effect=AssertionError("Should not read zip bomb!")):
                    with self.assertRaises(HTTPException) as ctx:
                        asyncio.run(scan_apk_endpoint(file=upload))

            self.assertEqual(ctx.exception.status_code, 400)
            self.assertIn("Zip-bomb guard", ctx.exception.detail)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_zip_bomb_oversized_manifest_and_dex_rejected_before_read(self) -> None:
        oversized_manifest_apk = _build_mock_apk_bytes(
            package_name="com.test.bigmanifest",
            app_name="Big",
            version_name="1.0",
            permissions=[],
            manifest_override=b"\x00" * (6 * 1024 * 1024),
            compression=zipfile.ZIP_DEFLATED,
        )
        oversized_dex_apk = _build_mock_apk_bytes(
            package_name="com.test.bigdex",
            app_name="BigDex",
            version_name="1.0",
            permissions=[],
            dex_bytes=b"\x00" * (51 * 1024 * 1024),
            compression=zipfile.ZIP_DEFLATED,
        )

        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "uploads"
            for name, payload in (
                ("big_manifest.apk", oversized_manifest_apk),
                ("big_dex.apk", oversized_dex_apk),
            ):
                upload = UploadFile(file=io.BytesIO(payload), filename=name)
                with patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir):
                    with patch("zipfile.ZipFile.open", side_effect=AssertionError("Should not open oversized entry!")):
                        with self.assertRaises(HTTPException) as ctx:
                            asyncio.run(scan_apk_endpoint(file=upload))
                self.assertEqual(ctx.exception.status_code, 400)
                self.assertIn("Zip-bomb guard", ctx.exception.detail)
                self.assertEqual(list(temp_dir.iterdir()), [])

    def test_apk_endpoint_route_and_sqlite_history_roundtrip(self) -> None:
        paths = {route.path for route in app.routes}
        self.assertIn("/api/scan/apk", paths)

        apk_bytes = _build_mock_apk_bytes(
            package_name="com.example.fake",
            app_name="PM Kisan Bonus",
            version_name="1.0",
            permissions=["android.permission.READ_SMS"],
            dex_bytes=b"dex\n035\x00https://api.telegram.org/bot111/sendMessage\x00",
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "history.db"
            temp_dir = Path(tmp) / "uploads"
            init_db(db_path)

            def _save_to_temp_db(target: str, result: ScanResult) -> int:
                return save_scan(target=target, result=result, db_path=db_path)

            upload = UploadFile(file=io.BytesIO(apk_bytes), filename="PM_Kisan_KYC.apk")
            with (
                patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir),
                patch("app.main.save_scan", side_effect=_save_to_temp_db),
            ):
                result = asyncio.run(scan_apk_endpoint(file=upload))

            self.assertEqual(result.verdict, "DANGER")
            self.assertEqual(list(temp_dir.iterdir()), [])

            rows = get_history(limit=10, db_path=db_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["category"], "APK")
            self.assertEqual(rows[0]["verdict"], "DANGER")
            self.assertIn("PM_Kisan_KYC.apk", rows[0]["target"])

    def test_corrupted_manifest_rejected_400_and_multipart_asgi_works(self) -> None:
        bad_manifest_apk = _build_mock_apk_bytes(
            package_name="com.test.bad",
            app_name="Bad",
            version_name="1.0",
            permissions=[],
            manifest_override=b"not_binary_axml",
        )
        good_apk = _build_mock_apk_bytes(
            package_name="com.kavachscan.clean",
            app_name="Clean App",
            version_name="2.0",
            permissions=["android.permission.INTERNET"],
        )

        async def _call_asgi(filename: str, payload: bytes) -> tuple[int, dict]:
            boundary = "KavachBoundary123"
            body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                f"Content-Type: application/vnd.android.package-archive\r\n\r\n"
            ).encode("utf-8") + payload + f"\r\n--{boundary}--\r\n".encode("utf-8")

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
                "path": "/api/scan/apk",
                "raw_path": b"/api/scan/apk",
                "query_string": b"",
                "headers": [
                    (b"content-type", f"multipart/form-data; boundary={boundary}".encode()),
                    (b"content-length", str(len(body)).encode()),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
            }
            await app(scope, receive, send)
            return status_code, json.loads(resp_body.decode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "asgi.db"
            temp_dir = Path(tmp) / "uploads"
            init_db(db_path)

            def _save_to_temp_db(target: str, result: ScanResult) -> int:
                return save_scan(target=target, result=result, db_path=db_path)

            with (
                patch("app.scanners.apk_scanner.TEMP_UPLOADS_DIR", temp_dir),
                patch("app.main.save_scan", side_effect=_save_to_temp_db),
            ):
                bad_status, bad_data = asyncio.run(_call_asgi("bad.apk", bad_manifest_apk))
                self.assertEqual(bad_status, 400)
                self.assertIn("AndroidManifest.xml", bad_data["detail"])
                self.assertEqual(list(temp_dir.iterdir()), [])

                ok_status, ok_data = asyncio.run(_call_asgi("CleanApp.apk", good_apk))
                self.assertEqual(ok_status, 200)
                self.assertEqual(ok_data["verdict"], "SAFE")
                self.assertEqual(ok_data["category"], "APK")
                self.assertEqual(ok_data["extracted_data"]["package_name"], "com.kavachscan.clean")
                self.assertEqual(list(temp_dir.iterdir()), [])


    def test_classes3_dex_telegram_api_detected(self) -> None:
        dex3 = b"dex\n035\x00https://api.telegram.org/bot999/sendMessage\x00"
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.kavachscan.multidex",
            app_name="MultiDex App",
            version_name="1.0",
            permissions=["android.permission.INTERNET"],
            extra_entries={"classes3.dex": dex3},
        )
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "multidex.apk"
            apk_path.write_bytes(apk_bytes)
            result = scan_apk_file(apk_path, filename="multidex.apk")

        self.assertIn("classes3.dex", result.extracted_data["dex_files_scanned"])
        self.assertIn("DEX_TELEGRAM_API", {f.rule for f in result.flags})
        self.assertIn(
            "https://api.telegram.org/bot999/sendMessage",
            result.extracted_data["telegram_urls"],
        )

    def test_malformed_bracketed_dex_url_handled_without_error(self) -> None:
        dex_bytes = b"dex\n035\x00http://[::bad/steal\x00"
        apk_bytes = _build_mock_apk_bytes(
            package_name="com.kavachscan.malformedurl",
            app_name="Malformed URL App",
            version_name="1.0",
            permissions=["android.permission.INTERNET"],
            dex_bytes=dex_bytes,
        )
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "malformed.apk"
            apk_path.write_bytes(apk_bytes)
            result = scan_apk_file(apk_path, filename="malformed.apk")

        self.assertEqual(result.category, "APK")
        self.assertEqual(result.verdict, "SAFE")
        self.assertEqual(result.extracted_data["suspicious_urls"], [])


if __name__ == "__main__":
    unittest.main()
