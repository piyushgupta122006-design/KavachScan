from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException
import httpx

from app.db import get_history, init_db
from app.main import app, demo_presets_endpoint, scan_url_endpoint
from app.scanners import url_scanner
from app.scanners.url_scanner import (
    MAX_HTML_BYTES,
    MAX_REDIRECT_HOPS,
    SsrfBlockedError,
    scan_url,
)
from app.schemas import ScanResult, UrlScanRequest


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        timeout=3.0,
    )


class Phase3Tests(unittest.TestCase):
    def test_ssrf_blocks_private_loopback_metadata_and_file_scheme(self) -> None:
        blocked_targets = [
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://10.0.0.5/internal",
            "http://172.16.0.10/",
            "http://localhost:8000/api/history",
            "http://[::1]/",
            "file:///etc/passwd",
        ]
        for target in blocked_targets:
            with self.subTest(target=target):
                with self.assertRaises(SsrfBlockedError):
                    scan_url(target)
                with self.assertRaises(HTTPException) as ctx:
                    scan_url_endpoint(UrlScanRequest(url=target))
                self.assertEqual(ctx.exception.status_code, 400)

    def test_ssrf_blocks_dns_resolution_and_redirect_to_loopback(self) -> None:
        fake_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80)),
        ]
        with patch("app.scanners.url_scanner.socket.getaddrinfo", return_value=fake_addr):
            with self.assertRaises(SsrfBlockedError):
                scan_url("https://rebind-test.example/login")

        public_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]

        def redirect_to_ssrf(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": "http://127.0.0.1:8080/steal"},
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", return_value=public_addr):
            with _mock_client(redirect_to_ssrf) as client:
                with self.assertRaises(SsrfBlockedError):
                    scan_url("https://public-redirector.example/go", client=client)

    def test_redirect_loop_exceeding_10_hops_is_stopped_and_flagged(self) -> None:
        def loop_handler(request: httpx.Request) -> httpx.Response:
            hop_num = int(request.url.params.get("hop", "0"))
            return httpx.Response(
                302,
                headers={"Location": f"https://hop-loop.example/step?hop={hop_num + 1}"},
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(loop_handler) as client:
            res = scan_url("https://hop-loop.example/step?hop=0", client=client)

        self.assertEqual(res.category, "URL")
        self.assertEqual(res.extracted_data["redirect_hops"], MAX_REDIRECT_HOPS)
        self.assertTrue(res.extracted_data["redirect_limit_exceeded"])
        self.assertEqual(res.extracted_data["fetch_status"], "redirect_limit_exceeded")
        self.assertIn("EXCESSIVE_REDIRECTS", {f.rule for f in res.flags})

    def test_indian_brand_typosquatting_and_official_domain(self) -> None:
        def ok_html(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><title>Portal</title><body>Welcome</body></html>",
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(ok_html) as client:
            phish = scan_url("https://sbi-kyc-update.xyz/login", client=client)
            fuzzy_phish = scan_url("https://paytmm.top/", client=client)
            official = scan_url("https://www.onlinesbi.sbi/", client=client)

        phish_rules = {f.rule for f in phish.flags}
        self.assertIn("BRAND_TYPOSQUATTING", phish_rules)
        self.assertIn("SUSPICIOUS_TLD", phish_rules)
        self.assertEqual(phish.extracted_data["matched_brand"], "sbi")
        self.assertEqual(phish.verdict, "DANGER")
        self.assertGreaterEqual(phish.risk_score, 65)

        self.assertIn("BRAND_TYPOSQUATTING", {f.rule for f in fuzzy_phish.flags})
        self.assertEqual(fuzzy_phish.extracted_data["matched_brand"], "paytm")

        self.assertTrue(official.extracted_data["is_official_domain"])
        self.assertEqual(official.verdict, "SAFE")
        self.assertEqual(official.risk_score, 0)

    def test_apk_content_type_download_trap(self) -> None:
        def apk_response(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "application/vnd.android.package-archive",
                    "Content-Disposition": 'attachment; filename="RTO_eChallan.apk"',
                },
                content=b"PK\x03\x04fakeapk",
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(apk_response) as client:
            res = scan_url("https://parivahan-update.click/download", client=client)

        rules = {f.rule for f in res.flags}
        self.assertIn("EXECUTABLE_DOWNLOAD_TRAP", rules)
        self.assertEqual(res.extracted_data["fetch_status"], "binary_download")
        self.assertEqual(res.verdict, "DANGER")
        self.assertGreaterEqual(res.risk_score, 65)

    def test_html_credential_and_otp_form_detection_with_512kb_cap(self) -> None:
        padding = "A" * (MAX_HTML_BYTES + 4096)
        html_doc = (
            "<html><head><title>KYC Verify</title></head><body>"
            "<form action='/submit'>"
            "<input type='password' name='mpin' />"
            "<input type='text' name='user_otp' placeholder='Enter OTP' />"
            "<input type='text' name='pan_number' />"
            "</form>"
            f"<!-- {padding} -->"
            "</body></html>"
        )

        def form_handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=html_doc,
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(form_handler) as client:
            res = scan_url("https://verify-account-now.xyz/form", client=client)

        rules = {f.rule for f in res.flags}
        self.assertIn("CREDENTIAL_HARVESTING_FORM", rules)
        fields = res.extracted_data["detected_form_fields"]
        self.assertTrue(any("password" in field for field in fields))
        self.assertTrue(any("otp" in field for field in fields))
        self.assertTrue(any("pan" in field for field in fields))

    def test_established_https_login_page_safe_vs_untrusted_form_danger(self) -> None:
        def login_html(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=(
                    "<html><head><title>Sign in</title></head><body>"
                    "<form><input type='text' name='login' />"
                    "<input type='password' name='password' /></form>"
                    "</body></html>"
                ),
            )

        established_date = datetime.now(timezone.utc) - timedelta(days=7003)
        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois",
            return_value={"creation_date": established_date},
        ), _mock_client(login_html) as client:
            github_res = scan_url("https://github.com/login", client=client)

        self.assertEqual(github_res.risk_score, 0)
        self.assertEqual(github_res.verdict, "SAFE")
        self.assertEqual(github_res.flags, [])
        self.assertEqual(github_res.extracted_data["domain_age_days"], 7003)
        self.assertTrue(
            any("password" in field for field in github_res.extracted_data["detected_form_fields"])
        )

        new_domain_date = datetime.now(timezone.utc) - timedelta(days=10)
        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois",
            return_value={"creation_date": new_domain_date},
        ), _mock_client(login_html) as client:
            new_dom_res = scan_url("https://fresh-portal-auth.com/login", client=client)

        self.assertIn("CREDENTIAL_HARVESTING_FORM", {f.rule for f in new_dom_res.flags})
        self.assertEqual(new_dom_res.verdict, "DANGER")
        self.assertGreaterEqual(new_dom_res.risk_score, 65)

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois",
            return_value={"creation_date": established_date},
        ), _mock_client(login_html) as client:
            typo_res = scan_url("https://sbi-kyc-update.xyz/login", client=client)

        self.assertIn("CREDENTIAL_HARVESTING_FORM", {f.rule for f in typo_res.flags})
        self.assertEqual(typo_res.verdict, "DANGER")
        self.assertGreaterEqual(typo_res.risk_score, 65)

    def test_whois_timeout_graceful_fallback_and_new_domain_flag(self) -> None:
        def slow_whois(_: str):
            time.sleep(3.5)
            return {"creation_date": datetime.now(timezone.utc)}

        def simple_html(_: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html></html>")

        started = time.monotonic()
        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=slow_whois
        ), _mock_client(simple_html) as client:
            res = scan_url("https://slow-whois-test.example/", client=client)
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 3.45)
        self.assertEqual(res.extracted_data["whois_status"], "timeout_or_unavailable")
        self.assertIsNone(res.extracted_data["domain_age_days"])

        recent_date = datetime.now(timezone.utc) - timedelta(days=12)
        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois",
            return_value={"creation_date": recent_date},
        ), _mock_client(simple_html) as client:
            new_dom_res = scan_url("https://fresh-scam-domain.example/", client=client)

        self.assertEqual(new_dom_res.extracted_data["whois_status"], "ok")
        self.assertLess(new_dom_res.extracted_data["domain_age_days"], 90)
        self.assertIn("NEWLY_REGISTERED_DOMAIN", {f.rule for f in new_dom_res.flags})

    def test_demo_presets_endpoint_returns_6_valid_presets(self) -> None:
        presets = demo_presets_endpoint()
        self.assertEqual(len(presets), 6)
        categories = [p.category for p in presets]
        self.assertEqual(categories.count("UPI"), 2)
        self.assertEqual(categories.count("URL"), 2)
        self.assertEqual(categories.count("APK"), 2)

        for preset in presets:
            validated = ScanResult(
                risk_score=preset.risk_score,
                verdict=preset.verdict,
                category=preset.category,
                extracted_data=preset.extracted_data,
                flags=preset.flags,
            )
            self.assertGreaterEqual(validated.risk_score, 0)
            self.assertLessEqual(validated.risk_score, 100)
            self.assertIn(validated.verdict, {"SAFE", "SUSPICIOUS", "DANGER"})

    def test_scan_url_endpoint_persists_to_sqlite_and_routes_registered(self) -> None:
        paths = {route.path for route in app.routes}
        self.assertIn("/api/scan/url", paths)
        self.assertIn("/api/demo/presets", paths)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            init_db(db_path)

            def save_to_tmp(target: str, result: ScanResult):
                from app.db import save_scan as real_save_scan

                return real_save_scan(target=target, result=result, db_path=db_path)

            def simple_html(_: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text="<html><body><input type='password' name='pin'></body></html>",
                )

            with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
                "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
            ), patch("app.main.save_scan", side_effect=save_to_tmp), patch(
                "app.scanners.url_scanner.httpx.Client",
                return_value=_mock_client(simple_html),
            ):
                res = scan_url_endpoint(UrlScanRequest(url="https://hdfcbank-kyc.xyz/login"))

            self.assertEqual(res.verdict, "DANGER")
            rows = get_history(limit=5, db_path=db_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["category"], "URL")
            self.assertEqual(rows[0]["target"], "https://hdfcbank-kyc.xyz/login")
            self.assertEqual(rows[0]["verdict"], "DANGER")


    def test_unlisted_gov_in_domain_is_official_and_safe(self) -> None:
        def ok_html(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><title>National Cyber Crime Reporting Portal</title></html>",
            )

        with patch("app.scanners.url_scanner.socket.getaddrinfo", side_effect=socket.gaierror), patch(
            "app.scanners.url_scanner.whois.whois", side_effect=RuntimeError("offline")
        ), _mock_client(ok_html) as client:
            res = scan_url("https://cybercrime.gov.in/", client=client)

        self.assertTrue(res.extracted_data["is_official_domain"])
        self.assertEqual(res.verdict, "SAFE")
        self.assertEqual(res.risk_score, 0)

    def test_whois_concurrency_bounded_to_four_threads(self) -> None:
        max_workers = url_scanner._WHOIS_MAX_WORKERS
        self.assertLessEqual(max_workers, 4)

        active = 0
        peak = 0
        lock = threading.Lock()
        barrier = threading.Barrier(max_workers, timeout=2.0)
        release_event = threading.Event()
        all_done = threading.Event()
        finished = 0
        total_calls = max_workers + 3
        results: list[tuple[str, object, object]] = []
        results_lock = threading.Lock()

        def blocking_whois(_: str):
            nonlocal active, peak, finished
            with lock:
                active += 1
                if active > peak:
                    peak = active
            try:
                barrier.wait(timeout=2.0)
                release_event.wait(timeout=2.0)
                return {"creation_date": datetime.now(timezone.utc) - timedelta(days=365)}
            finally:
                with lock:
                    active -= 1
                    finished += 1
                    if finished == max_workers:
                        all_done.set()

        def worker(idx: int) -> None:
            res = url_scanner._lookup_whois_with_timeout(f"conc-{idx}.example")
            with results_lock:
                results.append(res)

        callers = [threading.Thread(target=worker, args=(i,)) for i in range(total_calls)]
        with patch("app.scanners.url_scanner.whois.whois", side_effect=blocking_whois):
            try:
                for t in callers:
                    t.start()
                # Wait briefly for the 4 worker threads to saturate the semaphore before releasing.
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    with lock:
                        if active == max_workers:
                            break
                    time.sleep(0.01)
                self.assertEqual(active, max_workers)
            finally:
                release_event.set()
                for t in callers:
                    t.join(timeout=3.0)
                all_done.wait(timeout=2.0)

        # Ensure all 4 slots are released back to _WHOIS_SLOTS before returning.
        acquired = 0
        deadline = time.monotonic() + 2.0
        while acquired < max_workers and time.monotonic() < deadline:
            if url_scanner._WHOIS_SLOTS.acquire(blocking=False):
                acquired += 1
            else:
                time.sleep(0.01)
        for _ in range(acquired):
            url_scanner._WHOIS_SLOTS.release()

        self.assertEqual(acquired, max_workers)
        self.assertLessEqual(peak, 4)
        self.assertEqual(len(results), total_calls)
        unavailable = sum(1 for status, _, _ in results if status == "timeout_or_unavailable")
        self.assertGreaterEqual(unavailable, total_calls - max_workers)


if __name__ == "__main__":
    unittest.main()
