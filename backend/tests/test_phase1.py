import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from app.db import get_history, init_db, save_scan
from app.main import app, history_endpoint, scan_upi_endpoint
from app.scanners.upi_scanner import scan_upi
from app.schemas import UpiScanRequest, score_to_verdict


class Phase1Tests(unittest.TestCase):
    def test_score_thresholds(self) -> None:
        self.assertEqual(score_to_verdict(-5), (0, "SAFE"))
        self.assertEqual(score_to_verdict(29), (29, "SAFE"))
        self.assertEqual(score_to_verdict(30), (30, "SUSPICIOUS"))
        self.assertEqual(score_to_verdict(64), (64, "SUSPICIOUS"))
        self.assertEqual(score_to_verdict(65), (65, "DANGER"))
        self.assertEqual(score_to_verdict(150), (100, "DANGER"))

    def test_legit_p2p_upi_is_safe(self) -> None:
        res = scan_upi("upi://pay?pa=rahul.verma@okicici&pn=Rahul%20Verma&cu=INR")
        self.assertEqual(res.verdict, "SAFE")
        self.assertEqual(res.risk_score, 0)
        self.assertEqual(res.flags, [])
        self.assertEqual(res.extracted_data["pa"], "rahul.verma@okicici")

    def test_legit_merchant_qr_is_safe(self) -> None:
        res = scan_upi("upi://pay?pa=swiggy@icici&pn=Swiggy&am=249&cu=INR&mc=5812")
        self.assertEqual(res.verdict, "SAFE")
        self.assertLessEqual(res.risk_score, 29)
        self.assertEqual(res.extracted_data["mc"], "5812")

    def test_high_prefilled_personal_trap_is_suspicious(self) -> None:
        res = scan_upi("upi://pay?pa=seller99@ybl&pn=Secondhand%20Bike&am=12000")
        self.assertEqual(res.verdict, "SUSPICIOUS")
        self.assertGreaterEqual(res.risk_score, 30)
        self.assertLessEqual(res.risk_score, 64)

    def test_brand_impersonation_and_lure_is_danger(self) -> None:
        res = scan_upi("upi://pay?pa=sbi.kyc.help@ybl&pn=SBI%20KYC%20Update&am=4999")
        self.assertEqual(res.verdict, "DANGER")
        self.assertGreaterEqual(res.risk_score, 65)
        rules = {flag.rule for flag in res.flags}
        self.assertIn("LURE_SOCIAL_ENGINEERING", rules)
        self.assertIn("BRAND_IMPERSONATION", rules)

    def test_collect_mandate_trap_flagged(self) -> None:
        res = scan_upi("upi://collect?pa=refund@ybl&pn=Tax%20Refund&am=5000")
        self.assertEqual(res.verdict, "DANGER")
        self.assertLessEqual(res.risk_score, 100)
        self.assertIn("COLLECT_OR_MANDATE_INTENT", {f.rule for f in res.flags})

    def test_non_upi_scheme_rejected(self) -> None:
        with self.assertRaises(ValueError):
            scan_upi("https://example.com/pay")
        with self.assertRaises(HTTPException) as ctx:
            scan_upi_endpoint(UpiScanRequest(payload="https://example.com/pay"))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_sqlite_persistence_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            init_db(db_path)
            res = scan_upi("upi://pay?pa=paytm.prize99@ybl&pn=Paytm%20Prize&am=1999")
            row_id = save_scan("paytm.prize99@ybl", res, db_path=db_path)
            self.assertGreater(row_id, 0)
            rows = get_history(limit=10, db_path=db_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["target"], "paytm.prize99@ybl")
            self.assertEqual(rows[0]["verdict"], res.verdict)
            self.assertEqual(rows[0]["report"]["risk_score"], res.risk_score)

    def test_cors_allows_vite_origin(self) -> None:
        cors_middlewares = [m for m in app.user_middleware if m.cls.__name__ == "CORSMiddleware"]
        self.assertEqual(len(cors_middlewares), 1)
        self.assertIn("http://localhost:5173", cors_middlewares[0].kwargs["allow_origins"])
        self.assertIn("http://127.0.0.1:5173", cors_middlewares[0].kwargs["allow_origins"])

    def test_api_routes_registered(self) -> None:
        paths = {route.path for route in app.routes}
        self.assertIn("/api/scan/upi", paths)
        self.assertIn("/api/history", paths)
        self.assertTrue(callable(history_endpoint))


if __name__ == "__main__":
    unittest.main()
