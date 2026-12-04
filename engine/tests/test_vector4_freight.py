"""Core unit tests for Vector 4: Parcel & Freight Overcharges (UPS/FedEx/USPS)."""

from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, load_shared_rules
from recover_anymoney.schemas import ParcelShipmentRecord


class TestVector4Freight(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditEngine(rules=load_shared_rules())

    def tearDown(self) -> None:
        self.engine.rate_cards.close()

    def test_late_gsr_and_weather_peak_exclusions(self) -> None:
        recs = [
            # Valid UPS Next Day Air late delivery (GSR eligible)
            ParcelShipmentRecord(
                "r:2", "UPS", "INV-1", date(2026, 10, 18), "1Z000GSR1", "Next Day Air",
                date(2026, 10, 14), datetime(2026, 10, 15, 10, 30, tzinfo=timezone.utc),
                datetime(2026, 10, 15, 14, 0, tzinfo=timezone.utc), "NONE", "delivered",
                date(2026, 10, 14), Decimal("3"), Decimal("3"), charge_type="FREIGHT",
                billed_cents=6500, audit_as_of_date=date(2026, 10, 22),
            ),
            # Valid USPS Priority Mail Express late delivery (DMM 604.9.5.5)
            ParcelShipmentRecord(
                "r:3", "USPS", "INV-2", date(2026, 10, 18), "94055GSR2", "Priority Mail Express",
                date(2026, 10, 14), datetime(2026, 10, 15, 18, 0, tzinfo=timezone.utc),
                datetime(2026, 10, 16, 11, 0, tzinfo=timezone.utc), "NONE", "delivered",
                date(2026, 10, 14), Decimal("2"), Decimal("2"), charge_type="FREIGHT",
                billed_cents=3200, audit_as_of_date=date(2026, 10, 22),
            ),
            # Weather exception (NOT GSR eligible)
            ParcelShipmentRecord(
                "r:4", "FEDEX", "INV-3", date(2026, 10, 18), "79464WTH1", "Priority Overnight",
                date(2026, 10, 14), datetime(2026, 10, 15, 10, 30, tzinfo=timezone.utc),
                datetime(2026, 10, 15, 16, 0, tzinfo=timezone.utc), "WEATHER", "delivered",
                date(2026, 10, 14), Decimal("3"), Decimal("3"), charge_type="FREIGHT",
                billed_cents=7000, audit_as_of_date=date(2026, 10, 22),
            ),
            # Peak holiday suspension window Dec 10 (NOT GSR eligible)
            ParcelShipmentRecord(
                "r:5", "UPS", "INV-4", date(2025, 12, 15), "1Z000PK1", "Next Day Air",
                date(2025, 12, 10), datetime(2025, 12, 11, 10, 30, tzinfo=timezone.utc),
                datetime(2025, 12, 11, 15, 0, tzinfo=timezone.utc), "NONE", "delivered",
                date(2025, 12, 10), Decimal("3"), Decimal("3"), charge_type="FREIGHT",
                billed_cents=6500, audit_as_of_date=date(2025, 12, 16),
            ),
        ]
        rep = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(len(rep.findings), 2)
        self.assertEqual(rep.total_recoverable_cents, 9700)
        usps_f = [f for f in rep.findings if f.provider_or_vendor == "USPS"][0]
        self.assertIn("604.9.5.5", usps_f.evidence["statutory_citation"])

    def test_dim_weight_error_and_custom_divisor(self) -> None:
        recs = [
            # 18*14*10 = 2520 / 139 = 18.129 -> ceil = 19 lb; billed 25 lb -> $12.00 overcharge at $2/lb
            ParcelShipmentRecord(
                "r:2", "UPS", "INV-1", date(2026, 10, 18), "1ZDIMERR1", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                actual_weight_lb=Decimal("8"), billed_weight_lb=Decimal("25"),
                length_in=Decimal("18"), width_in=Decimal("14"), height_in=Decimal("10"),
                charge_type="FREIGHT", billed_cents=5000, rate_per_lb_cents=200,
            ),
            # Custom negotiated DIM divisor 194: 18*14*10 = 2520 / 194 = 12.98 -> ceil = 13 lb; billed 13 lb (CLEAN!)
            ParcelShipmentRecord(
                "r:3", "FEDEX", "INV-2", date(2026, 10, 18), "7946DIMOK", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                actual_weight_lb=Decimal("8"), billed_weight_lb=Decimal("13"),
                length_in=Decimal("18"), width_in=Decimal("14"), height_in=Decimal("10"),
                contract_dim_divisor=194, charge_type="FREIGHT", billed_cents=2600, rate_per_lb_cents=200,
            ),
        ]
        rep = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "FREIGHT_DIM_WEIGHT_ERROR")
        self.assertEqual(rep.findings[0].recoverable_cents, 1200)

    def test_residential_misclassification_vs_home_office(self) -> None:
        recs = [
            # Verified commercial dock wrongly billed residential surcharge
            ParcelShipmentRecord(
                "r:2", "UPS", "INV-1", date(2026, 10, 18), "1ZRESERR1", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                charge_type="RESIDENTIAL_SURCHARGE", billed_cents=585,
                destination_address_type="commercial_dock", commercial_verified=True,
            ),
            # Unverified home-office LLC (must NOT flag)
            ParcelShipmentRecord(
                "r:3", "UPS", "INV-1", date(2026, 10, 18), "1ZHOMEOK1", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                charge_type="RESIDENTIAL_SURCHARGE", billed_cents=585,
                destination_address_type="home_office", commercial_verified=False,
            ),
        ]
        rep = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "FREIGHT_RESIDENTIAL_MISCLASS")
        self.assertEqual(rep.findings[0].recoverable_cents, 585)

    def test_voided_label_billed_and_credited_tracking_netting(self) -> None:
        recs = [
            # Manifested-not-shipped label still billed
            ParcelShipmentRecord(
                "r:2", "FEDEX", "INV-1", date(2026, 10, 18), "7946VOID1", "Ground",
                date(2026, 10, 14), None, None, "NONE", "manifested_not_shipped", None,
                charge_type="FREIGHT", billed_cents=1940,
            ),
            # Voided label already credited by carrier (must NOT flag)
            ParcelShipmentRecord(
                "r:3", "FEDEX", "INV-1", date(2026, 10, 18), "7946VOID2", "Ground",
                date(2026, 10, 14), None, None, "NONE", "voided", None,
                charge_type="FREIGHT", billed_cents=1940,
            ),
            ParcelShipmentRecord(
                "r:4", "FEDEX", "INV-2", date(2026, 10, 20), "7946VOID2", "Ground",
                date(2026, 10, 14), None, None, "NONE", "voided", None,
                charge_type="CREDIT", billed_cents=-1940,
            ),
        ]
        rep = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "FREIGHT_VOID_LABEL_BILLED")
        self.assertEqual(rep.findings[0].recoverable_cents, 1940)

    def test_duplicate_tracking_number_detection(self) -> None:
        recs = [
            ParcelShipmentRecord(
                "r:2", "UPS", "INV-1", date(2026, 10, 18), "1ZDUP999", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                charge_type="FREIGHT", billed_cents=2450,
            ),
            ParcelShipmentRecord(
                "r:3", "UPS", "INV-2", date(2026, 10, 21), "1ZDUP999", "Ground",
                date(2026, 10, 14), None, None, "NONE", "delivered", date(2026, 10, 14),
                charge_type="FREIGHT", billed_cents=2450,
            ),
        ]
        rep = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "FREIGHT_DUPLICATE_TRACKING")
        self.assertEqual(rep.findings[0].recoverable_cents, 2450)


if __name__ == "__main__":
    unittest.main()
