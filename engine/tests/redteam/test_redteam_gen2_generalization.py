#!/usr/bin/env python3
"""
Gen 2.5 Unseen Adversarial Generalization Probes (6 additional tests -> 62 red-team / 100 total).

Verifies that Gen 2 fixes (RT-01..RT-11) addressed true architectural root causes rather
than overfitting the initial 56 tests.
"""

from __future__ import annotations

import sys
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
ENGINE_PYTHON_DIR = EXPEDITION_ROOT / "engine" / "python"
REDTEAM_DIR = EXPEDITION_ROOT / "engine" / "tests" / "redteam"

for p in (str(ENGINE_PYTHON_DIR), str(REDTEAM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from recover_anymoney import sanitize
from recover_anymoney.engine import AuditEngine, load_shared_rules
from recover_anymoney.schemas import (
    ApTransactionRecord,
    CloudUsageRecord,
    ParcelShipmentRecord,
    SaasInvoiceRecord,
)
import adversarial_fixtures as fx
from compliance_and_security_auditor import audit_csv_for_formula_injection


def _dt(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


def _active(findings):
    return [f for f in findings if not f.suppressed and f.recoverable_cents > 0]


class TestRedTeamGen2Generalization(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_shared_rules()
        cls.engine = AuditEngine(rules=cls.rules)

    def test_rt_gen2_01_saas_genuine_hike_hidden_inside_monthly_to_annual_switch(self) -> None:
        """
        Monthly $20.00/seat -> Annual $288.00/seat ($24.00/mo = +20% GENUINE hike hidden
        inside a Monthly->Annual billing cadence switch!).
        Gen 2 MUST catch this hike using normalized monthly rates (not lazily skip cadence switches!).
        """
        invs = [
            SaasInvoiceRecord(
                record_id="g2-saas-1",
                vendor="Datadog",
                contract_id="CNT-DD-G2",
                billing_period_start=date(2026, 9, 1),
                billing_period_end=date(2026, 9, 30),
                plan_tier="Pro",
                seat_count=10,
                unit_price_cents=2000,  # $20/mo
                total_cents=20000,
                is_renewal=False,
                prorated=False,
            ),
            SaasInvoiceRecord(
                record_id="g2-saas-2",
                vendor="Datadog",
                contract_id="CNT-DD-G2",
                billing_period_start=date(2026, 10, 1),
                billing_period_end=date(2027, 9, 30),
                plan_tier="Pro",
                seat_count=10,
                unit_price_cents=28800,  # $288/yr = $24/mo (+20% hidden hike!)
                total_cents=288000,
                is_renewal=True,
                prorated=False,
            ),
        ]
        report = self.engine.audit_records(saas_invoices=invs)
        active = _active(report.findings)
        self.assertEqual(len(active), 1, f"Hidden +20% hike inside Monthly->Annual switch was MISSED! {active}")
        self.assertEqual(active[0].rule_code, "SAAS_SILENT_RENEWAL_HIKE")
        # Expected annual overcharge: ($24 - $20) * 12 months * 10 seats = $480.00 (48000 cents)
        self.assertEqual(active[0].recoverable_cents, 48000)

    def test_rt_gen2_02_ap_duplicate_of_same_partial_installment_still_caught(self) -> None:
        """
        Two wires on INV-888 BOTH carrying the IDENTICAL memo 'Partial payment 1 of 2'
        (same installment paid twice!) MUST still be caught as AP_EXACT_DUPLICATE!
        """
        txs = [
            ApTransactionRecord(
                record_id="g2-ap-1",
                vendor_id="V-G2",
                vendor_name="Apex Fabricators",
                invoice_number="INV-888-PART",
                invoice_date=date(2026, 8, 1),
                payment_date=date(2026, 8, 2),
                due_date=date(2026, 8, 31),
                amount_cents=500000,
                payment_channel="WIRE",
                memo="Partial payment 1 of 2",
                status="paid",
            ),
            ApTransactionRecord(
                record_id="g2-ap-2",
                vendor_id="V-G2",
                vendor_name="Apex Fabricators",
                invoice_number="INV-888-PART",
                invoice_date=date(2026, 8, 1),
                payment_date=date(2026, 8, 5),
                due_date=date(2026, 8, 31),
                amount_cents=500000,
                payment_channel="WIRE",
                memo="Partial payment 1 of 2",  # IDENTICAL installment paid twice!
                status="paid",
            ),
        ]
        report = self.engine.audit_records(ap_transactions=txs)
        active = _active(report.findings)
        self.assertEqual(len(active), 1, f"Duplicate payment of same partial installment was MISSED! {active}")
        self.assertEqual(active[0].rule_code, "AP_EXACT_DUPLICATE")
        self.assertEqual(active[0].recoverable_cents, 500000)

    def test_rt_gen2_03_freight_unseen_exceptions_and_180_vs_181_day_cfr378_boundary(self) -> None:
        as_of = date(2026, 11, 1)
        # 1. Unseen free-text exceptions must suppress GSR
        unseen_exc = [
            ParcelShipmentRecord(
                record_id="g2-frt-blizz",
                carrier="UPS",
                invoice_number="UPS-G2-1",
                invoice_date=date(2026, 10, 27),
                tracking_number="1Z999G20000000001",
                service_level="Next Day Air",
                ship_date=date(2026, 10, 22),
                guaranteed_delivery_date=_dt(2026, 10, 23, 10, 30),
                actual_delivery_date=_dt(2026, 10, 24, 15, 0),
                delay_exception_code="Blizzard / Ice Storm Delay in Transit",
                manifest_status="delivered",
                first_scan_date=date(2026, 10, 22),
                billed_cents=6500,
                audit_as_of_date=as_of,
            ),
            ParcelShipmentRecord(
                record_id="g2-frt-refused",
                carrier="FEDEX",
                invoice_number="FDX-G2-1",
                invoice_date=date(2026, 10, 27),
                tracking_number="794644799111",
                service_level="Priority Overnight",
                ship_date=date(2026, 10, 22),
                guaranteed_delivery_date=_dt(2026, 10, 23, 10, 30),
                actual_delivery_date=_dt(2026, 10, 25, 11, 0),
                delay_exception_code="Refused by Recipient - Delivery Rescheduled",
                manifest_status="delivered",
                first_scan_date=date(2026, 10, 22),
                billed_cents=7100,
                audit_as_of_date=as_of,
            ),
        ]
        self.assertEqual(_active(self.engine.audit_records(parcel_shipments=unseen_exc).findings), [])

        # 2. Exact 49 CFR 378 180-day vs 181-day boundary
        # 2026-11-01 minus 180 days = 2026-05-05 (ACTIVE, 0 days remaining)
        # 2026-11-01 minus 181 days = 2026-05-04 (EXPIRED, -1 days remaining)
        day_180 = ParcelShipmentRecord(
            record_id="g2-frt-d180",
            carrier="UPS",
            invoice_number="UPS-D180",
            invoice_date=date(2026, 5, 5),
            tracking_number="1Z999D18000000001",
            service_level="Ground",
            ship_date=date(2026, 5, 1),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="RESIDENTIAL_SURCHARGE",
            billed_cents=595,
            destination_address_type="commercial_dock",
            commercial_verified=True,
            audit_as_of_date=as_of,
        )
        day_181 = ParcelShipmentRecord(
            record_id="g2-frt-d181",
            carrier="UPS",
            invoice_number="UPS-D181",
            invoice_date=date(2026, 5, 4),
            tracking_number="1Z999D18100000001",
            service_level="Ground",
            ship_date=date(2026, 5, 1),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="RESIDENTIAL_SURCHARGE",
            billed_cents=595,
            destination_address_type="commercial_dock",
            commercial_verified=True,
            audit_as_of_date=as_of,
        )
        r180 = _active(self.engine.audit_records(parcel_shipments=[day_180]).findings)
        r181 = _active(self.engine.audit_records(parcel_shipments=[day_181]).findings)
        self.assertEqual(len(r180), 1, f"Day-180 claim (on final statutory day) should remain active! {r180}")
        self.assertEqual(r181, [], f"Day-181 claim (past 180-day 49 CFR 378 bar) must be suppressed! {r181}")

    def test_rt_gen2_04_cloud_legacy_genuine_c4_price_drop_still_caught(self) -> None:
        """
        c4.2xlarge ($0.398/hr live AWS us-east-1) -> c6i.2xlarge ($0.340/hr live AWS us-east-1)
        is a REAL 14.57% hourly rate drop proven in live SQLite rate_cards.db!
        Must still be caught cleanly by CLOUD_LEGACY_GEN_COMPUTE!
        """
        rec = CloudUsageRecord(
            record_id="g2-cloud-c4",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0g2c4legacy000001",
            resource_name="legacy-c4-compute",
            service_code="AmazonEC2",
            usage_type="BoxUsage:c4.2xlarge",
            operation="RunInstances",
            sku_id="C42XL",
            region="us-east-1",
            instance_type="c4.2xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("400"),  # < 70% of 744h so SP doesn't fire; tests pure legacy rate drop
            usage_unit="Hrs",
            billed_cost_usd=Decimal("159.20"),
            effective_cost_usd=Decimal("159.20"),
            list_cost_usd=Decimal("159.20"),
            period_start=_dt(2026, 10, 1),
            period_end=_dt(2026, 10, 31, 23, 59),
            tags={"env": "prod"},
        )
        active = _active(self.engine.audit_records(cloud_records=[rec]).findings)
        leg = [f for f in active if f.rule_code == "CLOUD_LEGACY_GEN_COMPUTE"]
        self.assertEqual(len(leg), 1, f"Genuine c4.2xlarge -> c6i.2xlarge live rate drop was missed! {active}")
        self.assertGreater(leg[0].recoverable_cents, 2000)

    def test_rt_gen2_05_csv_bom_injection_and_xss_data_vbscript_uris(self) -> None:
        for payload in ("\ufeff=cmd|' /C calc'!A0", "\u00a0+1+1", "\r\n@SUM(1+1)"):
            cell = sanitize.sanitize_csv_cell(payload)
            self.assertTrue(
                cell.startswith("'"),
                f"sanitize_csv_cell failed to neutralize {payload!r} -> {cell!r}",
            )
            self.assertEqual(audit_csv_for_formula_injection(f"col\n\"{cell}\"\n", "bom.csv"), [])

        for xss in (
            '<a href="data:text/html,<script>alert(1)</script>">x</a>',
            '<a href="vbscript:msgbox(1)">x</a>',
            '<object data="evil.swf"></object>',
            '<details open ontoggle="alert(1)">',
        ):
            self.assertTrue(sanitize.contains_raw_xss(xss), f"contains_raw_xss missed {xss!r}")

    def test_rt_gen2_06_exact_100pct_precision_0pct_fpr_confusion_matrix(self) -> None:
        corpus = fx.build_mixed_adversarial_corpus()
        report = self.engine.audit_records(
            cloud_records=corpus["cloud_rows"],
            saas_seats=corpus["saas_seats"],
            saas_invoices=corpus["saas_invoices"],
            ap_transactions=corpus["ap_rows"],
            po_contracts=corpus["po_rates"],
            parcel_shipments=corpus["freight_rows"],
            statutory_lines=corpus["statutory_rows"],
        )
        active = _active(report.findings)
        expected_tps = list(corpus["expected_true_positives"])
        matched = set()
        fps = []
        for f in active:
            hay = f"{f.resource_or_reference_id} {f.provider_or_vendor} {f.title} {f.evidence}".lower()
            hit = False
            for idx, (ev, er, es) in enumerate(expected_tps):
                if f.vector == ev and f.rule_code == er and es.lower() in hay:
                    matched.add(idx)
                    hit = True
                    break
            if not hit:
                fps.append(f)

        tp = len(matched)
        fp = len(fps)
        fn = len(expected_tps) - tp
        tn = max(0, corpus["total_rows"] - len(expected_tps) - fp)
        precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
        fpr = (fp / (fp + tn) * 100.0) if (fp + tn) else 100.0
        recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0

        self.assertEqual(tp, 40)
        self.assertEqual(fp, 0, f"Unexpected FPs: {[(f.rule_code, f.resource_or_reference_id) for f in fps]}")
        self.assertEqual(fn, 0)
        self.assertEqual(precision, 100.0)
        self.assertEqual(fpr, 0.0)
        self.assertEqual(recall, 100.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
