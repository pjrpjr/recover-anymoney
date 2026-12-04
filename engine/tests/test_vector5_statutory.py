"""Core unit tests for Vector 5: Statutory & Arithmetic Discrepancies."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from pathlib import Path
import sys
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, load_shared_rules
from recover_anymoney.schemas import InvoiceLineRecord


class TestVector5Statutory(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditEngine(rules=load_shared_rules())

    def tearDown(self) -> None:
        self.engine.rate_cards.close()

    def test_line_item_arithmetic_penny_exact(self) -> None:
        recs = [
            # 10 * 19.99 = 199.90 - 10.00 + 0 = 189.90 expected vs 199.90 billed (+$10.00 overcharge)
            InvoiceLineRecord(
                "r:2", "Acme Hardware", "INV-1", date(2026, 10, 10), 1, "Switches",
                Decimal("10"), Decimal("19.99"), discount_cents=1000, tax_cents=0,
                billed_line_total_cents=19990,
            ),
            # Exact clean line: 3 * 0.10 = 0.30 (30 cents) — zero IEEE-754 false positive
            InvoiceLineRecord(
                "r:3", "Acme Hardware", "INV-1", date(2026, 10, 10), 2, "Cables",
                Decimal("3"), Decimal("0.10"), discount_cents=0, tax_cents=0,
                billed_line_total_cents=30,
            ),
        ]
        rep = self.engine.audit_records(statutory_lines=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "STAT_LINE_ITEM_ARITHMETIC")
        self.assertEqual(rep.findings[0].recoverable_cents, 1000)

    def test_tax_exempt_mischarges_and_cert_guard(self) -> None:
        recs = [
            # Valid tax-exempt entity with cert ID charged $85.00 tax
            InvoiceLineRecord(
                "r:2", "LabSupply", "INV-2", date(2026, 10, 12), 1, "Reagents",
                Decimal("10"), Decimal("100.00"), tax_cents=8500, billed_line_total_cents=108500,
                tax_exempt_entity=True, tax_exempt_cert_id="EXEMPT-CA-99881",
            ),
            # Tax-exempt flag true but missing cert ID -> suppressed
            InvoiceLineRecord(
                "r:3", "LabSupply", "INV-3", date(2026, 10, 12), 1, "Reagents",
                Decimal("10"), Decimal("100.00"), tax_cents=8500, billed_line_total_cents=108500,
                tax_exempt_entity=True, tax_exempt_cert_id="",
            ),
        ]
        rep = self.engine.audit_records(statutory_lines=recs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "STAT_TAX_EXEMPT_MISCHARGE")
        self.assertEqual(rep.findings[0].recoverable_cents, 8500)

    def test_49_cfr_378_180_day_claim_window_tracking(self) -> None:
        recs = [
            # Critical window: 170 days elapsed -> 10 days remaining
            InvoiceLineRecord(
                "r:2", "LTL Freight", "FRT-1", date(2026, 5, 14), 1, "Freight overcharge",
                Decimal("1"), Decimal("450.00"), billed_line_total_cents=45000,
                is_freight_overcharge=True, carrier_name="LTL Freight",
                tracking_or_pro_number="PRO-1001", carrier_invoice_date=date(2026, 5, 14),
                audit_as_of_date=date(2026, 10, 31),
            ),
            # Expired > 180 days (200 days elapsed -> suppressed)
            InvoiceLineRecord(
                "r:3", "LTL Freight", "FRT-2", date(2026, 4, 1), 1, "Expired freight overcharge",
                Decimal("1"), Decimal("450.00"), billed_line_total_cents=45000,
                is_freight_overcharge=True, carrier_name="LTL Freight",
                tracking_or_pro_number="PRO-OLD", carrier_invoice_date=date(2026, 4, 1),
                audit_as_of_date=date(2026, 10, 31),
            ),
        ]
        rep = self.engine.audit_records(statutory_lines=recs)
        self.assertEqual(len(rep.findings), 1)
        f = rep.findings[0]
        self.assertEqual(f.rule_code, "STAT_49CFR378_WINDOW")
        self.assertEqual(f.evidence["cfr_378_window"]["window_status"], "CRITICAL_<=14D")
        self.assertEqual(f.evidence["cfr_378_window"]["days_remaining"], 10)
        self.assertIn("49 CFR Part 378", f.evidence["statutory_citation"])


if __name__ == "__main__":
    unittest.main()
