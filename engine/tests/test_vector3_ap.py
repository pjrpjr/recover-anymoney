"""Core unit tests for Vector 3: AP Duplicate Vendor Invoices & PO Contract Overcharges."""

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
from recover_anymoney.schemas import ApTransactionRecord, PoContractRate


class TestVector3Ap(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditEngine(rules=load_shared_rules())

    def tearDown(self) -> None:
        self.engine.rate_cards.close()

    def test_exact_duplicate_and_credit_memo_netting(self) -> None:
        txs = [
            # Genuine exact duplicate
            ApTransactionRecord("r:2", "V1", "Apex Co", "INV-1001", date(2026, 10, 5), date(2026, 10, 6), None, 250000),
            ApTransactionRecord("r:3", "V1", "Apex Co", "INV-1001", date(2026, 10, 5), date(2026, 10, 9), None, 250000),
            # Already reversed via negative credit memo (must NOT flag)
            ApTransactionRecord("r:4", "V2", "Beta Co", "INV-2002", date(2026, 10, 5), date(2026, 10, 6), None, 100000),
            ApTransactionRecord("r:5", "V2", "Beta Co", "INV-2002", date(2026, 10, 6), date(2026, 10, 7), None, 100000),
            ApTransactionRecord("r:6", "V2", "Beta Co", "INV-2002", date(2026, 10, 8), date(2026, 10, 8), None, -100000, payment_channel="CREDIT_MEMO", status="credit_memo"),
        ]
        rep = self.engine.audit_records(ap_transactions=txs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "AP_EXACT_DUPLICATE")
        self.assertEqual(rep.findings[0].recoverable_cents, 250000)

    def test_fuzzy_duplicate_vs_milestones_and_retainers(self) -> None:
        txs = [
            # Fuzzy duplicate: INV-001042 vs INV1042-DUP
            ApTransactionRecord("r:2", "V1", "FreightOps", "INV-001042", date(2026, 10, 10), date(2026, 10, 11), None, 180000),
            ApTransactionRecord("r:3", "V1", "FreightOps", "INV1042-DUP", date(2026, 10, 14), date(2026, 10, 15), None, 180000),
            # Milestone installments INV-500-1 & INV-500-2 (must NOT flag)
            ApTransactionRecord("r:4", "V2", "DesignCo", "INV-500-1", date(2026, 10, 1), date(2026, 10, 2), None, 500000, memo="Milestone 1"),
            ApTransactionRecord("r:5", "V2", "DesignCo", "INV-500-2", date(2026, 10, 15), date(2026, 10, 16), None, 500000, memo="Milestone 2"),
            # Monthly recurring retainer spaced 30 days apart (must NOT flag)
            ApTransactionRecord("r:6", "V3", "AuditLLP", "AUD-SEP", date(2026, 9, 1), date(2026, 9, 2), None, 400000, memo="Monthly retainer", is_recurring_contract=True),
            ApTransactionRecord("r:7", "V3", "AuditLLP", "AUD-OCT", date(2026, 10, 1), date(2026, 10, 2), None, 400000, memo="Monthly retainer", is_recurring_contract=True),
        ]
        rep = self.engine.audit_records(ap_transactions=txs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "AP_FUZZY_INVOICE_DUPLICATE")
        self.assertEqual(rep.findings[0].recoverable_cents, 180000)

    def test_dual_channel_double_pay_vs_distinct_branches(self) -> None:
        txs = [
            # Genuine dual-channel double payment (CARD + ACH)
            ApTransactionRecord("r:2", "V1", "AgencyX", "B-1", date(2026, 10, 10), date(2026, 10, 10), None, 95000, payment_channel="CARD"),
            ApTransactionRecord("r:3", "V1", "AgencyX", "B-2", date(2026, 10, 10), date(2026, 10, 13), None, 95000, payment_channel="ACH"),
            # Same-day shipments to distinct branches with distinct BOLs (must NOT flag)
            ApTransactionRecord("r:4", "V2", "DistCo", "D-1", date(2026, 10, 10), date(2026, 10, 10), None, 72000, payment_channel="CARD", po_number="PO-1", bol_number="BOL-1", branch_or_location="NYC"),
            ApTransactionRecord("r:5", "V2", "DistCo", "D-2", date(2026, 10, 10), date(2026, 10, 10), None, 72000, payment_channel="ACH", po_number="PO-2", bol_number="BOL-2", branch_or_location="LAX"),
        ]
        rep = self.engine.audit_records(ap_transactions=txs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "AP_DUAL_CHANNEL_DOUBLE_PAY")
        self.assertEqual(rep.findings[0].recoverable_cents, 95000)

    def test_po_contract_unit_price_overcharge(self) -> None:
        contracts = [
            PoContractRate("V1", "PartsInc", "PO-900", "WIDGET-A", 1250, date(2026, 1, 1), date(2026, 12, 31)),
        ]
        txs = [
            # Billed $14.00/unit vs contracted $12.50/unit x 200 units = $300.00 (30000 cents) overcharge
            ApTransactionRecord(
                "r:2", "V1", "PartsInc", "INV-9001", date(2026, 10, 10), date(2026, 10, 12), None,
                280000, po_number="PO-900", item_sku="WIDGET-A", quantity=Decimal("200"), unit_price_cents=1400,
            ),
            # Compliant invoice at exact contracted price ($12.50)
            ApTransactionRecord(
                "r:3", "V1", "PartsInc", "INV-9002", date(2026, 10, 15), date(2026, 10, 17), None,
                125000, po_number="PO-900", item_sku="WIDGET-A", quantity=Decimal("100"), unit_price_cents=1250,
            ),
        ]
        rep = self.engine.audit_records(ap_transactions=txs, po_contracts=contracts)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "AP_PO_CONTRACT_OVERCHARGE")
        self.assertEqual(rep.findings[0].recoverable_cents, 30000)

    def test_ap_void_and_reversed_status_ignored(self) -> None:
        txs = [
            ApTransactionRecord("r:2", "V1", "SupplyCo", "INV-77", date(2026, 10, 1), date(2026, 10, 2), None, 50000, status="paid"),
            ApTransactionRecord("r:3", "V1", "SupplyCo", "INV-77", date(2026, 10, 1), date(2026, 10, 2), None, 50000, status="void"),
        ]
        rep = self.engine.audit_records(ap_transactions=txs)
        self.assertEqual(len(rep.findings), 0)


if __name__ == "__main__":
    unittest.main()
