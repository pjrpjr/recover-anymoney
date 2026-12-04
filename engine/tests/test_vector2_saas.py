"""Core unit tests for Vector 2: SaaS Seat Creep & Silent Renewal Hikes."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import sys
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, load_shared_rules
from recover_anymoney.schemas import SaasInvoiceRecord, SaasSeatRecord


class TestVector2Saas(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditEngine(rules=load_shared_rules())

    def tearDown(self) -> None:
        self.engine.rate_cards.close()

    def test_post_offboarding_and_legal_hold_exclusion(self) -> None:
        s_term = SaasSeatRecord(
            record_id="s:2", vendor="Salesforce", workspace_id="ws-1", user_email="ex@corp.io",
            employee_id="E1", employment_status="terminated", termination_date=date(2026, 8, 1),
            last_active_date=date(2026, 7, 30), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Enterprise", monthly_cost_cents=15000,
        )
        s_hold = SaasSeatRecord(
            record_id="s:3", vendor="Google Workspace", workspace_id="ws-1", user_email="hold@corp.io",
            employee_id="E2", employment_status="terminated", termination_date=date(2026, 6, 1),
            last_active_date=date(2026, 5, 30), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Vault", monthly_cost_cents=1800, legal_hold=True,
        )
        rep = self.engine.audit_records(saas_seats=[s_term, s_hold])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "SAAS_POST_OFFBOARDING_SEAT")
        self.assertEqual(rep.findings[0].recoverable_cents, 15000)

    def test_zombie_seat_and_on_leave_exclusion(self) -> None:
        s_zombie = SaasSeatRecord(
            record_id="s:2", vendor="Figma", workspace_id="ws-1", user_email="sleep@corp.io",
            employee_id="E1", employment_status="active", termination_date=None,
            last_active_date=date(2026, 7, 15), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Org", monthly_cost_cents=4500,
        )
        s_leave = SaasSeatRecord(
            record_id="s:3", vendor="Figma", workspace_id="ws-1", user_email="leave@corp.io",
            employee_id="E2", employment_status="on_leave", termination_date=None,
            last_active_date=date(2026, 6, 1), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Org", monthly_cost_cents=4500,
        )
        rep = self.engine.audit_records(saas_seats=[s_zombie, s_leave])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "SAAS_ZOMBIE_SEAT")
        self.assertEqual(rep.findings[0].recoverable_cents, 4500)

    def test_duplicate_seat_and_cross_env_admin_exclusion(self) -> None:
        dup1 = SaasSeatRecord(
            record_id="s:2", vendor="Notion", workspace_id="ws-eng", user_email="alex@corp.io",
            employee_id="E1", employment_status="active", termination_date=None,
            last_active_date=date(2026, 10, 29), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Business", monthly_cost_cents=2000, workspace_env="prod", billing_period="2026-10",
        )
        dup2 = SaasSeatRecord(
            record_id="s:3", vendor="Notion", workspace_id="ws-ops", user_email="alex@corp.io",
            employee_id="E1", employment_status="active", termination_date=None,
            last_active_date=date(2026, 10, 28), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Business", monthly_cost_cents=2000, workspace_env="prod", billing_period="2026-10",
        )
        adm_prod = SaasSeatRecord(
            record_id="s:4", vendor="Datadog", workspace_id="dd-prod", user_email="admin@corp.io",
            employee_id="E9", employment_status="active", termination_date=None,
            last_active_date=date(2026, 10, 30), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Enterprise", monthly_cost_cents=3100, role="admin", workspace_env="prod", billing_period="2026-10",
        )
        adm_stg = SaasSeatRecord(
            record_id="s:5", vendor="Datadog", workspace_id="dd-stg", user_email="admin@corp.io",
            employee_id="E9", employment_status="active", termination_date=None,
            last_active_date=date(2026, 10, 30), audit_as_of_date=date(2026, 10, 31),
            seat_tier="Enterprise", monthly_cost_cents=3100, role="admin", workspace_env="staging", billing_period="2026-10",
        )
        rep = self.engine.audit_records(saas_seats=[dup1, dup2, adm_prod, adm_stg])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "SAAS_DUPLICATE_SEAT")
        self.assertEqual(rep.findings[0].recoverable_cents, 2000)

    def test_silent_renewal_hike_vs_intentional_tier_upgrade(self) -> None:
        invs = [
            # Silent hike: same Enterprise tier, $50 -> $60 (+20%) x 100 seats = $1,000 variance
            SaasInvoiceRecord("i:2", "AcmeCRM", "C-1", date(2025, 10, 1), date(2026, 9, 30), "Enterprise", 100, 5000, 500000),
            SaasInvoiceRecord("i:3", "AcmeCRM", "C-1", date(2026, 10, 1), date(2027, 9, 30), "Enterprise", 100, 6000, 600000, is_renewal=True),
            # Intentional tier upgrade: Pro ($20) -> Enterprise ($45) — must NOT flag!
            SaasInvoiceRecord("i:4", "BetaApp", "C-2", date(2025, 10, 1), date(2026, 9, 30), "Pro", 50, 2000, 100000),
            SaasInvoiceRecord("i:5", "BetaApp", "C-2", date(2026, 10, 1), date(2027, 9, 30), "Enterprise", 50, 4500, 225000, is_renewal=True),
        ]
        rep = self.engine.audit_records(saas_invoices=invs)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "SAAS_SILENT_RENEWAL_HIKE")
        self.assertEqual(rep.findings[0].recoverable_cents, 100000)


if __name__ == "__main__":
    unittest.main()
