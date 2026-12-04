#!/usr/bin/env python3
"""
Hostile Adversarial Red-Team Test Suite (40 Core Engine & E2E Tests) for WISH-V2-C01.

Combined with test_redteam_security_and_math.py (10 tests), provides 50 independent
hostile red-team tests attacking every false-positive trap, double-counting bug,
statutory claim window edge case, security injection vector, and Precision/Recall/FPR gate.
"""

from __future__ import annotations

import csv
import importlib
import inspect
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, List

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
ENGINE_PYTHON_DIR = EXPEDITION_ROOT / "engine" / "python"
REDTEAM_DIR = EXPEDITION_ROOT / "engine" / "tests" / "redteam"

for p in (str(ENGINE_PYTHON_DIR), str(REDTEAM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from recover_anymoney.engine import AuditEngine, load_shared_rules
from recover_anymoney.schemas import (
    ApTransactionRecord,
    CloudUsageRecord,
    InvoiceLineRecord,
    ParcelShipmentRecord,
    PoContractRate,
    RecoveryFinding,
    SaasInvoiceRecord,
    SaasSeatRecord,
)

import adversarial_fixtures as fx
from compliance_and_security_auditor import (
    CSV_INJECTION_PAYLOADS,
    SHELL_HCL_INJECTION_PAYLOADS,
    XSS_PAYLOADS,
    audit_csv_for_formula_injection,
    audit_remediation_script_for_injection,
    audit_text_for_raw_xss,
    audit_zero_upl_compliance,
)


def _dt(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


def _active_findings(findings: List[RecoveryFinding]) -> List[RecoveryFinding]:
    """Return non-suppressed findings with positive recoverable_cents (or active claims)."""
    return [f for f in findings if not f.suppressed and f.recoverable_cents > 0]


class BaseRedTeamTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_shared_rules()
        cls.engine = AuditEngine(rules=cls.rules)


# =============================================================================
# CATEGORY A: CLOUD FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES (11 TESTS)
# =============================================================================

class TestRedTeamCloudAdversarial(BaseRedTeamTestCase):

    def test_rt_cloud_01_ha_dr_warm_standby_ec2_nat_eip_suppressed(self) -> None:
        report = self.engine.audit_records(cloud_records=fx.cloud_ha_dr_warm_standby_records())
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"HA/DR warm-standby resources falsely flagged as waste: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in active]}",
        )

    def test_rt_cloud_02_immutable_backup_aws_backup_legal_hold_ebs_suppressed(self) -> None:
        report = self.engine.audit_records(cloud_records=fx.cloud_immutable_backup_ebs_records())
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"Immutable/AWS-Backup/Legal-Hold unattached EBS volumes falsely flagged for deletion: {[(f.rule_code, f.resource_or_reference_id) for f in active]}",
        )

    def test_rt_cloud_03_bursty_untagged_ml_gpu_and_batch_ec2_no_savings_plan(self) -> None:
        report = self.engine.audit_records(cloud_records=fx.cloud_bursty_ml_gpu_batch_records())
        sp_flags = [f for f in _active_findings(report.findings) if f.rule_code == "CLOUD_ONDEMAND_SP_RI_GAP"]
        self.assertEqual(
            sp_flags,
            [],
            f"Bursty ML GPU / ETL batch EC2 (<15% of month) falsely recommended for 1-yr Savings Plan: {[(f.resource_or_reference_id, f.evidence) for f in sp_flags]}",
        )

    def test_rt_cloud_04_already_covered_sp_and_ri_no_sp_or_legacy_flag(self) -> None:
        recs = [r for r in fx.cloud_covered_ri_sp_edp_spot_records() if r.pricing_term in {"SavingsPlan", "Reserved"}]
        # Also include a larger RI-locked legacy instance ($320/mo m5.4xlarge on 3yr Standard RI)
        # Engine MUST NOT recommend migrating an RI-locked instance off its committed family!
        recs.append(
            CloudUsageRecord(
                record_id="rt-cloud-cov-ri-large",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id="i-0d1b2c3d4e5f00099",
                resource_name="core-db-m5-4xl-3yr-ri",
                service_code="AmazonEC2",
                usage_type="BoxUsage:m5.4xlarge",
                operation="RunInstances",
                sku_id="M54XL",
                region="us-east-1",
                instance_type="m5.4xlarge",
                storage_type="",
                pricing_term="Reserved",
                charge_category="Usage",
                usage_quantity=Decimal("744"),
                usage_unit="Hrs",
                billed_cost_usd=Decimal("320.00"),
                effective_cost_usd=Decimal("320.00"),
                list_cost_usd=Decimal("571.39"),
                period_start=_dt(2026, 10, 1),
                period_end=_dt(2026, 10, 31, 23, 59),
                tags={"env": "prod"},
                source_file="redteam_cloud_cov.csv",
                source_row_number=99,
            )
        )
        report = self.engine.audit_records(cloud_records=recs)
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"Already-covered SP/RI compute falsely flagged (SP or RI-locked legacy migrate): {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in active]}",
        )

    def test_rt_cloud_05_edp_private_pricing_ondemand_term_no_sp_recommend(self) -> None:
        # Test BOTH live-SQLite SKU (AWS m6i.2xlarge) AND fallback-path SKU (GCP n2-standard-8 not in AWS/Azure DB!)
        # where effective_cost_usd is already 35% below list_cost_usd under Enterprise Discount Program (EDP)!
        recs = [r for r in fx.cloud_covered_ri_sp_edp_spot_records() if r.record_id == "rt-cloud-cov-edp"]
        recs.append(
            CloudUsageRecord(
                record_id="rt-cloud-cov-edp-gcp",
                provider="gcp",
                source_format="gcp_billing",
                account_id="gcp-prod-01",
                resource_id="gcp-vm-edp-001",
                resource_name="enterprise-edp-gcp-node",
                service_code="Compute Engine",
                usage_type="RunInstances",
                operation="RunInstances",
                sku_id="GCP-N2-8",
                region="us-central1",
                instance_type="n2-standard-8",
                storage_type="",
                pricing_term="OnDemand",
                charge_category="Usage",
                usage_quantity=Decimal("744"),
                usage_unit="Hrs",
                billed_cost_usd=Decimal("280.00"),
                effective_cost_usd=Decimal("182.00"),  # Already 35% EDP discount below list!
                list_cost_usd=Decimal("280.00"),
                period_start=_dt(2026, 10, 1),
                period_end=_dt(2026, 10, 31, 23, 59),
                tags={"env": "prod", "edp": "true"},
                source_file="redteam_cloud_cov.csv",
                source_row_number=100,
            )
        )
        report = self.engine.audit_records(cloud_records=recs)
        sp_flags = [f for f in _active_findings(report.findings) if f.rule_code == "CLOUD_ONDEMAND_SP_RI_GAP"]
        self.assertEqual(
            sp_flags,
            [],
            f"EDP 35%-discounted workload (pricing_term='OnDemand' in CUR/GCP) falsely recommended for 1-yr SP: {[(f.resource_or_reference_id, f.recoverable_cents, f.evidence) for f in sp_flags]}",
        )

    def test_rt_cloud_06_spot_instance_no_sp_or_legacy_flag(self) -> None:
        recs = [r for r in fx.cloud_covered_ri_sp_edp_spot_records() if r.pricing_term == "Spot"]
        report = self.engine.audit_records(cloud_records=recs)
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"Spot instance (already ~72% off OnDemand) falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in active]}",
        )

    def test_rt_cloud_07_rds_multiaz_and_inter_az_not_internet_egress(self) -> None:
        recs = [r for r in fx.cloud_rds_cross_az_vs_internet_egress_records() if r.charge_category == "Usage"]
        report = self.engine.audit_records(cloud_records=recs)
        egress_flags = [f for f in _active_findings(report.findings) if f.rule_code == "CLOUD_EGRESS_VS_R2"]
        self.assertEqual(
            egress_flags,
            [],
            f"Cross-AZ RDS Multi-AZ / inter-AZ traffic falsely flagged as Cloudflare R2 internet egress: {[(f.resource_or_reference_id, f.recoverable_cents) for f in egress_flags]}",
        )

    def test_rt_cloud_08_negative_credit_refund_rows_no_corruption(self) -> None:
        recs = [r for r in fx.cloud_rds_cross_az_vs_internet_egress_records() if r.charge_category == "Credit"]
        report = self.engine.audit_records(cloud_records=recs)
        self.assertEqual(_active_findings(report.findings), [])
        self.assertGreaterEqual(report.total_recoverable_cents, 0)

    def test_rt_cloud_09_cold_hdd_st1_not_gp2_and_active_nat_not_idle(self) -> None:
        recs = [r for r in fx.cloud_storage_and_nat_edge_records() if r.record_id in {"rt-cloud-st1", "rt-cloud-nat-active"}]
        report = self.engine.audit_records(cloud_records=recs)
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"Cold HDD st1 or active 420GB NAT Gateway falsely flagged: {[(f.rule_code, f.resource_or_reference_id) for f in active]}",
        )

    def test_rt_cloud_10_unattached_gp2_no_double_counting_over_100pct(self) -> None:
        recs = [r for r in fx.cloud_storage_and_nat_edge_records() if r.record_id == "rt-cloud-unatt-gp2"]
        report = self.engine.audit_records(cloud_records=recs)
        active = _active_findings(report.findings)
        # Must flag as unattached EBS ($100.00 = 10000 cents), NOT double-count gp2->gp3 (+$20 = 120% recovery!)
        self.assertTrue(any(f.rule_code == "CLOUD_UNATTACHED_EBS" for f in active))
        total_for_vol = sum(f.recoverable_cents for f in active if f.resource_or_reference_id == "vol-0f1b2c3d4e5f00003")
        self.assertLessEqual(
            total_for_vol,
            10_000,
            f"DOUBLE COUNTING BUG: Unattached gp2 volume billed $100.00 claimed ${total_for_vol/100:.2f} (>100% of bill) across {[f.rule_code for f in active]}!",
        )

    def test_rt_cloud_11_legacy_m5_equal_price_to_m6i_no_phantom_dollars(self) -> None:
        """
        In AWS us-east-1, m5.2xlarge ($0.384/hr) and m6i.2xlarge ($0.384/hr) have IDENTICAL
        hourly list prices ($0.00 direct billing rate delta).
        An objective billing-reconciliation workpaper MUST NOT claim phantom dollar savings
        from a fabricated 'estimated penalty bps' when the official SKU rate delta is $0.00!
        """
        rec = CloudUsageRecord(
            record_id="rt-cloud-m5-eq",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-09998888777766661",
            resource_name="app-m5-equal-price",
            service_code="AmazonEC2",
            usage_type="BoxUsage:m5.2xlarge",
            operation="RunInstances",
            sku_id="M52XLUSE1",
            region="us-east-1",
            instance_type="m5.2xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("400"),  # 400h = 53.8% of 744h (<70% SP cutoff), $153.60 (> $10 phantom delta)
            usage_unit="Hrs",
            billed_cost_usd=Decimal("153.60"),
            effective_cost_usd=Decimal("153.60"),
            list_cost_usd=Decimal("153.60"),
            period_start=_dt(2026, 10, 1),
            period_end=_dt(2026, 10, 31, 23, 59),
            tags={"env": "prod"},
            source_file="redteam_m5.csv",
            source_row_number=1,
        )
        report = self.engine.audit_records(cloud_records=[rec])
        leg_flags = [f for f in _active_findings(report.findings) if f.rule_code == "CLOUD_LEGACY_GEN_COMPUTE"]
        self.assertEqual(
            leg_flags,
            [],
            f"PHANTOM SAVINGS BUG: m5.2xlarge ($0.384/hr) vs m6i.2xlarge ($0.384/hr) has $0.00 official rate delta yet claimed {[(f.recoverable_cents, f.evidence) for f in leg_flags]}!",
        )


# =============================================================================
# CATEGORY B: SAAS FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES (8 TESTS)
# =============================================================================

class TestRedTeamSaasAdversarial(BaseRedTeamTestCase):

    def test_rt_saas_01_parental_and_medical_leave_not_zombie(self) -> None:
        recs = [r for r in fx.saas_false_positive_seat_records() if r.record_id.startswith("rt-saas-leave")]
        # Also test medical_leave explicitly
        recs.append(
            SaasSeatRecord(
                record_id="rt-saas-leave-3",
                vendor="Linear",
                workspace_id="ws-prod",
                user_email="sarah.patel@acme.io",
                employee_id="EMP-109",
                employment_status="medical_leave",
                termination_date=None,
                last_active_date=date(2026, 6, 1),
                audit_as_of_date=date(2026, 11, 1),
                seat_tier="Plus",
                monthly_cost_cents=1400,
                source_file="redteam_saas.csv",
                source_row_number=99,
            )
        )
        report = self.engine.audit_records(saas_seats=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Employees on parental/medical leave falsely flagged: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_02_legal_hold_archived_terminated_seat_not_revoked(self) -> None:
        recs = [r for r in fx.saas_false_positive_seat_records() if r.record_id.startswith("rt-saas-legalhold")]
        report = self.engine.audit_records(saas_seats=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Legal-hold archived mailbox falsely flagged for revocation (spoliation risk!): {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_03_multi_workspace_admin_prod_staging_not_duplicate(self) -> None:
        recs = [r for r in fx.saas_false_positive_seat_records() if r.record_id.startswith("rt-saas-admin")]
        report = self.engine.audit_records(saas_seats=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Legitimate multi-workspace admin@ across prod+staging falsely flagged: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_04_prorated_mid_month_workspace_migration_not_duplicate(self) -> None:
        recs = [r for r in fx.saas_false_positive_seat_records() if r.record_id.startswith("rt-saas-prorate")]
        report = self.engine.audit_records(saas_seats=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Mid-month prorated workspace migration seats falsely flagged as duplicates: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_05_service_account_bot_not_zombie(self) -> None:
        recs = [r for r in fx.saas_false_positive_seat_records() if r.record_id.startswith("rt-saas-bot")]
        report = self.engine.audit_records(saas_seats=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Service account / CI bot falsely flagged as zombie seat: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_06_intentional_tier_upgrade_not_silent_hike(self) -> None:
        invs = [r for r in fx.saas_false_positive_invoice_records() if r.record_id.startswith("rt-inv-tier")]
        report = self.engine.audit_records(saas_invoices=invs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Intentional tier upgrade (Pro -> Enterprise) falsely flagged as silent price hike: {[(f.rule_code, f.title) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_07_implicit_short_cycle_proration_not_silent_hike(self) -> None:
        invs = [r for r in fx.saas_false_positive_invoice_records() if r.record_id.startswith("rt-inv-pror")]
        report = self.engine.audit_records(saas_invoices=invs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Implicit 12-day prorated invoice -> full month falsely flagged as silent price hike: {[(f.rule_code, f.recoverable_cents, f.evidence) for f in _active_findings(report.findings)]}",
        )

    def test_rt_saas_08_monthly_to_annual_cadence_switch_and_tp_no_double_count(self) -> None:
        # Part 1: Monthly ($20/mo) -> Annual ($216/yr = $18/mo) MUST NOT flag as hike!
        invs = [r for r in fx.saas_false_positive_invoice_records() if r.record_id.startswith("rt-inv-cadence")]
        report = self.engine.audit_records(saas_invoices=invs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Monthly ($20/mo) -> Annual ($216/yr = $18/mo) discount falsely flagged as silent price hike: {[(f.rule_code, f.recoverable_cents, f.evidence) for f in _active_findings(report.findings)]}",
        )

        # Part 2: Terminated user inactive for 100 days MUST be flagged ONCE (not double-counted as both offboarded AND zombie!)
        term_seat = SaasSeatRecord(
            record_id="rt-saas-tp-term",
            vendor="Zendesk",
            workspace_id="ws-support",
            user_email="left.long.ago@acme.io",
            employee_id="EMP-TERM-9",
            employment_status="terminated",
            termination_date=date(2026, 7, 1),
            last_active_date=date(2026, 6, 30),
            audit_as_of_date=date(2026, 11, 1),
            seat_tier="Suite Pro",
            monthly_cost_cents=11500,
            legal_hold=False,
            source_file="tp_saas.csv",
            source_row_number=1,
        )
        r2 = self.engine.audit_records(saas_seats=[term_seat])
        active2 = _active_findings(r2.findings)
        self.assertEqual(len(active2), 1, f"Terminated inactive user double-counted or missed: {[f.rule_code for f in active2]}")
        self.assertEqual(active2[0].rule_code, "SAAS_POST_OFFBOARDING_SEAT")
        self.assertEqual(active2[0].recoverable_cents, 11500)


# =============================================================================
# CATEGORY C: AP FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES (8 TESTS)
# =============================================================================

class TestRedTeamApAdversarial(BaseRedTeamTestCase):

    def test_rt_ap_01_recurring_monthly_retainers_without_flag_not_duplicate(self) -> None:
        recs = [r for r in fx.ap_false_positive_records() if r.record_id.startswith("rt-ap-rent")]
        # Also test a Feb early weekend payment (Jan 31 -> Feb 24 = 24 days apart!)
        recs.extend([
            ApTransactionRecord(
                record_id="rt-ap-ins-1",
                vendor_id="V-INS",
                vendor_name="Chubb Commercial Insurance",
                invoice_number="POL-2026-01",
                invoice_date=date(2026, 1, 31),
                payment_date=date(2026, 1, 31),
                due_date=date(2026, 2, 1),
                amount_cents=450000,
                payment_channel="ACH",
                memo="Commercial GL Jan",
                is_recurring_contract=False,
                status="paid",
                source_file="redteam_ap.csv",
                source_row_number=50,
            ),
            ApTransactionRecord(
                record_id="rt-ap-ins-2",
                vendor_id="V-INS",
                vendor_name="Chubb Commercial Insurance",
                invoice_number="POL-2026-02",
                invoice_date=date(2026, 2, 24),
                payment_date=date(2026, 2, 24),
                due_date=date(2026, 3, 1),
                amount_cents=450000,
                payment_channel="ACH",
                memo="Commercial GL Feb",
                is_recurring_contract=False,
                status="paid",
                source_file="redteam_ap.csv",
                source_row_number=51,
            ),
        ])
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Legitimate monthly retainers falsely flagged as AP duplicates: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_02_milestone_installment_invoices_not_fuzzy_duplicate(self) -> None:
        recs = [r for r in fx.ap_false_positive_records() if r.record_id.startswith("rt-ap-mile")]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Milestone/installment invoices (INV-500-1/2, INV-600-1/2) falsely flagged as fuzzy duplicates: {[(f.rule_code, f.resource_or_reference_id, f.title) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_03_reversed_duplicate_with_same_inv_credit_memo_netted(self) -> None:
        # +4200 + 4200 - 4200 = net +4200 (1x valid payment, $0 recoverable!)
        recs = [r for r in fx.ap_false_positive_records() if r.record_id in {"rt-ap-cm-1", "rt-ap-cm-2", "rt-ap-cm-3"}]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Already-credited duplicate (2x +$4200 paired with 1x -$4200 credit memo) falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_04_reversed_duplicate_with_distinct_cm_doc_number_netted(self) -> None:
        # +3500 (ACH) + 3500 (CARD) on INV-889 + -3500 on CM-889 referencing INV-889 -> $0 recoverable!
        recs = [r for r in fx.ap_false_positive_records() if r.record_id in {"rt-ap-cm-4", "rt-ap-cm-5", "rt-ap-cm-6"}]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Duplicate already refunded via separate credit memo doc number CM-889 falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_05_same_day_distinct_branch_po_bol_not_duplicate(self) -> None:
        recs = [r for r in fx.ap_false_positive_records() if r.record_id.startswith("rt-ap-branch")]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Same-day shipments to distinct branches/POs/BOLs falsely flagged as duplicates: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_06_voided_or_cancelled_invoice_not_double_paid(self) -> None:
        recs = [r for r in fx.ap_false_positive_records() if r.record_id.startswith("rt-ap-void")]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Voided check + reissued ACH falsely flagged as double payment: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_07_split_partial_payments_not_duplicate(self) -> None:
        recs = [
            ApTransactionRecord(
                record_id="rt-ap-split-1",
                vendor_id="V-MACH",
                vendor_name="Precision CNC Equipment",
                invoice_number="INV-777",
                invoice_date=date(2026, 8, 1),
                payment_date=date(2026, 8, 2),
                due_date=date(2026, 8, 31),
                amount_cents=500000,
                payment_channel="WIRE",
                po_number="PO-CNC-777",
                memo="Partial payment 1 of 2 (50% deposit on $10,000 INV-777)",
                status="paid",
                source_file="redteam_ap.csv",
                source_row_number=60,
            ),
            ApTransactionRecord(
                record_id="rt-ap-split-2",
                vendor_id="V-MACH",
                vendor_name="Precision CNC Equipment",
                invoice_number="INV-777",
                invoice_date=date(2026, 8, 1),
                payment_date=date(2026, 8, 18),
                due_date=date(2026, 8, 31),
                amount_cents=500000,
                payment_channel="WIRE",
                po_number="PO-CNC-777",
                memo="Partial payment 2 of 2 (final 50% balance on $10,000 INV-777)",
                status="paid",
                source_file="redteam_ap.csv",
                source_row_number=61,
            ),
        ]
        report = self.engine.audit_records(ap_transactions=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Legitimate 50%/50% split partial payments on single invoice falsely flagged as exact duplicate: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_ap_08_genuine_exact_fuzzy_dual_channel_and_po_overcharge_caught(self) -> None:
        # Anti-gaming TP test: verify all 4 real AP error types ARE accurately caught!
        po_rates = [
            PoContractRate(
                vendor_id="V-TP-PO",
                vendor_name="Apex Steel Supply",
                po_number="PO-TP-100",
                item_sku="BEAM-10",
                contract_unit_price_cents=10000,
                effective_start=date(2026, 1, 1),
                effective_end=date(2026, 12, 31),
            )
        ]
        txs = [
            # Exact duplicate ($1,200)
            ApTransactionRecord("tp1", "V-1", "Alpha Corp", "INV-1001", date(2026, 9, 1), date(2026, 9, 2), None, 120000, payment_channel="ACH", status="paid"),
            ApTransactionRecord("tp2", "V-1", "Alpha Corp", "INV-1001", date(2026, 9, 1), date(2026, 9, 5), None, 120000, payment_channel="ACH", status="paid"),
            # Fuzzy duplicate ($2,400)
            ApTransactionRecord("tp3", "V-2", "Beta Logistics", "INV-2002", date(2026, 9, 3), date(2026, 9, 4), None, 240000, payment_channel="ACH", status="paid"),
            ApTransactionRecord("tp4", "V-2", "Beta Logistics", "INV2002-DUP", date(2026, 9, 6), date(2026, 9, 7), None, 240000, payment_channel="ACH", status="paid"),
            # Dual channel ACH + CARD ($3,600)
            ApTransactionRecord("tp5", "V-3", "Gamma Services", "INV-3003", date(2026, 9, 10), date(2026, 9, 11), None, 360000, payment_channel="ACH", status="paid"),
            ApTransactionRecord("tp6", "V-3", "Gamma Services", "CARD-3003", date(2026, 9, 12), date(2026, 9, 12), None, 360000, payment_channel="CARD", status="paid"),
            # PO overcharge: 10 units * ($125 - $100) = $250
            ApTransactionRecord("tp7", "V-TP-PO", "Apex Steel Supply", "INV-4004", date(2026, 9, 15), date(2026, 9, 20), None, 125000, payment_channel="ACH", po_number="PO-TP-100", item_sku="BEAM-10", quantity=Decimal("10"), unit_price_cents=12500, status="paid"),
        ]
        report = self.engine.audit_records(ap_transactions=txs, po_contracts=po_rates)
        rules_found = {f.rule_code for f in _active_findings(report.findings)}
        self.assertTrue(
            {"AP_EXACT_DUPLICATE", "AP_FUZZY_INVOICE_DUPLICATE", "AP_DUAL_CHANNEL_DOUBLE_PAY", "AP_PO_CONTRACT_OVERCHARGE"}.issubset(rules_found),
            f"Missing true positive AP detections! Found only: {rules_found}",
        )
        self.assertEqual(report.total_recoverable_cents, 120000 + 240000 + 360000 + 25000)


# =============================================================================
# CATEGORY D: FREIGHT / PARCEL / STATUTORY FALSE-POSITIVE TRAPS (9 TESTS)
# =============================================================================

class TestRedTeamFreightAndStatutoryAdversarial(BaseRedTeamTestCase):

    def test_rt_freight_01_weather_force_majeure_act_of_god_freetext_not_gsr(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id in {"rt-frt-wx-1", "rt-frt-fm-1"}]
        report = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Weather / Force Majeure / Act of God free-text delays falsely flagged for GSR: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_freight_02_receiver_closed_bad_address_customs_freetext_not_gsr(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id in {"rt-frt-rc-1", "rt-frt-ba-1", "rt-frt-ch-1"}]
        report = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Receiver Closed / Bad Address / Customs Hold delays falsely flagged for GSR: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_freight_03_peak_holiday_gsr_suspension_windows_suppressed(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id == "rt-frt-peak-1"]
        # Add FedEx Black Friday Nov 28, 2026 late Priority Overnight (audited Dec 2, 2026)
        recs.append(
            ParcelShipmentRecord(
                record_id="rt-frt-peak-2",
                carrier="FEDEX",
                invoice_number="FDX-PEAK-26",
                invoice_date=date(2026, 11, 30),
                tracking_number="794644799999",
                service_level="Priority Overnight",
                ship_date=date(2026, 11, 27),
                guaranteed_delivery_date=_dt(2026, 11, 28, 10, 30),
                actual_delivery_date=_dt(2026, 11, 30, 14, 0),
                delay_exception_code="NONE",
                manifest_status="delivered",
                first_scan_date=date(2026, 11, 27),
                billed_cents=6800,
                audit_as_of_date=date(2026, 12, 2),
                source_file="redteam_freight.csv",
                source_row_number=88,
            )
        )
        report = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Peak holiday GSR suspension window deliveries falsely flagged: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_freight_04_custom_negotiated_dim_divisors_166_194_honored(self) -> None:
        # Part 1: Valid negotiated 166 (24 lb), 194 (20 lb), and actual > DIM (30 lb) -> 0 FP!
        valid_recs = [
            r
            for r in fx.freight_false_positive_records()
            if r.record_id in {"rt-frt-dim166", "rt-frt-dim194", "rt-frt-actual-gt-dim"}
        ]
        report = self.engine.audit_records(parcel_shipments=valid_recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Valid custom DIM divisor (166/194) or actual>DIM weight falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.evidence) for f in _active_findings(report.findings)]}",
        )

        # Part 2: Carrier ignores contract divisor 166 and bills 28 lb (divisor 139) -> MUST flag exact 4 lb overcharge!
        tp_dim = ParcelShipmentRecord(
            record_id="rt-frt-dim166-tp",
            carrier="UPS",
            invoice_number="UPS-TP-DIM",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999DIM166000001",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("10"),
            billed_weight_lb=Decimal("28"),
            length_in=Decimal("20"),
            width_in=Decimal("16"),
            height_in=Decimal("12"),
            contract_dim_divisor=166,  # Expected 24 lb -> 4 lb overcharge * $1.50/lb = $6.00 (600 cents)
            billed_cents=4200,
            rate_per_lb_cents=150,
            audit_as_of_date=date(2026, 3, 25),
            source_file="redteam_freight.csv",
            source_row_number=90,
        )
        r2 = self.engine.audit_records(parcel_shipments=[tp_dim])
        active2 = _active_findings(r2.findings)
        self.assertEqual(len(active2), 1)
        self.assertEqual(active2[0].rule_code, "FREIGHT_DIM_WEIGHT_ERROR")
        self.assertEqual(active2[0].recoverable_cents, 600)

    def test_rt_freight_05_already_credited_tracking_netted_zero(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id in {"rt-frt-cred-1", "rt-frt-cred-2"}]
        report = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Already-credited tracking number (+$48.50 / -$48.50) falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_freight_06_home_office_llc_and_unverified_commercial_not_misclass(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id in {"rt-frt-home-llc", "rt-frt-unver-comm"}]
        report = self.engine.audit_records(parcel_shipments=recs)
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Home-office LLC or unverified commercial address falsely flagged for residential surcharge refund: {[(f.rule_code, f.resource_or_reference_id) for f in _active_findings(report.findings)]}",
        )

    def test_rt_freight_07_expired_gsr_15day_and_usps_ground_not_claimable(self) -> None:
        recs = [r for r in fx.freight_false_positive_records() if r.record_id in {"rt-frt-expired-gsr", "rt-frt-usps-ground"}]
        report = self.engine.audit_records(parcel_shipments=recs)
        active = _active_findings(report.findings)
        self.assertEqual(
            active,
            [],
            f"Expired (>15d) UPS GSR or non-guaranteed USPS Ground Advantage falsely counted as active recoverable dollars: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in active]}",
        )

    def test_rt_stat_01_fractional_tolerance_discount_undercharge_nocert_not_flagged(self) -> None:
        report = self.engine.audit_records(statutory_lines=fx.statutory_false_positive_records())
        self.assertEqual(
            _active_findings(report.findings),
            [],
            f"Valid fractional rounding / discount / undercharge / missing-cert tax falsely flagged: {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in _active_findings(report.findings)]}",
        )

    def test_rt_stat_02_49cfr378_180day_expired_vs_active_window_tracking(self) -> None:
        as_of = date(2026, 11, 1)
        expired_freight = InvoiceLineRecord(
            record_id="rt-stat-cfr-exp",
            vendor_name="Old LTL Freight Inc",
            invoice_number="LTL-OLD-195",
            invoice_date=date(2026, 4, 15),
            line_number=1,
            description="LTL overcharge past 180-day 49 CFR 378 window",
            quantity=Decimal("1"),
            unit_price_usd=Decimal("400.00"),
            billed_line_total_cents=55000,  # $150 overcharge, 200 days old -> EXPIRED!
            is_freight_overcharge=True,
            carrier_name="Old LTL Freight Inc",
            tracking_or_pro_number="PRO-999111",
            carrier_invoice_date=date(2026, 4, 15),
            audit_as_of_date=as_of,
        )
        active_freight = InvoiceLineRecord(
            record_id="rt-stat-cfr-act",
            vendor_name="Active LTL Freight Inc",
            invoice_number="LTL-ACT-170",
            invoice_date=date(2026, 5, 15),
            line_number=1,
            description="LTL overcharge within 180-day 49 CFR 378 window (10 days left)",
            quantity=Decimal("1"),
            unit_price_usd=Decimal("400.00"),
            billed_line_total_cents=55000,  # $150 overcharge, 170 days old -> CRITICAL_<=14D!
            is_freight_overcharge=True,
            carrier_name="Active LTL Freight Inc",
            tracking_or_pro_number="PRO-999222",
            carrier_invoice_date=date(2026, 5, 15),
            audit_as_of_date=as_of,
        )
        r_exp = self.engine.audit_records(statutory_lines=[expired_freight])
        # Expired (>180d) 49 CFR 378 freight overcharge is STATUTORILY TIME-BARRED:
        # Engine MUST NOT claim active recoverable dollars under ANY rule (neither STAT_49CFR378_WINDOW nor STAT_LINE_ITEM_ARITHMETIC)!
        exp_active = _active_findings(r_exp.findings)
        self.assertEqual(
            exp_active,
            [],
            f"TIME-BARRED (>180d) 49 CFR 378 freight overcharge still counted as active recoverable cash: {[(f.rule_code, f.recoverable_cents, f.evidence) for f in exp_active]}",
        )

        # Also check V4 Freight duplicate/DIM/residential overcharge past 180-day 49 CFR 378 window!
        expired_v4 = ParcelShipmentRecord(
            record_id="rt-frt-cfr378-exp",
            carrier="UPS",
            invoice_number="UPS-OLD-200D",
            invoice_date=date(2026, 4, 10),  # 205 days before 2026-11-01 -> EXPIRED >180d!
            tracking_number="1Z999OLD180000001",
            service_level="Ground",
            ship_date=date(2026, 4, 5),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="RESIDENTIAL_SURCHARGE",
            billed_cents=595,
            destination_address_type="commercial_dock",
            commercial_verified=True,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=95,
        )
        r_v4_exp = self.engine.audit_records(parcel_shipments=[expired_v4])
        self.assertEqual(
            _active_findings(r_v4_exp.findings),
            [],
            f"TIME-BARRED (>180d) V4 Freight claim under 49 CFR 378 still counted as active recoverable dollars: {[(f.rule_code, f.recoverable_cents, f.evidence) for f in _active_findings(r_v4_exp.findings)]}",
        )

        # Active 170-day 49 CFR 378 freight claim must yield exactly $150.00 recoverable with 49 CFR 378 citation & CRITICAL_<=14D!
        r_act = self.engine.audit_records(statutory_lines=[active_freight])
        self.assertEqual(r_act.total_recoverable_cents, 15000)
        cfr_findings = [f for f in r_act.findings if "378" in str(f.evidence)]
        self.assertGreaterEqual(len(cfr_findings), 1, f"Active 170-day 49 CFR 378 citation missing! Findings: {r_act.findings}")
        self.assertIn("CRITICAL_<=14D", str(cfr_findings))


# =============================================================================
# CATEGORY E: E2E WORKPAPER COMPILER SECURITY, COMPLIANCE & PARSER RESILIENCE
# =============================================================================

class TestRedTeamEndToEndSecurityAndCompliance(BaseRedTeamTestCase):

    def _compile_workpaper_pack(self, report: Any, out_dir: Path) -> Path:
        """Invoke WorkpaperCompiler dynamically regardless of exact helper wrapper name."""
        wc_mod = importlib.import_module("recover_anymoney.workpaper_compiler")
        if hasattr(wc_mod, "WorkpaperCompiler"):
            compiler = wc_mod.WorkpaperCompiler(rules=self.rules) if "rules" in inspect.signature(wc_mod.WorkpaperCompiler).parameters else wc_mod.WorkpaperCompiler()
            for method_name in ("compile", "compile_pack", "compile_workpaper_pack", "generate"):
                if hasattr(compiler, method_name):
                    getattr(compiler, method_name)(report, out_dir)
                    return out_dir
        for fn_name in ("compile_workpaper_pack", "compile_pack"):
            if hasattr(wc_mod, fn_name):
                getattr(wc_mod, fn_name)(report, out_dir)
                return out_dir
        self.fail("Could not locate WorkpaperCompiler compile entrypoint in recover_anymoney.workpaper_compiler")
        return out_dir

    def test_rt_e2e_workpaper_csv_injection_xss_terraform_shell_hardening(self) -> None:
        """
        Feed hostile CSV formula injections, XSS payloads, and Terraform/Shell command
        injections through AuditEngine -> WorkpaperCompiler and audit EVERY generated file!
        """
        month_start = _dt(2026, 10, 1)
        month_end = _dt(2026, 10, 31, 23, 59)

        # Malicious cloud records targeting Terraform (.tf) and Shell (.sh) remediation scripts
        hostile_cloud = [
            CloudUsageRecord(
                record_id="sec-cloud-1",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=SHELL_HCL_INJECTION_PAYLOADS[0],  # vol-...; rm -rf /tmp/pwn
                resource_name=XSS_PAYLOADS[0],  # <img src=x onerror=alert(1)>
                service_code="AmazonEC2",
                usage_type="EBS:VolumeUsage.gp2",
                operation="CreateVolume-Gp2",
                sku_id="EBSGP2",
                region="us-east-1",
                instance_type="",
                storage_type="gp2",
                pricing_term="OnDemand",
                charge_category="Usage",
                usage_quantity=Decimal("1000"),
                usage_unit="GB-Mo",
                billed_cost_usd=Decimal("100.00"),
                effective_cost_usd=Decimal("100.00"),
                list_cost_usd=Decimal("100.00"),
                period_start=month_start,
                period_end=month_end,
                attachment_state="unattached",
                unattached_days=45,
                tags={"env": "dev"},
                source_file="hostile.csv",
                source_row_number=1,
            ),
            CloudUsageRecord(
                record_id="sec-cloud-2",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=SHELL_HCL_INJECTION_PAYLOADS[3],  # HCL breakout null_resource
                resource_name=CSV_INJECTION_PAYLOADS[0],  # =cmd|' /C calc'!A0
                service_code="AmazonVPC",
                usage_type="NatGateway-Hours",
                operation="NatGateway",
                sku_id="NATUSE1",
                region="us-east-1",
                instance_type="",
                storage_type="",
                pricing_term="OnDemand",
                charge_category="Usage",
                usage_quantity=Decimal("744"),
                usage_unit="Hrs",
                billed_cost_usd=Decimal("33.48"),
                effective_cost_usd=Decimal("33.48"),
                list_cost_usd=Decimal("33.48"),
                period_start=month_start,
                period_end=month_end,
                attachment_state="associated",
                bytes_processed_gb=Decimal("0"),
                tags={},
                source_file="hostile.csv",
                source_row_number=2,
            ),
        ]

        # Malicious AP records with CSV injection + XSS in vendor name & invoice number
        hostile_ap = [
            ApTransactionRecord(
                record_id="sec-ap-1",
                vendor_id="V-EVIL",
                vendor_name="=cmd|' /C calc'!A0 <img src=x onerror=alert(1)>",
                invoice_number="@SUM(1+1)*cmd|' /C calc'!A0",
                invoice_date=date(2026, 10, 5),
                payment_date=date(2026, 10, 6),
                due_date=date(2026, 11, 4),
                amount_cents=500000,
                payment_channel="ACH",
                memo="\n=HYPERLINK(\"https://evil.invalid\",\"pwn\") <script>alert(1)</script>",
                status="paid",
                source_file="hostile_ap.csv",
                source_row_number=1,
            ),
            ApTransactionRecord(
                record_id="sec-ap-2",
                vendor_id="V-EVIL",
                vendor_name="=cmd|' /C calc'!A0 <img src=x onerror=alert(1)>",
                invoice_number="@SUM(1+1)*cmd|' /C calc'!A0",
                invoice_date=date(2026, 10, 5),
                payment_date=date(2026, 10, 8),
                due_date=date(2026, 11, 4),
                amount_cents=500000,
                payment_channel="ACH",
                memo="+1+1+cmd|' /C calc'!A0 \"><svg/onload=alert(1)>",
                status="paid",
                source_file="hostile_ap.csv",
                source_row_number=2,
            ),
        ]

        # Malicious Freight record with CSV injection in tracking / carrier
        hostile_freight = [
            ParcelShipmentRecord(
                record_id="sec-frt-1",
                carrier="UPS",
                invoice_number="=1+1",
                invoice_date=date(2026, 10, 27),
                tracking_number="=cmd|' /C calc'!A0",
                service_level="Next Day Air",
                ship_date=date(2026, 10, 22),
                guaranteed_delivery_date=_dt(2026, 10, 23, 10, 30),
                actual_delivery_date=_dt(2026, 10, 24, 15, 0),
                delay_exception_code="NONE",
                manifest_status="delivered",
                first_scan_date=date(2026, 10, 22),
                billed_cents=7500,
                audit_as_of_date=date(2026, 11, 1),
                source_file="hostile_frt.csv",
                source_row_number=1,
            )
        ]

        report = self.engine.audit_records(
            cloud_records=hostile_cloud,
            ap_transactions=hostile_ap,
            parcel_shipments=hostile_freight,
        )
        self.assertGreater(len(_active_findings(report.findings)), 0, "Hostile findings failed to generate")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "workpaper_pack"
            self._compile_workpaper_pack(report, out_dir)
            generated_files = sorted(p for p in out_dir.rglob("*") if p.is_file())
            self.assertGreater(len(generated_files), 0, "WorkpaperCompiler generated no files!")

            sec_issues = []
            for gf in generated_files:
                text = gf.read_text(encoding="utf-8", errors="replace")
                ext = gf.suffix.lower()
                if ext == ".csv":
                    sec_issues.extend(audit_csv_for_formula_injection(text, gf.name))
                elif ext in {".md", ".html", ".htm", ".txt"}:
                    sec_issues.extend(audit_text_for_raw_xss(text, gf.name))
                elif ext == ".tf":
                    sec_issues.extend(audit_remediation_script_for_injection(text, "terraform", gf.name))
                elif ext == ".sh":
                    sec_issues.extend(audit_remediation_script_for_injection(text, "shell", gf.name))

            self.assertEqual(
                sec_issues,
                [],
                f"CRITICAL SECURITY VULNERABILITIES in compiled Workpaper Pack: {sec_issues}",
            )

    def test_rt_e2e_workpaper_zero_upl_zero_custody_attestation_audit(self) -> None:
        corpus = fx.build_mixed_adversarial_corpus()
        report = self.engine.audit_records(
            cloud_records=corpus["cloud_rows"][:50],
            saas_seats=corpus["saas_seats"][-10:],
            ap_transactions=corpus["ap_rows"][-12:],
            po_contracts=corpus["po_rates"],
            parcel_shipments=corpus["freight_rows"][-10:],
            statutory_lines=corpus["statutory_rows"][-10:],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "workpaper_pack"
            self._compile_workpaper_pack(report, out_dir)
            combined_docs = []
            violations = []
            for gf in sorted(out_dir.rglob("*")):
                if gf.is_file() and gf.suffix.lower() in {".md", ".txt"}:
                    txt = gf.read_text(encoding="utf-8", errors="replace")
                    combined_docs.append(txt)
                    violations.extend(audit_zero_upl_compliance(txt, gf.name, require_disclaimers=False))
            self.assertEqual(violations, [], f"Zero-UPL / Custody / Contingency violations: {violations}")
            # At least the combined pack must contain mandatory Zero-UPL / self-submission disclaimers
            full_text = "\n".join(combined_docs)
            self.assertEqual(
                audit_zero_upl_compliance(full_text, "workpaper_pack_combined", require_disclaimers=True),
                [],
            )

    def test_rt_e2e_adversarial_csv_parser_resilience_and_nan_inf_safety(self) -> None:
        """
        Feed malformed CSVs (empty file, NaN/Infinity amounts, BOM header, bad dates)
        through AuditEngine.audit_files(...) — must NEVER crash or produce non-integer cents!
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            p_empty = Path(tmpdir) / "empty.csv"
            p_empty.write_text("", encoding="utf-8")

            p_dirty_ap = Path(tmpdir) / "dirty_ap.csv"
            with p_dirty_ap.open("w", encoding="utf-8-sig", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["vendor_id", "vendor_name", "invoice_number", "invoice_date", "payment_date", "amount", "payment_channel", "status"])
                w.writerow(["V1", "Dirty Vendor", "INV-NAN", "2026-10-01", "2026-10-02", "NaN", "ACH", "paid"])
                w.writerow(["V2", "Inf Vendor", "INV-INF", "2026-10-01", "2026-10-02", "Infinity", "ACH", "paid"])
                w.writerow(["V3", "NegInf Vendor", "INV-NINF", "2026-10-01", "2026-10-02", "-Infinity", "ACH", "paid"])
                w.writerow(["V4", "Paren Vendor", "INV-NEG", "2026-10-01", "2026-10-02", "($250.00)", "CREDIT_MEMO", "credit_memo"])

            report = self.engine.audit_files([p_empty, p_dirty_ap])
            self.assertIsInstance(report.total_recoverable_cents, int)
            self.assertGreaterEqual(report.total_recoverable_cents, 0)


# =============================================================================
# CATEGORY F: END-TO-END 2,500+ ROW PRECISION / FPR / RECALL BENCHMARK GATE
# =============================================================================

class TestRedTeamPrecisionFprRecallGate(BaseRedTeamTestCase):

    def test_rt_gate_combined_2500_row_precision_98_fpr_1_recall_95(self) -> None:
        corpus = fx.build_mixed_adversarial_corpus()
        self.assertGreaterEqual(corpus["total_rows"], 2400)

        report = self.engine.audit_records(
            cloud_records=corpus["cloud_rows"],
            saas_seats=corpus["saas_seats"],
            saas_invoices=corpus["saas_invoices"],
            ap_transactions=corpus["ap_rows"],
            po_contracts=corpus["po_rates"],
            parcel_shipments=corpus["freight_rows"],
            statutory_lines=corpus["statutory_rows"],
        )

        active = _active_findings(report.findings)
        expected_tps = list(corpus["expected_true_positives"])

        matched_tp_indices = set()
        false_positives: List[RecoveryFinding] = []

        for f in active:
            matched = False
            haystack = f"{f.resource_or_reference_id} {f.provider_or_vendor} {f.title} {f.evidence}".lower()
            for idx, (exp_vec, exp_rule, exp_sub) in enumerate(expected_tps):
                if f.vector == exp_vec and f.rule_code == exp_rule and exp_sub.lower() in haystack:
                    matched_tp_indices.add(idx)
                    matched = True
                    break
            if not matched:
                false_positives.append(f)

        tp = len(matched_tp_indices)
        fp = len(false_positives)
        fn = len(expected_tps) - tp
        # True negatives = total clean + trap non-TP items (total_rows - expected_tp_count - fp)
        total_negatives = max(1, corpus["total_rows"] - len(expected_tps))
        tn = max(0, total_negatives - fp)

        precision = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
        recall = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
        fpr = (fp / (fp + tn) * 100.0) if (fp + tn) > 0 else 100.0

        missed_tps = [expected_tps[i] for i in range(len(expected_tps)) if i not in matched_tp_indices]
        fp_summary = [(f.vector, f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in false_positives[:15]]

        summary = (
            f"\n[RED-TEAM ADVERSARIAL BENCHMARK GATE]\n"
            f"  Total Rows: {corpus['total_rows']}\n"
            f"  TP={tp} / {len(expected_tps)}, FP={fp}, FN={fn}, TN={tn}\n"
            f"  Precision = {precision:.2f}% (target >= 98.00%)\n"
            f"  FPR       = {fpr:.4f}% (target < 1.00%)\n"
            f"  Recall    = {recall:.2f}% (target >= 95.00%)\n"
            f"  False Positives ({fp}): {fp_summary}\n"
            f"  Missed TPs ({fn}): {missed_tps[:10]}\n"
        )

        self.assertGreaterEqual(precision, 98.0, f"PRECISION GATE FAILED!{summary}")
        self.assertLess(fpr, 1.0, f"FPR GATE FAILED!{summary}")
        self.assertGreaterEqual(recall, 95.0, f"RECALL GATE FAILED!{summary}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
