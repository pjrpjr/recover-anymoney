"""Core unit tests for Vector 1: Cloud Infrastructure Waste & Rate Discrepancies."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, RateCardLoader, load_shared_rules
from recover_anymoney.schemas import CloudUsageRecord


def _cloud_rec(**kwargs) -> CloudUsageRecord:
    defaults = dict(
        record_id="test:2",
        provider="aws",
        source_format="aws_cur",
        account_id="acct-001",
        resource_id="res-001",
        resource_name="res-001",
        service_code="AmazonEC2",
        usage_type="",
        operation="",
        sku_id="SKU-1",
        region="us-east-1",
        instance_type="",
        storage_type="",
        pricing_term="OnDemand",
        charge_category="Usage",
        usage_quantity=Decimal("1"),
        usage_unit="Hrs",
        billed_cost_usd=Decimal("100.00"),
        effective_cost_usd=Decimal("100.00"),
        list_cost_usd=Decimal("100.00"),
        period_start=datetime(2026, 10, 1, tzinfo=timezone.utc),
        period_end=datetime(2026, 10, 31, 23, 59, tzinfo=timezone.utc),
        attachment_state="unknown",
        tags={},
        source_file="test.csv",
        source_row_number=2,
    )
    defaults.update(kwargs)
    return CloudUsageRecord(**defaults)


class TestVector1Cloud(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = load_shared_rules()
        self.loader = RateCardLoader(db_path=Path("/nonexistent/db"), browser_json_path=Path("/nonexistent/b.json"), rules=self.rules)
        self.engine = AuditEngine(rate_cards=self.loader, rules=self.rules)

    def test_unattached_ebs_and_backup_tag_exclusion(self) -> None:
        r_orphan = _cloud_rec(
            resource_id="vol-0123456789abcdef0",
            usage_type="EBS:VolumeUsage.gp2",
            storage_type="gp2",
            usage_quantity=Decimal("500"),
            billed_cost_usd=Decimal("50.00"),
            attachment_state="unattached",
            unattached_days=30,
        )
        r_protected = _cloud_rec(
            resource_id="vol-09999999999999999",
            usage_type="EBS:VolumeUsage.gp3",
            storage_type="gp3",
            usage_quantity=Decimal("500"),
            billed_cost_usd=Decimal("40.00"),
            attachment_state="unattached",
            unattached_days=45,
            tags={"backup": "immutable"},
        )
        rep = self.engine.audit_records(cloud_records=[r_orphan, r_protected])
        # Only orphan flagged, NOT protected immutable backup, AND no double count as gp2->gp3!
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "CLOUD_UNATTACHED_EBS")
        self.assertEqual(rep.findings[0].recoverable_cents, 5000)

    def test_gp2_to_gp3_upgrade_exact_math_and_iops(self) -> None:
        r_gp2 = _cloud_rec(
            resource_id="vol-0aaaaaaaabbbbbbbb",
            usage_type="EBS:VolumeUsage.gp2",
            storage_type="gp2",
            usage_quantity=Decimal("1000"),
            billed_cost_usd=Decimal("100.00"),
            attachment_state="attached",
        )
        rep = self.engine.audit_records(cloud_records=[r_gp2])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "CLOUD_GP2_TO_GP3")
        # 1000 GB * ($0.10 - $0.08) = $20.00 = 2000 cents
        self.assertEqual(rep.findings[0].recoverable_cents, 2000)

    def test_idle_nat_gateway_and_unassociated_eip(self) -> None:
        r_nat_idle = _cloud_rec(
            resource_id="nat-0123456789abcdef0",
            service_code="AmazonVPC",
            usage_type="USE1-NatGateway-Hours",
            operation="NatGateway",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("32.40"),
            bytes_processed_gb=Decimal("0"),
        )
        r_nat_active = _cloud_rec(
            resource_id="nat-09999999999999999",
            service_code="AmazonVPC",
            usage_type="USE1-NatGateway-Hours",
            operation="NatGateway",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("32.40"),
            bytes_processed_gb=Decimal("1250.5"),
        )
        r_eip = _cloud_rec(
            resource_id="eipalloc-0123456789abcdef0",
            usage_type="USE1-ElasticIP:IdleAddress",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("3.60"),
            attachment_state="unassociated",
        )
        rep = self.engine.audit_records(cloud_records=[r_nat_idle, r_nat_active, r_eip])
        self.assertEqual(len(rep.findings), 2)
        self.assertEqual(rep.total_recoverable_cents, 3600)

    def test_steady_state_ondemand_sp_vs_bursty_and_spot(self) -> None:
        r_steady = _cloud_rec(
            resource_id="i-01111111111111111",
            usage_type="BoxUsage:m6i.2xlarge",
            instance_type="m6i.2xlarge",
            pricing_term="OnDemand",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("276.48"),
            effective_cost_usd=Decimal("276.48"),
        )
        r_bursty = _cloud_rec(
            resource_id="i-02222222222222222",
            usage_type="BoxUsage:g5.2xlarge",
            instance_type="g5.2xlarge",
            pricing_term="OnDemand",
            usage_quantity=Decimal("80"),  # ~11% of month (<15%)
            billed_cost_usd=Decimal("97.00"),
            effective_cost_usd=Decimal("97.00"),
        )
        r_spot = _cloud_rec(
            resource_id="i-03333333333333333",
            usage_type="BoxUsage:m6i.2xlarge",
            instance_type="m6i.2xlarge",
            pricing_term="Spot",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("95.00"),
            effective_cost_usd=Decimal("95.00"),
        )
        r_ha = _cloud_rec(
            resource_id="i-04444444444444444",
            usage_type="BoxUsage:m6i.2xlarge",
            instance_type="m6i.2xlarge",
            pricing_term="OnDemand",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("276.48"),
            effective_cost_usd=Decimal("276.48"),
            tags={"ha": "standby"},
        )
        rep = self.engine.audit_records(cloud_records=[r_steady, r_bursty, r_spot, r_ha])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "CLOUD_ONDEMAND_SP_RI_GAP")
        self.assertEqual(rep.findings[0].resource_or_reference_id, "i-01111111111111111")

    def test_legacy_gen_compute_aws_and_azure(self) -> None:
        r_aws = _cloud_rec(
            resource_id="i-0legacyaws0000001",
            usage_type="BoxUsage:c4.2xlarge",
            instance_type="c4.2xlarge",
            pricing_term="SavingsPlan",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("200.00"),
            effective_cost_usd=Decimal("200.00"),
        )
        r_az = _cloud_rec(
            provider="azure",
            source_format="azure_cost",
            resource_id="/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
            usage_type="Virtual Machines:Dv2:D4 v2",
            instance_type="Standard_D4_v2",
            region="eastus",
            pricing_term="SavingsPlan",
            usage_quantity=Decimal("720"),
            billed_cost_usd=Decimal("240.00"),
            effective_cost_usd=Decimal("240.00"),
        )
        rep = self.engine.audit_records(cloud_records=[r_aws, r_az])
        self.assertEqual(len(rep.findings), 2)
        self.assertTrue(all(f.rule_code == "CLOUD_LEGACY_GEN_COMPUTE" for f in rep.findings))

    def test_internet_egress_vs_rds_cross_az_exclusion(self) -> None:
        r_egress = _cloud_rec(
            service_code="AWSDataTransfer",
            usage_type="USE1-DataTransfer-Out-Bytes",
            usage_quantity=Decimal("5000"),
            billed_cost_usd=Decimal("450.00"),
        )
        r_rds_az = _cloud_rec(
            service_code="AmazonRDS",
            usage_type="USE1-DataTransfer-Regional-Bytes",
            operation="Multi-AZ-Replication",
            usage_quantity=Decimal("10000"),
            billed_cost_usd=Decimal("200.00"),
        )
        rep = self.engine.audit_records(cloud_records=[r_egress, r_rds_az])
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_code, "CLOUD_EGRESS_VS_R2")
        self.assertEqual(rep.findings[0].recoverable_cents, 45000)

    def test_focus_and_gcp_format_auto_detection(self) -> None:
        from recover_anymoney.parsers import detect_csv_dataset_kind

        self.assertEqual(detect_csv_dataset_kind(["lineItem/UsageType", "lineItem/UnblendedCost"]), "aws_cur")
        self.assertEqual(detect_csv_dataset_kind(["ProviderName", "BilledCost", "ServiceName"]), "focus")
        self.assertEqual(detect_csv_dataset_kind(["MeterCategory", "MeterName", "CostInBillingCurrency"]), "azure_cost")
        self.assertEqual(detect_csv_dataset_kind(["service.description", "sku.id", "cost"]), "gcp_billing")


if __name__ == "__main__":
    unittest.main()
