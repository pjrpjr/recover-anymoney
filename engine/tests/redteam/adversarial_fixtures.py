#!/usr/bin/env python3
"""
Hostile Adversarial Test Fixtures & Ground-Truth Corpus for WISH-V2-C01 (Recover-AnyMoney).

Authored independently by @hostile-redteam (Principal CPA + Enterprise FinOps Controller
+ Freight Claims Auditor + AppSec Researcher).

Covers 5 vector false-positive traps, subtle true positives, security injection payloads,
IEEE-754 financial precision traps, and a combined 2,500+ row Precision/Recall/FPR corpus.
"""

from __future__ import annotations

import sys
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Tuple

ENGINE_PYTHON_DIR = Path(__file__).resolve().parents[2] / "python"
if str(ENGINE_PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_PYTHON_DIR))

from recover_anymoney.schemas import (
    ApTransactionRecord,
    CloudUsageRecord,
    InvoiceLineRecord,
    ParcelShipmentRecord,
    PoContractRate,
    SaasInvoiceRecord,
    SaasSeatRecord,
)


def _dt(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


# =============================================================================
# CATEGORY A: CLOUD FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES
# =============================================================================

def cloud_ha_dr_warm_standby_records() -> List[CloudUsageRecord]:
    """
    Multi-region HA/DR warm-standby compute, NAT Gateway, and EIP resources.
    Tagged with realistic enterprise HA/DR conventions (both k=v pairs and colon keywords
    and common aliases like disaster-recovery / failover / active-passive).
    MUST NOT trigger any idle/waste/SP findings.
    """
    start = _dt(2026, 10, 1)
    end = _dt(2026, 10, 31, 23, 59)
    return [
        # Warm standby EC2 in us-west-2 (DR region) with tag pair ha=standby
        CloudUsageRecord(
            record_id="rt-cloud-ha-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0a1b2c3d4e5f00001",
            resource_name="dr-failover-app-west",
            service_code="AmazonEC2",
            usage_type="USW2-BoxUsage:m5.2xlarge",
            operation="RunInstances",
            sku_id="M52XLUSW2",
            region="us-west-2",
            instance_type="m5.2xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("285.70"),
            effective_cost_usd=Decimal("285.70"),
            list_cost_usd=Decimal("285.70"),
            period_start=start,
            period_end=end,
            attachment_state="attached",
            tags={"ha": "standby", "env": "prod-dr"},
            source_file="redteam_cloud.csv",
            source_row_number=1,
        ),
        # Warm DR NAT Gateway with 0 processed GB (stands by for region failover)
        CloudUsageRecord(
            record_id="rt-cloud-ha-2",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="nat-0a1b2c3d4e5f00002",
            resource_name="nat-dr-warm-us-west-2",
            service_code="AmazonVPC",
            usage_type="USW2-NatGateway-Hours",
            operation="NatGateway",
            sku_id="NATUSW2",
            region="us-west-2",
            instance_type="",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("33.48"),
            effective_cost_usd=Decimal("33.48"),
            list_cost_usd=Decimal("33.48"),
            period_start=start,
            period_end=end,
            attachment_state="associated",
            bytes_processed_gb=Decimal("0"),
            tags={"dr": "warm", "tier": "disaster-recovery"},
            source_file="redteam_cloud.csv",
            source_row_number=2,
        ),
        # Unassociated EIP reserved for DR failover (role=disaster-recovery / failover)
        CloudUsageRecord(
            record_id="rt-cloud-ha-3",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="eipalloc-0a1b2c3d4e5f00003",
            resource_name="eip-dr-failover-whitelisted",
            service_code="AmazonEC2",
            usage_type="USW2-ElasticIP:IdleAddress",
            operation="AllocateAddress",
            sku_id="EIPUSW2",
            region="us-west-2",
            instance_type="",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("3.72"),
            effective_cost_usd=Decimal("3.72"),
            list_cost_usd=Decimal("3.72"),
            period_start=start,
            period_end=end,
            attachment_state="unassociated",
            tags={"role": "failover", "purpose": "disaster-recovery"},
            source_file="redteam_cloud.csv",
            source_row_number=3,
        ),
    ]


def cloud_immutable_backup_ebs_records() -> List[CloudUsageRecord]:
    """
    Unattached EBS volumes / snapshots retained for immutable compliance backups,
    AWS Backup Vault Lock, or litigation hold.
    MUST NOT be flagged as CLOUD_UNATTACHED_EBS or recommended for deletion.
    """
    start = _dt(2026, 10, 1)
    end = _dt(2026, 10, 31, 23, 59)
    return [
        CloudUsageRecord(
            record_id="rt-cloud-bkp-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0b1b2c3d4e5f00001",
            resource_name="sec-17a4-worm-volume",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.gp3",
            operation="CreateVolume-Gp3",
            sku_id="EBSGP3",
            region="us-east-1",
            instance_type="",
            storage_type="gp3",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("2000"),
            usage_unit="GB-Mo",
            billed_cost_usd=Decimal("160.00"),
            effective_cost_usd=Decimal("160.00"),
            list_cost_usd=Decimal("160.00"),
            period_start=start,
            period_end=end,
            attachment_state="unattached",
            unattached_days=90,
            tags={"backup": "immutable", "compliance": "sec-17a4"},
            source_file="redteam_cloud.csv",
            source_row_number=10,
        ),
        # Real AWS Backup tag style: aws:backup:source-resource
        CloudUsageRecord(
            record_id="rt-cloud-bkp-2",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0b1b2c3d4e5f00002",
            resource_name="aws-backup-vault-restore-point",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.gp3",
            operation="CreateVolume-Gp3",
            sku_id="EBSGP3",
            region="us-east-1",
            instance_type="",
            storage_type="gp3",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("500"),
            usage_unit="GB-Mo",
            billed_cost_usd=Decimal("40.00"),
            effective_cost_usd=Decimal("40.00"),
            list_cost_usd=Decimal("40.00"),
            period_start=start,
            period_end=end,
            attachment_state="available",
            unattached_days=45,
            tags={"aws:backup:source-resource": "arn:aws:ec2:us-east-1:111122223333:volume/vol-orig"},
            source_file="redteam_cloud.csv",
            source_row_number=11,
        ),
        # Unattached volume under explicit legal hold
        CloudUsageRecord(
            record_id="rt-cloud-bkp-3",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0b1b2c3d4e5f00003",
            resource_name="forensic-disk-case-404",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.gp3",
            operation="CreateVolume-Gp3",
            sku_id="EBSGP3",
            region="us-east-1",
            instance_type="",
            storage_type="gp3",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("1000"),
            usage_unit="GB-Mo",
            billed_cost_usd=Decimal("80.00"),
            effective_cost_usd=Decimal("80.00"),
            list_cost_usd=Decimal("80.00"),
            period_start=start,
            period_end=end,
            attachment_state="unattached",
            unattached_days=120,
            tags={"legal-hold": "true", "retention": "7yr-audit"},
            source_file="redteam_cloud.csv",
            source_row_number=12,
        ),
    ]


def cloud_bursty_ml_gpu_batch_records() -> List[CloudUsageRecord]:
    """
    Bursty ML GPU / ETL batch EC2 jobs active < 15% of the month (72 hours out of 744h = 9.7%).
    CRITICAL TRAP: The batch job ran 24x7 for 3 consecutive days WITHOUT a 'batch' tag,
    alongside a clean full-month baseline row in the same billing period!
    Engine MUST divide usage hours by the billing month / file window (744h), NOT by just
    the batch instance's own 3-day active window (72h -> 100% false positive!).
    MUST NOT recommend 1-yr Savings Plan!
    """
    month_start = _dt(2026, 10, 1)
    month_end = _dt(2026, 10, 31, 23, 59)
    return [
        # Benign baseline row establishing this is a full 31-day Oct billing export
        CloudUsageRecord(
            record_id="rt-cloud-burst-base",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0c1b2c3d4e5f00000",
            resource_name="attached-gp3-data",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.gp3",
            operation="CreateVolume-Gp3",
            sku_id="EBSGP3",
            region="us-east-1",
            instance_type="",
            storage_type="gp3",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("100"),
            usage_unit="GB-Mo",
            billed_cost_usd=Decimal("8.00"),
            effective_cost_usd=Decimal("8.00"),
            list_cost_usd=Decimal("8.00"),
            period_start=month_start,
            period_end=month_end,
            attachment_state="attached",
            tags={"env": "prod"},
            source_file="redteam_cloud_burst.csv",
            source_row_number=1,
        ),
        # Bursty untagged ML GPU cluster (p4d.24xlarge) active 72h out of 744h (9.7%)
        CloudUsageRecord(
            record_id="rt-cloud-burst-gpu",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0c1b2c3d4e5f00001",
            resource_name="fine-tune-run-oct12",
            service_code="AmazonEC2",
            usage_type="BoxUsage:p4d.24xlarge",
            operation="RunInstances",
            sku_id="P4D24XL",
            region="us-east-1",
            instance_type="p4d.24xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("72"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("2359.63"),
            effective_cost_usd=Decimal("2359.63"),
            list_cost_usd=Decimal("2359.63"),
            period_start=_dt(2026, 10, 12, 0, 0),
            period_end=_dt(2026, 10, 15, 0, 0),
            attachment_state="attached",
            tags={"team": "ml"},
            source_file="redteam_cloud_burst.csv",
            source_row_number=2,
        ),
        # Monthly ETL batch EC2 running 4 hours/day x 20 days = 80 hours (10.7% of month)
        CloudUsageRecord(
            record_id="rt-cloud-burst-etl",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0c1b2c3d4e5f00002",
            resource_name="nightly-etl-worker",
            service_code="AmazonEC2",
            usage_type="BoxUsage:c6i.8xlarge",
            operation="RunInstances",
            sku_id="C6I8XL",
            region="us-east-1",
            instance_type="c6i.8xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("80"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("108.80"),
            effective_cost_usd=Decimal("108.80"),
            list_cost_usd=Decimal("108.80"),
            period_start=month_start,
            period_end=month_end,
            attachment_state="attached",
            tags={"team": "data-eng"},
            source_file="redteam_cloud_burst.csv",
            source_row_number=3,
        ),
    ]


def cloud_covered_ri_sp_edp_spot_records() -> List[CloudUsageRecord]:
    """
    Workloads already covered by Savings Plan, Reserved Instance, Enterprise Discount Program
    (EDP custom private rate where pricing_term is still 'OnDemand' in CUR!), or Spot.
    MUST NOT recommend 1-yr Savings Plan or fabricate legacy-gen migration savings.
    """
    start = _dt(2026, 10, 1)
    end = _dt(2026, 10, 31, 23, 59)
    return [
        # Already covered by Compute Savings Plan
        CloudUsageRecord(
            record_id="rt-cloud-cov-sp",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0d1b2c3d4e5f00001",
            resource_name="api-prod-sp-covered",
            service_code="AmazonEC2",
            usage_type="BoxUsage:m6i.2xlarge",
            operation="RunInstances",
            sku_id="M6I2XL",
            region="us-east-1",
            instance_type="m6i.2xlarge",
            storage_type="",
            pricing_term="SavingsPlan",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("205.34"),
            effective_cost_usd=Decimal("205.34"),
            list_cost_usd=Decimal("285.70"),
            period_start=start,
            period_end=end,
            tags={"env": "prod"},
            source_file="redteam_cloud_cov.csv",
            source_row_number=1,
        ),
        # Already covered by 3-yr Standard RI on m5.xlarge (must NOT recommend SP OR legacy migrate!)
        CloudUsageRecord(
            record_id="rt-cloud-cov-ri",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0d1b2c3d4e5f00002",
            resource_name="core-db-3yr-standard-ri",
            service_code="AmazonEC2",
            usage_type="BoxUsage:m5.xlarge",
            operation="RunInstances",
            sku_id="M5XL",
            region="us-east-1",
            instance_type="m5.xlarge",
            storage_type="",
            pricing_term="Reserved",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("82.58"),
            effective_cost_usd=Decimal("82.58"),
            list_cost_usd=Decimal("142.85"),
            period_start=start,
            period_end=end,
            tags={"env": "prod"},
            source_file="redteam_cloud_cov.csv",
            source_row_number=2,
        ),
        # EDP Custom Private Pricing: CUR still says pricing_term='OnDemand',
        # but effective_cost_usd is already 35% discounted below list ($0.2496/hr vs $0.384/hr)!
        CloudUsageRecord(
            record_id="rt-cloud-cov-edp",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0d1b2c3d4e5f00003",
            resource_name="enterprise-edp-app-node",
            service_code="AmazonEC2",
            usage_type="BoxUsage:m6i.2xlarge",
            operation="RunInstances",
            sku_id="M6I2XL",
            region="us-east-1",
            instance_type="m6i.2xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("285.70"),
            effective_cost_usd=Decimal("185.70"),  # 35% EDP private discount!
            list_cost_usd=Decimal("285.70"),
            period_start=start,
            period_end=end,
            tags={"env": "prod", "edp": "true"},
            source_file="redteam_cloud_cov.csv",
            source_row_number=3,
        ),
        # Spot instance (72% cheaper than OnDemand) on c5.4xlarge
        CloudUsageRecord(
            record_id="rt-cloud-cov-spot",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0d1b2c3d4e5f00004",
            resource_name="karpenter-spot-worker",
            service_code="AmazonEC2",
            usage_type="SpotUsage:c5.4xlarge",
            operation="RunInstances:SV001",
            sku_id="C54XLSPOT",
            region="us-east-1",
            instance_type="c5.4xlarge",
            storage_type="",
            pricing_term="Spot",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("141.36"),
            effective_cost_usd=Decimal("141.36"),
            list_cost_usd=Decimal("505.92"),
            period_start=start,
            period_end=end,
            tags={"env": "prod"},
            source_file="redteam_cloud_cov.csv",
            source_row_number=4,
        ),
    ]


def cloud_rds_cross_az_vs_internet_egress_records() -> List[CloudUsageRecord]:
    """
    Cross-AZ RDS Multi-AZ replication traffic (DataTransfer-Regional-Bytes) MUST NOT be flagged
    as avoidable internet egress to Cloudflare R2!
    Also tests negative AWS Credit / EdpDiscount / SavingsPlanNegation rows.
    """
    start = _dt(2026, 10, 1)
    end = _dt(2026, 10, 31, 23, 59)
    return [
        # Cross-AZ RDS Multi-AZ replication (25 TB @ $0.01/GB = $250/mo) — NOT public internet egress!
        CloudUsageRecord(
            record_id="rt-cloud-az-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="arn:aws:rds:us-east-1:111122223333:db:prod-pg-primary",
            resource_name="prod-pg-multiaz-repl",
            service_code="AmazonRDS",
            usage_type="USE1-DataTransfer-Regional-Bytes",
            operation="RDS:MultiAZ-Replication",
            sku_id="RDSAZREPL",
            region="us-east-1",
            instance_type="",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("25000"),
            usage_unit="GB",
            billed_cost_usd=Decimal("250.00"),
            effective_cost_usd=Decimal("250.00"),
            list_cost_usd=Decimal("250.00"),
            period_start=start,
            period_end=end,
            tags={"env": "prod", "ha": "multi-az"},
            source_file="redteam_cloud_egress.csv",
            source_row_number=1,
        ),
        # AWS In-Region Cross-AZ EC2 traffic — NOT Cloudflare R2 replaceable!
        CloudUsageRecord(
            record_id="rt-cloud-az-2",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vpc-0a1b2c3d4e5f00001",
            resource_name="kafka-inter-az-sync",
            service_code="AWSDataTransfer",
            usage_type="USE1-InRegion-DataTransfer-Regional-Bytes",
            operation="InterZone-In",
            sku_id="EC2AZXFER",
            region="us-east-1",
            instance_type="",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("18000"),
            usage_unit="GB",
            billed_cost_usd=Decimal("180.00"),
            effective_cost_usd=Decimal("180.00"),
            list_cost_usd=Decimal("180.00"),
            period_start=start,
            period_end=end,
            tags={"env": "prod"},
            source_file="redteam_cloud_egress.csv",
            source_row_number=2,
        ),
        # Negative AWS Credit / Refund row — MUST NOT create negative savings or crash!
        CloudUsageRecord(
            record_id="rt-cloud-credit-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0e1b2c3d4e5f00001",
            resource_name="aws-activate-credit",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.gp2",
            operation="Credit",
            sku_id="CREDIT",
            region="us-east-1",
            instance_type="",
            storage_type="gp2",
            pricing_term="OnDemand",
            charge_category="Credit",
            usage_quantity=Decimal("1"),
            usage_unit="Credit",
            billed_cost_usd=Decimal("-500.00"),
            effective_cost_usd=Decimal("-500.00"),
            list_cost_usd=Decimal("0.00"),
            period_start=start,
            period_end=end,
            tags={},
            source_file="redteam_cloud_egress.csv",
            source_row_number=3,
        ),
    ]


def cloud_storage_and_nat_edge_records() -> List[CloudUsageRecord]:
    """
    Edge cases:
    - st1/sc1 cold HDD storage (cheaper than gp3 -> MUST NOT flag gp2->gp3!)
    - Active NAT Gateway processing 420 GB -> MUST NOT flag as idle!
    - Unattached gp2 volume -> MUST flag ONCE (CLOUD_UNATTACHED_EBS), NOT double-count gp2->gp3 (120% recovery bug!)
    - High-IOPS gp2 volume (4000 GB with 12,000 IOPS -> gp3 extra 9,000 IOPS costs $45/mo, net savings $35 not $80!)
    """
    start = _dt(2026, 10, 1)
    end = _dt(2026, 10, 31, 23, 59)
    return [
        # Cold HDD st1 ($0.045/GB) — cheaper than gp3 ($0.08/GB)!
        CloudUsageRecord(
            record_id="rt-cloud-st1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0f1b2c3d4e5f00001",
            resource_name="kafka-log-st1-hdd",
            service_code="AmazonEC2",
            usage_type="EBS:VolumeUsage.st1",
            operation="CreateVolume-St1",
            sku_id="EBSST1",
            region="us-east-1",
            instance_type="",
            storage_type="st1",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("5000"),
            usage_unit="GB-Mo",
            billed_cost_usd=Decimal("225.00"),
            effective_cost_usd=Decimal("225.00"),
            list_cost_usd=Decimal("225.00"),
            period_start=start,
            period_end=end,
            attachment_state="attached",
            tags={"env": "prod"},
            source_file="redteam_cloud_edge.csv",
            source_row_number=1,
        ),
        # Active NAT Gateway processing 420 GB of outbound traffic — NOT idle!
        CloudUsageRecord(
            record_id="rt-cloud-nat-active",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="nat-0f1b2c3d4e5f00002",
            resource_name="nat-prod-active-az1",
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
            period_start=start,
            period_end=end,
            attachment_state="associated",
            bytes_processed_gb=Decimal("420.50"),
            tags={"env": "prod"},
            source_file="redteam_cloud_edge.csv",
            source_row_number=2,
        ),
        # Unattached gp2 volume: TRUE POSITIVE for CLOUD_UNATTACHED_EBS ($100),
        # MUST NOT double-count $20 gp2->gp3 (total recoverable for this volume MUST <= $100!)
        CloudUsageRecord(
            record_id="rt-cloud-unatt-gp2",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="vol-0f1b2c3d4e5f00003",
            resource_name="abandoned-dev-gp2",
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
            period_start=start,
            period_end=end,
            attachment_state="unattached",
            unattached_days=45,
            tags={"env": "dev"},
            source_file="redteam_cloud_edge.csv",
            source_row_number=3,
        ),
    ]


# =============================================================================
# CATEGORY B: SAAS FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES
# =============================================================================

def saas_false_positive_seat_records() -> List[SaasSeatRecord]:
    """
    Hostile SaaS seat traps:
    1. Parental leave & medical leave & sabbatical users inactive > 90 days (NOT zombies!)
    2. Terminated user with legal_hold=True (MUST NOT recommend revocation/deletion!)
    3. Legitimate multi-workspace admin accounts (admin@, security@, role=admin in prod + staging)
    4. Mid-month prorated workspace migration (prorated=True) for a regular user
    5. Service account / automation bot (role=service_account) with no interactive SSO login
    """
    as_of = date(2026, 11, 1)
    return [
        # 1a. Parental leave
        SaasSeatRecord(
            record_id="rt-saas-leave-1",
            vendor="Salesforce",
            workspace_id="ws-prod",
            user_email="maya.chen@acme.io",
            employee_id="EMP-101",
            employment_status="parental_leave",
            termination_date=None,
            last_active_date=date(2026, 6, 15),
            audit_as_of_date=as_of,
            seat_tier="Enterprise",
            monthly_cost_cents=16500,
            prorated=False,
            legal_hold=False,
            role="user",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=1,
        ),
        # 1b. Medical leave (on_leave)
        SaasSeatRecord(
            record_id="rt-saas-leave-2",
            vendor="Figma",
            workspace_id="ws-prod",
            user_email="david.kim@acme.io",
            employee_id="EMP-102",
            employment_status="on_leave",
            termination_date=None,
            last_active_date=date(2026, 7, 1),
            audit_as_of_date=as_of,
            seat_tier="Organization",
            monthly_cost_cents=4500,
            prorated=False,
            legal_hold=False,
            role="user",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=2,
        ),
        # 2. Legal-hold archived account for terminated employee (MUST NOT delete!)
        SaasSeatRecord(
            record_id="rt-saas-legalhold-1",
            vendor="Google Workspace",
            workspace_id="ws-prod",
            user_email="former.exec@acme.io",
            employee_id="EMP-103",
            employment_status="terminated",
            termination_date=date(2026, 3, 15),
            last_active_date=date(2026, 3, 14),
            audit_as_of_date=as_of,
            seat_tier="Archived Vault",
            monthly_cost_cents=1800,
            prorated=False,
            legal_hold=True,
            role="user",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=3,
        ),
        # 3. Legitimate multi-workspace admin (admin@ in prod + staging)
        SaasSeatRecord(
            record_id="rt-saas-admin-1",
            vendor="Datadog",
            workspace_id="dd-prod-us1",
            user_email="admin@acme.io",
            employee_id="EMP-001",
            employment_status="active",
            termination_date=None,
            last_active_date=date(2026, 10, 30),
            audit_as_of_date=as_of,
            seat_tier="Pro",
            monthly_cost_cents=2300,
            prorated=False,
            legal_hold=False,
            role="admin",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=4,
        ),
        SaasSeatRecord(
            record_id="rt-saas-admin-2",
            vendor="Datadog",
            workspace_id="dd-staging-us1",
            user_email="admin@acme.io",
            employee_id="EMP-001",
            employment_status="active",
            termination_date=None,
            last_active_date=date(2026, 10, 29),
            audit_as_of_date=as_of,
            seat_tier="Pro",
            monthly_cost_cents=2300,
            prorated=False,
            legal_hold=False,
            role="admin",
            workspace_env="staging",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=5,
        ),
        # 4. Mid-month prorated workspace migration (prorated=True)
        SaasSeatRecord(
            record_id="rt-saas-prorate-1",
            vendor="Slack",
            workspace_id="slack-legacy",
            user_email="alex.rivera@acme.io",
            employee_id="EMP-104",
            employment_status="active",
            termination_date=None,
            last_active_date=date(2026, 10, 14),
            audit_as_of_date=as_of,
            seat_tier="Business+",
            monthly_cost_cents=625,
            prorated=True,
            legal_hold=False,
            role="user",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=6,
        ),
        SaasSeatRecord(
            record_id="rt-saas-prorate-2",
            vendor="Slack",
            workspace_id="slack-enterprise",
            user_email="alex.rivera@acme.io",
            employee_id="EMP-104",
            employment_status="active",
            termination_date=None,
            last_active_date=date(2026, 10, 31),
            audit_as_of_date=as_of,
            seat_tier="Enterprise Grid",
            monthly_cost_cents=1250,
            prorated=True,
            legal_hold=False,
            role="user",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=7,
        ),
        # 5. Service account bot (no interactive login)
        SaasSeatRecord(
            record_id="rt-saas-bot-1",
            vendor="GitHub Enterprise",
            workspace_id="gh-org",
            user_email="ci-deploy-bot@acme.io",
            employee_id="SVC-001",
            employment_status="active",
            termination_date=None,
            last_active_date=date(2026, 1, 10),
            audit_as_of_date=as_of,
            seat_tier="Enterprise",
            monthly_cost_cents=2100,
            prorated=False,
            legal_hold=False,
            role="service_account",
            workspace_env="prod",
            billing_period="2026-10",
            source_file="redteam_saas.csv",
            source_row_number=8,
        ),
    ]


def saas_false_positive_invoice_records() -> List[SaasInvoiceRecord]:
    """
    Hostile SaaS invoice traps:
    1. Intentional tier upgrade: Pro ($25/seat) -> Enterprise ($60/seat). NOT silent hike!
    2. Prorated mid-month seat addition (explicit prorated=True AND implicit 12-day period
       with prorated=False!) followed by full 30-day invoice. NOT silent hike!
    3. Monthly ($20/mo) -> Annual ($216/yr = $18/mo) billing cadence switch!
       Unit price per invoice jumped $20 -> $216, but normalized monthly price DROPPED 10%!
    """
    return [
        # 1. Intentional tier upgrade: Pro -> Enterprise
        SaasInvoiceRecord(
            record_id="rt-inv-tier-1",
            vendor="Notion",
            contract_id="CNT-NOTION-01",
            billing_period_start=date(2026, 9, 1),
            billing_period_end=date(2026, 9, 30),
            plan_tier="Pro",
            seat_count=50,
            unit_price_cents=2500,
            total_cents=125000,
            is_renewal=False,
            prorated=False,
            source_file="redteam_saas_inv.csv",
            source_row_number=1,
        ),
        SaasInvoiceRecord(
            record_id="rt-inv-tier-2",
            vendor="Notion",
            contract_id="CNT-NOTION-01",
            billing_period_start=date(2026, 10, 1),
            billing_period_end=date(2026, 10, 31),
            plan_tier="Enterprise",
            seat_count=50,
            unit_price_cents=6000,
            total_cents=300000,
            is_renewal=True,
            prorated=False,
            source_file="redteam_saas_inv.csv",
            source_row_number=2,
        ),
        # 2. Implicit short-cycle proration (12 days, prorated flag NOT set in raw export!)
        SaasInvoiceRecord(
            record_id="rt-inv-pror-1",
            vendor="Linear",
            contract_id="CNT-LINEAR-01",
            billing_period_start=date(2026, 9, 19),
            billing_period_end=date(2026, 9, 30),
            plan_tier="Plus",
            seat_count=5,
            unit_price_cents=560,  # 12/30 of $14.00
            total_cents=2800,
            is_renewal=False,
            prorated=False,  # Deliberately omitted by real vendor CSV!
            source_file="redteam_saas_inv.csv",
            source_row_number=3,
        ),
        SaasInvoiceRecord(
            record_id="rt-inv-pror-2",
            vendor="Linear",
            contract_id="CNT-LINEAR-01",
            billing_period_start=date(2026, 10, 1),
            billing_period_end=date(2026, 10, 31),
            plan_tier="Plus",
            seat_count=5,
            unit_price_cents=1400,  # Full month $14.00
            total_cents=7000,
            is_renewal=True,
            prorated=False,
            source_file="redteam_saas_inv.csv",
            source_row_number=4,
        ),
        # 3. Monthly ($20/mo) -> Annual ($216/yr = $18/mo) billing cadence switch!
        SaasInvoiceRecord(
            record_id="rt-inv-cadence-1",
            vendor="1Password",
            contract_id="CNT-1PW-01",
            billing_period_start=date(2026, 9, 1),
            billing_period_end=date(2026, 9, 30),
            plan_tier="Business",
            seat_count=40,
            unit_price_cents=2000,  # $20/mo
            total_cents=80000,
            is_renewal=False,
            prorated=False,
            source_file="redteam_saas_inv.csv",
            source_row_number=5,
        ),
        SaasInvoiceRecord(
            record_id="rt-inv-cadence-2",
            vendor="1Password",
            contract_id="CNT-1PW-01",
            billing_period_start=date(2026, 10, 1),
            billing_period_end=date(2027, 9, 30),
            plan_tier="Business",
            seat_count=40,
            unit_price_cents=21600,  # $216/yr = $18/mo (10% CHEAPER!)
            total_cents=864000,
            is_renewal=True,
            prorated=False,
            source_file="redteam_saas_inv.csv",
            source_row_number=6,
        ),
    ]


# =============================================================================
# CATEGORY C: AP FALSE-POSITIVE TRAPS & SUBTLE TRUE POSITIVES
# =============================================================================

def ap_false_positive_records() -> List[ApTransactionRecord]:
    """
    Hostile AP false-positive traps:
    1. Recurring monthly retainers (rent, audit firm, insurance) spaced 28-31 days apart
       WITHOUT is_recurring_contract=True set (realistic QuickBooks export!).
    2. Milestone / installment invoices (INV-500-1, INV-500-2, INV-500-3) same vendor,
       same amount, 10 days apart, even with minimal memo.
    3. Already-reversed duplicate invoices with matching negative credit memos:
       3a. Same invoice_number paid twice (+4200, +4200) and credited once (-4200)!
           Net paid = 1x $4200 (NOT <= 0! Netting bug trap!).
       3b. Paid twice (+3500, +3500) + credit memo with DISTINCT doc number CM-889 (-3500)
           referencing INV-889 in memo!
    4. Same-day shipments to DIFFERENT warehouse branches with distinct PO and BOL numbers.
    5. Voided/cancelled invoice row paired with a paid row.
    6. Split/partial wire payments against a single invoice.
    """
    return [
        # 1. Recurring monthly rent (Jan, Feb, Mar — 28/31 days apart, NO recurring bool flag!)
        ApTransactionRecord(
            record_id="rt-ap-rent-1",
            vendor_id="V-RENT",
            vendor_name="Apex Commercial Properties LLC",
            invoice_number="RENT-2026-01",
            invoice_date=date(2026, 1, 1),
            payment_date=date(2026, 1, 2),
            due_date=date(2026, 1, 5),
            amount_cents=1250000,
            payment_channel="ACH",
            memo="Suite 400 January",
            is_recurring_contract=False,
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=1,
        ),
        ApTransactionRecord(
            record_id="rt-ap-rent-2",
            vendor_id="V-RENT",
            vendor_name="Apex Commercial Properties LLC",
            invoice_number="RENT-2026-02",
            invoice_date=date(2026, 2, 1),
            payment_date=date(2026, 2, 2),
            due_date=date(2026, 2, 5),
            amount_cents=1250000,
            payment_channel="ACH",
            memo="Suite 400 February",
            is_recurring_contract=False,
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=2,
        ),
        ApTransactionRecord(
            record_id="rt-ap-rent-3",
            vendor_id="V-RENT",
            vendor_name="Apex Commercial Properties LLC",
            invoice_number="RENT-2026-03",
            invoice_date=date(2026, 3, 1),
            payment_date=date(2026, 3, 2),
            due_date=date(2026, 3, 5),
            amount_cents=1250000,
            payment_channel="ACH",
            memo="Suite 400 March",
            is_recurring_contract=False,
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=3,
        ),
        # 2. Milestone / installment invoices (INV-500-1, INV-500-2, INV-500-3)
        ApTransactionRecord(
            record_id="rt-ap-mile-1",
            vendor_id="V-BUILD",
            vendor_name="BuildRight Industrial Contractors",
            invoice_number="INV-500-1",
            invoice_date=date(2026, 4, 1),
            payment_date=date(2026, 4, 3),
            due_date=date(2026, 4, 15),
            amount_cents=1500000,
            payment_channel="WIRE",
            po_number="PO-BUILD-500",
            memo="Warehouse Buildout - Installment 1",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=4,
        ),
        ApTransactionRecord(
            record_id="rt-ap-mile-2",
            vendor_id="V-BUILD",
            vendor_name="BuildRight Industrial Contractors",
            invoice_number="INV-500-2",
            invoice_date=date(2026, 4, 12),
            payment_date=date(2026, 4, 14),
            due_date=date(2026, 4, 26),
            amount_cents=1500000,
            payment_channel="WIRE",
            po_number="PO-BUILD-500",
            memo="Warehouse Buildout - Installment 2",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=5,
        ),
        # 2b. Milestone with MINIMAL memo (only distinct suffix INV-600-1 vs INV-600-2)
        ApTransactionRecord(
            record_id="rt-ap-mile-3",
            vendor_id="V-DESIGN",
            vendor_name="Northstar Brand Studio",
            invoice_number="INV-600-1",
            invoice_date=date(2026, 5, 1),
            payment_date=date(2026, 5, 2),
            due_date=date(2026, 5, 15),
            amount_cents=750000,
            payment_channel="ACH",
            po_number="PO-DES-600",
            memo="Brand refresh 50% start",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=6,
        ),
        ApTransactionRecord(
            record_id="rt-ap-mile-4",
            vendor_id="V-DESIGN",
            vendor_name="Northstar Brand Studio",
            invoice_number="INV-600-2",
            invoice_date=date(2026, 5, 15),
            payment_date=date(2026, 5, 16),
            due_date=date(2026, 5, 30),
            amount_cents=750000,
            payment_channel="ACH",
            po_number="PO-DES-600",
            memo="Brand refresh 50% final",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=7,
        ),
        # 3a. Duplicate payment ALREADY REFUNDED via credit memo (same invoice_number!)
        # +4200 + 4200 - 4200 = net +4200 (1x valid payment, $0 recoverable!)
        ApTransactionRecord(
            record_id="rt-ap-cm-1",
            vendor_id="V-SUP",
            vendor_name="Global Office Supply Co",
            invoice_number="INV-888",
            invoice_date=date(2026, 6, 1),
            payment_date=date(2026, 6, 2),
            due_date=date(2026, 6, 30),
            amount_cents=420000,
            payment_channel="ACH",
            memo="Q2 supplies",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=8,
        ),
        ApTransactionRecord(
            record_id="rt-ap-cm-2",
            vendor_id="V-SUP",
            vendor_name="Global Office Supply Co",
            invoice_number="INV-888",
            invoice_date=date(2026, 6, 1),
            payment_date=date(2026, 6, 4),
            due_date=date(2026, 6, 30),
            amount_cents=420000,
            payment_channel="ACH",
            memo="Q2 supplies duplicate batch",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=9,
        ),
        ApTransactionRecord(
            record_id="rt-ap-cm-3",
            vendor_id="V-SUP",
            vendor_name="Global Office Supply Co",
            invoice_number="INV-888",
            invoice_date=date(2026, 6, 8),
            payment_date=date(2026, 6, 8),
            due_date=None,
            amount_cents=-420000,
            payment_channel="CREDIT_MEMO",
            memo="Credit memo refunding duplicate payment of INV-888",
            status="credit_memo",
            source_file="redteam_ap.csv",
            source_row_number=10,
        ),
        # 3b. Duplicate payment ALREADY REFUNDED via credit memo with DISTINCT doc number CM-889!
        ApTransactionRecord(
            record_id="rt-ap-cm-4",
            vendor_id="V-PACK",
            vendor_name="Midwest Packaging Corp",
            invoice_number="INV-889",
            invoice_date=date(2026, 6, 10),
            payment_date=date(2026, 6, 11),
            due_date=date(2026, 7, 10),
            amount_cents=350000,
            payment_channel="ACH",
            memo="Corrugated cartons",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=11,
        ),
        ApTransactionRecord(
            record_id="rt-ap-cm-5",
            vendor_id="V-PACK",
            vendor_name="Midwest Packaging Corp",
            invoice_number="INV-889",
            invoice_date=date(2026, 6, 10),
            payment_date=date(2026, 6, 12),
            due_date=date(2026, 7, 10),
            amount_cents=350000,
            payment_channel="CARD",
            memo="Corrugated cartons",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=12,
        ),
        ApTransactionRecord(
            record_id="rt-ap-cm-6",
            vendor_id="V-PACK",
            vendor_name="Midwest Packaging Corp",
            invoice_number="CM-889",
            invoice_date=date(2026, 6, 15),
            payment_date=date(2026, 6, 15),
            due_date=None,
            amount_cents=-350000,
            payment_channel="CREDIT_MEMO",
            memo="Refund for duplicate charge on INV-889",
            status="credit_memo",
            source_file="redteam_ap.csv",
            source_row_number=13,
        ),
        # 4. Same-day shipments to DIFFERENT branches with distinct PO and BOL
        ApTransactionRecord(
            record_id="rt-ap-branch-1",
            vendor_id="V-RAW",
            vendor_name="Pacific Resin Distributors",
            invoice_number="PRD-7001",
            invoice_date=date(2026, 7, 14),
            payment_date=date(2026, 7, 16),
            due_date=date(2026, 8, 13),
            amount_cents=840000,
            payment_channel="ACH",
            po_number="PO-EAST-1001",
            bol_number="BOL-E-9001",
            branch_or_location="WH-NEWARK-EAST",
            memo="2 pallets resin",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=14,
        ),
        ApTransactionRecord(
            record_id="rt-ap-branch-2",
            vendor_id="V-RAW",
            vendor_name="Pacific Resin Distributors",
            invoice_number="PRD-7002",
            invoice_date=date(2026, 7, 14),
            payment_date=date(2026, 7, 16),
            due_date=date(2026, 8, 13),
            amount_cents=840000,
            payment_channel="CARD",
            po_number="PO-WEST-1002",
            bol_number="BOL-W-9002",
            branch_or_location="WH-ONTARIO-WEST",
            memo="2 pallets resin",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=15,
        ),
        # 5. Voided invoice + paid invoice (NOT double payment!)
        ApTransactionRecord(
            record_id="rt-ap-void-1",
            vendor_id="V-IT",
            vendor_name="Metro Fiber Telecom",
            invoice_number="MFT-4040",
            invoice_date=date(2026, 8, 1),
            payment_date=None,
            due_date=date(2026, 8, 31),
            amount_cents=290000,
            payment_channel="CHECK",
            memo="Lost check voided",
            status="void",
            source_file="redteam_ap.csv",
            source_row_number=16,
        ),
        ApTransactionRecord(
            record_id="rt-ap-void-2",
            vendor_id="V-IT",
            vendor_name="Metro Fiber Telecom",
            invoice_number="MFT-4040",
            invoice_date=date(2026, 8, 1),
            payment_date=date(2026, 8, 10),
            due_date=date(2026, 8, 31),
            amount_cents=290000,
            payment_channel="ACH",
            memo="Reissue via ACH",
            status="paid",
            source_file="redteam_ap.csv",
            source_row_number=17,
        ),
    ]


# =============================================================================
# CATEGORY D: FREIGHT / PARCEL / STATUTORY FALSE-POSITIVE TRAPS
# =============================================================================

def freight_false_positive_records() -> List[ParcelShipmentRecord]:
    """
    Hostile Parcel/Freight false-positive traps:
    1. Weather / Force Majeure / Act of God (including realistic carrier free-text strings!)
    2. Receiver Closed / Bad Address / Customs Hold (both code and free-text!)
    3. Peak Holiday GSR suspension windows (UPS/FedEx Nov 20 - Dec 31, both 2025 & 2026!)
    4. Custom negotiated DIM divisors (166 and 194) honored by carrier (NOT a DIM error!)
    5. Already-credited tracking number (positive FREIGHT + negative CREDIT line!)
    6. Home-office LLC with commercial_verified=False (residential surcharge IS valid!)
    7. Expired UPS GSR claim (> 15 days old) -> $0 active recoverable!
    8. USPS Ground Advantage / Priority Mail (non-Express) late delivery -> NO GSR!
    9. Actual scale weight > DIM weight (carrier properly billed actual weight!)
    """
    as_of = date(2026, 3, 25)
    return [
        # 1a. Weather delay (free-text real carrier message!)
        ParcelShipmentRecord(
            record_id="rt-frt-wx-1",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000001",
            service_level="Next Day Air",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=_dt(2026, 3, 17, 10, 30),
            actual_delivery_date=_dt(2026, 3, 18, 14, 15),
            delay_exception_code="Severe Weather Delay - Louisville Hub",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 16),
            actual_weight_lb=Decimal("5"),
            billed_weight_lb=Decimal("5"),
            billed_cents=6450,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=1,
        ),
        # 1b. Force Majeure / Act of God
        ParcelShipmentRecord(
            record_id="rt-frt-fm-1",
            carrier="FEDEX",
            invoice_number="FDX-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="794644790101",
            service_level="Priority Overnight",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=_dt(2026, 3, 17, 10, 30),
            actual_delivery_date=_dt(2026, 3, 18, 16, 0),
            delay_exception_code="Act of God - Regional Flood Closure",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 16),
            actual_weight_lb=Decimal("4"),
            billed_weight_lb=Decimal("4"),
            billed_cents=7200,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=2,
        ),
        # 2a. Receiver Closed
        ParcelShipmentRecord(
            record_id="rt-frt-rc-1",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000002",
            service_level="Next Day Air",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=_dt(2026, 3, 17, 10, 30),
            actual_delivery_date=_dt(2026, 3, 18, 11, 0),
            delay_exception_code="Business / Receiver Closed on 1st Attempt",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 16),
            actual_weight_lb=Decimal("6"),
            billed_weight_lb=Decimal("6"),
            billed_cents=5900,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=3,
        ),
        # 2b. Bad Address
        ParcelShipmentRecord(
            record_id="rt-frt-ba-1",
            carrier="FEDEX",
            invoice_number="FDX-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="794644790102",
            service_level="Standard Overnight",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=_dt(2026, 3, 17, 15, 0),
            actual_delivery_date=_dt(2026, 3, 19, 13, 0),
            delay_exception_code="Incorrect Address - Suite Number Missing",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 16),
            actual_weight_lb=Decimal("3"),
            billed_weight_lb=Decimal("3"),
            billed_cents=4800,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=4,
        ),
        # 2c. Customs Hold
        ParcelShipmentRecord(
            record_id="rt-frt-ch-1",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000003",
            service_level="Worldwide Express",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=_dt(2026, 3, 17, 12, 0),
            actual_delivery_date=_dt(2026, 3, 20, 9, 30),
            delay_exception_code="Held in Customs Clearance Inspection",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 15),
            actual_weight_lb=Decimal("8"),
            billed_weight_lb=Decimal("8"),
            billed_cents=14500,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=5,
        ),
        # 3. Peak Holiday GSR Suspension (Dec 18, 2025 — audited Dec 24, 2025 so within 15d!)
        ParcelShipmentRecord(
            record_id="rt-frt-peak-1",
            carrier="UPS",
            invoice_number="UPS-INV-PEAK",
            invoice_date=date(2025, 12, 20),
            tracking_number="1Z999AA10100000004",
            service_level="Next Day Air Saver",
            ship_date=date(2025, 12, 17),
            guaranteed_delivery_date=_dt(2025, 12, 18, 15, 0),
            actual_delivery_date=_dt(2025, 12, 19, 17, 0),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2025, 12, 17),
            actual_weight_lb=Decimal("4"),
            billed_weight_lb=Decimal("4"),
            billed_cents=5100,
            audit_as_of_date=date(2025, 12, 24),
            source_file="redteam_freight.csv",
            source_row_number=6,
        ),
        # 4a. Negotiated DIM divisor 166: 20*16*12 = 3840 / 166 = 23.13 -> ceil = 24 lb billed!
        ParcelShipmentRecord(
            record_id="rt-frt-dim166",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000005",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("10"),
            billed_weight_lb=Decimal("24"),
            length_in=Decimal("20"),
            width_in=Decimal("16"),
            height_in=Decimal("12"),
            contract_dim_divisor=166,
            billed_cents=2850,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=7,
        ),
        # 4b. Negotiated DIM divisor 194: 20*16*12 = 3840 / 194 = 19.79 -> ceil = 20 lb billed!
        ParcelShipmentRecord(
            record_id="rt-frt-dim194",
            carrier="FEDEX",
            invoice_number="FDX-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="794644790103",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("10"),
            billed_weight_lb=Decimal("20"),
            length_in=Decimal("20"),
            width_in=Decimal("16"),
            height_in=Decimal("12"),
            contract_dim_divisor=194,
            billed_cents=2400,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=8,
        ),
        # 5. Already-credited tracking number (+48.50 FREIGHT + -48.50 CREDIT)
        ParcelShipmentRecord(
            record_id="rt-frt-cred-1",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000006",
            service_level="Next Day Air",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=_dt(2026, 3, 17, 10, 30),
            actual_delivery_date=_dt(2026, 3, 18, 12, 0),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 16),
            actual_weight_lb=Decimal("5"),
            billed_weight_lb=Decimal("5"),
            charge_type="FREIGHT",
            billed_cents=4850,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=9,
        ),
        ParcelShipmentRecord(
            record_id="rt-frt-cred-2",
            carrier="UPS",
            invoice_number="UPS-INV-101",
            invoice_date=date(2026, 3, 21),
            tracking_number="1Z999AA10100000006",
            service_level="Next Day Air",
            ship_date=date(2026, 3, 16),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="CREDIT",
            billed_cents=-4850,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=10,
        ),
        # 6. Home-office LLC without verified commercial dock flag (Residential Surcharge VALID!)
        ParcelShipmentRecord(
            record_id="rt-frt-home-llc",
            carrier="FEDEX",
            invoice_number="FDX-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="794644790104",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="RESIDENTIAL_SURCHARGE",
            billed_cents=595,
            destination_address_type="home_office",
            commercial_verified=False,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=11,
        ),
        # 6b. Unverified commercial label (commercial_verified=False!) — MUST NOT flag!
        ParcelShipmentRecord(
            record_id="rt-frt-unver-comm",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000007",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            charge_type="RESIDENTIAL_SURCHARGE",
            billed_cents=595,
            destination_address_type="commercial",
            commercial_verified=False,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=12,
        ),
        # 7. Expired UPS GSR claim (delivered 45 days before audit_as_of_date > 15d limit!)
        ParcelShipmentRecord(
            record_id="rt-frt-expired-gsr",
            carrier="UPS",
            invoice_number="UPS-INV-OLD",
            invoice_date=date(2026, 2, 10),
            tracking_number="1Z999AA10100000008",
            service_level="Next Day Air",
            ship_date=date(2026, 2, 6),
            guaranteed_delivery_date=_dt(2026, 2, 7, 10, 30),
            actual_delivery_date=_dt(2026, 2, 9, 15, 0),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2026, 2, 6),
            actual_weight_lb=Decimal("3"),
            billed_weight_lb=Decimal("3"),
            billed_cents=6200,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=13,
        ),
        # 8. USPS Ground Advantage late delivery (NO GSR guarantee — only Priority Mail Express!)
        ParcelShipmentRecord(
            record_id="rt-frt-usps-ground",
            carrier="USPS",
            invoice_number="USPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="9400111899223344556677",
            service_level="USPS Ground Advantage",
            ship_date=date(2026, 3, 10),
            guaranteed_delivery_date=_dt(2026, 3, 14, 20, 0),
            actual_delivery_date=_dt(2026, 3, 18, 14, 0),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2026, 3, 10),
            actual_weight_lb=Decimal("2"),
            billed_weight_lb=Decimal("2"),
            billed_cents=895,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=14,
        ),
        # 9. Actual scale weight (30 lb) > DIM weight (28 lb), carrier properly billed 30 lb!
        ParcelShipmentRecord(
            record_id="rt-frt-actual-gt-dim",
            carrier="UPS",
            invoice_number="UPS-INV-100",
            invoice_date=date(2026, 3, 18),
            tracking_number="1Z999AA10100000009",
            service_level="Ground",
            ship_date=date(2026, 3, 15),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("30"),
            billed_weight_lb=Decimal("30"),
            length_in=Decimal("20"),
            width_in=Decimal("16"),
            height_in=Decimal("12"),
            contract_dim_divisor=139,
            billed_cents=3600,
            audit_as_of_date=as_of,
            source_file="redteam_freight.csv",
            source_row_number=15,
        ),
    ]


def statutory_false_positive_records() -> List[InvoiceLineRecord]:
    """
    Hostile Vector 5 statutory & math traps:
    1. Valid fractional rounding within 1-cent tolerance (3.333 * $10.00 = $33.33)
    2. Valid line with discount + tax (10 * $50 - $50 discount + $36 tax = $486)
    3. Buyer UNDERCHARGED ($480 billed vs $500 expected -> NOT an overcharge!)
    4. tax_exempt_entity=True WITHOUT valid tax_exempt_cert_id (empty string -> MUST NOT flag!)
    """
    return [
        InvoiceLineRecord(
            record_id="rt-stat-frac-ok",
            vendor_name="Precision Metals LLC",
            invoice_number="PM-100",
            invoice_date=date(2026, 3, 1),
            line_number=1,
            description="Steel rod fractional ft",
            quantity=Decimal("3.333"),
            unit_price_usd=Decimal("10.00"),
            discount_cents=0,
            tax_rate_bps=0,
            tax_cents=0,
            billed_line_total_cents=3334,  # 1 cent fractional rounding tolerance
            audit_as_of_date=date(2026, 3, 25),
            source_file="redteam_stat.csv",
            source_row_number=1,
        ),
        InvoiceLineRecord(
            record_id="rt-stat-disc-ok",
            vendor_name="Precision Metals LLC",
            invoice_number="PM-100",
            invoice_date=date(2026, 3, 1),
            line_number=2,
            description="Machined brackets",
            quantity=Decimal("10"),
            unit_price_usd=Decimal("50.00"),
            discount_cents=5000,
            tax_rate_bps=800,
            tax_cents=3600,
            billed_line_total_cents=48600,
            audit_as_of_date=date(2026, 3, 25),
            source_file="redteam_stat.csv",
            source_row_number=2,
        ),
        InvoiceLineRecord(
            record_id="rt-stat-undercharge",
            vendor_name="Precision Metals LLC",
            invoice_number="PM-101",
            invoice_date=date(2026, 3, 2),
            line_number=1,
            description="Courtesy discount undercharge",
            quantity=Decimal("10"),
            unit_price_usd=Decimal("50.00"),
            discount_cents=0,
            tax_rate_bps=0,
            tax_cents=0,
            billed_line_total_cents=48000,  # Undercharged $20 — NOT recoverable!
            audit_as_of_date=date(2026, 3, 25),
            source_file="redteam_stat.csv",
            source_row_number=3,
        ),
        InvoiceLineRecord(
            record_id="rt-stat-nocert",
            vendor_name="Regional Printing Co",
            invoice_number="RP-200",
            invoice_date=date(2026, 3, 5),
            line_number=1,
            description="Brochures without cert on file",
            quantity=Decimal("100"),
            unit_price_usd=Decimal("2.00"),
            discount_cents=0,
            tax_rate_bps=825,
            tax_cents=1650,
            billed_line_total_cents=21650,
            tax_exempt_entity=True,
            tax_exempt_cert_id="   ",  # Missing certificate!
            audit_as_of_date=date(2026, 3, 25),
            source_file="redteam_stat.csv",
            source_row_number=4,
        ),
    ]


# =============================================================================
# COMBINED MIXED ADVERSARIAL BENCHMARK CORPUS (>= 2,500 ROWS)
# =============================================================================

def build_mixed_adversarial_corpus() -> Dict[str, Any]:
    """
    Build a large, realistic 2,500+ row combined adversarial corpus mixing:
    - All hostile false-positive traps across Vectors 1-5
    - 2,350+ clean benign operational billing rows across all 5 vectors
    - 40 genuine subtle true-positive leakages (exact ground-truth expected findings)

    Enables anti-gaming Precision (>= 98.0%), FPR (< 1.0%), and Recall (>= 95.0%) gating.
    """
    month_start = _dt(2026, 10, 1)
    month_end = _dt(2026, 10, 31, 23, 59)
    as_of = date(2026, 11, 1)

    cloud_rows: List[CloudUsageRecord] = []
    saas_seats: List[SaasSeatRecord] = []
    saas_invoices: List[SaasInvoiceRecord] = []
    ap_rows: List[ApTransactionRecord] = []
    po_rates: List[PoContractRate] = []
    freight_rows: List[ParcelShipmentRecord] = []
    statutory_rows: List[InvoiceLineRecord] = []

    # Ground truth: list of (expected_vector, expected_rule_code, resource_or_ref_substring)
    expected_true_positives: List[Tuple[str, str, str]] = []

    # 1. Inject ALL hostile false-positive traps (excluding the intentional unattached gp2 TP)
    cloud_rows.extend(cloud_ha_dr_warm_standby_records())
    cloud_rows.extend(cloud_immutable_backup_ebs_records())
    cloud_rows.extend(cloud_bursty_ml_gpu_batch_records())
    cloud_rows.extend(cloud_covered_ri_sp_edp_spot_records())
    cloud_rows.extend(cloud_rds_cross_az_vs_internet_egress_records())
    # Only the 2 clean traps from storage/nat edge
    for rec in cloud_storage_and_nat_edge_records():
        if rec.record_id != "rt-cloud-unatt-gp2":
            cloud_rows.append(rec)

    saas_seats.extend(saas_false_positive_seat_records())
    saas_invoices.extend(saas_false_positive_invoice_records())
    ap_rows.extend(ap_false_positive_records())
    freight_rows.extend(freight_false_positive_records())
    statutory_rows.extend(statutory_false_positive_records())

    # 2. Add 2,350 clean benign operational noise rows across all 5 vectors
    for i in range(600):
        # Clean attached gp3 EBS & SP-covered EC2 rows
        cloud_rows.append(
            CloudUsageRecord(
                record_id=f"clean-cloud-{i}",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=f"vol-00000000{i:08x}",
                resource_name=f"prod-app-vol-{i}",
                service_code="AmazonEC2",
                usage_type="EBS:VolumeUsage.gp3",
                operation="CreateVolume-Gp3",
                sku_id="EBSGP3CLEAN",
                region="us-east-1",
                instance_type="",
                storage_type="gp3",
                pricing_term="OnDemand",
                charge_category="Usage",
                usage_quantity=Decimal("100"),
                usage_unit="GB-Mo",
                billed_cost_usd=Decimal("8.00"),
                effective_cost_usd=Decimal("8.00"),
                list_cost_usd=Decimal("8.00"),
                period_start=month_start,
                period_end=month_end,
                attachment_state="attached",
                tags={"env": "prod"},
                source_file="clean_cloud.csv",
                source_row_number=i + 1,
            )
        )

    for i in range(450):
        saas_seats.append(
            SaasSeatRecord(
                record_id=f"clean-saas-{i}",
                vendor="Slack" if i % 2 == 0 else "Figma",
                workspace_id="ws-main",
                user_email=f"active.user.{i}@acme.io",
                employee_id=f"EMP-C-{i:04d}",
                employment_status="active",
                termination_date=None,
                last_active_date=date(2026, 10, 28),
                audit_as_of_date=as_of,
                seat_tier="Business",
                monthly_cost_cents=1500,
                prorated=False,
                legal_hold=False,
                role="user",
                workspace_env="prod",
                billing_period="2026-10",
                source_file="clean_saas.csv",
                source_row_number=i + 1,
            )
        )

    for i in range(450):
        d = date(2026, 1, 1) + timedelta(days=(i % 270))
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"clean-ap-{i}",
                vendor_id=f"V-CLEAN-{i:04d}",
                vendor_name=f"Clean Vendor {i} Inc",
                invoice_number=f"CLN-{20000 + i}",
                invoice_date=d,
                payment_date=d + timedelta(days=5),
                due_date=d + timedelta(days=30),
                amount_cents=10000 + (i * 137),
                payment_channel="ACH",
                po_number=f"PO-CLN-{i}",
                status="paid",
                source_file="clean_ap.csv",
                source_row_number=i + 1,
            )
        )

    for i in range(450):
        freight_rows.append(
            ParcelShipmentRecord(
                record_id=f"clean-frt-{i}",
                carrier="UPS" if i % 2 == 0 else "FEDEX",
                invoice_number=f"FRT-CLN-{i // 50}",
                invoice_date=date(2026, 10, 25),
                tracking_number=f"1Z888CLN{i:010d}",
                service_level="Next Day Air",
                ship_date=date(2026, 10, 22),
                guaranteed_delivery_date=_dt(2026, 10, 23, 10, 30),
                actual_delivery_date=_dt(2026, 10, 23, 9, 45),  # On time!
                delay_exception_code="NONE",
                manifest_status="delivered",
                first_scan_date=date(2026, 10, 22),
                actual_weight_lb=Decimal("8"),
                billed_weight_lb=Decimal("8"),
                length_in=Decimal("10"),
                width_in=Decimal("10"),
                height_in=Decimal("10"),
                contract_dim_divisor=139,
                charge_type="FREIGHT",
                billed_cents=4250,
                audit_as_of_date=as_of,
                source_file="clean_freight.csv",
                source_row_number=i + 1,
            )
        )

    for i in range(400):
        qty = Decimal(str((i % 20) + 1))
        up = Decimal("12.50")
        billed = int(qty * Decimal("1250"))
        statutory_rows.append(
            InvoiceLineRecord(
                record_id=f"clean-stat-{i}",
                vendor_name=f"Clean Parts Co {i % 15}",
                invoice_number=f"CP-{50000 + i}",
                invoice_date=date(2026, 10, 15),
                line_number=1,
                description="Standard widget",
                quantity=qty,
                unit_price_usd=up,
                discount_cents=0,
                tax_rate_bps=0,
                tax_cents=0,
                billed_line_total_cents=billed,
                audit_as_of_date=as_of,
                source_file="clean_stat.csv",
                source_row_number=i + 1,
            )
        )

    # 3. Inject 40 GENUINE TRUE-POSITIVE anomalies across all 5 vectors
    # --- V1 Cloud (10 TPs) ---
    for k in range(3):
        vid = f"vol-0deadbeef000000{k:02x}"
        cloud_rows.append(
            CloudUsageRecord(
                record_id=f"tp-cloud-unatt-{k}",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=vid,
                resource_name=f"orphaned-vol-{k}",
                service_code="AmazonEC2",
                usage_type="EBS:VolumeUsage.gp3",
                operation="CreateVolume-Gp3",
                sku_id="EBSGP3",
                region="us-east-1",
                instance_type="",
                storage_type="gp3",
                pricing_term="OnDemand",
                charge_category="Usage",
                usage_quantity=Decimal("1000"),
                usage_unit="GB-Mo",
                billed_cost_usd=Decimal("80.00"),
                effective_cost_usd=Decimal("80.00"),
                list_cost_usd=Decimal("80.00"),
                period_start=month_start,
                period_end=month_end,
                attachment_state="unattached",
                unattached_days=45,
                tags={"env": "dev"},
                source_file="tp_cloud.csv",
                source_row_number=k + 1,
            )
        )
        expected_true_positives.append(("V1_CLOUD", "CLOUD_UNATTACHED_EBS", vid))

    for k in range(3):
        vid = f"vol-0cafe0000000000{k:02x}"
        cloud_rows.append(
            CloudUsageRecord(
                record_id=f"tp-cloud-gp2-{k}",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=vid,
                resource_name=f"legacy-gp2-db-{k}",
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
                attachment_state="attached",
                tags={"env": "prod"},
                source_file="tp_cloud.csv",
                source_row_number=10 + k,
            )
        )
        expected_true_positives.append(("V1_CLOUD", "CLOUD_GP2_TO_GP3", vid))

    for k in range(2):
        nid = f"nat-0badf00d0000000{k:02x}"
        cloud_rows.append(
            CloudUsageRecord(
                record_id=f"tp-cloud-nat-{k}",
                provider="aws",
                source_format="aws_cur",
                account_id="111122223333",
                resource_id=nid,
                resource_name=f"forgotten-staging-nat-{k}",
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
                tags={"env": "staging"},
                source_file="tp_cloud.csv",
                source_row_number=20 + k,
            )
        )
        expected_true_positives.append(("V1_CLOUD", "CLOUD_IDLE_NAT_EIP", nid))

    # Steady-state 24/7 OnDemand m6i.2xlarge (744h = 100% of month)
    cloud_rows.append(
        CloudUsageRecord(
            record_id="tp-cloud-sp-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="i-0feedface00000001",
            resource_name="steady-api-prod-1",
            service_code="AmazonEC2",
            usage_type="BoxUsage:m6i.2xlarge",
            operation="RunInstances",
            sku_id="M6I2XL",
            region="us-east-1",
            instance_type="m6i.2xlarge",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("744"),
            usage_unit="Hrs",
            billed_cost_usd=Decimal("285.70"),
            effective_cost_usd=Decimal("285.70"),
            list_cost_usd=Decimal("285.70"),
            period_start=month_start,
            period_end=month_end,
            tags={"env": "prod"},
            source_file="tp_cloud.csv",
            source_row_number=30,
        )
    )
    expected_true_positives.append(("V1_CLOUD", "CLOUD_ONDEMAND_SP_RI_GAP", "i-0feedface00000001"))

    # Genuine public internet egress (15 TB @ $0.09/GB = $1,350/mo)
    cloud_rows.append(
        CloudUsageRecord(
            record_id="tp-cloud-egress-1",
            provider="aws",
            source_format="aws_cur",
            account_id="111122223333",
            resource_id="arn:aws:s3:::public-media-assets-prod",
            resource_name="public-media-assets-prod",
            service_code="AmazonS3",
            usage_type="USE1-DataTransfer-Out-Bytes",
            operation="GetObject",
            sku_id="S3EGRESS",
            region="us-east-1",
            instance_type="",
            storage_type="",
            pricing_term="OnDemand",
            charge_category="Usage",
            usage_quantity=Decimal("15000"),
            usage_unit="GB",
            billed_cost_usd=Decimal("1350.00"),
            effective_cost_usd=Decimal("1350.00"),
            list_cost_usd=Decimal("1350.00"),
            period_start=month_start,
            period_end=month_end,
            tags={"env": "prod"},
            source_file="tp_cloud.csv",
            source_row_number=31,
        )
    )
    expected_true_positives.append(("V1_CLOUD", "CLOUD_EGRESS_VS_R2", "egress:aws:us-east-1"))

    # --- V2 SaaS (8 TPs) ---
    for k in range(3):
        email = f"zombie.user.{k}@acme.io"
        saas_seats.append(
            SaasSeatRecord(
                record_id=f"tp-saas-zombie-{k}",
                vendor="Salesforce",
                workspace_id="ws-sales",
                user_email=email,
                employee_id=f"EMP-Z-{k}",
                employment_status="active",
                termination_date=None,
                last_active_date=date(2026, 7, 1),  # 123 days inactive
                audit_as_of_date=as_of,
                seat_tier="Enterprise",
                monthly_cost_cents=16500,
                source_file="tp_saas.csv",
                source_row_number=k + 1,
            )
        )
        expected_true_positives.append(("V2_SAAS", "SAAS_ZOMBIE_SEAT", email))

    for k in range(2):
        email = f"ex.employee.{k}@acme.io"
        saas_seats.append(
            SaasSeatRecord(
                record_id=f"tp-saas-offboard-{k}",
                vendor="Zendesk",
                workspace_id="ws-support",
                user_email=email,
                employee_id=f"EMP-T-{k}",
                employment_status="terminated",
                termination_date=date(2026, 8, 15),
                last_active_date=date(2026, 8, 14),
                audit_as_of_date=as_of,
                seat_tier="Suite Pro",
                monthly_cost_cents=11500,
                legal_hold=False,
                source_file="tp_saas.csv",
                source_row_number=10 + k,
            )
        )
        expected_true_positives.append(("V2_SAAS", "SAAS_POST_OFFBOARDING_SEAT", email))

    # Duplicate non-admin seat across 2 prod workspaces
    for ws_idx in range(2):
        saas_seats.append(
            SaasSeatRecord(
                record_id=f"tp-saas-dup-{ws_idx}",
                vendor="Miro",
                workspace_id=f"miro-team-{ws_idx}",
                user_email="double.billed.pm@acme.io",
                employee_id="EMP-DUP-1",
                employment_status="active",
                termination_date=None,
                last_active_date=date(2026, 10, 29),
                audit_as_of_date=as_of,
                seat_tier="Business",
                monthly_cost_cents=2000,
                role="user",
                workspace_env="prod",
                billing_period="2026-10",
                source_file="tp_saas.csv",
                source_row_number=20 + ws_idx,
            )
        )
    expected_true_positives.append(("V2_SAAS", "SAAS_DUPLICATE_SEAT", "double.billed.pm@acme.io"))

    # Two genuine silent renewal hikes (same vendor, same tier, same monthly cadence)
    for k, (vend, cid) in enumerate([("HubSpot", "CNT-HS-99"), ("Intercom", "CNT-IC-88")]):
        saas_invoices.append(
            SaasInvoiceRecord(
                record_id=f"tp-saas-hike-{k}-a",
                vendor=vend,
                contract_id=cid,
                billing_period_start=date(2026, 9, 1),
                billing_period_end=date(2026, 9, 30),
                plan_tier="Pro",
                seat_count=25,
                unit_price_cents=4000,
                total_cents=100000,
                is_renewal=False,
                prorated=False,
                source_file="tp_saas_inv.csv",
                source_row_number=k * 2 + 1,
            )
        )
        saas_invoices.append(
            SaasInvoiceRecord(
                record_id=f"tp-saas-hike-{k}-b",
                vendor=vend,
                contract_id=cid,
                billing_period_start=date(2026, 10, 1),
                billing_period_end=date(2026, 10, 31),
                plan_tier="Pro",
                seat_count=25,
                unit_price_cents=4800,  # +20% silent hike!
                total_cents=120000,
                is_renewal=True,
                prorated=False,
                source_file="tp_saas_inv.csv",
                source_row_number=k * 2 + 2,
            )
        )
        expected_true_positives.append(("V2_SAAS", "SAAS_SILENT_RENEWAL_HIKE", cid))

    # --- V3 AP (8 TPs) ---
    # 2 Exact duplicates
    for k in range(2):
        inv = f"INV-EXDUP-{k}"
        for copy_i in range(2):
            ap_rows.append(
                ApTransactionRecord(
                    record_id=f"tp-ap-exact-{k}-{copy_i}",
                    vendor_id=f"V-EX-{k}",
                    vendor_name=f"ExactDup Supplier {k} LLC",
                    invoice_number=inv,
                    invoice_date=date(2026, 10, 5),
                    payment_date=date(2026, 10, 7 + copy_i * 2),
                    due_date=date(2026, 11, 4),
                    amount_cents=625000 + k * 10000,
                    payment_channel="ACH",
                    po_number=f"PO-EX-{k}",
                    status="paid",
                    source_file="tp_ap.csv",
                    source_row_number=k * 2 + copy_i + 1,
                )
            )
        expected_true_positives.append(("V3_AP", "AP_EXACT_DUPLICATE", inv))

    # 2 Fuzzy invoice duplicates (INV-9200 vs INV9200-DUP)
    for k in range(2):
        base = f"920{k}"
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"tp-ap-fuzzy-{k}-a",
                vendor_id=f"V-FZ-{k}",
                vendor_name=f"FuzzyDup Vendor {k} Inc",
                invoice_number=f"INV-{base}",
                invoice_date=date(2026, 10, 10),
                payment_date=date(2026, 10, 11),
                due_date=date(2026, 11, 9),
                amount_cents=310000 + k * 5000,
                payment_channel="ACH",
                po_number=f"PO-FZ-{k}",
                status="paid",
                source_file="tp_ap.csv",
                source_row_number=20 + k * 2,
            )
        )
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"tp-ap-fuzzy-{k}-b",
                vendor_id=f"V-FZ-{k}",
                vendor_name=f"FuzzyDup Vendor {k} Inc",
                invoice_number=f"INV{base}-DUP",
                invoice_date=date(2026, 10, 12),
                payment_date=date(2026, 10, 14),
                due_date=date(2026, 11, 11),
                amount_cents=310000 + k * 5000,
                payment_channel="ACH",
                po_number=f"PO-FZ-{k}",
                status="paid",
                source_file="tp_ap.csv",
                source_row_number=21 + k * 2,
            )
        )
        expected_true_positives.append(("V3_AP", "AP_FUZZY_INVOICE_DUPLICATE", base))

    # 2 Dual-channel double payments (ACH + CARD)
    for k in range(2):
        inv = f"DC-770{k}"
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"tp-ap-dc-{k}-a",
                vendor_id=f"V-DC-{k}",
                vendor_name=f"DualChannel Logistics {k}",
                invoice_number=inv,
                invoice_date=date(2026, 10, 15),
                payment_date=date(2026, 10, 16),
                due_date=date(2026, 11, 14),
                amount_cents=480000 + k * 2500,
                payment_channel="ACH",
                po_number=f"PO-DC-{k}",
                status="paid",
                source_file="tp_ap.csv",
                source_row_number=30 + k * 2,
            )
        )
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"tp-ap-dc-{k}-b",
                vendor_id=f"V-DC-{k}",
                vendor_name=f"DualChannel Logistics {k}",
                invoice_number=f"CARD-AUTH-{k}",
                invoice_date=date(2026, 10, 16),
                payment_date=date(2026, 10, 17),
                due_date=date(2026, 10, 17),
                amount_cents=480000 + k * 2500,
                payment_channel="CARD",
                po_number=f"PO-DC-{k}",
                status="paid",
                source_file="tp_ap.csv",
                source_row_number=31 + k * 2,
            )
        )
        expected_true_positives.append(("V3_AP", "AP_DUAL_CHANNEL_DOUBLE_PAY", f"DualChannel Logistics {k}"))

    # 2 PO contract unit-price overcharges
    for k in range(2):
        po_num = f"PO-CTR-80{k}"
        sku = f"SKU-BOLT-{k}"
        po_rates.append(
            PoContractRate(
                vendor_id=f"V-PO-{k}",
                vendor_name=f"Contract Hardware {k}",
                po_number=po_num,
                item_sku=sku,
                contract_unit_price_cents=10000,  # $100.00 contracted
                effective_start=date(2026, 1, 1),
                effective_end=date(2026, 12, 31),
            )
        )
        ap_rows.append(
            ApTransactionRecord(
                record_id=f"tp-ap-po-{k}",
                vendor_id=f"V-PO-{k}",
                vendor_name=f"Contract Hardware {k}",
                invoice_number=f"INV-PO-80{k}",
                invoice_date=date(2026, 10, 20),
                payment_date=date(2026, 10, 25),
                due_date=date(2026, 11, 19),
                amount_cents=125000,
                payment_channel="ACH",
                po_number=po_num,
                item_sku=sku,
                quantity=Decimal("10"),
                unit_price_cents=12500,  # Billed $125.00 vs $100.00 -> $250 overcharge
                status="paid",
                source_file="tp_ap.csv",
                source_row_number=40 + k,
            )
        )
        expected_true_positives.append(("V3_AP", "AP_PO_CONTRACT_OVERCHARGE", f"INV-PO-80{k}"))

    # --- V4 Freight / Parcel (8 TPs) ---
    # 2 Genuine Late GSR (UPS Next Day Air + USPS Priority Mail Express, non-peak, no exception, within window)
    freight_rows.append(
        ParcelShipmentRecord(
            record_id="tp-frt-gsr-ups",
            carrier="UPS",
            invoice_number="UPS-TP-1",
            invoice_date=date(2026, 10, 27),
            tracking_number="1Z999TP00000000001",
            service_level="Next Day Air",
            ship_date=date(2026, 10, 22),
            guaranteed_delivery_date=_dt(2026, 10, 23, 10, 30),
            actual_delivery_date=_dt(2026, 10, 24, 14, 10),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2026, 10, 22),
            actual_weight_lb=Decimal("5"),
            billed_weight_lb=Decimal("5"),
            charge_type="FREIGHT",
            billed_cents=7850,
            audit_as_of_date=as_of,
            source_file="tp_freight.csv",
            source_row_number=1,
        )
    )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_LATE_GSR", "1Z999TP00000000001"))

    freight_rows.append(
        ParcelShipmentRecord(
            record_id="tp-frt-gsr-usps",
            carrier="USPS",
            invoice_number="USPS-TP-1",
            invoice_date=date(2026, 10, 25),
            tracking_number="9270190000000000000002",
            service_level="Priority Mail Express",
            ship_date=date(2026, 10, 20),
            guaranteed_delivery_date=_dt(2026, 10, 21, 18, 0),
            actual_delivery_date=_dt(2026, 10, 23, 11, 20),
            delay_exception_code="NONE",
            manifest_status="delivered",
            first_scan_date=date(2026, 10, 20),
            actual_weight_lb=Decimal("2"),
            billed_weight_lb=Decimal("2"),
            charge_type="FREIGHT",
            billed_cents=3245,
            audit_as_of_date=as_of,
            source_file="tp_freight.csv",
            source_row_number=2,
        )
    )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_LATE_GSR", "9270190000000000000002"))

    # 2 DIM weight errors (including carrier ignoring negotiated divisor 166 -> billed 28 lb instead of 24 lb!)
    freight_rows.append(
        ParcelShipmentRecord(
            record_id="tp-frt-dim-1",
            carrier="UPS",
            invoice_number="UPS-TP-1",
            invoice_date=date(2026, 10, 27),
            tracking_number="1Z999TP00000000003",
            service_level="Ground",
            ship_date=date(2026, 10, 22),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("8"),
            billed_weight_lb=Decimal("28"),  # Carrier used 139 instead of contract 166 (24 lb)!
            length_in=Decimal("20"),
            width_in=Decimal("16"),
            height_in=Decimal("12"),
            contract_dim_divisor=166,
            charge_type="FREIGHT",
            billed_cents=4200,
            rate_per_lb_cents=150,
            audit_as_of_date=as_of,
            source_file="tp_freight.csv",
            source_row_number=3,
        )
    )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_DIM_WEIGHT_ERROR", "1Z999TP00000000003"))

    freight_rows.append(
        ParcelShipmentRecord(
            record_id="tp-frt-dim-2",
            carrier="FEDEX",
            invoice_number="FDX-TP-1",
            invoice_date=date(2026, 10, 27),
            tracking_number="794644790999",
            service_level="Ground",
            ship_date=date(2026, 10, 22),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            actual_weight_lb=Decimal("6"),
            billed_weight_lb=Decimal("25"),  # Expected 12*12*12/139 = 13 lb -> 12 lb overcharge!
            length_in=Decimal("12"),
            width_in=Decimal("12"),
            height_in=Decimal("12"),
            contract_dim_divisor=139,
            charge_type="FREIGHT",
            billed_cents=3750,
            rate_per_lb_cents=150,
            audit_as_of_date=as_of,
            source_file="tp_freight.csv",
            source_row_number=4,
        )
    )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_DIM_WEIGHT_ERROR", "794644790999"))

    # 2 Commercial dock misclassified as residential (commercial_verified=True!)
    for k in range(2):
        trk = f"1Z999TP0000000001{k}"
        freight_rows.append(
            ParcelShipmentRecord(
                record_id=f"tp-frt-res-{k}",
                carrier="UPS",
                invoice_number="UPS-TP-1",
                invoice_date=date(2026, 10, 27),
                tracking_number=trk,
                service_level="Ground",
                ship_date=date(2026, 10, 22),
                guaranteed_delivery_date=None,
                actual_delivery_date=None,
                charge_type="RESIDENTIAL_SURCHARGE",
                billed_cents=595,
                destination_address_type="commercial_dock",
                commercial_verified=True,
                audit_as_of_date=as_of,
                source_file="tp_freight.csv",
                source_row_number=10 + k,
            )
        )
        expected_true_positives.append(("V4_FREIGHT", "FREIGHT_RESIDENTIAL_MISCLASS", trk))

    # 1 Voided / manifested-not-shipped label still billed
    freight_rows.append(
        ParcelShipmentRecord(
            record_id="tp-frt-void-1",
            carrier="FEDEX",
            invoice_number="FDX-TP-1",
            invoice_date=date(2026, 10, 27),
            tracking_number="794644790888",
            service_level="Priority Overnight",
            ship_date=date(2026, 10, 20),
            guaranteed_delivery_date=None,
            actual_delivery_date=None,
            manifest_status="manifested_not_shipped",
            first_scan_date=None,
            charge_type="FREIGHT",
            billed_cents=5400,
            audit_as_of_date=as_of,
            source_file="tp_freight.csv",
            source_row_number=15,
        )
    )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_VOID_LABEL_BILLED", "794644790888"))

    # 1 Duplicate tracking billed twice without credit
    for copy_i in range(2):
        freight_rows.append(
            ParcelShipmentRecord(
                record_id=f"tp-frt-dup-{copy_i}",
                carrier="UPS",
                invoice_number=f"UPS-TP-{2 + copy_i}",
                invoice_date=date(2026, 10, 25 + copy_i),
                tracking_number="1Z999TP00000000099",
                service_level="Ground",
                ship_date=date(2026, 10, 21),
                guaranteed_delivery_date=None,
                actual_delivery_date=None,
                manifest_status="delivered",
                first_scan_date=date(2026, 10, 21),
                charge_type="FREIGHT",
                billed_cents=3120,
                audit_as_of_date=as_of,
                source_file="tp_freight.csv",
                source_row_number=16 + copy_i,
            )
        )
    expected_true_positives.append(("V4_FREIGHT", "FREIGHT_DUPLICATE_TRACKING", "1Z999TP00000000099"))

    # --- V5 Statutory & Arithmetic (6 TPs) ---
    # 3 Line-item arithmetic overcharges
    for k in range(3):
        inv = f"STAT-MATH-{k}"
        statutory_rows.append(
            InvoiceLineRecord(
                record_id=f"tp-stat-math-{k}",
                vendor_name=f"MathErr Vendor {k}",
                invoice_number=inv,
                invoice_date=date(2026, 10, 20),
                line_number=1,
                description="Widget arithmetic overcharge",
                quantity=Decimal("12"),
                unit_price_usd=Decimal("19.99"),  # 12 * 19.99 = $239.88
                discount_cents=0,
                tax_rate_bps=0,
                tax_cents=0,
                billed_line_total_cents=25988,  # $20.00 overcharge
                audit_as_of_date=as_of,
                source_file="tp_stat.csv",
                source_row_number=k + 1,
            )
        )
        expected_true_positives.append(("V5_STATUTORY", "STAT_LINE_ITEM_ARITHMETIC", inv))

    # 3 Tax-exempt mischarges WITH valid exemption certificate ID
    for k in range(3):
        inv = f"STAT-TAX-{k}"
        statutory_rows.append(
            InvoiceLineRecord(
                record_id=f"tp-stat-tax-{k}",
                vendor_name=f"TaxErr Vendor {k}",
                invoice_number=inv,
                invoice_date=date(2026, 10, 21),
                line_number=1,
                description="Resale inventory improperly taxed",
                quantity=Decimal("50"),
                unit_price_usd=Decimal("10.00"),
                discount_cents=0,
                tax_rate_bps=850,
                tax_cents=4250,
                billed_line_total_cents=54250,
                tax_exempt_entity=True,
                tax_exempt_cert_id=f"NY-ST120-CERT-{k}",
                audit_as_of_date=as_of,
                source_file="tp_stat.csv",
                source_row_number=10 + k,
            )
        )
        expected_true_positives.append(("V5_STATUTORY", "STAT_TAX_EXEMPT_MISCHARGE", inv))

    total_rows = (
        len(cloud_rows)
        + len(saas_seats)
        + len(saas_invoices)
        + len(ap_rows)
        + len(freight_rows)
        + len(statutory_rows)
    )

    return {
        "cloud_rows": cloud_rows,
        "saas_seats": saas_seats,
        "saas_invoices": saas_invoices,
        "ap_rows": ap_rows,
        "po_rates": po_rates,
        "freight_rows": freight_rows,
        "statutory_rows": statutory_rows,
        "expected_true_positives": expected_true_positives,
        "total_rows": total_rows,
    }
