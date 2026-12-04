"""Deterministic Multi-Megabyte Billing Benchmark Generator (>= 12 datasets, > 25 MB total).

Generates realistic multi-MB billing CSVs with ground-truth planted anomalies AND
realistic clean/negative-control rows across:
  01. AWS CUR Compute & Storage (~2.6 MB)
  02. AWS CUR Egress & Network (~2.4 MB)
  03. FinOps FOCUS v1.0+ Multi-Cloud (~2.7 MB)
  04. Azure Cost Management Export (~2.5 MB)
  05. GCP Cloud Billing Export (~2.3 MB)
  06. SaaS Seats & IdP Roster (~2.4 MB)
  07. SaaS Renewal Invoices (~2.2 MB)
  08. AP Vendor Ledger (+ PO Contracts) (~2.6 MB)
  09. UPS Parcel Invoices (~2.6 MB)
  10. FedEx Parcel Invoices (~2.5 MB)
  11. USPS Commercial / eVS Invoices (~2.4 MB)
  12. Statutory & Line-Item Invoices (49 CFR Part 378) (~2.4 MB)
"""

from __future__ import annotations

import csv
from datetime import date, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path
import random
from typing import Any, Dict, List


def _write_csv(path: Path, headers: List[str], rows: List[List[Any]]) -> int:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(headers)
        writer.writerows(rows)
    return path.stat().st_size


def generate_all_datasets(out_dir: Path, seed: int = 20261204) -> Dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    datasets_meta: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # 01. AWS CUR Compute & Storage
    # ------------------------------------------------------------------
    h_cur = [
        "lineItem/UsageAccountId",
        "lineItem/LineItemType",
        "lineItem/ProductCode",
        "lineItem/UsageType",
        "lineItem/Operation",
        "lineItem/ResourceId",
        "product/sku",
        "product/region",
        "product/instanceType",
        "product/volumeApiName",
        "pricing/term",
        "pricing/unit",
        "lineItem/UsageAmount",
        "lineItem/UnblendedCost",
        "lineItem/NetUnblendedCost",
        "lineItem/UsageStartDate",
        "lineItem/UsageEndDate",
        "attachment_state",
        "unattached_days",
        "bytes_processed_gb",
        "tags",
    ]
    rows_01: List[List[Any]] = []
    gt_01: List[Dict[str, Any]] = []

    # Plant 12 unattached EBS volumes
    for i in range(12):
        vid = f"vol-0a1b2c3d4e5f{i:05x}"
        gb = 500 + i * 100
        cost = Decimal(gb) * Decimal("0.08")
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonEC2", "EBS:VolumeUsage.gp3", "CreateVolume-Gp3",
            vid, "SKU-EBS-GP3", "us-east-1", "", "gp3", "OnDemand", "GB-Mo",
            str(gb), f"{cost:.2f}", f"{cost:.2f}", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unattached", "45", "", "env=staging;team=data",
        ])
        gt_01.append({"rule_code": "CLOUD_UNATTACHED_EBS", "ref": vid})

    # Plant 15 attached gp2 volumes eligible for gp2 -> gp3
    for i in range(15):
        vid = f"vol-0f1e2d3c4b5a{i:05x}"
        gb = 1000 + i * 200
        cost = Decimal(gb) * Decimal("0.10")
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonEC2", "EBS:VolumeUsage.gp2", "CreateVolume-Gp2",
            vid, "SKU-EBS-GP2", "us-east-1", "", "gp2", "OnDemand", "GB-Mo",
            str(gb), f"{cost:.2f}", f"{cost:.2f}", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "attached", "", "", "env=prod;app=api",
        ])
        gt_01.append({"rule_code": "CLOUD_GP2_TO_GP3", "ref": vid})

    # Plant 6 idle NAT Gateways (720 hrs, 0 GB processed)
    for i in range(6):
        nid = f"nat-0123456789ab{i:05x}"
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonVPC", "USE1-NatGateway-Hours", "NatGateway",
            nid, "SKU-NAT-HR", "us-east-1", "", "", "OnDemand", "Hrs",
            "720", "32.40", "32.40", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unknown", "", "0.00", "env=dev",
        ])
        gt_01.append({"rule_code": "CLOUD_IDLE_NAT_EIP", "ref": nid})

    # Plant 8 unassociated EIPs
    for i in range(8):
        eid = f"eipalloc-01234567{i:05x}"
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonEC2", "USE1-ElasticIP:IdleAddress", "AllocateAddress",
            eid, "SKU-EIP-IDLE", "us-east-1", "", "", "OnDemand", "Hrs",
            "720", "3.60", "3.60", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unassociated", "", "", "env=dev",
        ])
        gt_01.append({"rule_code": "CLOUD_IDLE_NAT_EIP", "ref": eid})

    # Plant 10 steady-state OnDemand modern instances (m6i.2xlarge, 720h) -> SP/RI gap only
    for i in range(10):
        iid = f"i-0aa11bb22cc3{i:05x}"
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonEC2", "BoxUsage:m6i.2xlarge", "RunInstances",
            iid, "SKU-M6I-2XL", "us-east-1", "m6i.2xlarge", "", "OnDemand", "Hrs",
            "720", "276.48", "276.48", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unknown", "", "", "env=prod;service=core",
        ])
        gt_01.append({"rule_code": "CLOUD_ONDEMAND_SP_RI_GAP", "ref": iid})

    # Plant 8 legacy-gen instances already on SavingsPlan (c4.2xlarge -> c6i.2xlarge, real ~14.6% price drop)
    for i in range(8):
        iid = f"i-0dd44ee55ff6{i:05x}"
        rows_01.append([
            "acct-prod-001", "Usage", "AmazonEC2", "BoxUsage:c4.2xlarge", "RunInstances",
            iid, "SKU-C4-2XL", "us-east-1", "c4.2xlarge", "", "SavingsPlan", "Hrs",
            "720", "210.00", "210.00", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unknown", "", "", "env=prod;service=legacy",
        ])
        gt_01.append({"rule_code": "CLOUD_LEGACY_GEN_COMPUTE", "ref": iid})

    # Fill clean realistic noise rows (~12,500 rows -> ~2.6 MB):
    # attached gp3, Reserved/SavingsPlan m6i/c7i, Spot batch, HA/DR standby, active NATs
    clean_count_01 = 12500
    for j in range(clean_count_01):
        mod = j % 5
        day = (j % 30) + 1
        d_start = f"2026-10-{day:02d}T00:00:00Z"
        d_end = f"2026-10-{day:02d}T23:59:59Z"
        if mod == 0:
            rows_01.append([
                "acct-prod-001", "SavingsPlanCoveredUsage", "AmazonEC2", "BoxUsage:m6i.xlarge", "RunInstances",
                f"i-0clean{j % 400:06x}", "SKU-M6I-XL", "us-east-1", "m6i.xlarge", "", "SavingsPlan", "Hrs",
                "24", "3.12", "3.12", d_start, d_end, "unknown", "", "", "env=prod;tier=web",
            ])
        elif mod == 1:
            rows_01.append([
                "acct-prod-001", "Usage", "AmazonEC2", "EBS:VolumeUsage.gp3", "CreateVolume-Gp3",
                f"vol-0clean{j % 500:06x}", "SKU-EBS-GP3", "us-east-1", "", "gp3", "OnDemand", "GB-Mo",
                "3.33", "0.27", "0.27", d_start, d_end, "attached", "", "", "env=prod",
            ])
        elif mod == 2:
            # Bursty batch GPU job (only 2 hrs/month per unique instance -> < 15% util)
            rows_01.append([
                "acct-ml-002", "Usage", "AmazonEC2", "BoxUsage:g5.xlarge", "RunInstances",
                f"i-0batch{j:07x}", "SKU-G5-XL", "us-west-2", "g5.xlarge", "", "OnDemand", "Hrs",
                "2", "2.01", "2.01", d_start, d_end, "unknown", "", "", "workload=batch;env=ml",
            ])
        elif mod == 3:
            # Active NAT Gateway processing 150 GB/day
            rows_01.append([
                "acct-prod-001", "Usage", "AmazonVPC", "USE1-NatGateway-Hours", "NatGateway",
                f"nat-0active{j % 20:05x}", "SKU-NAT-HR", "us-east-1", "", "", "OnDemand", "Hrs",
                "24", "1.08", "1.08", d_start, d_end, "unknown", "", "150.00", "env=prod",
            ])
        else:
            # Protected DR warm standby unattached backup volume
            rows_01.append([
                "acct-dr-003", "Usage", "AmazonEC2", "EBS:VolumeUsage.gp3", "CreateVolume-Gp3",
                f"vol-0drbak{j % 100:06x}", "SKU-EBS-GP3", "us-west-2", "", "gp3", "OnDemand", "GB-Mo",
                "10.00", "0.80", "0.80", d_start, d_end, "unattached", "30", "", "backup=immutable;dr=warm",
            ])
    p01 = out / "01_aws_cur_compute_storage.csv"
    sz01 = _write_csv(p01, h_cur, rows_01)
    datasets_meta.append({"file": p01.name, "vector": "V1_CLOUD", "bytes": sz01, "rows": len(rows_01), "ground_truth": gt_01})

    # ------------------------------------------------------------------
    # 02. AWS CUR Egress & Network
    # ------------------------------------------------------------------
    rows_02: List[List[Any]] = []
    gt_02: List[Dict[str, Any]] = []
    # Plant 3 accounts with heavy public internet egress (> 5,000 GB each)
    for idx, (acct, reg, gb) in enumerate([("acct-media-1", "us-east-1", 12000), ("acct-cdn-2", "us-west-2", 8500), ("acct-saas-3", "eu-west-1", 6000)]):
        cost = Decimal(gb) * Decimal("0.09")
        rows_02.append([
            acct, "Usage", "AWSDataTransfer", "USE1-DataTransfer-Out-Bytes", "GetObject",
            f"arn:aws:s3:::public-assets-{idx}", "SKU-EGRESS-INET", reg, "", "", "OnDemand", "GB",
            str(gb), f"{cost:.2f}", f"{cost:.2f}", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "unknown", "", "", "env=prod;public=true",
        ])
        gt_02.append({"rule_code": "CLOUD_EGRESS_VS_R2", "ref": f"egress:aws:{reg}"})

    # Clean noise (~11,500 rows): RDS Multi-AZ regional cross-AZ replication, inbound transfer, PrivateLink
    for j in range(11500):
        day = (j % 30) + 1
        d_s = f"2026-10-{day:02d}T00:00:00Z"
        d_e = f"2026-10-{day:02d}T23:59:59Z"
        if j % 3 == 0:
            rows_02.append([
                "acct-db-001", "Usage", "AmazonRDS", "USE1-DataTransfer-Regional-Bytes", "Multi-AZ-Replication",
                f"arn:aws:rds:us-east-1:111:db:prod-{j%30}", "SKU-RDS-AZ", "us-east-1", "", "", "OnDemand", "GB",
                "120.50", "1.21", "1.21", d_s, d_e, "unknown", "", "", "env=prod;tier=db",
            ])
        elif j % 3 == 1:
            rows_02.append([
                "acct-app-001", "Usage", "AWSDataTransfer", "USE1-DataTransfer-In-Bytes", "PutObject",
                f"arn:aws:s3:::ingest-bucket-{j%20}", "SKU-INGRESS", "us-east-1", "", "", "OnDemand", "GB",
                "450.00", "0.00", "0.00", d_s, d_e, "unknown", "", "", "env=prod",
            ])
        else:
            rows_02.append([
                "acct-app-001", "Usage", "AmazonVPC", "USE1-VpcEndpoint-Bytes", "PrivateLink",
                f"vpce-012345{j%50:05x}", "SKU-VPCE", "us-east-1", "", "", "OnDemand", "GB",
                "80.00", "0.80", "0.80", d_s, d_e, "unknown", "", "", "env=prod",
            ])
    p02 = out / "02_aws_cur_egress_network.csv"
    sz02 = _write_csv(p02, h_cur, rows_02)
    datasets_meta.append({"file": p02.name, "vector": "V1_CLOUD", "bytes": sz02, "rows": len(rows_02), "ground_truth": gt_02})

    # ------------------------------------------------------------------
    # 03. FinOps FOCUS v1.0+ Multi-Cloud
    # ------------------------------------------------------------------
    h_focus = [
        "ProviderName", "BillingAccountId", "SubAccountId", "ChargeCategory", "PricingCategory",
        "ServiceName", "ResourceId", "ResourceName", "ResourceType", "SkuId", "SkuMeter",
        "RegionId", "ConsumedQuantity", "ConsumedUnit", "BilledCost", "EffectiveCost", "ListCost",
        "ChargePeriodStart", "ChargePeriodEnd", "x_InstanceType", "x_StorageType",
        "x_AttachmentState", "x_UnattachedDays", "Tags",
    ]
    rows_03: List[List[Any]] = []
    gt_03: List[Dict[str, Any]] = []

    for i in range(6):
        vid = f"vol-0f0c050000{i:06x}"
        rows_03.append([
            "AWS", "bill-001", "sub-aws-1", "Usage", "Standard", "AmazonEBS", vid, f"orphan-vol-{i}",
            "EBS Volume", "SKU-GP3", "EBS:VolumeUsage.gp3", "us-east-1", "400", "GB-Mo",
            "32.00", "32.00", "32.00", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "", "gp3", "unattached", "30", '{"env":"dev"}',
        ])
        gt_03.append({"rule_code": "CLOUD_UNATTACHED_EBS", "ref": vid})

    for i in range(6):
        vid = f"vol-0f0c020000{i:06x}"
        rows_03.append([
            "AWS", "bill-001", "sub-aws-1", "Usage", "Standard", "AmazonEBS", vid, f"legacy-gp2-{i}",
            "EBS Volume", "SKU-GP2", "EBS:VolumeUsage.gp2", "us-east-1", "1000", "GB-Mo",
            "100.00", "100.00", "100.00", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "", "gp2", "attached", "", '{"env":"prod"}',
        ])
        gt_03.append({"rule_code": "CLOUD_GP2_TO_GP3", "ref": vid})

    for i in range(5):
        iid = f"i-0f0c030000{i:06x}"
        rows_03.append([
            "AWS", "bill-001", "sub-aws-1", "Usage", "Standard", "AmazonEC2", iid, f"steady-api-{i}",
            "Virtual Machine", "SKU-C6I", "BoxUsage:c6i.2xlarge", "us-east-1", "720", "Hours",
            "244.80", "244.80", "244.80", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
            "c6i.2xlarge", "", "unknown", "", '{"env":"prod"}',
        ])
        gt_03.append({"rule_code": "CLOUD_ONDEMAND_SP_RI_GAP", "ref": iid})

    rows_03.append([
        "AWS", "bill-001", "sub-aws-1", "Usage", "Standard", "AWSDataTransfer", "egress-focus-1",
        "public-cdn-origin", "Data Transfer", "SKU-EG", "DataTransfer-Out-Bytes", "us-east-1",
        "9000", "GB", "810.00", "810.00", "810.00", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z",
        "", "", "unknown", "", '{"env":"prod"}',
    ])
    gt_03.append({"rule_code": "CLOUD_EGRESS_VS_R2", "ref": "egress:aws:us-east-1"})

    for j in range(11000):
        day = (j % 30) + 1
        prov = ("AWS", "Microsoft Azure", "Google Cloud")[j % 3]
        rows_03.append([
            prov, "bill-001", f"sub-{j%5}", "Usage", "Committed", "Compute",
            f"res-clean-{j%300:05d}", f"prod-node-{j%300}", "Virtual Machine", f"SKU-{j%20}",
            "Compute-Hours", "us-east-1", "24", "Hours", "4.80", "3.40", "4.80",
            f"2026-10-{day:02d}T00:00:00Z", f"2026-10-{day:02d}T23:59:59Z",
            "m6i.large" if prov == "AWS" else "", "", "attached", "", '{"env":"prod"}',
        ])
    p03 = out / "03_focus_v1_multicloud.csv"
    sz03 = _write_csv(p03, h_focus, rows_03)
    datasets_meta.append({"file": p03.name, "vector": "V1_CLOUD", "bytes": sz03, "rows": len(rows_03), "ground_truth": gt_03})

    # ------------------------------------------------------------------
    # 04. Azure Cost Management Export
    # ------------------------------------------------------------------
    h_az = [
        "SubscriptionId", "SubscriptionName", "MeterCategory", "MeterSubCategory", "MeterName",
        "MeterId", "ResourceId", "ResourceName", "ResourceLocation", "ArmSkuName", "PricingModel",
        "BenefitName", "ChargeType", "Quantity", "UnitOfMeasure", "CostInBillingCurrency",
        "Date", "BillingPeriodStartDate", "BillingPeriodEndDate", "attachment_state", "unattached_days", "Tags",
    ]
    rows_04: List[List[Any]] = []
    gt_04: List[Dict[str, Any]] = []

    for i in range(8):
        rid = f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/disks/orphan-disk-{i}"
        rows_04.append([
            "sub-az-001", "Prod-Azure", "Storage", "Premium SSD Managed Disks", "P20 Disks",
            "MTR-DISK-P20", rid, f"orphan-disk-{i}", "eastus", "", "OnDemand", "", "Usage",
            "1", "1/Month", "76.80", "2026-10-15", "2026-10-01", "2026-10-31", "unattached", "35", "env=staging",
        ])
        gt_04.append({"rule_code": "CLOUD_UNATTACHED_EBS", "ref": rid})

    for i in range(6):
        rid = f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-steady-{i}"
        rows_04.append([
            "sub-az-001", "Prod-Azure", "Virtual Machines", "Dv5 Series", "D4s v5",
            "MTR-D4SV5", rid, f"vm-steady-{i}", "eastus", "Standard_D4s_v5", "OnDemand", "", "Usage",
            "720", "1 Hour", "138.24", "2026-10-15", "2026-10-01", "2026-10-31", "attached", "", "env=prod",
        ])
        gt_04.append({"rule_code": "CLOUD_ONDEMAND_SP_RI_GAP", "ref": rid})

    for i in range(5):
        rid = f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-legacy-{i}"
        rows_04.append([
            "sub-az-001", "Prod-Azure", "Virtual Machines", "Dv2 Series", "D4 v2",
            "MTR-D4V2", rid, f"vm-legacy-{i}", "eastus", "Standard_D4_v2", "SavingsPlan", "SP-1Yr", "Usage",
            "720", "1 Hour", "240.00", "2026-10-15", "2026-10-01", "2026-10-31", "attached", "", "env=prod",
        ])
        gt_04.append({"rule_code": "CLOUD_LEGACY_GEN_COMPUTE", "ref": rid})

    rows_04.append([
        "sub-az-001", "Prod-Azure", "Bandwidth", "Bandwidth", "Standard Data Transfer Out",
        "MTR-BW-OUT", "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-net/providers/Microsoft.Network/publicIPAddresses/egress-1",
        "egress-1", "eastus", "", "OnDemand", "", "Usage",
        "7000", "1 GB", "609.00", "2026-10-15", "2026-10-01", "2026-10-31", "unknown", "", "env=prod",
    ])
    gt_04.append({"rule_code": "CLOUD_EGRESS_VS_R2", "ref": "egress:azure:eastus"})

    for j in range(10000):
        day = (j % 30) + 1
        rows_04.append([
            "sub-az-001", "Prod-Azure", "Virtual Machines", "Dv5 Series", "D4s v5",
            "MTR-D4SV5", f"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-clean-{j%200}",
            f"vm-clean-{j%200}", "eastus", "Standard_D4s_v5", "Reservation" if j % 2 == 0 else "Spot",
            "RI-1Yr" if j % 2 == 0 else "", "Usage", "24", "1 Hour", "2.95",
            f"2026-10-{day:02d}", "2026-10-01", "2026-10-31", "attached", "", "env=prod",
        ])
    p04 = out / "04_azure_cost_export.csv"
    sz04 = _write_csv(p04, h_az, rows_04)
    datasets_meta.append({"file": p04.name, "vector": "V1_CLOUD", "bytes": sz04, "rows": len(rows_04), "ground_truth": gt_04})

    # ------------------------------------------------------------------
    # 05. GCP Cloud Billing Export
    # ------------------------------------------------------------------
    h_gcp = [
        "project.id", "service.description", "sku.id", "sku.description", "location.region",
        "resource.name", "machine_type", "pricing_term", "usage.amount", "usage.unit",
        "cost", "credits", "usage_start_time", "usage_end_time", "labels",
    ]
    rows_05: List[List[Any]] = []
    gt_05: List[Dict[str, Any]] = []
    for proj, reg, gb in [("gcp-media-prod", "us-central1", 5500), ("gcp-api-prod", "us-east1", 4200)]:
        cost = Decimal(gb) * Decimal("0.12")
        rows_05.append([
            proj, "Compute Engine", "SKU-GCP-EGRESS", "Network Internet Egress from Americas to Worldwide",
            reg, f"projects/{proj}/global/networks/default", "", "OnDemand", str(gb), "gibibyte",
            f"{cost:.2f}", "0.00", "2026-10-01T00:00:00Z", "2026-10-31T23:59:59Z", '{"env":"prod"}',
        ])
        gt_05.append({"rule_code": "CLOUD_EGRESS_VS_R2", "ref": f"egress:gcp:{reg}"})

    for j in range(13500):
        day = (j % 30) + 1
        rows_05.append([
            "gcp-core-prod", "Compute Engine", "SKU-N2-CUD", "Commitment v1: Cpu in Americas",
            "us-central1", f"projects/gcp-core-prod/zones/us-central1-a/instances/node-{j%200}",
            "n2-standard-4", "CommittedUse", "24", "hour", "3.45", "-0.95",
            f"2026-10-{day:02d}T00:00:00Z", f"2026-10-{day:02d}T23:59:59Z", '{"env":"prod"}',
        ])
    p05 = out / "05_gcp_billing_export.csv"
    sz05 = _write_csv(p05, h_gcp, rows_05)
    datasets_meta.append({"file": p05.name, "vector": "V1_CLOUD", "bytes": sz05, "rows": len(rows_05), "ground_truth": gt_05})

    # ------------------------------------------------------------------
    # 06. SaaS Seats & IdP Roster
    # ------------------------------------------------------------------
    h_saas_seats = [
        "vendor", "workspace_id", "workspace_env", "user_email", "employee_id",
        "employment_status", "termination_date", "last_active_date", "audit_as_of_date",
        "seat_tier", "monthly_cost", "prorated", "legal_hold", "role", "billing_period",
    ]
    rows_06: List[List[Any]] = []
    gt_06: List[Dict[str, Any]] = []

    # Plant 15 post-offboarding seats
    for i in range(15):
        email = f"former.emp{i}@acme-corp.example"
        rows_06.append([
            "Salesforce", "ws-sfdc-prod", "prod", email, f"EMP-TERM-{i:04d}",
            "terminated", "2026-08-15", "2026-08-14", "2026-10-31",
            "Enterprise", "150.00", "false", "false", "user", "2026-10",
        ])
        gt_06.append({"rule_code": "SAAS_POST_OFFBOARDING_SEAT", "ref": f"Salesforce:ws-sfdc-prod:{email}"})

    # Plant 20 zombie seats (> 60d inactive)
    for i in range(20):
        email = f"inactive.user{i}@acme-corp.example"
        rows_06.append([
            "Figma", "ws-figma-main", "prod", email, f"EMP-ZOMB-{i:04d}",
            "active", "", "2026-07-01", "2026-10-31",
            "Organization", "45.00", "false", "false", "user", "2026-10",
        ])
        gt_06.append({"rule_code": "SAAS_ZOMBIE_SEAT", "ref": f"Figma:ws-figma-main:{email}"})

    # Plant 12 duplicate cross-workspace seats (same user in 2 prod workspaces)
    for i in range(12):
        email = f"dup.analyst{i}@acme-corp.example"
        rows_06.append([
            "Notion", "ws-notion-eng", "prod", email, f"EMP-DUP-{i:04d}",
            "active", "", "2026-10-28", "2026-10-31",
            "Business", "20.00", "false", "false", "user", "2026-10",
        ])
        rows_06.append([
            "Notion", "ws-notion-ops", "prod", email, f"EMP-DUP-{i:04d}",
            "active", "", "2026-10-25", "2026-10-31",
            "Business", "20.00", "false", "false", "user", "2026-10",
        ])
        gt_06.append({"rule_code": "SAAS_DUPLICATE_SEAT", "ref": f"Notion:{email}"})

    # Clean noise (~20,000 rows) including negative-control traps: on_leave, legal_hold, prorated, admin in prod+staging
    vendors_clean = ["Slack", "GitHub", "Linear", "Datadog", "Zoom", "Jira", "Miro"]
    for j in range(20000):
        v = vendors_clean[j % len(vendors_clean)]
        if j < 50:
            # Parental/medical leave clean guard
            rows_06.append([
                v, "ws-main", "prod", f"leave.emp{j}@acme-corp.example", f"EMP-LV-{j:04d}",
                "on_leave", "", "2026-06-01", "2026-10-31", "Pro", "25.00", "false", "false", "user", "2026-10",
            ])
        elif j < 100:
            # Legal hold terminated mailbox guard
            rows_06.append([
                "Google Workspace", "ws-gw-main", "prod", f"hold.emp{j}@acme-corp.example", f"EMP-LH-{j:04d}",
                "terminated", "2026-05-01", "2026-04-30", "2026-10-31", "Vault", "18.00", "false", "true", "user", "2026-10",
            ])
        elif j < 140:
            # Legitimate admin in prod + staging
            adm = f"admin{j}@acme-corp.example"
            rows_06.append([
                "Datadog", "ws-dd-prod", "prod", adm, f"EMP-ADM-{j:04d}",
                "active", "", "2026-10-30", "2026-10-31", "Enterprise", "31.00", "false", "false", "admin", "2026-10",
            ])
            rows_06.append([
                "Datadog", "ws-dd-staging", "staging", adm, f"EMP-ADM-{j:04d}",
                "active", "", "2026-10-29", "2026-10-31", "Enterprise", "31.00", "false", "false", "admin", "2026-10",
            ])
        elif j < 200:
            # Prorated mid-month seat addition
            rows_06.append([
                v, "ws-main", "prod", f"newhire{j}@acme-corp.example", f"EMP-NH-{j:04d}",
                "active", "", "2026-10-28", "2026-10-31", "Pro", "12.50", "true", "false", "user", "2026-10",
            ])
        else:
            rows_06.append([
                v, "ws-main", "prod", f"active.user{j}@acme-corp.example", f"EMP-{j:05d}",
                "active", "", "2026-10-26", "2026-10-31", "Pro", "18.00", "false", "false", "user", "2026-10",
            ])
    p06 = out / "06_saas_seats_okta_ramp.csv"
    sz06 = _write_csv(p06, h_saas_seats, rows_06)
    datasets_meta.append({"file": p06.name, "vector": "V2_SAAS", "bytes": sz06, "rows": len(rows_06), "ground_truth": gt_06})

    # ------------------------------------------------------------------
    # 07. SaaS Renewal Invoices
    # ------------------------------------------------------------------
    h_saas_inv = [
        "vendor", "contract_id", "billing_period_start", "billing_period_end",
        "plan_tier", "seat_count", "unit_price", "total", "is_renewal", "prorated",
    ]
    rows_07: List[List[Any]] = []
    gt_07: List[Dict[str, Any]] = []

    # Plant 12 silent renewal hikes (same tier, >= 10% unit price jump)
    for i in range(12):
        cid = f"CTR-HIKE-{i:04d}"
        rows_07.append([
            f"SaaSVendor{i}", cid, "2025-10-01", "2026-09-30", "Enterprise", "100", "50.00", "5000.00", "false", "false",
        ])
        rows_07.append([
            f"SaaSVendor{i}", cid, "2026-10-01", "2027-09-30", "Enterprise", "100", "62.00", "6200.00", "true", "false",
        ])
        gt_07.append({"rule_code": "SAAS_SILENT_RENEWAL_HIKE", "ref": f"SaaSVendor{i}:{cid}:2026-10-01"})

    # Clean noise (~28,000 rows -> ~2.2 MB): stable renewals + intentional tier upgrades (Pro -> Enterprise)
    for j in range(14000):
        cid = f"CTR-CLEAN-{j:05d}"
        if j < 500:
            # Intentional tier upgrade: Pro ($20) -> Enterprise ($45) — must NOT flag!
            rows_07.append([
                f"CleanVendor{j%50}", cid, "2025-10-01", "2026-09-30", "Pro", "50", "20.00", "1000.00", "false", "false",
            ])
            rows_07.append([
                f"CleanVendor{j%50}", cid, "2026-10-01", "2027-09-30", "Enterprise", "50", "45.00", "2250.00", "true", "false",
            ])
        else:
            # Stable contract renewal (identical unit price)
            rows_07.append([
                f"StableVendor{j%80}", cid, "2025-10-01", "2026-09-30", "Business", "25", "24.00", "600.00", "false", "false",
            ])
            rows_07.append([
                f"StableVendor{j%80}", cid, "2026-10-01", "2027-09-30", "Business", "28", "24.00", "672.00", "true", "false",
            ])
    p07 = out / "07_saas_renewal_invoices.csv"
    sz07 = _write_csv(p07, h_saas_inv, rows_07)
    datasets_meta.append({"file": p07.name, "vector": "V2_SAAS", "bytes": sz07, "rows": len(rows_07), "ground_truth": gt_07})

    # ------------------------------------------------------------------
    # 08. AP Vendor Ledger (+ PO Contracts)
    # ------------------------------------------------------------------
    h_ap = [
        "vendor_id", "vendor_name", "invoice_number", "invoice_date", "payment_date",
        "due_date", "amount", "currency", "payment_channel", "po_number", "bol_number",
        "branch_or_location", "item_sku", "quantity", "unit_price", "memo",
        "is_recurring_contract", "status",
    ]
    h_po = [
        "vendor_id", "vendor_name", "po_number", "item_sku",
        "contract_unit_price", "effective_start", "effective_end",
    ]
    rows_08: List[List[Any]] = []
    rows_po: List[List[Any]] = []
    gt_08: List[Dict[str, Any]] = []

    # Plant 10 exact duplicates
    for i in range(10):
        inv = f"INV-EXACT-{i:04d}"
        amt = f"{1250 + i * 75}.00"
        rows_08.append([
            f"V-EX-{i}", f"Exact Supply {i}", inv, "2026-10-05", "2026-10-07", "2026-11-04",
            amt, "USD", "ACH", "", "", "", "", "1", "", "Office supplies", "false", "paid",
        ])
        rows_08.append([
            f"V-EX-{i}", f"Exact Supply {i}", inv, "2026-10-05", "2026-10-09", "2026-11-04",
            amt, "USD", "ACH", "", "", "", "", "1", "", "Office supplies", "false", "paid",
        ])
        gt_08.append({"rule_code": "AP_EXACT_DUPLICATE", "ref": inv})

    # Plant 10 fuzzy invoice-number duplicates (INV-004100 vs INV4100-DUP)
    for i in range(10):
        base = 4100 + i
        amt = f"{2340 + i * 50}.00"
        rows_08.append([
            f"V-FZ-{i}", f"Fuzzy Logistics {i}", f"INV-00{base}", "2026-10-10", "2026-10-12", "2026-11-09",
            amt, "USD", "ACH", "", "", "", "", "1", "", "Freight consulting", "false", "paid",
        ])
        rows_08.append([
            f"V-FZ-{i}", f"Fuzzy Logistics {i}", f"INV{base}-DUP", "2026-10-14", "2026-10-16", "2026-11-13",
            amt, "USD", "ACH", "", "", "", "", "1", "", "Freight consulting", "false", "paid",
        ])
        gt_08.append({"rule_code": "AP_FUZZY_INVOICE_DUPLICATE", "ref": f"INV-00{base} / INV{base}-DUP"})

    # Plant 10 dual-channel (CARD + ACH) double payments
    for i in range(10):
        amt = f"{895 + i * 40}.00"
        rows_08.append([
            f"V-DC-{i}", f"CloudAgency {i}", f"BILL-A-{i:04d}", "2026-10-12", "2026-10-12", "2026-10-12",
            amt, "USD", "CARD", "", "", "", "", "1", "", "Agency sprint", "false", "paid",
        ])
        rows_08.append([
            f"V-DC-{i}", f"CloudAgency {i}", f"BILL-B-{i:04d}", "2026-10-12", "2026-10-15", "2026-11-11",
            amt, "USD", "ACH", "", "", "", "", "1", "", "Agency sprint", "false", "paid",
        ])
        gt_08.append({"rule_code": "AP_DUAL_CHANNEL_DOUBLE_PAY", "ref": f"BILL-A-{i:04d} / BILL-B-{i:04d}"})

    # Plant 10 PO contract unit-price overcharges
    for i in range(10):
        po = f"PO-2026-{i:04d}"
        sku = f"PART-X{i:03d}"
        rows_po.append([f"V-PO-{i}", f"Precision Parts {i}", po, sku, "12.00", "2026-01-01", "2026-12-31"])
        rows_08.append([
            f"V-PO-{i}", f"Precision Parts {i}", f"INV-PO-{i:04d}", "2026-10-18", "2026-10-20", "2026-11-17",
            "1500.00", "USD", "ACH", po, "", "HQ", sku, "100", "15.00", "Bulk parts order", "false", "paid",
        ])
        gt_08.append({"rule_code": "AP_PO_CONTRACT_OVERCHARGE", "ref": f"INV-PO-{i:04d}:{sku}"})

    # Clean noise (~18,000 rows -> ~2.6 MB) including negative-control traps:
    # recurring monthly retainers, milestone invoices, credit-memo reversed pairs, distinct-branch same-day shipments
    for j in range(18000):
        if j < 60:
            # Monthly retainer spaced 30 days apart (must NOT flag)
            rows_08.append([
                f"V-RET-{j}", f"Retainer Firm {j}", f"RET-{j}-SEP", "2026-09-01", "2026-09-02", "2026-09-30",
                "5000.00", "USD", "ACH", "", "", "", "", "1", "", "Monthly retainer fee", "true", "paid",
            ])
            rows_08.append([
                f"V-RET-{j}", f"Retainer Firm {j}", f"RET-{j}-OCT", "2026-10-01", "2026-10-02", "2026-10-31",
                "5000.00", "USD", "ACH", "", "", "", "", "1", "", "Monthly retainer fee", "true", "paid",
            ])
        elif j < 120:
            # Milestone installments INV-500-1 & INV-500-2 (must NOT flag)
            rows_08.append([
                f"V-MS-{j}", f"Builder Co {j}", f"INV-{j}-1", "2026-10-01", "2026-10-03", "2026-10-31",
                "7500.00", "USD", "WIRE", "", "", "", "", "1", "", "Milestone 1 kickoff", "false", "paid",
            ])
            rows_08.append([
                f"V-MS-{j}", f"Builder Co {j}", f"INV-{j}-2", "2026-10-15", "2026-10-17", "2026-11-14",
                "7500.00", "USD", "WIRE", "", "", "", "", "1", "", "Milestone 2 delivery", "false", "paid",
            ])
        elif j < 180:
            # Reversed invoice paired with negative credit memo (must NOT flag)
            rows_08.append([
                f"V-REV-{j}", f"Reversal Vendor {j}", f"INV-REV-{j}", "2026-10-05", "2026-10-06", "2026-11-04",
                "420.00", "USD", "ACH", "", "", "", "", "1", "", "Original charge", "false", "paid",
            ])
            rows_08.append([
                f"V-REV-{j}", f"Reversal Vendor {j}", f"INV-REV-{j}", "2026-10-06", "2026-10-07", "2026-11-05",
                "420.00", "USD", "ACH", "", "", "", "", "1", "", "Duplicate charge", "false", "paid",
            ])
            rows_08.append([
                f"V-REV-{j}", f"Reversal Vendor {j}", f"INV-REV-{j}", "2026-10-08", "2026-10-08", "2026-10-08",
                "-420.00", "USD", "CREDIT_MEMO", "", "", "", "", "1", "", "Credit memo refund", "false", "credit_memo",
            ])
        elif j < 240:
            # Same-day shipments to two distinct branches with distinct BOLs (must NOT flag)
            rows_08.append([
                f"V-BR-{j}", f"Regional Dist {j}", f"INV-BR-{j}A", "2026-10-10", "2026-10-11", "2026-11-09",
                "650.00", "USD", "CARD", f"PO-A-{j}", f"BOL-A-{j}", "Warehouse-East", "", "1", "", "Restock East", "false", "paid",
            ])
            rows_08.append([
                f"V-BR-{j}", f"Regional Dist {j}", f"INV-BR-{j}B", "2026-10-10", "2026-10-11", "2026-11-09",
                "650.00", "USD", "ACH", f"PO-B-{j}", f"BOL-B-{j}", "Warehouse-West", "", "1", "", "Restock West", "false", "paid",
            ])
        else:
            amt = f"{100 + (j % 900)}.{(j % 89) + 10:02d}"
            day = (j % 28) + 1
            rows_08.append([
                f"V-CLN-{j%400}", f"Clean Supplier {j%400}", f"INV-CLN-{j:06d}", f"2026-10-{day:02d}",
                f"2026-10-{day:02d}", f"2026-11-{day:02d}", amt, "USD", "ACH", f"PO-CLN-{j}",
                "", f"Site-{j%10}", "", "1", "", "Normal purchase", "false", "paid",
            ])
    p08 = out / "08_ap_ledger_quickbooks.csv"
    p08_po = out / "08b_po_contracts.csv"
    sz08 = _write_csv(p08, h_ap, rows_08)
    _write_csv(p08_po, h_po, rows_po)
    datasets_meta.append({
        "file": p08.name,
        "aux_files": [p08_po.name],
        "vector": "V3_AP",
        "bytes": sz08,
        "rows": len(rows_08),
        "ground_truth": gt_08,
    })

    # ------------------------------------------------------------------
    # 09, 10, 11. UPS, FedEx, USPS Parcel Invoices
    # ------------------------------------------------------------------
    h_parcel = [
        "carrier", "invoice_number", "invoice_date", "tracking_number", "service_level",
        "ship_date", "guaranteed_delivery_date", "actual_delivery_date", "delay_exception_code",
        "manifest_status", "first_scan_date", "actual_weight_lb", "billed_weight_lb",
        "length_in", "width_in", "height_in", "contract_dim_divisor", "charge_type",
        "billed_amount", "expected_base_rate", "rate_per_lb", "destination_address_type",
        "commercial_verified", "audit_as_of_date",
    ]

    def build_carrier_dataset(
        carrier: str,
        filename: str,
        express_service: str,
        ground_service: str,
        divisor: int,
        clean_rows: int,
    ) -> None:
        rows: List[List[Any]] = []
        gt: List[Dict[str, Any]] = []
        pfx = {"UPS": "1Z999AA", "FEDEX": "7946447", "USPS": "9405511"}[carrier]

        # 8 Late GSR eligible
        for i in range(8):
            trk = f"{pfx}GSR{i:05d}"
            rows.append([
                carrier, f"INV-{carrier}-001", "2026-10-18", trk, express_service,
                "2026-10-14", "2026-10-15T10:30:00Z", "2026-10-15T14:45:00Z", "NONE",
                "delivered", "2026-10-14", "4", "4", "10", "8", "6", "", "FREIGHT",
                "64.50", "", "", "commercial", "true", "2026-10-22",
            ])
            gt.append({"rule_code": "FREIGHT_LATE_GSR", "ref": trk})

        # 8 DIM weight errors (12x12x12 = 1728 -> 13 lb @ 139 or 18x14x10=2520 -> 16 lb @ 166; billed 26 lb!)
        for i in range(8):
            trk = f"{pfx}DIM{i:05d}"
            rows.append([
                carrier, f"INV-{carrier}-001", "2026-10-18", trk, ground_service,
                "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                "delivered", "2026-10-14", "6", "26", "18", "14", "10", "", "FREIGHT",
                "48.00", "28.00", "2.00", "commercial", "true", "2026-10-22",
            ])
            gt.append({"rule_code": "FREIGHT_DIM_WEIGHT_ERROR", "ref": trk})

        # 8 Verified commercial address billed residential surcharge
        for i in range(8):
            trk = f"{pfx}RES{i:05d}"
            rows.append([
                carrier, f"INV-{carrier}-001", "2026-10-18", trk, ground_service,
                "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                "delivered", "2026-10-14", "8", "8", "10", "10", "8", "", "RESIDENTIAL_SURCHARGE",
                "5.85", "", "", "commercial_dock", "true", "2026-10-22",
            ])
            gt.append({"rule_code": "FREIGHT_RESIDENTIAL_MISCLASS", "ref": trk})

        # 6 Voided / manifested-not-shipped labels still billed
        for i in range(6):
            trk = f"{pfx}VOD{i:05d}"
            rows.append([
                carrier, f"INV-{carrier}-001", "2026-10-18", trk, ground_service,
                "2026-10-14", "", "", "NONE",
                "manifested_not_shipped", "", "5", "5", "10", "8", "6", "", "FREIGHT",
                "19.40", "", "", "commercial", "true", "2026-10-22",
            ])
            gt.append({"rule_code": "FREIGHT_VOID_LABEL_BILLED", "ref": trk})

        # 6 Duplicate tracking primary freight charges
        for i in range(6):
            trk = f"{pfx}DUP{i:05d}"
            rows.append([
                carrier, f"INV-{carrier}-001", "2026-10-18", trk, ground_service,
                "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T16:00:00Z", "NONE",
                "delivered", "2026-10-14", "7", "7", "10", "8", "6", "", "FREIGHT",
                "22.10", "", "", "commercial", "true", "2026-10-22",
            ])
            rows.append([
                carrier, f"INV-{carrier}-002", "2026-10-20", trk, ground_service,
                "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T16:00:00Z", "NONE",
                "delivered", "2026-10-14", "7", "7", "10", "8", "6", "", "FREIGHT",
                "22.10", "", "", "commercial", "true", "2026-10-22",
            ])
            gt.append({"rule_code": "FREIGHT_DUPLICATE_TRACKING", "ref": trk})

        # Clean noise rows including adversarial negative controls (weather delay, peak holiday, custom DIM 166/194, credited tracking, unverified home-office)
        for j in range(clean_rows):
            trk = f"{pfx}CLN{j:06d}"
            if j < 40:
                # Weather / Force Majeure late delivery (NOT GSR eligible)
                rows.append([
                    carrier, f"INV-{carrier}-CLN", "2026-10-18", trk, express_service,
                    "2026-10-14", "2026-10-15T10:30:00Z", "2026-10-15T16:00:00Z", "WEATHER",
                    "delivered", "2026-10-14", "4", "4", "10", "8", "6", "", "FREIGHT",
                    "62.00", "", "", "commercial", "true", "2026-10-22",
                ])
            elif j < 80 and carrier in {"UPS", "FEDEX"}:
                # Peak holiday GSR suspension (Dec 12)
                rows.append([
                    carrier, f"INV-{carrier}-PK", "2025-12-15", trk, express_service,
                    "2025-12-12", "2025-12-13T10:30:00Z", "2025-12-13T15:30:00Z", "NONE",
                    "delivered", "2025-12-12", "4", "4", "10", "8", "6", "", "FREIGHT",
                    "68.00", "", "", "commercial", "true", "2025-12-18",
                ])
            elif j < 120:
                # Already-credited duplicate tracking (negative credit cancels duplicate)
                rows.append([
                    carrier, f"INV-{carrier}-CR1", "2026-10-18", trk, ground_service,
                    "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                    "delivered", "2026-10-14", "5", "5", "10", "8", "6", "", "FREIGHT",
                    "18.50", "", "", "commercial", "true", "2026-10-22",
                ])
                rows.append([
                    carrier, f"INV-{carrier}-CR2", "2026-10-19", trk, ground_service,
                    "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                    "delivered", "2026-10-14", "5", "5", "10", "8", "6", "", "FREIGHT",
                    "18.50", "", "", "commercial", "true", "2026-10-22",
                ])
                rows.append([
                    carrier, f"INV-{carrier}-CR3", "2026-10-20", trk, ground_service,
                    "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                    "delivered", "2026-10-14", "5", "5", "10", "8", "6", "", "CREDIT",
                    "-18.50", "", "", "commercial", "true", "2026-10-22",
                ])
            elif j < 160:
                # Unverified home-office LLC residential surcharge (NOT misclassified)
                rows.append([
                    carrier, f"INV-{carrier}-HO", "2026-10-18", trk, ground_service,
                    "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T15:00:00Z", "NONE",
                    "delivered", "2026-10-14", "5", "5", "10", "8", "6", "", "RESIDENTIAL_SURCHARGE",
                    "5.85", "", "", "home_office", "false", "2026-10-22",
                ])
            else:
                # Clean on-time shipment with accurate weight
                rows.append([
                    carrier, f"INV-{carrier}-OK", "2026-10-18", trk, ground_service,
                    "2026-10-14", "2026-10-17T20:00:00Z", "2026-10-17T14:20:00Z", "NONE",
                    "delivered", "2026-10-14", "9", "9", "12", "10", "8", "", "FREIGHT",
                    f"{14 + (j % 35)}.{(j % 89) + 10:02d}", "", "", "residential", "false", "2026-10-22",
                ])

        p = out / filename
        sz = _write_csv(p, h_parcel, rows)
        datasets_meta.append({"file": p.name, "vector": "V4_FREIGHT", "bytes": sz, "rows": len(rows), "ground_truth": gt})

    build_carrier_dataset("UPS", "09_ups_parcel_invoices.csv", "Next Day Air", "Ground", 139, 15000)
    build_carrier_dataset("FEDEX", "10_fedex_parcel_invoices.csv", "Priority Overnight", "Home Delivery", 139, 14500)
    build_carrier_dataset("USPS", "11_usps_evs_invoices.csv", "Priority Mail Express", "Ground Advantage", 166, 14000)

    # ------------------------------------------------------------------
    # 12. Statutory & Line-Item Invoices (Arithmetic, Tax-Exempt, 49 CFR 378)
    # ------------------------------------------------------------------
    h_stat = [
        "vendor_name", "invoice_number", "invoice_date", "line_number", "description",
        "quantity", "unit_price_usd", "discount", "tax_rate_bps", "tax",
        "billed_line_total", "tax_exempt_entity", "tax_exempt_cert_id",
        "is_freight_overcharge", "carrier_name", "tracking_or_pro_number",
        "carrier_invoice_date", "audit_as_of_date",
    ]
    rows_12: List[List[Any]] = []
    gt_12: List[Dict[str, Any]] = []

    # 12 line-item arithmetic overcharges
    for i in range(12):
        inv = f"STAT-ARITH-{i:04d}"
        # 10 * 49.99 = 499.90, billed 549.90 (+$50.00 overcharge)
        rows_12.append([
            f"HardwareVendor {i}", inv, "2026-10-10", "1", "Server rack hardware",
            "10", "49.99", "0.00", "0", "0.00", "549.90", "false", "", "false", "", "", "", "2026-10-31",
        ])
        gt_12.append({"rule_code": "STAT_LINE_ITEM_ARITHMETIC", "ref": f"{inv}:L1"})

    # 10 tax-exempt mischarges with valid cert ID
    for i in range(10):
        inv = f"STAT-TAX-{i:04d}"
        rows_12.append([
            f"SuppliesCo {i}", inv, "2026-10-12", "1", "Nonprofit lab supplies",
            "20", "100.00", "0.00", "825", "165.00", "2165.00", "true", f"EXEMPT-NY-{i:05d}",
            "false", "", "", "", "2026-10-31",
        ])
        gt_12.append({"rule_code": "STAT_TAX_EXEMPT_MISCHARGE", "ref": f"{inv}:L1:TAX"})

    # 8 active 49 CFR Part 378 freight overcharge claims (within 180-day window)
    for i in range(8):
        pro = f"PRO-LTL-{i:05d}"
        inv = f"FRT-INV-{i:04d}"
        bill_dt = (date(2026, 10, 31) - timedelta(days=170 - i * 15)).isoformat()
        rows_12.append([
            "National LTL Freight", inv, bill_dt, "1", "LTL tariff overcharge variance",
            "1", "325.00", "0.00", "0", "0.00", "325.00", "false", "", "true",
            "National LTL Freight", pro, bill_dt, "2026-10-31",
        ])
        gt_12.append({"rule_code": "STAT_49CFR378_WINDOW", "ref": pro})

    # Clean noise (~20,000 rows -> ~2.4 MB) + expired (>180d) freight claims & exact arithmetic rows
    for j in range(20000):
        if j < 30:
            # Expired > 180d freight bill (suppressed from active claimable window)
            rows_12.append([
                "Old Carrier", f"OLD-FRT-{j}", "2026-01-01", "1", "Expired freight claim",
                "1", "200.00", "0.00", "0", "0.00", "200.00", "false", "", "true",
                "Old Carrier", f"PRO-OLD-{j}", "2026-01-01", "2026-10-31",
            ])
        else:
            qty = (j % 25) + 1
            unit = Decimal(f"{10 + (j % 80)}.{(j % 90) + 10:02d}")
            sub = qty * unit
            tax = (sub * Decimal("0.08")).quantize(Decimal("0.01"))
            tot = sub + tax
            rows_12.append([
                f"CleanVendor {j%200}", f"INV-OK-{j:06d}", "2026-10-15", "1", "Standard SKU line",
                str(qty), f"{unit:.2f}", "0.00", "800", f"{tax:.2f}", f"{tot:.2f}",
                "false", "", "false", "", "", "", "2026-10-31",
            ])
    p12 = out / "12_statutory_invoices_cfr378.csv"
    sz12 = _write_csv(p12, h_stat, rows_12)
    datasets_meta.append({"file": p12.name, "vector": "V5_STATUTORY", "bytes": sz12, "rows": len(rows_12), "ground_truth": gt_12})

    total_bytes = sum(d["bytes"] for d in datasets_meta)
    total_rows = sum(d["rows"] for d in datasets_meta)
    manifest = {
        "seed": seed,
        "dataset_count": len(datasets_meta),
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "total_rows": total_rows,
        "datasets": datasets_meta,
    }
    (out / "ground_truth_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


if __name__ == "__main__":
    default_out = Path(__file__).resolve().parent / "datasets"
    m = generate_all_datasets(default_out)
    print(
        f"Generated {m['dataset_count']} multi-MB datasets: "
        f"{m['total_mb']} MB ({m['total_rows']:,} rows) in {default_out}"
    )
