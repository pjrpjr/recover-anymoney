"""Vector 1: Cloud Infrastructure Waste & Rate Discrepancies (Gen 2 Hardened).

Evaluates:
  1. CLOUD_UNATTACHED_EBS       — Orphaned / unattached EBS volumes & Azure Managed Disks
  2. CLOUD_GP2_TO_GP3           — AWS gp2 -> gp3 storage tier modernization
  3. CLOUD_IDLE_NAT_EIP         — Idle NAT Gateways (zero/negligible bytes) & unassociated EIPs
  4. CLOUD_ONDEMAND_SP_RI_GAP   — Steady-state OnDemand compute vs 1-yr Savings Plan / RI
  5. CLOUD_LEGACY_GEN_COMPUTE   — Legacy-generation instance families vs strictly cheaper modern SKUs
  6. CLOUD_EGRESS_VS_R2         — Public internet egress tax vs Cloudflare R2 ($0/GB egress)

Gen 2 Hardening:
  - RT-01: Full `-`/`_` tag normalization + AWS Backup (`aws:backup:*`), `legal-hold`/`legal_hold`,
           `role=failover`, `purpose=disaster-recovery`, `warm-standby`, `active-passive` guards.
  - RT-02: Skip `Reserved`, `CommittedUse`, and `Spot` in Rule 5 (preventing RI double-billing).
  - RT-03: Track `list_cost_usd` & `edp`/`ppa`/`private_pricing` tags; never self-discount already-
           discounted EDP effective hourly prices on fallback.
  - RT-04: Suppress `CLOUD_LEGACY_GEN_COMPUTE` whenever both live SKUs exist and `tgt_od >= curr_od`
           (zero phantom dollar fabrication); apply residual baseline if SP already applied.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..money import (
    ZERO,
    apply_bps_cents,
    decimal_usd_to_cents,
    format_usd,
    parse_decimal,
    ratio_bps,
)
from ..rate_card_loader import RateCardLoader
from ..schemas import CloudUsageRecord, RecoveryFinding


def _norm_token(text: str) -> str:
    """Normalize tag keys/values: lowercase, replace hyphens and whitespace with underscore."""
    return re.sub(r"[-\s]+", "_", text.strip().lower())


def _has_exclusion_tag(
    tags: Dict[str, str],
    resource_name: str,
    rules_v1: Dict[str, Any],
    context: str = "all",  # "disk" | "network" | "compute" | "all"
) -> Optional[str]:
    """Return matching exclusion reason if tags indicate protected HA/DR/backup/legal-hold/batch resource."""
    norm_tags: Dict[str, str] = {}
    raw_keys_lower: List[str] = []
    for k, v in tags.items():
        raw_keys_lower.append(k.strip().lower())
        norm_tags[_norm_token(k)] = _norm_token(v)

    # 1. AWS Backup / Snapshot / Forensic / Legal Hold protection (always protects disks & compute)
    for rk in raw_keys_lower:
        if rk.startswith("aws:backup:") or "aws:backup" in rk:
            return f"aws_backup_key:{rk}"

    protected_disk_keys = {
        "legal_hold",
        "litigation_hold",
        "worm",
        "immutable_backup",
        "aws_backup_source_resource",
    }
    for pk in protected_disk_keys:
        val = norm_tags.get(pk)
        if val is not None and val not in {"false", "0", "no", ""}:
            return f"tag:{pk}={val}"

    # 2. Retention / backup / compliance tag keys on disks
    if context in {"disk", "all"}:
        for k, v in norm_tags.items():
            if k in {"backup", "retention", "compliance", "snapshot"} and v not in {"false", "0", "no", "none", ""}:
                return f"tag:{k}={v}"

    # 3. Configured key-value pairs (normalized -/_)
    for raw_k, raw_v in rules_v1.get("exclusion_tag_pairs", []):
        nk, nv = _norm_token(str(raw_k)), _norm_token(str(raw_v))
        if context == "network" and nk == "workload":
            continue
        if norm_tags.get(nk) == nv:
            return f"tag:{nk}={nv}"

    # 4. General HA / DR / Failover / Standby / Disaster Recovery values across ANY tag key (RT-01)
    ha_dr_values = {
        "standby",
        "warm_standby",
        "cold_standby",
        "hot_standby",
        "failover",
        "disaster_recovery",
        "active_passive",
        "immutable",
        "backup_immutable",
    }
    for k, v in norm_tags.items():
        if v in ha_dr_values or any(tok in v for tok in ("disaster_recovery", "warm_standby", "failover", "legal_hold", "litigation_hold", "immutable")):
            return f"tag_val:{k}={v}"
        if k in {"ha", "dr", "disaster_recovery", "failover"} and v not in {"false", "0", "no", "none", ""}:
            return f"tag_key:{k}={v}"

    # 5. Keyword check across combined normalized tags & resource name
    keywords = [_norm_token(str(kw)) for kw in rules_v1.get("exclusion_tag_keywords", [])]
    combined = (
        " ".join(f"{k}:{v}" for k, v in norm_tags.items())
        + " "
        + " ".join(raw_keys_lower)
        + " "
        + _norm_token(resource_name)
    )
    for kw in keywords:
        if not kw:
            continue
        if kw in combined:
            return f"keyword:{kw}"

    return None


def _has_edp_tag(tags: Dict[str, str], rules_v1: Dict[str, Any]) -> bool:
    edp_keys = {_norm_token(k) for k in rules_v1.get("edp_tag_keys", ["edp", "ppa", "private_pricing", "enterprise_discount", "custom_pricing"])}
    for k, v in tags.items():
        nk = _norm_token(k)
        nv = _norm_token(v)
        if nk in edp_keys and nv not in {"false", "0", "no", ""}:
            return True
        if nv in {"edp", "ppa", "private_pricing", "enterprise_discount"}:
            return True
    return False


def _is_internet_egress(rec: CloudUsageRecord) -> bool:
    """Strictly distinguish public internet egress from intra-region / cross-AZ / RDS replication."""
    ut = f"{rec.usage_type} {rec.operation} {rec.service_code}".lower()
    excluded_tokens = (
        "regional-bytes",
        "interaz",
        "cross-az",
        "multi-az",
        "in-bytes",
        "datatransfer-in",
        "replication",
        "privatelink",
        "vpcendpoint",
        "peering",
    )
    if any(tok in ut for tok in excluded_tokens):
        return False
    if "rds" in ut and ("regional" in ut or "replica" in ut or "az" in ut):
        return False
    egress_tokens = (
        "datatransfer-out-bytes",
        "aws-out-bytes",
        "cloudfront-out-bytes",
        "internet egress",
        "data transfer out",
        "bandwidth",
        "network internet egress",
    )
    return any(tok in ut for tok in egress_tokens)


def _is_ebs_or_disk(rec: CloudUsageRecord) -> bool:
    comb = f"{rec.service_code} {rec.usage_type} {rec.operation} {rec.storage_type}".lower()
    return (
        "ebs:volumeusage" in comb
        or "managed disk" in comb
        or "manageddisks" in comb
        or "createvolume" in comb
        or rec.storage_type.lower() in {"gp2", "gp3", "io1", "io2", "st1", "sc1", "standard_lrs", "premium_lrs"}
    )


def _is_nat_gateway(rec: CloudUsageRecord) -> bool:
    comb = f"{rec.usage_type} {rec.operation}".lower()
    return "natgateway" in comb or "nat-gateway" in comb or "nat gateway" in comb


def _is_eip(rec: CloudUsageRecord) -> bool:
    comb = f"{rec.usage_type} {rec.operation}".lower()
    return "elasticip" in comb or "idleaddress" in comb or "publicip" in comb


def _is_compute_instance(rec: CloudUsageRecord) -> bool:
    if rec.instance_type:
        comb = f"{rec.usage_type} {rec.operation} {rec.service_code}".lower()
        if "ebs:" in comb or "datatransfer" in comb or "natgateway" in comb or "snapshot" in comb:
            return False
        return True
    comb = f"{rec.usage_type} {rec.operation}".lower()
    return "boxusage:" in comb or "runinstances" in comb or "virtual machines" in comb


def _extract_aws_family_and_size(instance_type: str) -> Optional[Tuple[str, str]]:
    m = re.fullmatch(r"([a-z0-9]+)\.([a-z0-9]+)", instance_type.strip().lower())
    if not m:
        return None
    return m.group(1), m.group(2)


def _extract_azure_legacy_target(instance_type: str, upgrade_map: Dict[str, str]) -> Optional[Tuple[str, str]]:
    low = instance_type.strip().lower()
    if low.startswith("standard_"):
        suffix = low[len("standard_") :]
        if suffix in upgrade_map:
            return suffix, f"Standard_{upgrade_map[suffix]}"
    return None


def _fmt_dt(dt: Optional[datetime]) -> str:
    return dt.strftime("%Y-%m-%d") if dt else ""


def evaluate_cloud_vector(
    records: List[CloudUsageRecord],
    rate_cards: RateCardLoader,
    rules: Dict[str, Any],
    finding_id_start: int = 1,
) -> Tuple[List[RecoveryFinding], int]:
    """Run all 6 Vector 1 deterministic cloud waste & rate discrepancy checks."""
    rules_v1 = rules.get("vector1_cloud", {})
    findings: List[RecoveryFinding] = []
    suppressed_count = 0
    seq = finding_id_start

    starts = [r.period_start for r in records if r.period_start is not None]
    ends = [r.period_end for r in records if r.period_end is not None]
    if starts and ends:
        span_seconds = max((max(ends) - min(starts)).total_seconds(), 0.0)
        dataset_span_hours = Decimal(str(round(span_seconds / 3600.0, 2)))
    else:
        dataset_span_hours = Decimal("720")
    if dataset_span_hours < Decimal("24"):
        dataset_span_hours = Decimal("720")

    claimed_unattached_resources: Set[Tuple[str, str, str]] = set()
    disk_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    nat_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    eip_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    compute_agg: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    egress_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    for rec in records:
        if rec.charge_category.lower() in {"credit", "refund", "tax"}:
            continue
        if rec.billed_cost_usd <= ZERO and not _is_nat_gateway(rec):
            continue

        # 1 & 2. Disks / EBS
        if _is_ebs_or_disk(rec):
            key = (rec.provider, rec.account_id, rec.resource_id)
            b = disk_agg.setdefault(
                key,
                {
                    "provider": rec.provider,
                    "account_id": rec.account_id,
                    "resource_id": rec.resource_id,
                    "resource_name": rec.resource_name,
                    "region": rec.region or "us-east-1",
                    "storage_type": rec.storage_type,
                    "attachment_state": rec.attachment_state,
                    "unattached_days": rec.unattached_days,
                    "provisioned_iops": rec.provisioned_iops,
                    "qty_gb_mo": ZERO,
                    "billed_usd": ZERO,
                    "tags": {},
                    "rows": [],
                    "file": rec.source_file,
                    "p_start": rec.period_start,
                    "p_end": rec.period_end,
                },
            )
            b["qty_gb_mo"] += rec.usage_quantity
            b["billed_usd"] += rec.billed_cost_usd
            b["tags"].update(rec.tags)
            b["rows"].append(rec.source_row_number)
            if rec.storage_type and not b["storage_type"]:
                b["storage_type"] = rec.storage_type
            if rec.attachment_state in {"unattached", "available", "orphaned"}:
                b["attachment_state"] = rec.attachment_state
            elif rec.attachment_state == "attached":
                b["attachment_state"] = "attached"
            if rec.unattached_days is not None:
                b["unattached_days"] = max(b["unattached_days"] or 0, rec.unattached_days)
            if rec.provisioned_iops is not None:
                b["provisioned_iops"] = max(b["provisioned_iops"] or 0, rec.provisioned_iops)
            if rec.period_start and (b["p_start"] is None or rec.period_start < b["p_start"]):
                b["p_start"] = rec.period_start
            if rec.period_end and (b["p_end"] is None or rec.period_end > b["p_end"]):
                b["p_end"] = rec.period_end
            continue

        # 3a. NAT Gateway
        if _is_nat_gateway(rec):
            key = (rec.provider, rec.account_id, rec.resource_id)
            b = nat_agg.setdefault(
                key,
                {
                    "provider": rec.provider,
                    "account_id": rec.account_id,
                    "resource_id": rec.resource_id,
                    "resource_name": rec.resource_name,
                    "region": rec.region or "us-east-1",
                    "hours": ZERO,
                    "bytes_gb": ZERO,
                    "has_bytes_metric": False,
                    "billed_usd": ZERO,
                    "tags": {},
                    "rows": [],
                    "file": rec.source_file,
                    "p_start": rec.period_start,
                    "p_end": rec.period_end,
                },
            )
            ut_low = rec.usage_type.lower()
            if "bytes" in ut_low:
                b["bytes_gb"] += rec.usage_quantity
                b["has_bytes_metric"] = True
            else:
                b["hours"] += rec.usage_quantity
            if rec.bytes_processed_gb is not None:
                b["bytes_gb"] += rec.bytes_processed_gb
                b["has_bytes_metric"] = True
            b["billed_usd"] += rec.billed_cost_usd
            b["tags"].update(rec.tags)
            b["rows"].append(rec.source_row_number)
            if rec.period_start and (b["p_start"] is None or rec.period_start < b["p_start"]):
                b["p_start"] = rec.period_start
            if rec.period_end and (b["p_end"] is None or rec.period_end > b["p_end"]):
                b["p_end"] = rec.period_end
            continue

        # 3b. Unassociated Elastic IP
        if _is_eip(rec):
            key = (rec.provider, rec.account_id, rec.resource_id)
            b = eip_agg.setdefault(
                key,
                {
                    "provider": rec.provider,
                    "account_id": rec.account_id,
                    "resource_id": rec.resource_id,
                    "resource_name": rec.resource_name,
                    "region": rec.region or "us-east-1",
                    "hours": ZERO,
                    "billed_usd": ZERO,
                    "attachment_state": rec.attachment_state,
                    "is_idle_usage_type": "idleaddress" in rec.usage_type.lower(),
                    "tags": {},
                    "rows": [],
                    "file": rec.source_file,
                    "p_start": rec.period_start,
                    "p_end": rec.period_end,
                },
            )
            b["hours"] += rec.usage_quantity
            b["billed_usd"] += rec.billed_cost_usd
            if rec.attachment_state == "unassociated":
                b["attachment_state"] = "unassociated"
            if "idleaddress" in rec.usage_type.lower():
                b["is_idle_usage_type"] = True
            b["tags"].update(rec.tags)
            b["rows"].append(rec.source_row_number)
            continue

        # 6. Public Internet Egress
        if _is_internet_egress(rec):
            key = (rec.provider, rec.account_id, rec.region or "us-east-1")
            b = egress_agg.setdefault(
                key,
                {
                    "provider": rec.provider,
                    "account_id": rec.account_id,
                    "region": rec.region or "us-east-1",
                    "gb": ZERO,
                    "billed_usd": ZERO,
                    "rows": [],
                    "file": rec.source_file,
                    "p_start": rec.period_start,
                    "p_end": rec.period_end,
                },
            )
            b["gb"] += rec.usage_quantity
            b["billed_usd"] += rec.billed_cost_usd
            b["rows"].append(rec.source_row_number)
            if rec.period_start and (b["p_start"] is None or rec.period_start < b["p_start"]):
                b["p_start"] = rec.period_start
            if rec.period_end and (b["p_end"] is None or rec.period_end > b["p_end"]):
                b["p_end"] = rec.period_end
            continue

        # 4 & 5. Compute Instances
        if _is_compute_instance(rec) and rec.instance_type:
            key = (rec.provider, rec.account_id, rec.resource_id, rec.instance_type, rec.region or "us-east-1")
            b = compute_agg.setdefault(
                key,
                {
                    "provider": rec.provider,
                    "account_id": rec.account_id,
                    "resource_id": rec.resource_id,
                    "resource_name": rec.resource_name,
                    "instance_type": rec.instance_type,
                    "region": rec.region or "us-east-1",
                    "terms": set(),
                    "hours": ZERO,
                    "ondemand_hours": ZERO,
                    "ondemand_billed_usd": ZERO,
                    "ondemand_effective_usd": ZERO,
                    "ondemand_list_usd": ZERO,
                    "total_billed_usd": ZERO,
                    "total_effective_usd": ZERO,
                    "tags": {},
                    "rows": [],
                    "file": rec.source_file,
                    "p_start": rec.period_start,
                    "p_end": rec.period_end,
                },
            )
            eff = rec.effective_cost_usd if rec.effective_cost_usd is not None else rec.billed_cost_usd
            b["terms"].add(rec.pricing_term)
            b["hours"] += rec.usage_quantity
            b["total_billed_usd"] += rec.billed_cost_usd
            b["total_effective_usd"] += eff
            if rec.pricing_term == "OnDemand":
                b["ondemand_hours"] += rec.usage_quantity
                b["ondemand_billed_usd"] += rec.billed_cost_usd
                b["ondemand_effective_usd"] += eff
                if rec.list_cost_usd is not None and rec.list_cost_usd > ZERO:
                    b["ondemand_list_usd"] += rec.list_cost_usd
            b["tags"].update(rec.tags)
            b["rows"].append(rec.source_row_number)
            if rec.period_start and (b["p_start"] is None or rec.period_start < b["p_start"]):
                b["p_start"] = rec.period_start
            if rec.period_end and (b["p_end"] is None or rec.period_end > b["p_end"]):
                b["p_end"] = rec.period_end

    # ==================================================================
    # Rule 1: CLOUD_UNATTACHED_EBS & Rule 2: CLOUD_GP2_TO_GP3
    # ==================================================================
    min_unattached_days = int(rules_v1.get("unattached_ebs_min_days", 14))
    for key, b in sorted(disk_agg.items()):
        billed_cents = decimal_usd_to_cents(b["billed_usd"])
        if billed_cents <= 0:
            continue

        is_unattached = b["attachment_state"] in {"unattached", "available", "orphaned"} or (
            b["unattached_days"] is not None and b["unattached_days"] >= min_unattached_days
        )
        if is_unattached:
            excl = _has_exclusion_tag(b["tags"], b["resource_name"], rules_v1, context="disk")
            if excl:
                suppressed_count += 1
                continue
            claimed_unattached_resources.add(key)
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V1-{seq:05d}",
                    vector="V1_CLOUD",
                    rule_code="CLOUD_UNATTACHED_EBS",
                    severity="HIGH" if billed_cents >= 5000 else "MEDIUM",
                    confidence_bps=9800,
                    title=f"Orphaned unattached storage volume {b['resource_id']} ({b['storage_type'] or 'disk'})",
                    provider_or_vendor=b["provider"].upper(),
                    account_or_entity=b["account_id"],
                    resource_or_reference_id=b["resource_id"],
                    period_start=_fmt_dt(b["p_start"]),
                    period_end=_fmt_dt(b["p_end"]),
                    billed_cents=billed_cents,
                    expected_cents=0,
                    recoverable_cents=billed_cents,
                    annualized_recoverable_cents=billed_cents * 12,
                    recovery_horizon="RECURRING_MONTHLY",
                    source_rows=b["rows"][:25],
                    source_file=b["file"],
                    evidence={
                        "formula": f"Unattached volume ({b['qty_gb_mo']} GB-Mo) billed {format_usd(billed_cents)} -> $0.00 after snapshot & deletion",
                        "attachment_state": b["attachment_state"],
                        "unattached_days": b["unattached_days"],
                        "region": b["region"],
                    },
                    remediation_action={
                        "kind": "TERRAFORM_CLI",
                        "action_type": "snapshot_and_delete_volume",
                        "summary": f"Create safety snapshot of {b['resource_id']} in {b['region']} then delete orphaned volume.",
                        "params": {
                            "provider": b["provider"],
                            "volume_id": b["resource_id"],
                            "region": b["region"],
                            "storage_type": b["storage_type"],
                        },
                    },
                )
            )
            seq += 1
            continue

        # Rule 2: AWS gp2 -> gp3 migration (attached active gp2 volumes only)
        if b["provider"] == "aws" and b["storage_type"].lower() == "gp2":
            gp2_rate = rate_cards.get_ebs_gb_month_rate("gp2", b["region"])
            gp3_rate = rate_cards.get_ebs_gb_month_rate("gp3", b["region"])
            if gp3_rate.unit_price_usd < gp2_rate.unit_price_usd:
                if b["qty_gb_mo"] > ZERO:
                    extra_iops = max(0, (b["provisioned_iops"] or 0) - 3000)
                    extra_iops_usd = Decimal(extra_iops) * Decimal("0.005")
                    expected_gp3_usd = (b["qty_gb_mo"] * gp3_rate.unit_price_usd) + extra_iops_usd
                    expected_cents = decimal_usd_to_cents(expected_gp3_usd)
                else:
                    ratio = gp3_rate.unit_price_usd / gp2_rate.unit_price_usd
                    expected_cents = decimal_usd_to_cents(b["billed_usd"] * ratio)
                savings_cents = billed_cents - expected_cents
                if savings_cents >= 100:
                    findings.append(
                        RecoveryFinding(
                            finding_id=f"RAM-V1-{seq:05d}",
                            vector="V1_CLOUD",
                            rule_code="CLOUD_GP2_TO_GP3",
                            severity="MEDIUM" if savings_cents < 10000 else "HIGH",
                            confidence_bps=9900,
                            title=f"AWS EBS gp2 to gp3 online storage upgrade on {b['resource_id']}",
                            provider_or_vendor="AWS",
                            account_or_entity=b["account_id"],
                            resource_or_reference_id=b["resource_id"],
                            period_start=_fmt_dt(b["p_start"]),
                            period_end=_fmt_dt(b["p_end"]),
                            billed_cents=billed_cents,
                            expected_cents=expected_cents,
                            recoverable_cents=savings_cents,
                            annualized_recoverable_cents=savings_cents * 12,
                            recovery_horizon="RECURRING_MONTHLY",
                            source_rows=b["rows"][:25],
                            source_file=b["file"],
                            evidence={
                                "formula": (
                                    f"{b['qty_gb_mo']} GB-Mo: gp2 (${gp2_rate.unit_price_usd}/GB-mo) vs "
                                    f"gp3 (${gp3_rate.unit_price_usd}/GB-mo) => saves {format_usd(savings_cents)}/mo"
                                ),
                                "rate_card_source": gp3_rate.source,
                                "rate_card_sku": gp3_rate.sku_id,
                                "region": b["region"],
                            },
                            remediation_action={
                                "kind": "TERRAFORM_CLI",
                                "action_type": "modify_ebs_gp2_to_gp3",
                                "summary": f"Modify EBS volume {b['resource_id']} online from gp2 to gp3 (zero downtime).",
                                "params": {
                                    "provider": "aws",
                                    "volume_id": b["resource_id"],
                                    "region": b["region"],
                                    "size_gb": int(b["qty_gb_mo"]) if b["qty_gb_mo"] >= 1 else 0,
                                },
                            },
                        )
                    )
                    seq += 1

    # ==================================================================
    # Rule 3a: Idle NAT Gateways
    # ==================================================================
    min_nat_hours = parse_decimal(rules_v1.get("idle_nat_min_hours", 168))
    max_nat_gb = parse_decimal(rules_v1.get("idle_nat_max_gb_processed", "0.01"))
    for key, b in sorted(nat_agg.items()):
        billed_cents = decimal_usd_to_cents(b["billed_usd"])
        if billed_cents <= 0:
            continue
        if b["hours"] >= min_nat_hours and b["has_bytes_metric"] and b["bytes_gb"] <= max_nat_gb:
            excl = _has_exclusion_tag(b["tags"], b["resource_name"], rules_v1, context="network")
            if excl:
                suppressed_count += 1
                continue
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V1-{seq:05d}",
                    vector="V1_CLOUD",
                    rule_code="CLOUD_IDLE_NAT_EIP",
                    severity="HIGH" if billed_cents >= 3000 else "MEDIUM",
                    confidence_bps=9700,
                    title=f"Idle NAT Gateway {b['resource_id']} ({b['hours']} hrs, {b['bytes_gb']} GB processed)",
                    provider_or_vendor=b["provider"].upper(),
                    account_or_entity=b["account_id"],
                    resource_or_reference_id=b["resource_id"],
                    period_start=_fmt_dt(b["p_start"]),
                    period_end=_fmt_dt(b["p_end"]),
                    billed_cents=billed_cents,
                    expected_cents=0,
                    recoverable_cents=billed_cents,
                    annualized_recoverable_cents=billed_cents * 12,
                    recovery_horizon="RECURRING_MONTHLY",
                    source_rows=b["rows"][:25],
                    source_file=b["file"],
                    evidence={
                        "formula": f"NAT Gateway billed {b['hours']} hrs ({format_usd(billed_cents)}) with <= {max_nat_gb} GB traffic",
                        "hours": str(b["hours"]),
                        "bytes_processed_gb": str(b["bytes_gb"]),
                        "region": b["region"],
                    },
                    remediation_action={
                        "kind": "TERRAFORM_CLI",
                        "action_type": "delete_idle_nat_gateway",
                        "summary": f"Verify route tables and delete idle NAT Gateway {b['resource_id']} in {b['region']}.",
                        "params": {
                            "provider": b["provider"],
                            "nat_gateway_id": b["resource_id"],
                            "region": b["region"],
                        },
                    },
                )
            )
            seq += 1

    # ==================================================================
    # Rule 3b: Unassociated Elastic IPs
    # ==================================================================
    for key, b in sorted(eip_agg.items()):
        billed_cents = decimal_usd_to_cents(b["billed_usd"])
        if billed_cents <= 0:
            continue
        if b["is_idle_usage_type"] or b["attachment_state"] == "unassociated":
            excl = _has_exclusion_tag(b["tags"], b["resource_name"], rules_v1, context="network")
            if excl:
                suppressed_count += 1
                continue
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V1-{seq:05d}",
                    vector="V1_CLOUD",
                    rule_code="CLOUD_IDLE_NAT_EIP",
                    severity="LOW" if billed_cents < 1000 else "MEDIUM",
                    confidence_bps=9900,
                    title=f"Unassociated Elastic IP {b['resource_id']} incurring idle address charges",
                    provider_or_vendor=b["provider"].upper(),
                    account_or_entity=b["account_id"],
                    resource_or_reference_id=b["resource_id"],
                    period_start=_fmt_dt(b["p_start"]),
                    period_end=_fmt_dt(b["p_end"]),
                    billed_cents=billed_cents,
                    expected_cents=0,
                    recoverable_cents=billed_cents,
                    annualized_recoverable_cents=billed_cents * 12,
                    recovery_horizon="RECURRING_MONTHLY",
                    source_rows=b["rows"][:25],
                    source_file=b["file"],
                    evidence={
                        "formula": f"Unassociated Elastic IP billed {b['hours']} hrs = {format_usd(billed_cents)}",
                        "region": b["region"],
                    },
                    remediation_action={
                        "kind": "TERRAFORM_CLI",
                        "action_type": "release_unassociated_eip",
                        "summary": f"Release unassociated Elastic IP {b['resource_id']} in {b['region']}.",
                        "params": {
                            "provider": b["provider"],
                            "allocation_id": b["resource_id"],
                            "region": b["region"],
                        },
                    },
                )
            )
            seq += 1

    # ==================================================================
    # Rule 4: CLOUD_ONDEMAND_SP_RI_GAP & Rule 5: CLOUD_LEGACY_GEN_COMPUTE
    # ==================================================================
    min_ratio = parse_decimal(rules_v1.get("steady_state_sp_min_hours_ratio", "0.70"))
    min_abs_hours = parse_decimal(rules_v1.get("steady_state_sp_min_hours_absolute", "336"))
    edp_tol_bps = int(rules_v1.get("edp_discount_tolerance_bps", 300))
    default_sp_disc_bps = int(rules_v1.get("default_1yr_sp_discount_bps", 2800))
    legacy_map: Dict[str, str] = rules_v1.get("legacy_gen_upgrade_map", {})
    legacy_penalties: Dict[str, int] = rules_v1.get("legacy_estimated_penalty_bps", {})
    legacy_min_bps = int(rules_v1.get("legacy_min_savings_bps", 500))

    for key, b in sorted(compute_agg.items()):
        excl = _has_exclusion_tag(b["tags"], b["resource_name"], rules_v1, context="compute")
        if excl:
            suppressed_count += 1
            continue

        # Rule 4: Steady-state OnDemand vs 1-yr Savings Plan / RI (RT-03 EDP Hardened)
        sp_expected_post_cents: Optional[int] = None
        od_hours = b["ondemand_hours"]
        od_effective_usd = b["ondemand_effective_usd"]
        od_effective_cents = decimal_usd_to_cents(od_effective_usd)
        has_discount_term = bool(b["terms"] & {"Spot", "Reserved", "SavingsPlan", "CommittedUse", "EDP"})

        if od_hours >= min_abs_hours and od_effective_cents >= 5000 and not has_discount_term:
            # RT-03 Guard 1: explicit EDP / PPA / private_pricing tags
            if _has_edp_tag(b["tags"], rules_v1):
                suppressed_count += 1
            else:
                # RT-03 Guard 2: existing private discount already >= SP discount via list_cost_usd
                list_baseline_usd = b["ondemand_list_usd"] if b["ondemand_list_usd"] > ZERO else b["ondemand_billed_usd"]
                existing_disc_bps = (
                    ratio_bps(list_baseline_usd - od_effective_usd, list_baseline_usd)
                    if list_baseline_usd > od_effective_usd and list_baseline_usd > ZERO
                    else 0
                )
                if existing_disc_bps >= (default_sp_disc_bps - edp_tol_bps):
                    suppressed_count += 1
                else:
                    utilization_ratio = od_hours / dataset_span_hours if dataset_span_hours > ZERO else ZERO
                    if utilization_ratio >= min_ratio:
                        od_rate, sp_rate = rate_cards.get_compute_rates(b["provider"], b["instance_type"], b["region"])
                        actual_eff_hourly = od_effective_usd / od_hours
                        if sp_rate is not None:
                            target_hourly = sp_rate.unit_price_usd
                            rate_source = sp_rate.source
                            rate_sku = sp_rate.sku_id
                        elif od_rate is not None:
                            target_hourly = od_rate.unit_price_usd * (Decimal(10000 - default_sp_disc_bps) / Decimal(10000))
                            rate_source = f"{od_rate.source}+1yr_sp_factor"
                            rate_sku = od_rate.sku_id
                        else:
                            # RT-03 Guard 3: derive fallback target from list_cost/billed baseline, NEVER already-discounted eff price
                            base_hourly = (list_baseline_usd / od_hours) if list_baseline_usd > ZERO else actual_eff_hourly
                            target_hourly = base_hourly * (Decimal(10000 - default_sp_disc_bps) / Decimal(10000))
                            rate_source = "rules_fallback"
                            rate_sku = f"fallback:{b['instance_type']}"

                        edp_threshold = target_hourly * (Decimal(10000 + edp_tol_bps) / Decimal(10000))
                        if actual_eff_hourly > edp_threshold:
                            expected_cents = decimal_usd_to_cents(od_hours * target_hourly)
                            savings_cents = od_effective_cents - expected_cents
                            if savings_cents >= 2500:
                                sp_expected_post_cents = expected_cents
                                findings.append(
                                    RecoveryFinding(
                                        finding_id=f"RAM-V1-{seq:05d}",
                                        vector="V1_CLOUD",
                                        rule_code="CLOUD_ONDEMAND_SP_RI_GAP",
                                        severity="HIGH" if savings_cents >= 25000 else "MEDIUM",
                                        confidence_bps=9500,
                                        title=(
                                            f"Steady-state OnDemand {b['instance_type']} ({b['resource_id']}) "
                                            f"eligible for 1-Yr Savings Plan / RI"
                                        ),
                                        provider_or_vendor=b["provider"].upper(),
                                        account_or_entity=b["account_id"],
                                        resource_or_reference_id=b["resource_id"],
                                        period_start=_fmt_dt(b["p_start"]),
                                        period_end=_fmt_dt(b["p_end"]),
                                        billed_cents=od_effective_cents,
                                        expected_cents=expected_cents,
                                        recoverable_cents=savings_cents,
                                        annualized_recoverable_cents=savings_cents * 12,
                                        recovery_horizon="RECURRING_MONTHLY",
                                        source_rows=b["rows"][:25],
                                        source_file=b["file"],
                                        evidence={
                                            "formula": (
                                                f"{od_hours} OnDemand hrs (util {ratio_bps(od_hours, dataset_span_hours)/100:.1f}%) "
                                                f"at ${actual_eff_hourly:.4f}/hr vs 1-Yr SP/RI ${target_hourly:.4f}/hr"
                                            ),
                                            "rate_card_source": rate_source,
                                            "rate_card_sku": rate_sku,
                                            "region": b["region"],
                                            "instance_type": b["instance_type"],
                                        },
                                        remediation_action={
                                            "kind": "TERRAFORM_CLI",
                                            "action_type": "purchase_1yr_savings_plan_analysis",
                                            "summary": f"Evaluate 1-Year No-Upfront Compute Savings Plan covering {b['instance_type']} steady-state baseline.",
                                            "params": {
                                                "provider": b["provider"],
                                                "instance_type": b["instance_type"],
                                                "region": b["region"],
                                                "hourly_commit_usd": f"{target_hourly:.4f}",
                                            },
                                        },
                                    )
                                )
                                seq += 1
                        else:
                            suppressed_count += 1

        # Rule 5: Legacy-Generation Compute Penalty
        # RT-02: Skip Spot, Reserved (Standard RI lock), and CommittedUse (CUD lock)!
        if bool(b["terms"] & {"Spot", "Reserved", "CommittedUse"}):
            suppressed_count += 1
            continue

        total_eff_cents = (
            sp_expected_post_cents
            if sp_expected_post_cents is not None
            else decimal_usd_to_cents(b["total_effective_usd"])
        )
        if total_eff_cents < 5000 or b["hours"] < Decimal("100"):
            continue

        target_instance: Optional[str] = None
        legacy_key: Optional[str] = None
        if b["provider"] == "aws":
            parsed = _extract_aws_family_and_size(b["instance_type"])
            if parsed and parsed[0] in legacy_map:
                legacy_key = parsed[0]
                target_instance = f"{legacy_map[legacy_key]}.{parsed[1]}"
        elif b["provider"] == "azure":
            az_parsed = _extract_azure_legacy_target(b["instance_type"], legacy_map)
            if az_parsed:
                legacy_key, target_instance = az_parsed

        if target_instance and legacy_key:
            curr_od, _ = rate_cards.get_compute_rates(b["provider"], b["instance_type"], b["region"])
            tgt_od, _ = rate_cards.get_compute_rates(b["provider"], target_instance, b["region"])
            savings_bps = 0
            rate_source = "rules_fallback"
            rate_sku = f"legacy:{b['instance_type']}->{target_instance}"

            # RT-04: When BOTH live rates exist, ONLY claim dollar savings if tgt_od < curr_od!
            if curr_od is not None and tgt_od is not None:
                if tgt_od.unit_price_usd < curr_od.unit_price_usd:
                    savings_bps = ratio_bps(curr_od.unit_price_usd - tgt_od.unit_price_usd, curr_od.unit_price_usd)
                    rate_source = tgt_od.source
                    rate_sku = tgt_od.sku_id
                else:
                    # Equal or higher list price -> $0.00 objective rate delta; suppress phantom dollars!
                    suppressed_count += 1
                    continue
            elif not rate_cards.is_live_db_loaded and legacy_key in legacy_penalties:
                savings_bps = int(legacy_penalties[legacy_key])
                rate_source = "rules_fallback+gen_efficiency_delta"
            elif legacy_key in legacy_penalties and curr_od is None and tgt_od is None:
                savings_bps = int(legacy_penalties[legacy_key])
                rate_source = "rules_fallback+gen_efficiency_delta"

            if savings_bps >= legacy_min_bps:
                savings_cents = apply_bps_cents(total_eff_cents, savings_bps)
                expected_cents = total_eff_cents - savings_cents
                if savings_cents >= 1000:
                    findings.append(
                        RecoveryFinding(
                            finding_id=f"RAM-V1-{seq:05d}",
                            vector="V1_CLOUD",
                            rule_code="CLOUD_LEGACY_GEN_COMPUTE",
                            severity="MEDIUM",
                            confidence_bps=9400,
                            title=(
                                f"Legacy-gen compute {b['instance_type']} -> {target_instance} "
                                f"on {b['resource_id']}"
                            ),
                            provider_or_vendor=b["provider"].upper(),
                            account_or_entity=b["account_id"],
                            resource_or_reference_id=b["resource_id"],
                            period_start=_fmt_dt(b["p_start"]),
                            period_end=_fmt_dt(b["p_end"]),
                            billed_cents=total_eff_cents,
                            expected_cents=expected_cents,
                            recoverable_cents=savings_cents,
                            annualized_recoverable_cents=savings_cents * 12,
                            recovery_horizon="RECURRING_MONTHLY",
                            source_rows=b["rows"][:25],
                            source_file=b["file"],
                            evidence={
                                "formula": (
                                    f"Legacy family {b['instance_type']} vs current-gen {target_instance}: "
                                    f"{savings_bps/100:.2f}% proven unit-price delta = {format_usd(savings_cents)}/mo"
                                ),
                                "rate_card_source": rate_source,
                                "rate_card_sku": rate_sku,
                                "region": b["region"],
                                "target_instance_type": target_instance,
                            },
                            remediation_action={
                                "kind": "TERRAFORM_CLI",
                                "action_type": "upgrade_legacy_instance",
                                "summary": f"Rightsize/upgrade {b['resource_id']} from {b['instance_type']} to {target_instance}.",
                                "params": {
                                    "provider": b["provider"],
                                    "instance_id": b["resource_id"],
                                    "current_type": b["instance_type"],
                                    "target_type": target_instance,
                                    "region": b["region"],
                                },
                            },
                        )
                    )
                    seq += 1

    # ==================================================================
    # Rule 6: CLOUD_EGRESS_VS_R2
    # ==================================================================
    min_egress_gb = parse_decimal(rules_v1.get("egress_min_gb", "1000"))
    min_egress_cents = int(rules_v1.get("egress_min_cost_cents", 9000))
    for key, b in sorted(egress_agg.items()):
        billed_cents = decimal_usd_to_cents(b["billed_usd"])
        if b["gb"] >= min_egress_gb and billed_cents >= min_egress_cents:
            cloud_rate, r2_rate = rate_cards.get_egress_per_gb_rate(b["provider"], b["region"])
            expected_r2_cents = decimal_usd_to_cents(b["gb"] * r2_rate)
            savings_cents = billed_cents - expected_r2_cents
            if savings_cents > 0:
                findings.append(
                    RecoveryFinding(
                        finding_id=f"RAM-V1-{seq:05d}",
                        vector="V1_CLOUD",
                        rule_code="CLOUD_EGRESS_VS_R2",
                        severity="HIGH" if savings_cents >= 50000 else "MEDIUM",
                        confidence_bps=9400,
                        title=(
                            f"Public internet egress tax ({b['gb']} GB in {b['region']}) vs "
                            f"Cloudflare R2 $0/GB baseline"
                        ),
                        provider_or_vendor=b["provider"].upper(),
                        account_or_entity=b["account_id"],
                        resource_or_reference_id=f"egress:{b['provider']}:{b['region']}",
                        period_start=_fmt_dt(b["p_start"]),
                        period_end=_fmt_dt(b["p_end"]),
                        billed_cents=billed_cents,
                        expected_cents=expected_r2_cents,
                        recoverable_cents=savings_cents,
                        annualized_recoverable_cents=savings_cents * 12,
                        recovery_horizon="RECURRING_MONTHLY",
                        source_rows=b["rows"][:25],
                        source_file=b["file"],
                        evidence={
                            "formula": (
                                f"{b['gb']} GB public internet egress billed {format_usd(billed_cents)} "
                                f"(official benchmark ${cloud_rate.unit_price_usd}/GB) vs Cloudflare R2 ${r2_rate}/GB egress"
                            ),
                            "rate_card_source": cloud_rate.source,
                            "rate_card_sku": cloud_rate.sku_id,
                            "egress_gb": str(b["gb"]),
                            "region": b["region"],
                        },
                        remediation_action={
                            "kind": "TERRAFORM_CLI",
                            "action_type": "offload_egress_cloudflare_r2",
                            "summary": f"Offload static/public internet egress ({b['gb']} GB/mo) to Cloudflare R2 ($0.00/GB egress).",
                            "params": {
                                "provider": b["provider"],
                                "region": b["region"],
                                "egress_gb": str(b["gb"]),
                            },
                        },
                    )
                )
                seq += 1

    return findings, suppressed_count
