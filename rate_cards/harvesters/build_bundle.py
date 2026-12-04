#!/usr/bin/env python3
"""Compile compact browser-ready rate_cards/data/browser_rate_card.json and provenance.json
from the live harvested SQLite database rate_cards/data/rate_cards.db.
"""

from __future__ import annotations

import gzip
import json
import re
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    BUNDLE_PATH,
    DB_PATH,
    PROVENANCE_PATH,
    RAW_DIR,
    init_db,
    sha256_file,
    utc_now_iso,
)

HOURS_PER_YEAR = 8760.0


def _instance_gen(family: str) -> Optional[int]:
    m = re.search(r"(\d+)", family or "")
    return int(m.group(1)) if m else None


def build_aws_ec2(conn: sqlite3.Connection) -> tuple[Dict, Dict]:
    ondemand: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    reserved: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)

    # OnDemand Shared Linux & Windows BoxUsage (exclude BYOL, SQL preinstalled, UnusedCapacityReservation)
    cur = conn.execute(
        """
        SELECT region, instance_type, instance_family, vcpu, memory_gib, operating_system,
               price_per_unit_usd, sku_id, usage_type, raw_attributes_json
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code='AmazonEC2'
          AND pricing_term='OnDemand'
          AND instance_type != ''
          AND tenancy='Shared'
          AND operating_system IN ('Linux', 'Windows')
          AND unit='Hrs'
          AND price_per_unit_usd > 0
        """
    )
    for reg, itype, fam, vcpu, mem, os_name, price, sku_id, utype, raw_j in cur.fetchall():
        if "BoxUsage" not in (utype or ""):
            continue
        attrs = json.loads(raw_j)
        if attrs.get("Pre Installed S/W") not in ("NA", "", None):
            continue
        if attrs.get("CapacityStatus") not in ("Used", "", None):
            continue
        if attrs.get("License Model") not in ("No License required", "", None):
            continue
        rec = ondemand[reg].setdefault(
            itype,
            {
                "vcpu": vcpu,
                "memory_gib": mem,
                "family": fam,
                "generation": _instance_gen(fam),
                "sku_id": sku_id,
            },
        )
        key = "linux_shared_hr" if os_name == "Linux" else "windows_shared_hr"
        if key not in rec or price < rec[key]:
            rec[key] = round(price, 6)
            if os_name == "Linux":
                rec["sku_id"] = sku_id

    # Reserved 1-yr Standard Linux Shared (No Upfront hourly + All Upfront effective hourly)
    cur_r = conn.execute(
        """
        SELECT region, instance_type, purchase_option, unit, price_per_unit_usd, sku_id, usage_type
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code='AmazonEC2'
          AND pricing_term='Reserved'
          AND lease_contract_length='1yr'
          AND operating_system='Linux'
          AND tenancy='Shared'
          AND instance_type != ''
          AND price_per_unit_usd > 0
        """
    )
    for reg, itype, popt, unit, price, sku_id, utype in cur_r.fetchall():
        if "BoxUsage" not in (utype or ""):
            continue
        popt_l = (popt or "").lower()
        if "standard" not in popt_l and "|" in popt_l:
            continue
        rec = reserved[reg].setdefault(itype, {"sku_id": sku_id})
        if "no upfront" in popt_l and unit == "Hrs":
            if "no_upfront_hr" not in rec or price < rec["no_upfront_hr"]:
                rec["no_upfront_hr"] = round(price, 6)
                rec["sku_id"] = sku_id
        elif "all upfront" in popt_l and unit == "Quantity":
            eff = round(price / HOURS_PER_YEAR, 6)
            if "all_upfront_eff_hr" not in rec or eff < rec["all_upfront_eff_hr"]:
                rec["all_upfront_eff_hr"] = eff

    # Savings Plan 1yr No Upfront (if harvested)
    cur_sp = conn.execute(
        """
        SELECT region, instance_type, price_per_unit_usd
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code='ComputeSavingsPlan'
          AND pricing_term='SavingsPlan'
          AND lease_contract_length='1yr'
          AND LOWER(purchase_option) LIKE '%no upfront%'
          AND operating_system IN ('RunInstances', '')
          AND instance_type != ''
          AND price_per_unit_usd > 0
        """
    )
    for reg, itype, price in cur_sp.fetchall():
        rec = reserved[reg].setdefault(itype, {})
        if "savings_plan_1yr_hr" not in rec or price < rec["savings_plan_1yr_hr"]:
            rec["savings_plan_1yr_hr"] = round(price, 6)

    # Compute discount_pct vs OnDemand Linux Shared
    for reg, imap in reserved.items():
        for itype, rec in imap.items():
            od = ondemand.get(reg, {}).get(itype, {}).get("linux_shared_hr")
            best_r = rec.get("no_upfront_hr") or rec.get("all_upfront_eff_hr") or rec.get("savings_plan_1yr_hr")
            if od and best_r and od > 0:
                rec["discount_pct"] = round((1.0 - best_r / od) * 100.0, 2)

    return dict(ondemand), dict(reserved)


def build_aws_ebs_and_nat(conn: sqlite3.Connection) -> tuple[Dict, Dict]:
    ebs: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    nat_eip: Dict[str, Dict[str, Any]] = defaultdict(dict)

    cur = conn.execute(
        """
        SELECT region, storage_type, product_family, usage_type, unit, price_per_unit_usd, sku_id, description
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code IN ('AmazonEC2', 'AmazonVPC')
          AND pricing_term='OnDemand'
          AND price_per_unit_usd > 0
        """
    )
    for reg, stype, pfam, utype, unit, price, sku_id, desc in cur.fetchall():
        ut = utype or ""
        dl = (desc or "").lower()
        # EBS volumes (GB-Mo or GB-month for io2)
        if stype in ("gp2", "gp3", "io1", "io2", "st1", "sc1", "standard") and unit in ("GB-Mo", "GB-month"):
            if "VolumeUsage" in ut and "outposts" not in ut.lower() and "multi_az" not in ut.lower():
                if stype not in ebs[reg] or price < ebs[reg][stype]["price_per_gb_mo"]:
                    ebs[reg][stype] = {"price_per_gb_mo": round(price, 6), "sku_id": sku_id}
        elif stype == "snapshot" and unit in ("GB-Mo", "GB-month") and "SnapshotUsage" in ut and "archive" not in dl and "outpost" not in dl:
            if "snapshot" not in ebs[reg] or price < ebs[reg]["snapshot"]["price_per_gb_mo"]:
                ebs[reg]["snapshot"] = {"price_per_gb_mo": round(price, 6), "sku_id": sku_id}
        # NAT Gateway
        if "NatGateway-Hours" in ut and unit == "Hrs":
            nat_eip[reg]["nat_gateway_hr"] = round(price, 6)
            nat_eip[reg]["nat_gateway_hr_sku_id"] = sku_id
        elif "NatGateway-Bytes" in ut and unit == "GB":
            nat_eip[reg]["nat_gateway_gb_processed"] = round(price, 6)
            nat_eip[reg]["nat_gateway_gb_sku_id"] = sku_id
        # Idle Elastic IP / Public IPv4 (AWS renamed ElasticIP:IdleAddress -> PublicIPv4:IdleAddress)
        elif ("ElasticIP:IdleAddress" in ut or "PublicIPv4:IdleAddress" in ut) and unit == "Hrs":
            nat_eip[reg]["eip_idle_hr"] = round(price, 6)
            nat_eip[reg]["eip_idle_sku_id"] = sku_id
        elif "PublicIPv4:InUseAddress" in ut and unit == "Hrs":
            nat_eip[reg]["public_ipv4_hr"] = round(price, 6)
            nat_eip[reg]["public_ipv4_sku_id"] = sku_id

    return dict(ebs), dict(nat_eip)


def build_aws_rds_and_s3(conn: sqlite3.Connection) -> tuple[Dict, Dict]:
    rds: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    cur = conn.execute(
        """
        SELECT region, instance_type, vcpu, memory_gib, operating_system, tenancy, price_per_unit_usd, sku_id
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code='AmazonRDS'
          AND pricing_term='OnDemand'
          AND instance_type != ''
          AND operating_system IN ('PostgreSQL', 'MySQL')
          AND tenancy='Single-AZ'
          AND unit='Hrs'
          AND price_per_unit_usd > 0
        """
    )
    for reg, itype, vcpu, mem, engine, _ten, price, sku_id in cur.fetchall():
        rec = rds[reg].setdefault(itype, {"vcpu": vcpu, "memory_gib": mem, "sku_id": sku_id})
        k = "postgres_single_az_hr" if engine == "PostgreSQL" else "mysql_single_az_hr"
        if k not in rec or price < rec[k]:
            rec[k] = round(price, 6)

    s3: Dict[str, Dict[str, Any]] = defaultdict(dict)
    cur_s3 = conn.execute(
        """
        SELECT region, usage_type, begin_range, price_per_unit_usd, sku_id, description
        FROM cloud_skus
        WHERE provider='aws'
          AND service_code='AmazonS3'
          AND pricing_term='OnDemand'
          AND unit='GB-Mo'
          AND price_per_unit_usd > 0
        """
    )
    for reg, utype, br, price, sku_id, desc in cur_s3.fetchall():
        ut = (utype or "").lower()
        if ut.endswith("timedstorage-bytehrs") and not any(x in ut for x in ("sia", "glacier", "zia", "gir", "int", "express", "rrs", "tags")) and str(br) == "0":
            if "standard_gb_mo" not in s3[reg] or price < s3[reg]["standard_gb_mo"]:
                s3[reg]["standard_gb_mo"] = round(price, 6)
                s3[reg]["standard_sku_id"] = sku_id
        elif "timedstorage-sia-bytehrs" in ut:
            if "standard_ia_gb_mo" not in s3[reg] or price < s3[reg]["standard_ia_gb_mo"]:
                s3[reg]["standard_ia_gb_mo"] = round(price, 6)
        elif "timedstorage-gir-bytehrs" in ut:
            if "glacier_instant_gb_mo" not in s3[reg] or price < s3[reg]["glacier_instant_gb_mo"]:
                s3[reg]["glacier_instant_gb_mo"] = round(price, 6)
        elif "timedstorage-gda-bytehrs" in ut:
            if "glacier_deep_archive_gb_mo" not in s3[reg] or price < s3[reg]["glacier_deep_archive_gb_mo"]:
                s3[reg]["glacier_deep_archive_gb_mo"] = round(price, 6)

    return dict(rds), dict(s3)


def build_egress_summaries(conn: sqlite3.Connection) -> tuple[Dict, Dict]:
    aws_eg: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"internet_tiers": []})
    az_eg: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"internet_tiers": []})

    cur = conn.execute(
        """
        SELECT provider, region, transfer_type, tier_min_gb, tier_max_gb, price_per_gb_usd, sku_id
        FROM egress_benchmarks
        WHERE provider IN ('aws', 'azure')
        ORDER BY provider, region, transfer_type, tier_min_gb ASC
        """
    )
    for prov, reg, ttype, tmin, tmax, price, sku_id in cur.fetchall():
        target = aws_eg if prov == "aws" else az_eg
        if ttype == "internet_egress":
            target[reg]["internet_tiers"].append({
                "min_gb": tmin,
                "max_gb": tmax,
                "price_per_gb": round(price, 6),
                "sku_id": sku_id,
            })
        elif ttype == "inter_az" and price > 0:
            if "inter_az_per_gb" not in target[reg] or price < target[reg]["inter_az_per_gb"]:
                target[reg]["inter_az_per_gb"] = round(price, 6)
        elif ttype == "inter_region" and price > 0:
            if "inter_region_min_per_gb" not in target[reg] or price < target[reg]["inter_region_min_per_gb"]:
                target[reg]["inter_region_min_per_gb"] = round(price, 6)

    return dict(aws_eg), dict(az_eg)


def build_azure(conn: sqlite3.Connection) -> tuple[Dict, Dict]:
    vms: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    cur = conn.execute(
        """
        SELECT region, arm_sku_name, operating_system, pricing_term, lease_contract_length,
               price_per_unit_usd, sku_id
        FROM cloud_skus
        WHERE provider='azure'
          AND service_code='Virtual Machines'
          AND arm_sku_name != ''
          AND price_per_unit_usd > 0
          AND pricing_term IN ('OnDemand', 'Spot', 'Reserved', 'SavingsPlan')
        """
    )
    for reg, arm, os_name, term, lease, price, sku_id in cur.fetchall():
        rec = vms[reg].setdefault(arm, {"sku_id": sku_id})
        if term == "OnDemand":
            k = "ondemand_hr" if os_name == "Linux" else "windows_ondemand_hr"
            if k not in rec or price < rec[k]:
                rec[k] = round(price, 6)
                if os_name == "Linux":
                    rec["sku_id"] = sku_id
        elif term == "Spot" and os_name == "Linux":
            if "spot_hr" not in rec or price < rec["spot_hr"]:
                rec["spot_hr"] = round(price, 6)
        elif term == "Reserved" and lease == "1yr" and os_name == "Linux":
            eff = round(price / HOURS_PER_YEAR, 6)
            if "reserved_1yr_eff_hr" not in rec or eff < rec["reserved_1yr_eff_hr"]:
                rec["reserved_1yr_eff_hr"] = eff
        elif term == "SavingsPlan" and lease == "1yr" and os_name == "Linux":
            if "savings_plan_1yr_hr" not in rec or price < rec["savings_plan_1yr_hr"]:
                rec["savings_plan_1yr_hr"] = round(price, 6)

    disks: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    cur_d = conn.execute(
        """
        SELECT region, storage_type, usage_type, unit, price_per_unit_usd, sku_id, description
        FROM cloud_skus
        WHERE provider='azure'
          AND service_code='Storage'
          AND pricing_term='OnDemand'
          AND price_per_unit_usd > 0
          AND (description LIKE '%Managed Disks%' OR usage_type LIKE '%Disk%')
          AND unit IN ('1/Month', '1 GB/Month')
        """
    )
    for reg, stype, utype, unit, price, sku_id, _desc in cur_d.fetchall():
        key = f"{stype}|{utype}" if stype else utype
        if key not in disks[reg] or price < disks[reg][key]["price_usd"]:
            disks[reg][key] = {"price_usd": round(price, 6), "unit": unit, "sku_id": sku_id}

    return dict(vms), dict(disks)


def main() -> int:
    conn = init_db()
    generated_at = utc_now_iso()

    # Exact SKU counts
    total_rows = conn.execute("SELECT COUNT(*) FROM cloud_skus").fetchone()[0]
    total_unique_skus = conn.execute("SELECT COUNT(DISTINCT sku_id) FROM cloud_skus").fetchone()[0]
    total_unique_paid_skus = conn.execute(
        "SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE price_per_unit_usd > 0"
    ).fetchone()[0]
    total_unique_regional_skus = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT provider, region, sku_id FROM cloud_skus)"
    ).fetchone()[0]
    aws_unique = conn.execute("SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE provider='aws'").fetchone()[0]
    aws_paid_unique = conn.execute(
        "SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE provider='aws' AND price_per_unit_usd > 0"
    ).fetchone()[0]
    azure_unique = conn.execute("SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE provider='azure'").fetchone()[0]
    azure_regional_unique = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT region, sku_id FROM cloud_skus WHERE provider='azure')"
    ).fetchone()[0]
    cf_unique = conn.execute("SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE provider='cloudflare'").fetchone()[0]

    # Build lookup sections
    aws_od, aws_ri = build_aws_ec2(conn)
    aws_ebs, aws_nat = build_aws_ebs_and_nat(conn)
    aws_rds, aws_s3 = build_aws_rds_and_s3(conn)
    aws_eg, az_eg = build_egress_summaries(conn)
    az_vms, az_disks = build_azure(conn)

    # Cloudflare baseline
    cf_file = RAW_DIR / "cloudflare_parsed.json"
    if cf_file.exists():
        cf_parsed = json.loads(cf_file.read_text(encoding="utf-8"))
        cf_r2 = dict(cf_parsed["r2"])
        cf_r2["plans"] = cf_parsed["plans"]
        cf_r2["source_url"] = "https://developers.cloudflare.com/r2/pricing/"
    else:
        cf_r2 = {
            "storage_standard_gb_mo": 0.015,
            "storage_ia_gb_mo": 0.01,
            "egress_per_gb": 0.0,
            "class_a_per_million": 4.5,
            "class_b_per_million": 0.36,
            "free_tier_storage_gb": 10,
            "source_url": "https://developers.cloudflare.com/r2/pricing/",
        }

    # FOCUS columns
    focus_cols = [
        {
            "column_name": r[0],
            "focus_version": r[1],
            "data_type": r[2],
            "nullable": bool(r[3]),
            "required": bool(r[4]),
            "category": r[5],
        }
        for r in conn.execute(
            "SELECT column_name, focus_version, data_type, nullable, required, category FROM focus_schema ORDER BY column_name"
        ).fetchall()
    ]

    # Statutory rules & carrier rules
    stat_rows = conn.execute(
        """
        SELECT rule_code, authority, citation, claim_window_days, claim_window_anchor,
               dim_divisor, dim_threshold_cu_in, exclusions_json, summary, source_url, effective_date
        FROM statutory_rules
        ORDER BY rule_code
        """
    ).fetchall()
    statutory_citations: Dict[str, Any] = {}
    for r in stat_rows:
        statutory_citations[r[0]] = {
            "authority": r[1],
            "citation": r[2],
            "claim_window_days": r[3],
            "claim_window_anchor": r[4],
            "dim_divisor": r[5],
            "dim_threshold_cu_in": r[6],
            "exclusions": json.loads(r[7] or "[]"),
            "summary": r[8],
            "source_url": r[9],
            "effective_date": r[10],
        }

    usps_div = statutory_citations.get("USPS_DIM_WEIGHT", {}).get("dim_divisor") or 166
    carrier_rules = {
        "UPS": {
            "dim_divisor_commercial": 139,
            "dim_divisor_retail": 166,
            "dim_threshold_cu_in": 0,
            "gsr_window_days": 15,
            "gsr_window_anchor": "scheduled_delivery_date",
            "gsr_eligible_services": [
                "UPS Next Day Air Early",
                "UPS Next Day Air",
                "UPS Next Day Air Saver",
                "UPS 2nd Day Air A.M.",
                "UPS Worldwide Express Plus",
                "UPS Worldwide Express",
                "UPS Worldwide Saver",
            ],
            "gsr_suspended_services": ["UPS Ground", "UPS 3 Day Select", "UPS 2nd Day Air"],
            "exclusions": statutory_citations.get("UPS_GSR", {}).get("exclusions", []),
            "citation": "UPS Tariff / Terms and Conditions of Service",
        },
        "FedEx": {
            "dim_divisor_commercial": 139,
            "dim_threshold_cu_in": 0,
            "gsr_window_days": 15,
            "gsr_window_anchor": "invoice_date",
            "gsr_eligible_services": [
                "FedEx First Overnight",
                "FedEx Priority Overnight",
                "FedEx Standard Overnight",
                "FedEx 2Day A.M.",
                "FedEx International First",
                "FedEx International Priority",
            ],
            "gsr_suspended_services": ["FedEx Ground", "FedEx Home Delivery", "FedEx 2Day", "FedEx Express Saver"],
            "exclusions": statutory_citations.get("FEDEX_GSR", {}).get("exclusions", []),
            "citation": "FedEx Service Guide (Money-Back Guarantee)",
        },
        "USPS": {
            "dim_divisor": usps_div,
            "dim_divisor_commercial_note": "166 in DMM 113; 139 applied on commercial cubic/aligned parcels >1 cu ft",
            "dim_threshold_cu_in": 1728,
            "gsr_window_days": 30,
            "gsr_window_anchor": "mailing_date",
            "gsr_eligible_services": ["Priority Mail Express"],
            "gsr_suspended_services": ["Priority Mail", "USPS Ground Advantage", "First-Class Mail"],
            "exclusions": statutory_citations.get("USPS_DMM_604_9_5_5", {}).get("exclusions", []),
            "citation": "USPS DMM 604.9.5.5 & DMM 113",
        },
        "FREIGHT_49_CFR_378": {
            "overcharge_claim_window_days": 180,
            "claim_window_anchor": "receipt_of_original_bill",
            "carrier_ack_days": 30,
            "carrier_disposition_days": 60,
            "citation": "49 CFR Part 378 (§§ 378.1–378.9); 49 U.S.C. § 13710(a)(3)(B)",
            "source_url": statutory_citations.get("49_CFR_378", {}).get("source_url", ""),
        },
    }

    # Provenance rows from DB
    prov_rows = [
        {
            "provenance_id": r[0],
            "source_name": r[1],
            "url": r[2],
            "http_status": r[3],
            "fetched_at_utc": r[4],
            "byte_count": r[5],
            "sku_count": r[6],
            "unique_sku_count": r[7],
            "sha256": r[8],
            "notes": r[9],
        }
        for r in conn.execute(
            """
            SELECT provenance_id, source_name, url, http_status, fetched_at_utc,
                   byte_count, sku_count, unique_sku_count, sha256, notes
            FROM harvest_provenance
            ORDER BY provenance_id
            """
        ).fetchall()
    ]

    # Flush WAL and switch to DELETE journal mode so rate_cards.db is an immutable single file
    # with zero -wal/-shm drift on subsequent read-only queries.
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.commit()
    conn.close()
    db_sha = sha256_file(DB_PATH)
    db_bytes = DB_PATH.stat().st_size

    bundle = {
        "schema_version": "1.0.0",
        "generated_at_utc": generated_at,
        "provenance": {
            "total_rows": total_rows,
            "total_unique_skus": total_unique_skus,
            "total_unique_paid_skus": total_unique_paid_skus,
            "total_unique_regional_skus": total_unique_regional_skus,
            "aws_unique_skus": aws_unique,
            "aws_unique_paid_skus": aws_paid_unique,
            "azure_unique_skus": azure_unique,
            "azure_unique_regional_skus": azure_regional_unique,
            "cloudflare_skus": cf_unique,
            "focus_columns_count": len(focus_cols),
            "statutory_rules_count": len(statutory_citations),
            "db_path": "rate_cards/data/rate_cards.db",
            "db_byte_count": db_bytes,
            "db_sha256": db_sha,
            "sources_count": len(prov_rows),
            "sources": [
                {
                    "provenance_id": p["provenance_id"],
                    "url": p["url"],
                    "http_status": p["http_status"],
                    "fetched_at_utc": p["fetched_at_utc"],
                    "sha256": p["sha256"],
                }
                for p in prov_rows
            ],
        },
        "aws_ec2_ondemand": aws_od,
        "aws_ec2_reserved_1yr": aws_ri,
        "aws_ebs_gb_month": aws_ebs,
        "aws_nat_eip": aws_nat,
        "aws_egress_per_gb": aws_eg,
        "aws_rds_ondemand": aws_rds,
        "aws_s3_storage": aws_s3,
        "azure_vm_rates": az_vms,
        "azure_disk_rates": az_disks,
        "azure_egress_per_gb": az_eg,
        "cloudflare_r2": cf_r2,
        "focus_columns": focus_cols,
        "carrier_rules": carrier_rules,
        "statutory_citations": statutory_citations,
        "legacy_generation_map": {
            "m3": "m6i",
            "m4": "m6i",
            "m5": "m6i",
            "c3": "c6i",
            "c4": "c6i",
            "c5": "c6i",
            "r3": "r6i",
            "r4": "r6i",
            "r5": "r6i",
            "t2": "t3",
            "i3": "i3en",
            "gp2": "gp3",
        },
    }

    bundle_bytes = json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8")
    BUNDLE_PATH.write_bytes(bundle_bytes)
    gz_bytes = gzip.compress(bundle_bytes, compresslevel=9)
    bundle_sha = sha256_file(BUNDLE_PATH)

    prov_doc = {
        "schema_version": "1.0.0",
        "generated_at_utc": generated_at,
        "summary": {
            "total_cloud_sku_rows": total_rows,
            "total_unique_skus": total_unique_skus,
            "total_unique_paid_skus": total_unique_paid_skus,
            "total_unique_regional_skus": total_unique_regional_skus,
            "aws_unique_skus": aws_unique,
            "aws_unique_paid_skus": aws_paid_unique,
            "azure_unique_skus": azure_unique,
            "azure_unique_regional_skus": azure_regional_unique,
            "cloudflare_unique_skus": cf_unique,
            "focus_columns_count": len(focus_cols),
            "statutory_rules_count": len(statutory_citations),
            "meets_50k_sku_bar": total_unique_skus >= 50_000 and total_unique_paid_skus >= 50_000,
        },
        "artifacts": {
            "rate_cards_db": {
                "path": str(DB_PATH),
                "byte_count": db_bytes,
                "sha256": db_sha,
            },
            "browser_rate_card_json": {
                "path": str(BUNDLE_PATH),
                "byte_count": len(bundle_bytes),
                "gzip_byte_count": len(gz_bytes),
                "within_2_5mb_gzip_limit": len(gz_bytes) <= 2_621_440,
                "sha256": bundle_sha,
            },
        },
        "sources": prov_rows,
    }
    PROVENANCE_PATH.write_text(json.dumps(prov_doc, indent=2) + "\n", encoding="utf-8")

    print(
        f"[bundle] DONE: total_rows={total_rows}, unique_skus={total_unique_skus}, "
        f"unique_paid_skus={total_unique_paid_skus} (AWS={aws_unique}, Azure={azure_unique}/{azure_regional_unique} reg, CF={cf_unique})\n"
        f"[bundle] browser_rate_card.json: {len(bundle_bytes)/1024:.1f} KB raw, "
        f"{len(gz_bytes)/1024:.1f} KB gzipped, sha256={bundle_sha[:16]}\n"
        f"[bundle] rate_cards.db: {db_bytes/1048576:.2f} MB, sha256={db_sha[:16]}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
