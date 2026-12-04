#!/usr/bin/env python3
"""Live AWS Bulk Price List harvester (official public offer files, zero auth, zero mocks).

Source of truth: https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json
For each service we resolve the *current* regional offer via region_index.json and
stream-parse the official regional CSV offer (same data as index.json, row-per-price-
dimension) so that ~450 MB EC2 regional files never need to be loaded into RAM.

Usage:
    python3 harvest_aws.py [--regions us-east-1,us-west-2,eu-west-1] [--services AmazonEC2,...]
                           [--keep-raw] [--use-cache]
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    RAW_DIR,
    classify_price,
    fetch_bytes,
    fetch_to_file,
    init_db,
    parse_decimal_price,
    parse_float_safe,
    parse_memory_gib,
    record_provenance,
)

BASE = "https://pricing.us-east-1.amazonaws.com"
INDEX_URL = f"{BASE}/offers/v1.0/aws/index.json"

DEFAULT_REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
# Ordered small -> large so partial runs still yield useful coverage.
DEFAULT_SERVICES = [
    "AWSDataTransfer",
    "AmazonS3",
    "AmazonVPC",
    "AmazonEFS",
    "AmazonRDS",
    "AmazonElastiCache",
    "AmazonEC2",
]

csv.field_size_limit(sys.maxsize)

# Columns we lift out of the CSV into typed fields; everything else non-empty goes to raw_attributes_json.
CORE_COLS = {
    "SKU",
    "OfferTermCode",
    "RateCode",
    "TermType",
    "PriceDescription",
    "EffectiveDate",
    "StartingRange",
    "EndingRange",
    "Unit",
    "PricePerUnit",
    "Currency",
    "LeaseContractLength",
    "PurchaseOption",
    "OfferingClass",
}


def _hdr_map(header: List[str]) -> Dict[str, int]:
    return {name: i for i, name in enumerate(header)}


def _get(row: List[str], idx: Dict[str, int], col: str) -> str:
    i = idx.get(col)
    if i is None or i >= len(row):
        return ""
    return row[i]


def storage_type_for(row: List[str], idx: Dict[str, int], service: str) -> str:
    vol_api = _get(row, idx, "Volume API Name")
    if vol_api:
        return vol_api  # gp2 / gp3 / io1 / io2 / st1 / sc1 / standard
    fam = _get(row, idx, "Product Family")
    if fam == "Storage Snapshot":
        return "snapshot"
    if service == "AmazonS3":
        return _get(row, idx, "Volume Type") or _get(row, idx, "Storage Class")
    if service == "AmazonEFS":
        return _get(row, idx, "Storage Class")
    if service == "AmazonRDS" and fam in ("Database Storage", "Provisioned IOPS"):
        return _get(row, idx, "Volume Type")
    return ""


_REGION_INDEX_CACHE: Dict[str, Dict] = {}


def resolve_region_offer(service: str, region: str) -> Optional[str]:
    if service not in _REGION_INDEX_CACHE:
        body, _meta = fetch_bytes(f"{BASE}/offers/v1.0/aws/{service}/current/region_index.json",
                                  timeout=90, retries=10)
        _REGION_INDEX_CACHE[service] = json.loads(body).get("regions", {})
    regions = _REGION_INDEX_CACHE[service]
    if region not in regions:
        return None
    json_path = regions[region]["currentVersionUrl"]
    return BASE + json_path.replace("/index.json", "/index.csv")


def ingest_csv(conn, csv_path: Path, service: str, region: str, provenance_id: str,
               ec2_reserved_filter: bool = True) -> Tuple[int, int]:
    """Stream the official CSV offer into cloud_skus. Returns (rows_inserted, unique_skus)."""
    skus = set()
    batch: List[tuple] = []
    inserted = 0
    sql = """
        INSERT OR REPLACE INTO cloud_skus (
            rate_key, provider, service_code, sku_id, rate_code, region, product_family,
            instance_type, arm_sku_name, instance_family, vcpu, memory_gib, operating_system,
            tenancy, storage_type, usage_type, pricing_term, lease_contract_length,
            purchase_option, begin_range, end_range, unit, price_per_unit_usd,
            price_per_unit_str, price_classification, currency, effective_date, description,
            raw_attributes_json, provenance_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        # Official CSV offers start with 5 metadata lines, then the header row.
        meta_lines = [next(f) for _ in range(5)]
        reader = csv.reader(f)
        header = next(reader)
        idx = _hdr_map(header)
        attr_cols = [c for c in header if c not in CORE_COLS]
        publication = ""
        for ml in meta_lines:
            if ml.startswith('"Publication Date"'):
                publication = ml.split(",", 1)[1].strip().strip('"')

        for row in reader:
            if not row:
                continue
            sku = _get(row, idx, "SKU")
            if not sku:
                continue
            term = _get(row, idx, "TermType")  # OnDemand | Reserved
            currency = _get(row, idx, "Currency") or "USD"
            if currency != "USD":
                continue
            fam = _get(row, idx, "Product Family")
            # Keep DB lean but real: for EC2 Reserved rows, keep only the commercially relevant
            # Shared/Used/no-preinstalled-software capacity (what RI/SP gap analysis needs).
            if (service == "AmazonEC2" and term == "Reserved" and ec2_reserved_filter):
                if not (_get(row, idx, "Tenancy") == "Shared"
                        and _get(row, idx, "CapacityStatus") in ("Used", "")
                        and _get(row, idx, "Pre Installed S/W") in ("NA", "")):
                    continue

            price_f, price_s = parse_decimal_price(_get(row, idx, "PricePerUnit"))
            desc = _get(row, idx, "PriceDescription")
            begin = _get(row, idx, "StartingRange") or "0"
            end = _get(row, idx, "EndingRange") or "Inf"
            rate_code = _get(row, idx, "RateCode")
            lease = _get(row, idx, "LeaseContractLength")
            popt = _get(row, idx, "PurchaseOption")
            offering = _get(row, idx, "OfferingClass")
            if offering and term == "Reserved":
                popt = f"{popt}|{offering}"
            instance_type = _get(row, idx, "Instance Type")
            inst_family = _get(row, idx, "Instance Family")
            if instance_type and "." in instance_type:
                # e.g. m5.xlarge -> m5 ; db.r6g.large -> db.r6g ; cache.t3.micro -> cache.t3
                inst_family_code = instance_type.rsplit(".", 1)[0]
            else:
                inst_family_code = ""
            attrs = {}
            for c in attr_cols:
                v = _get(row, idx, c)
                if v:
                    attrs[c] = v
            attrs["_instance_family_category"] = inst_family
            attrs["_offer_publication_date"] = publication
            rate_key = f"aws:{service}:{sku}:{term}:{lease}:{popt}:{begin}:{rate_code}"
            batch.append((
                rate_key, "aws", service, sku, rate_code, region, fam,
                instance_type, "", inst_family_code,
                parse_float_safe(_get(row, idx, "vCPU")),
                parse_memory_gib(_get(row, idx, "Memory")),
                _get(row, idx, "Operating System") or _get(row, idx, "Database Engine"),
                _get(row, idx, "Tenancy") or _get(row, idx, "Deployment Option"),
                storage_type_for(row, idx, service),
                _get(row, idx, "usageType"),
                term, lease, popt, begin, end,
                _get(row, idx, "Unit"), price_f, price_s,
                classify_price(price_f, desc, begin), "USD",
                _get(row, idx, "EffectiveDate"), desc,
                json.dumps(attrs, separators=(",", ":"), sort_keys=True), provenance_id,
            ))
            skus.add(sku)
            if len(batch) >= 5000:
                conn.executemany(sql, batch)
                conn.commit()  # short write transactions so concurrent harvesters never starve
                inserted += len(batch)
                batch.clear()
        if batch:
            conn.executemany(sql, batch)
            inserted += len(batch)
    conn.commit()
    return inserted, len(skus)


def harvest_savings_plans(conn, regions: List[str], keep_raw: bool, use_cache: bool) -> int:
    """Official Compute Savings Plans rate files (per region) -> cloud_skus pricing_term=SavingsPlan."""
    body, meta = fetch_bytes(
        f"{BASE}/savingsPlan/v1.0/aws/AWSComputeSavingsPlan/current/region_index.json", timeout=60)
    record_provenance(conn, "aws:ComputeSavingsPlan:region_index", "AWS Compute Savings Plan region index", meta)
    total = 0
    for r in json.loads(body).get("regions", []):
        region = r.get("regionCode")
        if region not in regions:
            continue
        url = BASE + r["versionUrl"]
        dest = RAW_DIR / f"aws_ComputeSavingsPlan_{region}.json"
        t0 = time.time()
        meta = fetch_to_file(url, dest, timeout=900, use_cache=use_cache)
        data = json.loads(dest.read_text(encoding="utf-8"))
        products = {p["sku"]: p for p in data.get("products", [])}
        pub = data.get("publicationDate", "")
        rows = []
        plan_skus = set()
        for term in data.get("terms", {}).get("savingsPlan", []):
            plan_sku = term.get("sku", "")
            plan = products.get(plan_sku, {})
            pattrs = plan.get("attributes", {})
            lease = term.get("leaseContractLength", {})
            lease_s = f"{lease.get('duration', '')}{lease.get('unit', '')}".lower().replace("year", "yr")
            popt = pattrs.get("purchaseOption", "")
            for rate in term.get("rates", []):
                disc = rate.get("discountedRate", {})
                price_f, price_s = parse_decimal_price(disc.get("price"))
                if disc.get("currency", "USD") != "USD":
                    continue
                usage = rate.get("discountedUsageType", "")
                op = rate.get("discountedOperation", "")
                rate_code = rate.get("rateCode", "")
                disc_sku = rate.get("discountedSku", "")
                desc = f"Compute Savings Plan {lease_s} {popt} for {usage} {op}".strip()
                attrs = {
                    "planSku": plan_sku,
                    "planType": pattrs.get("planType", plan.get("productFamily", "")),
                    "discountedSku": disc_sku,
                    "discountedServiceCode": rate.get("discountedServiceCode", ""),
                    "discountedOperation": op,
                    "discountedUsageType": usage,
                    "_offer_publication_date": pub,
                }
                inst = ""
                if ":" in usage:
                    inst = usage.split(":", 1)[1]
                fam_code = inst.rsplit(".", 1)[0] if "." in inst else ""
                rk = f"aws:ComputeSavingsPlan:{plan_sku}:SavingsPlan:{lease_s}:{popt}:{rate_code}"
                rows.append((
                    rk, "aws", "ComputeSavingsPlan", disc_sku or plan_sku, rate_code, region,
                    "ComputeSavingsPlan", inst, "", fam_code, None, None, op, "",
                    "", usage, "SavingsPlan", lease_s, popt, "0", "Inf",
                    disc.get("unit", "Hrs"), price_f, price_s, classify_price(price_f, desc), "USD",
                    term.get("effectiveDate", pub), desc,
                    json.dumps(attrs, separators=(",", ":"), sort_keys=True),
                    f"aws:ComputeSavingsPlan:{region}",
                ))
                plan_skus.add(rk)
        conn.executemany("""
            INSERT OR REPLACE INTO cloud_skus (
                rate_key, provider, service_code, sku_id, rate_code, region, product_family,
                instance_type, arm_sku_name, instance_family, vcpu, memory_gib, operating_system,
                tenancy, storage_type, usage_type, pricing_term, lease_contract_length,
                purchase_option, begin_range, end_range, unit, price_per_unit_usd,
                price_per_unit_str, price_classification, currency, effective_date, description,
                raw_attributes_json, provenance_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, rows)
        conn.commit()
        record_provenance(conn, f"aws:ComputeSavingsPlan:{region}",
                          f"AWS Compute Savings Plan rates {region}", meta,
                          sku_count=len(rows), unique_sku_count=len(plan_skus),
                          notes=f"publicationDate={pub}; parsed in {time.time()-t0:.1f}s")
        print(f"[aws] ComputeSavingsPlan {region}: {len(rows)} SP rates ({meta['byte_count']/1e6:.1f} MB)", flush=True)
        total += len(rows)
        if not keep_raw:
            dest.unlink(missing_ok=True)
    return total


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--regions", default=",".join(DEFAULT_REGIONS))
    ap.add_argument("--services", default=",".join(DEFAULT_SERVICES))
    ap.add_argument("--keep-raw", action="store_true", help="Keep downloaded raw offer files")
    ap.add_argument("--use-cache", action="store_true", help="Reuse raw files already on disk")
    ap.add_argument("--skip-savings-plans", action="store_true")
    args = ap.parse_args(argv)
    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    services = [s.strip() for s in args.services.split(",") if s.strip()]

    conn = init_db()
    body, meta = fetch_bytes(INDEX_URL, timeout=90)
    offers = json.loads(body).get("offers", {})
    record_provenance(conn, "aws:index", "AWS Bulk Price List master offer index", meta,
                      notes=f"{len(offers)} service offers listed; publicationDate={json.loads(body).get('publicationDate','')}")
    print(f"[aws] master index: {len(offers)} offers, {meta['byte_count']} bytes, sha256={meta['sha256'][:16]}", flush=True)

    for service in services:
        if service not in offers:
            print(f"[aws] WARN {service} not in master index; skipping", flush=True)
            continue
        for region in regions:
            try:
                url = resolve_region_offer(service, region)
            except Exception as exc:  # network hiccup on region index
                print(f"[aws] ERROR resolving {service}/{region}: {exc}", flush=True)
                continue
            if not url:
                print(f"[aws] {service} has no {region} offer; skipping", flush=True)
                continue
            dest = RAW_DIR / f"aws_{service}_{region}.csv"
            t0 = time.time()
            try:
                fmeta = fetch_to_file(url, dest, timeout=3600, retries=6, use_cache=args.use_cache)
            except Exception as exc:
                print(f"[aws] ERROR downloading {url}: {exc}", flush=True)
                continue
            dl = time.time() - t0
            pid = f"aws:{service}:{region}"
            rows, uniq = ingest_csv(conn, dest, service, region, pid)
            record_provenance(conn, pid, f"AWS {service} regional offer {region} (CSV)", fmeta,
                              sku_count=rows, unique_sku_count=uniq,
                              notes=f"download {dl:.1f}s; ingest {time.time()-t0-dl:.1f}s")
            print(f"[aws] {service:18s} {region:10s} rows={rows:>8d} unique_skus={uniq:>7d} "
                  f"bytes={fmeta['byte_count']:>11d} dl={dl:.0f}s", flush=True)
            if not args.keep_raw:
                dest.unlink(missing_ok=True)

    if not args.skip_savings_plans:
        try:
            harvest_savings_plans(conn, regions, args.keep_raw, args.use_cache)
        except Exception as exc:
            print(f"[aws] ERROR savings plans: {exc}", flush=True)

    n = conn.execute("SELECT COUNT(DISTINCT sku_id) FROM cloud_skus WHERE provider='aws' AND pricing_term!='SavingsPlan'").fetchone()[0]
    print(f"[aws] DONE distinct AWS product SKUs (excl. SP rates): {n}", flush=True)
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
