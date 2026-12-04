#!/usr/bin/env python3
"""Live Microsoft Azure Retail Prices REST API harvester (official, unauthenticated, zero mocks).

Endpoint: https://prices.azure.com/api/retail/prices  (OData $filter + NextPageLink pagination)
We use api-version=2023-01-01-preview, which also returns 1-yr/3-yr Savings Plan prices
inline on eligible consumption meters.

Each (serviceName, armRegionName) slice is paginated concurrently with exponential backoff
on HTTP 429/5xx. Every page's URL/status/bytes/SHA-256 is aggregated into a per-slice
provenance record (page-level hashes are chained into one slice digest).

Usage:
    python3 harvest_azure.py [--regions eastus,westus2,westeurope] [--workers 8]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    classify_price,
    fetch_bytes,
    init_db,
    parse_decimal_price,
    utc_now_iso,
)

API = "https://prices.azure.com/api/retail/prices"
API_VERSION = "2023-01-01-preview"
DEFAULT_REGIONS = ["eastus", "westus2", "westeurope"]
REGIONAL_SERVICES = ["Virtual Machines", "Storage", "SQL Database", "Bandwidth"]

_db_lock = threading.Lock()

INSERT_SQL = """
    INSERT OR REPLACE INTO cloud_skus (
        rate_key, provider, service_code, sku_id, rate_code, region, product_family,
        instance_type, arm_sku_name, instance_family, vcpu, memory_gib, operating_system,
        tenancy, storage_type, usage_type, pricing_term, lease_contract_length,
        purchase_option, begin_range, end_range, unit, price_per_unit_usd,
        price_per_unit_str, price_classification, currency, effective_date, description,
        raw_attributes_json, provenance_id)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
"""

_FAMILY_RE = re.compile(r"^(?:Standard|Basic)_([A-Za-z]+)(\d+)(?:-\d+)?([a-z]*)(?:_([A-Za-z0-9_]+))?$")


def azure_family(arm_sku: str) -> str:
    """Standard_D2s_v3 -> Dsv3 ; Standard_E64-32ds_v5 -> Edsv5 ; Standard_NC24ads_A100_v4 -> NCadsA100v4"""
    m = _FAMILY_RE.match(arm_sku or "")
    if not m:
        return ""
    letters, _num, suffix, ver = m.groups()
    return f"{letters}{suffix}{(ver or '').replace('_', '')}"


def term_for(item: Dict) -> str:
    t = item.get("type", "")
    sku_name = item.get("skuName", "") or ""
    meter = item.get("meterName", "") or ""
    if t == "Reservation":
        return "Reserved"
    if "Spot" in sku_name or "Spot" in meter:
        return "Spot"
    if "Low Priority" in sku_name or "Low Priority" in meter:
        return "LowPriority"
    if t == "DevTestConsumption":
        return "DevTestOnDemand"
    return "OnDemand"


def os_for(item: Dict) -> str:
    pn = item.get("productName", "") or ""
    if item.get("serviceName") != "Virtual Machines":
        return ""
    return "Windows" if "Windows" in pn else "Linux"


def rows_for_item(item: Dict, provenance_id: str) -> List[tuple]:
    if item.get("currencyCode", "USD") != "USD":
        return []
    service = item.get("serviceName", "")
    region = item.get("armRegionName", "") or "global"
    sku_id = item.get("skuId", "") or item.get("meterId", "")
    meter_id = item.get("meterId", "")
    arm_sku = item.get("armSkuName", "") or ""
    term = term_for(item)
    lease = (item.get("reservationTerm") or "").replace(" Years", "yr").replace(" Year", "yr")
    tier = str(item.get("tierMinimumUnits", 0))
    unit = item.get("unitOfMeasure", "")
    desc = f"{item.get('productName','')} | {item.get('skuName','')} | {item.get('meterName','')}"
    storage_type = ""
    if service == "Storage":
        storage_type = item.get("skuName", "")
    attrs = {k: v for k, v in item.items() if k != "savingsPlan" and v not in (None, "")}
    price_f, price_s = parse_decimal_price(item.get("retailPrice"))
    if term == "Reserved":
        # Azure Reservation retailPrice is the TOTAL upfront for the whole term (unit says '1 Hour').
        attrs["_price_semantics"] = "reservation_total_for_term"
    rk = f"azure:{service}:{meter_id}:{sku_id}:{term}:{lease}:{tier}:{region}:{item.get('productId','')}"
    out = [(
        rk, "azure", service, sku_id, meter_id, region, item.get("serviceFamily", ""),
        arm_sku, arm_sku, azure_family(arm_sku), None, None, os_for(item), "",
        storage_type, item.get("meterName", ""), term, lease,
        "AllUpfront(total_for_term)" if term == "Reserved" else "", tier, "Inf", unit,
        price_f, price_s, classify_price(price_f, desc, tier), "USD",
        item.get("effectiveStartDate", ""), desc,
        json.dumps(attrs, separators=(",", ":"), sort_keys=True), provenance_id,
    )]
    for sp in item.get("savingsPlan") or []:
        sp_term = (sp.get("term") or "").replace(" Years", "yr").replace(" Year", "yr")
        spf, sps = parse_decimal_price(sp.get("retailPrice"))
        sp_attrs = dict(attrs)
        sp_attrs["_savings_plan"] = sp
        out.append((
            f"azure:{service}:{meter_id}:{sku_id}:SavingsPlan:{sp_term}:{tier}:{region}:{item.get('productId','')}",
            "azure", service, sku_id, meter_id, region, item.get("serviceFamily", ""),
            arm_sku, arm_sku, azure_family(arm_sku), None, None, os_for(item), "",
            storage_type, item.get("meterName", ""), "SavingsPlan", sp_term, "hourly_commitment",
            tier, "Inf", unit, spf, sps, classify_price(spf, desc, tier), "USD",
            item.get("effectiveStartDate", ""), desc + f" | Savings Plan {sp_term}",
            json.dumps(sp_attrs, separators=(",", ":"), sort_keys=True), provenance_id,
        ))
    return out


def harvest_slice(conn, service: str, region: Optional[str], max_pages: int) -> Dict:
    flt = f"serviceName eq '{service}'"
    if region:
        flt += f" and armRegionName eq '{region}'"
    flt += " and currencyCode eq 'USD'"
    url: Optional[str] = f"{API}?api-version={API_VERSION}&$filter={urllib.parse.quote(flt)}"
    first_url = url
    pid = f"azure:{service}:{region or 'all'}"
    chain = hashlib.sha256()
    pages = 0
    total_bytes = 0
    items = 0
    statuses = set()
    sku_keys = set()
    t0 = time.time()
    while url and pages < max_pages:
        body, meta = fetch_bytes(url, timeout=120, retries=8)
        statuses.add(meta["http_status"])
        chain.update(meta["sha256"].encode())
        total_bytes += meta["byte_count"]
        data = json.loads(body)
        batch: List[tuple] = []
        for it in data.get("Items", []):
            batch.extend(rows_for_item(it, pid))
            sku_keys.add((it.get("skuId", ""), it.get("armRegionName", "")))
        items += len(data.get("Items", []))
        with _db_lock:
            conn.executemany(INSERT_SQL, batch)
            conn.execute(
                """
                INSERT OR REPLACE INTO harvest_provenance
                (provenance_id, source_name, url, http_status, fetched_at_utc, byte_count,
                 sku_count, unique_sku_count, sha256, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    f"Azure Retail Prices API {service} {region or 'all regions'}",
                    first_url,
                    max(statuses) if statuses else 0,
                    utc_now_iso(),
                    total_bytes,
                    items,
                    len(sku_keys),
                    chain.hexdigest(),
                    f"pages={pages + 1}; complete={'yes' if not data.get('NextPageLink') else 'in_progress'}; sha256=chained",
                ),
            )
            conn.commit()
        pages += 1
        url = data.get("NextPageLink")
        if pages % 10 == 0:
            print(f"[azure] {service}/{region}: page {pages}, items {items}", flush=True)
    return {
        "provenance_id": pid,
        "source_name": f"Azure Retail Prices API {service} {region or 'all regions'}",
        "url": first_url,
        "http_status": max(statuses) if statuses else 0,
        "fetched_at_utc": utc_now_iso(),
        "byte_count": total_bytes,
        "sku_count": items,
        "unique_sku_count": len(sku_keys),
        "sha256": chain.hexdigest(),
        "notes": f"pages={pages}; complete={'yes' if not url else 'no(max_pages)'}; "
                 f"sha256=chained sha256 of per-page sha256s; {time.time()-t0:.0f}s",
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--regions", default=",".join(DEFAULT_REGIONS))
    ap.add_argument("--services", default=",".join(REGIONAL_SERVICES))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--max-pages", type=int, default=400)
    args = ap.parse_args(argv)
    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    services = [s.strip() for s in args.services.split(",") if s.strip()]

    conn = init_db()
    conn.execute("PRAGMA busy_timeout=60000")
    # sqlite connections are not thread-safe by default; serialize via lock + check_same_thread off.
    conn.close()
    import sqlite3
    from common import DB_PATH
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=120)
    conn.execute("PRAGMA busy_timeout=120000")

    slices: List[Tuple[str, Optional[str]]] = [(s, r) for s in services for r in regions]
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(harvest_slice, conn, s, r, args.max_pages): (s, r) for s, r in slices}
        for fut in as_completed(futs):
            s, r = futs[fut]
            try:
                res = fut.result()
                results.append(res)
                with _db_lock:
                    conn.execute("""
                        INSERT OR REPLACE INTO harvest_provenance
                        (provenance_id, source_name, url, http_status, fetched_at_utc, byte_count,
                         sku_count, unique_sku_count, sha256, notes)
                        VALUES (:provenance_id, :source_name, :url, :http_status, :fetched_at_utc,
                                :byte_count, :sku_count, :unique_sku_count, :sha256, :notes)
                    """, res)
                    conn.commit()
                print(f"[azure] DONE {s:18s} {r:12s} items={res['sku_count']:>6d} "
                      f"unique={res['unique_sku_count']:>6d} {res['notes']}", flush=True)
            except Exception as exc:
                print(f"[azure] ERROR slice {s}/{r}: {exc}", flush=True)

    n = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT region, sku_id FROM cloud_skus WHERE provider='azure')"
    ).fetchone()[0]
    print(f"[azure] DONE distinct Azure regional SKUs: {n}", flush=True)
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
