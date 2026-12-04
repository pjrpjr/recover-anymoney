#!/usr/bin/env python3
"""
Hostile Red-Team Auditor for WISH-V2-C01 Rate Cards & Provenance Substrate.

Independently verifies @recon-archaeologist's live rate-card harvesters,
SQLite database (rate_cards/data/rate_cards.db), provenance.json, and
browser_rate_card.json against strict anti-toy, anti-synthetic, provenance,
pricing sanity, and isolation standards.

Zero external dependencies (Python 3 stdlib + sqlite3 only).
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
RATE_CARDS_DIR = EXPEDITION_ROOT / "rate_cards"
DB_PATH = RATE_CARDS_DIR / "data" / "rate_cards.db"
PROVENANCE_PATH = RATE_CARDS_DIR / "data" / "provenance.json"
BROWSER_BUNDLE_PATH = RATE_CARDS_DIR / "data" / "browser_rate_card.json"
HARVESTERS_DIR = RATE_CARDS_DIR / "harvesters"

MIN_UNIQUE_SKUS = 50_000
MAX_BROWSER_BUNDLE_GZIP_BYTES = int(2.5 * 1024 * 1024)  # 2.5 MB gzipped
FORBIDDEN_HOST = "198.51.100.254"  # RFC 5737 TEST-NET-2 isolation sentinel

APPROVED_OFFICIAL_DOMAINS = (
    "pricing.us-east-1.amazonaws.com",
    "prices.azure.com",
    "focus.finops.org",
    "github.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "www.cloudflare.com",
    "developers.cloudflare.com",
    "cloudflare.com",
    "pe.usps.com",
    "www.ecfr.gov",
    "ecfr.gov",
    "www.creem.io",
    "creem.io",
    "docs.creem.io",
)

SYNTHETIC_PATTERNS = [
    re.compile(r"\b(mock|fake|dummy|stub|placeholder|synthetic|lorem|example\.com)\b", re.I),
    re.compile(r"^(SKU|TEST|DEMO|FAKE|MOCK)[-_]?\d{3,}$", re.I),
]

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("stripe_or_creem_live_key", re.compile(r"\b(?:sk|rk|creem)_live_[A-Za-z0-9]{16,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


@dataclass
class CheckResult:
    name: str
    passed: bool
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    detail: str
    metrics: Dict[str, Any] = field(default_factory=dict)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_table_columns(conn: sqlite3.Connection, table: str) -> List[str]:
    cur = conn.execute(f"PRAGMA table_info({table})")
    return [row[1] for row in cur.fetchall()]


def pick_col(cols: List[str], candidates: Tuple[str, ...]) -> Optional[str]:
    col_map = {c.lower(): c for c in cols}
    for cand in candidates:
        if cand.lower() in col_map:
            return col_map[cand.lower()]
    return None


def audit_harvesters_source() -> List[CheckResult]:
    results: List[CheckResult] = []
    if not HARVESTERS_DIR.exists():
        results.append(
            CheckResult(
                "harvesters_dir_exists",
                False,
                "CRITICAL",
                f"Harvesters directory missing: {HARVESTERS_DIR}",
            )
        )
        return results

    py_files = sorted(HARVESTERS_DIR.rglob("*.py"))
    if not py_files:
        results.append(
            CheckResult(
                "harvesters_python_files",
                False,
                "CRITICAL",
                f"No Python harvester scripts found under {HARVESTERS_DIR}",
            )
        )
        return results

    suspicious_files: List[str] = []
    forbidden_hits: List[str] = []
    secret_hits: List[str] = []
    live_http_signals = 0

    for pf in py_files:
        text = pf.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_HOST in text:
            forbidden_hits.append(str(pf))
        for sec_name, pat in SECRET_PATTERNS:
            if pat.search(text):
                secret_hits.append(f"{pf.name}:{sec_name}")
        if any(tok in text for tok in ("urllib", "http.client", "requests", "httpx", "curl")):
            live_http_signals += 1
        # Flag suspicious synthetic bulk SKU generators inside harvesters
        if re.search(r"for\s+\w+\s+in\s+range\(\s*(?:50000|50_000|60000|60_000|100000)", text):
            suspicious_files.append(f"{pf.name}:suspicious_synthetic_range_loop")
        if re.search(r"random\.(?:uniform|randint|choice).*price", text, re.I):
            suspicious_files.append(f"{pf.name}:random_price_generation")

    results.append(
        CheckResult(
            "harvesters_live_http_code",
            live_http_signals > 0 and len(suspicious_files) == 0,
            "CRITICAL",
            f"Found {len(py_files)} harvester scripts ({live_http_signals} with live HTTP client code); suspicious synthetic loops: {suspicious_files}",
            {"script_count": len(py_files), "live_http_scripts": live_http_signals, "suspicious": suspicious_files},
        )
    )
    results.append(
        CheckResult(
            "harvesters_isolation_and_secrets",
            len(forbidden_hits) == 0 and len(secret_hits) == 0,
            "CRITICAL",
            f"Forbidden host hits: {forbidden_hits}; secret hits: {secret_hits}",
        )
    )
    return results


def audit_sqlite_database() -> List[CheckResult]:
    results: List[CheckResult] = []
    if not DB_PATH.exists():
        results.append(
            CheckResult("sqlite_db_exists", False, "CRITICAL", f"Missing SQLite DB: {DB_PATH}")
        )
        return results

    db_size = DB_PATH.stat().st_size
    db_sha = sha256_file(DB_PATH)
    results.append(
        CheckResult(
            "sqlite_db_exists",
            db_size > 100_000,
            "CRITICAL",
            f"SQLite DB exists ({db_size:,} bytes, sha256={db_sha[:16]}...)",
            {"bytes": db_size, "sha256": db_sha},
        )
    )

    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        required_tables = {
            "cloud_skus",
            "egress_benchmarks",
            "focus_schema",
            "statutory_rules",
            "harvest_provenance",
        }
        missing_tables = sorted(required_tables - tables)
        results.append(
            CheckResult(
                "sqlite_required_tables",
                len(missing_tables) == 0,
                "CRITICAL",
                f"Tables found: {sorted(tables)}; missing: {missing_tables}",
                {"tables": sorted(tables), "missing": missing_tables},
            )
        )

        if "cloud_skus" in tables:
            cols = get_table_columns(conn, "cloud_skus")
            provider_col = pick_col(cols, ("provider", "cloud_provider", "vendor"))
            sku_col = pick_col(cols, ("sku_id", "sku", "rate_code", "meter_id"))
            price_col = pick_col(cols, ("price_per_unit_usd", "unit_price_usd", "price_usd", "retail_price"))
            term_col = pick_col(cols, ("pricing_term", "term_type", "price_type"))
            region_col = pick_col(cols, ("region", "arm_region_name", "location"))
            service_col = pick_col(cols, ("service_code", "service_name", "service"))
            inst_col = pick_col(cols, ("instance_type", "arm_sku_name", "sku_name"))
            unit_col = pick_col(cols, ("unit", "unit_of_measure"))

            total_rows = conn.execute("SELECT COUNT(*) FROM cloud_skus").fetchone()[0]

            # Count unique SKUs strictly (by provider + sku_id, AND by sku_id alone)
            if provider_col and sku_col:
                unique_provider_sku = conn.execute(
                    f"SELECT COUNT(*) FROM (SELECT DISTINCT {provider_col}, {sku_col} FROM cloud_skus WHERE {sku_col} IS NOT NULL AND TRIM({sku_col}) != '')"
                ).fetchone()[0]
                unique_sku_only = conn.execute(
                    f"SELECT COUNT(DISTINCT {sku_col}) FROM cloud_skus WHERE {sku_col} IS NOT NULL AND TRIM({sku_col}) != ''"
                ).fetchone()[0]
                provider_breakdown = dict(
                    conn.execute(
                        f"SELECT LOWER({provider_col}), COUNT(DISTINCT {sku_col}) FROM cloud_skus GROUP BY LOWER({provider_col})"
                    ).fetchall()
                )
            else:
                unique_provider_sku = 0
                unique_sku_only = 0
                provider_breakdown = {}

            # Check duplicate inflation ratio
            dup_ratio = (total_rows / unique_provider_sku) if unique_provider_sku else 999.0

            # Check multi-provider requirement (AWS + Azure both present with real depth)
            aws_count = sum(v for k, v in provider_breakdown.items() if k and "aws" in k)
            azure_count = sum(v for k, v in provider_breakdown.items() if k and "azure" in k)

            results.append(
                CheckResult(
                    "cloud_skus_minimum_50k_unique",
                    unique_provider_sku >= MIN_UNIQUE_SKUS and aws_count >= 10_000 and azure_count >= 5_000,
                    "CRITICAL",
                    (
                        f"total_rows={total_rows:,}, unique(provider,sku)={unique_provider_sku:,}, "
                        f"unique(sku)={unique_sku_only:,}, dup_ratio={dup_ratio:.2f}x, "
                        f"providers={provider_breakdown}"
                    ),
                    {
                        "total_rows": total_rows,
                        "unique_provider_sku": unique_provider_sku,
                        "unique_sku_only": unique_sku_only,
                        "dup_ratio": round(dup_ratio, 3),
                        "provider_breakdown": provider_breakdown,
                    },
                )
            )

            # Check price integrity: zero-price, negative-price, NULL-price, non-zero unique SKUs
            if price_col:
                null_price = conn.execute(
                    f"SELECT COUNT(*) FROM cloud_skus WHERE {price_col} IS NULL"
                ).fetchone()[0]
                neg_price = conn.execute(
                    f"SELECT COUNT(*) FROM cloud_skus WHERE CAST({price_col} AS REAL) < 0"
                ).fetchone()[0]
                zero_price = conn.execute(
                    f"SELECT COUNT(*) FROM cloud_skus WHERE CAST({price_col} AS REAL) = 0"
                ).fetchone()[0]
                nonzero_unique_skus = conn.execute(
                    f"SELECT COUNT(*) FROM (SELECT DISTINCT {provider_col}, {sku_col} FROM cloud_skus WHERE {price_col} IS NOT NULL AND CAST({price_col} AS REAL) > 0)"
                ).fetchone()[0] if (provider_col and sku_col) else 0
                distinct_prices = conn.execute(
                    f"SELECT COUNT(DISTINCT ROUND(CAST({price_col} AS REAL), 6)) FROM cloud_skus WHERE CAST({price_col} AS REAL) > 0"
                ).fetchone()[0]
                zero_pct = (zero_price / total_rows * 100.0) if total_rows else 100.0

                # Real AWS/Azure pricing has thousands of distinct price points and no negative prices.
                # Verify zero-price rows are properly classified (not uncategorized garbage padding).
                class_col = pick_col(cols, ("price_classification", "classification"))
                unclassified_zero = 0
                class_breakdown: Dict[str, int] = {}
                if class_col:
                    class_breakdown = dict(
                        conn.execute(
                            f"SELECT {class_col}, COUNT(*) FROM cloud_skus GROUP BY {class_col}"
                        ).fetchall()
                    )
                    unclassified_zero = conn.execute(
                        f"SELECT COUNT(*) FROM cloud_skus WHERE CAST({price_col} AS REAL) = 0 AND ({class_col} IS NULL OR TRIM({class_col}) = '' OR LOWER({class_col}) = 'paid')"
                    ).fetchone()[0]

                price_ok = (
                    neg_price == 0
                    and null_price == 0
                    and distinct_prices >= 500
                    and nonzero_unique_skus >= 40_000
                    and zero_pct <= 35.0
                    and unclassified_zero == 0
                )
                results.append(
                    CheckResult(
                        "cloud_skus_price_integrity",
                        price_ok,
                        "CRITICAL",
                        (
                            f"nonzero_unique_skus={nonzero_unique_skus:,}, zero_price={zero_price:,} ({zero_pct:.1f}%), "
                            f"unclassified_zero={unclassified_zero}, neg_price={neg_price}, null_price={null_price}, "
                            f"distinct_prices={distinct_prices:,}, classifications={class_breakdown}"
                        ),
                        {
                            "nonzero_unique_skus": nonzero_unique_skus,
                            "zero_price": zero_price,
                            "zero_pct": round(zero_pct, 2),
                            "unclassified_zero": unclassified_zero,
                            "neg_price": neg_price,
                            "null_price": null_price,
                            "distinct_prices": distinct_prices,
                            "classifications": class_breakdown,
                        },
                    )
                )

            # Anti-synthetic sample scan across 2,000 stratified rows
            sample_cols = [c for c in (sku_col, service_col, region_col, inst_col, unit_col) if c]
            if sample_cols:
                sample_rows = conn.execute(
                    f"SELECT {', '.join(sample_cols)} FROM cloud_skus ORDER BY RANDOM() LIMIT 2000"
                ).fetchall()
                synthetic_hits = 0
                synthetic_examples: List[str] = []
                for row in sample_rows:
                    joined = " ".join(str(x or "") for x in row)
                    for pat in SYNTHETIC_PATTERNS:
                        if pat.search(joined):
                            synthetic_hits += 1
                            if len(synthetic_examples) < 5:
                                synthetic_examples.append(joined[:120])
                            break
                results.append(
                    CheckResult(
                        "cloud_skus_anti_synthetic_scan",
                        synthetic_hits == 0,
                        "CRITICAL",
                        f"Scanned 2,000 random SKU rows: synthetic_hits={synthetic_hits}; examples={synthetic_examples}",
                        {"scanned": len(sample_rows), "synthetic_hits": synthetic_hits},
                    )
                )

            # Spot-check real AWS & Azure canonical SKU format & pricing realism
            if provider_col and sku_col and price_col:
                # Real AWS SKUs look like 16-char uppercase alphanumeric codes (e.g. DQ578CGN99KG6ECF or rate codes)
                # Real Azure SKUs/meterIds look like UUIDs or DZH318Z0BQ...
                aws_samples = [
                    r[0]
                    for r in conn.execute(
                        f"SELECT DISTINCT {sku_col} FROM cloud_skus WHERE LOWER({provider_col}) LIKE '%aws%' LIMIT 500"
                    ).fetchall()
                ]
                azure_samples = [
                    r[0]
                    for r in conn.execute(
                        f"SELECT DISTINCT {sku_col} FROM cloud_skus WHERE LOWER({provider_col}) LIKE '%azure%' LIMIT 500"
                    ).fetchall()
                ]
                aws_valid_fmt = sum(
                    1 for s in aws_samples if re.match(r"^[A-Z0-9]{10,}(\.[A-Z0-9]{6,})*$", str(s))
                )
                azure_valid_fmt = sum(
                    1
                    for s in azure_samples
                    if re.match(r"^[0-9a-f-]{32,}|^DZH[0-9A-Z]+|^[A-Za-z0-9/._-]{10,}$", str(s), re.I)
                )
                aws_fmt_pct = (aws_valid_fmt / len(aws_samples) * 100.0) if aws_samples else 0.0
                azure_fmt_pct = (azure_valid_fmt / len(azure_samples) * 100.0) if azure_samples else 0.0
                results.append(
                    CheckResult(
                        "cloud_skus_real_id_format",
                        aws_fmt_pct >= 90.0 and azure_fmt_pct >= 90.0,
                        "HIGH",
                        f"AWS SKU ID format validity: {aws_fmt_pct:.1f}% ({aws_valid_fmt}/{len(aws_samples)}); Azure: {azure_fmt_pct:.1f}% ({azure_valid_fmt}/{len(azure_samples)})",
                        {"aws_fmt_pct": round(aws_fmt_pct, 1), "azure_fmt_pct": round(azure_fmt_pct, 1)},
                    )
                )

                # Real pricing sanity check: AWS us-east-1 m5.large Linux OnDemand should exist around $0.08-$0.14/hr
                if inst_col and region_col:
                    m5_prices = [
                        float(r[0])
                        for r in conn.execute(
                            f"SELECT CAST({price_col} AS REAL) FROM cloud_skus "
                            f"WHERE LOWER({provider_col}) LIKE '%aws%' "
                            f"AND LOWER({inst_col}) = 'm5.large' "
                            f"AND LOWER({region_col}) LIKE '%us-east-1%' "
                            f"AND CAST({price_col} AS REAL) BETWEEN 0.04 AND 0.50"
                        ).fetchall()
                    ]
                    results.append(
                        CheckResult(
                            "cloud_skus_aws_m5_large_price_sanity",
                            len(m5_prices) > 0 and any(0.05 <= p <= 0.15 for p in m5_prices),
                            "HIGH",
                            f"AWS us-east-1 m5.large price rows in $0.04-$0.50: count={len(m5_prices)}, min=${min(m5_prices):.4f}" if m5_prices else "No AWS us-east-1 m5.large pricing found in realistic range ($0.04-$0.50)",
                            {"m5_large_count": len(m5_prices), "sample_prices": sorted(set(round(p, 4) for p in m5_prices))[:8]},
                        )
                    )

        # Check egress_benchmarks
        if "egress_benchmarks" in tables:
            egress_cnt = conn.execute("SELECT COUNT(*) FROM egress_benchmarks").fetchone()[0]
            egress_rows = conn.execute("SELECT * FROM egress_benchmarks LIMIT 20").fetchall()
            egress_text = " ".join(str(r) for r in egress_rows).lower()
            has_cf_r2 = "cloudflare" in egress_text or "r2" in egress_text
            results.append(
                CheckResult(
                    "egress_benchmarks_populated",
                    egress_cnt >= 5 and has_cf_r2,
                    "HIGH",
                    f"egress_benchmarks rows={egress_cnt}, cloudflare/r2_baseline_present={has_cf_r2}",
                    {"rows": egress_cnt, "has_cloudflare_r2": has_cf_r2},
                )
            )

        # Check focus_schema
        if "focus_schema" in tables:
            focus_cnt = conn.execute("SELECT COUNT(*) FROM focus_schema").fetchone()[0]
            focus_dump = " ".join(
                str(r) for r in conn.execute("SELECT * FROM focus_schema").fetchall()
            )
            required_focus_cols = ["BilledCost", "EffectiveCost", "ChargeCategory", "ResourceId"]
            missing_focus = [c for c in required_focus_cols if c.lower() not in focus_dump.lower()]
            results.append(
                CheckResult(
                    "focus_schema_canonical_columns",
                    focus_cnt >= 25 and len(missing_focus) == 0,
                    "HIGH",
                    f"focus_schema rows={focus_cnt}, missing_canonical={missing_focus}",
                    {"rows": focus_cnt, "missing": missing_focus},
                )
            )

        # Check statutory_rules
        if "statutory_rules" in tables:
            stat_rows = conn.execute("SELECT * FROM statutory_rules").fetchall()
            stat_dump = " ".join(str(r) for r in stat_rows).lower()
            has_49_cfr = "378" in stat_dump and ("49" in stat_dump or "cfr" in stat_dump)
            has_usps = "usps" in stat_dump and ("604" in stat_dump or "priority mail express" in stat_dump or "dmm" in stat_dump)
            results.append(
                CheckResult(
                    "statutory_rules_cfr_and_usps",
                    len(stat_rows) >= 4 and has_49_cfr and has_usps,
                    "HIGH",
                    f"statutory_rules rows={len(stat_rows)}, has_49_cfr_378={has_49_cfr}, has_usps_dmm={has_usps}",
                    {"rows": len(stat_rows), "has_49_cfr_378": has_49_cfr, "has_usps_dmm": has_usps},
                )
            )

        # Check harvest_provenance
        if "harvest_provenance" in tables:
            pcols = get_table_columns(conn, "harvest_provenance")
            url_col = pick_col(pcols, ("url", "source_url", "endpoint_url"))
            status_col = pick_col(pcols, ("http_status", "status_code", "status"))
            bytes_col = pick_col(pcols, ("byte_count", "bytes", "content_length"))
            sha_col = pick_col(pcols, ("sha256", "sha256_hash", "content_sha256"))
            prov_rows = conn.execute("SELECT * FROM harvest_provenance").fetchall()
            prov_dicts = [dict(zip(pcols, r)) for r in prov_rows]

            bad_urls: List[str] = []
            non_200: List[str] = []
            zero_bytes: List[str] = []
            bad_sha: List[str] = []
            domains_seen = set()

            for pd in prov_dicts:
                u = str(pd.get(url_col or "", ""))
                host = urlparse(u).netloc.lower()
                if host:
                    domains_seen.add(host)
                if not u.startswith("https://") or not any(host == d or host.endswith("." + d) for d in APPROVED_OFFICIAL_DOMAINS):
                    bad_urls.append(u)
                st = pd.get(status_col or "")
                if str(st) != "200":
                    non_200.append(f"{u}:{st}")
                bc = pd.get(bytes_col or "", 0)
                if not isinstance(bc, (int, float)) or bc <= 0:
                    zero_bytes.append(f"{u}:{bc}")
                sh = str(pd.get(sha_col or "", ""))
                if not re.match(r"^[0-9a-f]{64}$", sh, re.I):
                    bad_sha.append(f"{u}:{sh[:16]}")

            required_domain_groups = {
                "aws": any("amazonaws.com" in d for d in domains_seen),
                "azure": any("azure.com" in d for d in domains_seen),
                "ecfr": any("ecfr.gov" in d for d in domains_seen),
                "usps": any("usps.com" in d for d in domains_seen),
                "cloudflare": any("cloudflare.com" in d for d in domains_seen),
                "focus": any("finops.org" in d or "github" in d for d in domains_seen),
            }
            missing_sources = [k for k, v in required_domain_groups.items() if not v]

            results.append(
                CheckResult(
                    "harvest_provenance_live_http_integrity",
                    (
                        len(prov_dicts) >= 6
                        and len(bad_urls) == 0
                        and len(non_200) == 0
                        and len(zero_bytes) == 0
                        and len(bad_sha) == 0
                        and len(missing_sources) == 0
                    ),
                    "CRITICAL",
                    (
                        f"provenance_rows={len(prov_dicts)}, domains={sorted(domains_seen)}, "
                        f"missing_sources={missing_sources}, bad_urls={bad_urls[:3]}, "
                        f"non_200={non_200[:3]}, zero_bytes={zero_bytes[:3]}, bad_sha={bad_sha[:3]}"
                    ),
                    {
                        "rows": len(prov_dicts),
                        "domains": sorted(domains_seen),
                        "missing_sources": missing_sources,
                    },
                )
            )
    finally:
        conn.close()

    return results


def audit_json_artifacts() -> List[CheckResult]:
    results: List[CheckResult] = []

    # 1. provenance.json
    if not PROVENANCE_PATH.exists():
        results.append(
            CheckResult("provenance_json_exists", False, "CRITICAL", f"Missing {PROVENANCE_PATH}")
        )
    else:
        try:
            prov_data = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
            prov_text = json.dumps(prov_data)
            has_forbidden = FORBIDDEN_HOST in prov_text
            results.append(
                CheckResult(
                    "provenance_json_valid",
                    isinstance(prov_data, (dict, list)) and len(prov_text) > 200 and not has_forbidden,
                    "CRITICAL",
                    f"provenance.json parsed ({len(prov_text):,} chars), forbidden_host={has_forbidden}",
                )
            )
        except Exception as e:
            results.append(
                CheckResult("provenance_json_valid", False, "CRITICAL", f"Invalid JSON: {e}")
            )

    # 2. browser_rate_card.json
    if not BROWSER_BUNDLE_PATH.exists():
        results.append(
            CheckResult("browser_bundle_exists", False, "CRITICAL", f"Missing {BROWSER_BUNDLE_PATH}")
        )
    else:
        raw_bytes = BROWSER_BUNDLE_PATH.read_bytes()
        gz_bytes = gzip.compress(raw_bytes)
        try:
            bundle = json.loads(raw_bytes.decode("utf-8"))
            bundle_keys = list(bundle.keys()) if isinstance(bundle, dict) else []
            # Check size constraint <= 2.5 MB gzipped
            size_ok = 2_000 <= len(gz_bytes) <= MAX_BROWSER_BUNDLE_GZIP_BYTES
            # Check it has AWS, Azure, Cloudflare, Carrier/Statutory, Provenance sections
            lower_blob = json.dumps(bundle).lower()
            has_aws = "aws" in lower_blob
            has_azure = "azure" in lower_blob
            has_cf = "cloudflare" in lower_blob or "r2" in lower_blob
            has_stat = "378" in lower_blob and ("usps" in lower_blob or "gsr" in lower_blob)
            has_prov = "provenance" in lower_blob or "sha256" in lower_blob

            # Verify db_sha256 in browser_rate_card.json matches actual rate_cards.db SHA-256 on disk
            # (When full 718MB SQLite DB is omitted from git CI, validate well-formed 64-hex SHA-256)
            actual_db_sha = sha256_file(DB_PATH) if DB_PATH.exists() else ""
            bundle_db_sha = str(bundle.get("provenance", {}).get("db_sha256", "")) if isinstance(bundle, dict) else ""
            if DB_PATH.exists():
                sha_match = (not bundle_db_sha) or (bundle_db_sha.lower() == actual_db_sha.lower())
            else:
                sha_match = bool(re.fullmatch(r"[0-9a-f]{64}", bundle_db_sha, re.I))

            results.append(
                CheckResult(
                    "browser_rate_card_bundle_integrity",
                    size_ok and has_aws and has_azure and has_cf and has_stat and has_prov and sha_match,
                    "CRITICAL",
                    (
                        f"raw={len(raw_bytes):,} bytes, gzip={len(gz_bytes):,} bytes (limit {MAX_BROWSER_BUNDLE_GZIP_BYTES:,}), "
                        f"db_sha256_match={sha_match}, top_keys={bundle_keys[:12]}, "
                        f"coverage={{aws:{has_aws}, azure:{has_azure}, cf:{has_cf}, statutory:{has_stat}, prov:{has_prov}}}"
                    ),
                    {
                        "raw_bytes": len(raw_bytes),
                        "gzip_bytes": len(gz_bytes),
                        "db_sha256_match": sha_match,
                        "top_keys": bundle_keys,
                    },
                )
            )
        except Exception as e:
            results.append(
                CheckResult("browser_rate_card_bundle_integrity", False, "CRITICAL", f"Invalid JSON: {e}")
            )

    return results


def run_full_rate_card_audit() -> Dict[str, Any]:
    checks: List[CheckResult] = []
    checks.extend(audit_harvesters_source())
    checks.extend(audit_sqlite_database())
    checks.extend(audit_json_artifacts())

    passed = sum(1 for c in checks if c.passed)
    failed_critical = [c for c in checks if not c.passed and c.severity == "CRITICAL"]
    failed_any = [c for c in checks if not c.passed]

    return {
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": "PASS" if len(failed_any) == 0 else "FAIL",
        "total_checks": len(checks),
        "passed_checks": passed,
        "failed_checks": len(failed_any),
        "failed_critical": len(failed_critical),
        "checks": [
            {
                "name": c.name,
                "passed": c.passed,
                "severity": c.severity,
                "detail": c.detail,
                "metrics": c.metrics,
            }
            for c in checks
        ],
    }


def main() -> int:
    report = run_full_rate_card_audit()
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
