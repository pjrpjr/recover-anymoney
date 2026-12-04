#!/usr/bin/env python3
"""Shared utilities, HTTP fetcher with provenance/SHA-256, and SQLite schema for Recover-AnyMoney rate cards."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

RATE_CARDS_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = RATE_CARDS_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
DB_PATH = DATA_DIR / "rate_cards.db"
BUNDLE_PATH = DATA_DIR / "browser_rate_card.json"
PROVENANCE_PATH = DATA_DIR / "provenance.json"

USER_AGENT = "RecoverAnyMoney-RateCardHarvester/1.0 (+https://focus.finops.org)"

SCHEMA_DDL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=OFF;

CREATE TABLE IF NOT EXISTS cloud_skus (
    rate_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    service_code TEXT NOT NULL,
    sku_id TEXT NOT NULL,
    rate_code TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL,
    product_family TEXT NOT NULL DEFAULT '',
    instance_type TEXT NOT NULL DEFAULT '',
    arm_sku_name TEXT NOT NULL DEFAULT '',
    instance_family TEXT NOT NULL DEFAULT '',
    vcpu REAL,
    memory_gib REAL,
    operating_system TEXT NOT NULL DEFAULT '',
    tenancy TEXT NOT NULL DEFAULT '',
    storage_type TEXT NOT NULL DEFAULT '',
    usage_type TEXT NOT NULL DEFAULT '',
    pricing_term TEXT NOT NULL,
    lease_contract_length TEXT NOT NULL DEFAULT '',
    purchase_option TEXT NOT NULL DEFAULT '',
    begin_range TEXT NOT NULL DEFAULT '0',
    end_range TEXT NOT NULL DEFAULT 'Inf',
    unit TEXT NOT NULL,
    price_per_unit_usd REAL NOT NULL,
    price_per_unit_str TEXT NOT NULL,
    price_classification TEXT NOT NULL DEFAULT 'paid',
    currency TEXT NOT NULL DEFAULT 'USD',
    effective_date TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    raw_attributes_json TEXT NOT NULL,
    provenance_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_skus_provider_service_region
    ON cloud_skus (provider, service_code, region);
CREATE INDEX IF NOT EXISTS idx_cloud_skus_sku_id
    ON cloud_skus (sku_id);
CREATE INDEX IF NOT EXISTS idx_cloud_skus_instance_lookup
    ON cloud_skus (provider, region, instance_type, pricing_term);
CREATE INDEX IF NOT EXISTS idx_cloud_skus_storage_lookup
    ON cloud_skus (provider, region, storage_type);
CREATE INDEX IF NOT EXISTS idx_cloud_skus_price_class
    ON cloud_skus (provider, price_classification);

CREATE TABLE IF NOT EXISTS egress_benchmarks (
    benchmark_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    service TEXT NOT NULL,
    region TEXT NOT NULL,
    transfer_type TEXT NOT NULL,
    tier_min_gb REAL NOT NULL,
    tier_max_gb REAL,
    price_per_gb_usd REAL NOT NULL,
    price_per_gb_str TEXT NOT NULL,
    unit TEXT NOT NULL DEFAULT 'GB',
    comparison_baseline TEXT NOT NULL DEFAULT 'cloudflare_r2',
    baseline_price_per_gb_usd REAL NOT NULL DEFAULT 0.0,
    savings_vs_baseline_per_gb_usd REAL NOT NULL,
    sku_id TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL,
    effective_date TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_egress_provider_region
    ON egress_benchmarks (provider, region, transfer_type);

CREATE TABLE IF NOT EXISTS focus_schema (
    column_name TEXT NOT NULL,
    focus_version TEXT NOT NULL,
    data_type TEXT NOT NULL,
    nullable INTEGER NOT NULL,
    required INTEGER NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    source_url TEXT NOT NULL,
    PRIMARY KEY (column_name, focus_version)
);

CREATE TABLE IF NOT EXISTS statutory_rules (
    rule_code TEXT PRIMARY KEY,
    authority TEXT NOT NULL,
    citation TEXT NOT NULL,
    claim_window_days INTEGER,
    claim_window_anchor TEXT NOT NULL DEFAULT '',
    dim_divisor INTEGER,
    dim_threshold_cu_in INTEGER,
    exclusions_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL,
    full_excerpt TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL,
    effective_date TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS harvest_provenance (
    provenance_id TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    url TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    fetched_at_utc TEXT NOT NULL,
    byte_count INTEGER NOT NULL,
    sku_count INTEGER NOT NULL DEFAULT 0,
    unique_sku_count INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)


def init_db(db_path: Path = DB_PATH) -> sqlite3.Connection:
    ensure_dirs()
    conn = sqlite3.connect(str(db_path), timeout=120)
    conn.execute("PRAGMA busy_timeout=120000")
    conn.executescript(SCHEMA_DDL)
    conn.commit()
    return conn


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_to_file(
    url: str,
    dest: Path,
    timeout: int = 180,
    retries: int = 4,
    headers: Optional[Dict[str, str]] = None,
    use_cache: bool = False,
) -> Dict[str, Any]:
    """Download URL to file using curl (robust IPv4/proxy/TLS/gzip handling) with exact provenance."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if use_cache and dest.exists() and dest.stat().st_size > 0:
        return {
            "url": url,
            "http_status": 200,
            "fetched_at_utc": utc_now_iso(),
            "byte_count": dest.stat().st_size,
            "sha256": sha256_file(dest),
            "cached": True,
        }

    tmp = dest.with_suffix(dest.suffix + ".tmp")
    last_err = None
    for attempt in range(1, retries + 1):
        cmd = [
            "curl",
            "-4",
            "--http1.1",
            "-sS",
            "-L",
            "--compressed",
            "--connect-timeout",
            "25",
            "--max-time",
            str(timeout),
            "-A",
            USER_AGENT,
            "-o",
            str(tmp),
            "-w",
            "%{http_code}",
        ]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        cmd.append(url)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            code_str = proc.stdout.strip()
            http_status = int(code_str) if code_str.isdigit() else 0
            if proc.returncode == 0 and 200 <= http_status < 300 and tmp.exists():
                os.replace(tmp, dest)
                size = dest.stat().st_size
                digest = sha256_file(dest)
                return {
                    "url": url,
                    "http_status": http_status,
                    "fetched_at_utc": utc_now_iso(),
                    "byte_count": size,
                    "sha256": digest,
                    "cached": False,
                }
            last_err = f"attempt={attempt} rc={proc.returncode} http={http_status} stderr={proc.stderr.strip()[:300]}"
        except Exception as exc:
            last_err = f"attempt={attempt} exc={exc}"
        time.sleep(min(2 ** attempt, 12))

    if tmp.exists():
        tmp.unlink(missing_ok=True)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def fetch_bytes(
    url: str,
    timeout: int = 60,
    retries: int = 4,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Fetch URL directly into memory via curl and return (bytes, provenance_meta)."""
    last_err = None
    for attempt in range(1, retries + 1):
        cmd = [
            "curl",
            "-4",
            "--http1.1",
            "-sS",
            "-L",
            "--compressed",
            "--connect-timeout",
            "25",
            "--max-time",
            str(timeout),
            "-A",
            USER_AGENT,
            "-w",
            "\n__HTTP_CODE__:%{http_code}",
        ]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        cmd.append(url)
        try:
            proc = subprocess.run(cmd, capture_output=True, check=False)
            marker = b"\n__HTTP_CODE__:"
            idx = proc.stdout.rfind(marker)
            if proc.returncode == 0 and idx != -1:
                body = proc.stdout[:idx]
                code_str = proc.stdout[idx + len(marker) :].decode("ascii", errors="ignore").strip()
                http_status = int(code_str) if code_str.isdigit() else 0
                if 200 <= http_status < 300:
                    return body, {
                        "url": url,
                        "http_status": http_status,
                        "fetched_at_utc": utc_now_iso(),
                        "byte_count": len(body),
                        "sha256": sha256_bytes(body),
                    }
                last_err = f"attempt={attempt} http={http_status} body={body[:200]!r}"
            else:
                last_err = f"attempt={attempt} rc={proc.returncode} stderr={proc.stderr.decode('utf-8', 'ignore')[:200]}"
        except Exception as exc:
            last_err = f"attempt={attempt} exc={exc}"
        time.sleep(min(2 ** attempt, 10))
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def parse_decimal_price(raw_val: Any) -> Tuple[float, str]:
    """Parse exact decimal price string safely."""
    if raw_val is None or raw_val == "":
        return 0.0, "0"
    s = str(raw_val).strip()
    try:
        d = Decimal(s)
        # Normalize without scientific notation where reasonable
        norm = format(d.normalize(), "f") if abs(d) < Decimal("1e12") else str(d)
        if "." in norm:
            norm = norm.rstrip("0").rstrip(".") or "0"
        return float(d), norm
    except (InvalidOperation, ValueError):
        return 0.0, "0"


def classify_price(price_usd: float, description: str = "", begin_range: str = "0") -> str:
    if price_usd > 0.0:
        return "paid"
    desc_l = (description or "").lower()
    if "free tier" in desc_l or "first " in desc_l or "free" in desc_l or "0.00 per gb" in desc_l:
        return "free_tier"
    return "zero_included"


def parse_memory_gib(mem_str: Optional[str]) -> Optional[float]:
    if not mem_str:
        return None
    m = re.search(r"([0-9][0-9,]*(?:\.[0-9]+)?)\s*(GiB|GB|MiB|MB|TiB|TB)?", str(mem_str), re.I)
    if not m:
        return None
    val = float(m.group(1).replace(",", ""))
    unit = (m.group(2) or "GiB").lower()
    if unit in ("mib", "mb"):
        return round(val / 1024.0, 4)
    if unit in ("tib", "tb"):
        return round(val * 1024.0, 4)
    return val


def parse_float_safe(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(str(val).replace(",", "").strip())
    except ValueError:
        return None


def record_provenance(
    conn: sqlite3.Connection,
    provenance_id: str,
    source_name: str,
    meta: Dict[str, Any],
    sku_count: int = 0,
    unique_sku_count: int = 0,
    notes: str = "",
) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO harvest_provenance
            (provenance_id, source_name, url, http_status, fetched_at_utc,
             byte_count, sku_count, unique_sku_count, sha256, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            provenance_id,
            source_name,
            meta["url"],
            int(meta["http_status"]),
            meta["fetched_at_utc"],
            int(meta["byte_count"]),
            int(sku_count),
            int(unique_sku_count),
            meta["sha256"],
            notes,
        ),
    )
    conn.commit()
