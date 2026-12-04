"""Live SQLite & JSON Rate-Card Loader with exact #6 schema + introspection support.

Reads `@recon-archaeologist`'s official harvested data from:
  - rate_cards/data/rate_cards.db (SQLite, >= 50,000 real AWS/Azure/Cloudflare SKUs)
  - rate_cards/data/browser_rate_card.json (compact browser lookup bundle)
  - rate_cards/data/provenance.json (URLs, HTTP status, SHA-256 hashes)
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from .money import ZERO, parse_decimal


@dataclass
class RateLookupResult:
    unit_price_usd: Decimal
    sku_id: str
    source: str  # live_sqlite | browser_rate_card_json | rules_fallback
    region: str
    term: str
    unit: str


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Process-level stat-keyed cache avoids re-hashing 700+ MB SQLite DB repeatedly across calls/tests
_DB_META_CACHE: Dict[Tuple[str, int, int], Tuple[int, int, str]] = {}


class RateCardLoader:
    """Read-only rate-card query facade over live SQLite + browser JSON + fallback defaults."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        browser_json_path: Optional[Path] = None,
        provenance_json_path: Optional[Path] = None,
        rules: Optional[Dict[str, Any]] = None,
    ) -> None:
        expedition_root = Path(__file__).resolve().parents[3]
        data_dir = expedition_root / "rate_cards" / "data"
        self.db_path = Path(db_path) if db_path else data_dir / "rate_cards.db"
        self.browser_json_path = (
            Path(browser_json_path) if browser_json_path else data_dir / "browser_rate_card.json"
        )
        self.provenance_json_path = (
            Path(provenance_json_path) if provenance_json_path else data_dir / "provenance.json"
        )
        self.rules = rules or {}

        self._conn: Optional[sqlite3.Connection] = None
        self._table_columns: Dict[str, List[str]] = {}
        self._browser_bundle: Dict[str, Any] = {}
        self._provenance_file_data: Dict[str, Any] = {}
        self._cache: Dict[Tuple[Any, ...], Any] = {}
        self._live_sku_count: int = 0
        self._live_unique_sku_count: int = 0
        self._db_sha256: Optional[str] = None
        self._browser_json_sha256: Optional[str] = None

        self._init_sources()

    def _init_sources(self) -> None:
        if self.db_path.is_file():
            try:
                self._conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
                self._conn.row_factory = sqlite3.Row
                self._inspect_schema()
                st = self.db_path.stat()
                meta_key = (str(self.db_path.resolve()), st.st_size, st.st_mtime_ns)
                cached = _DB_META_CACHE.get(meta_key)
                if cached is not None:
                    self._live_sku_count, self._live_unique_sku_count, self._db_sha256 = cached
                else:
                    self._live_sku_count, self._live_unique_sku_count = self._count_skus()
                    self._db_sha256 = _sha256_file(self.db_path)
                    _DB_META_CACHE[meta_key] = (
                        self._live_sku_count,
                        self._live_unique_sku_count,
                        self._db_sha256,
                    )
            except sqlite3.Error:
                self._conn = None

        if self.browser_json_path.is_file():
            try:
                self._browser_bundle = json.loads(self.browser_json_path.read_text(encoding="utf-8"))
                self._browser_json_sha256 = _sha256_file(self.browser_json_path)
            except (OSError, json.JSONDecodeError):
                self._browser_bundle = {}

        if self.provenance_json_path.is_file():
            try:
                self._provenance_file_data = json.loads(
                    self.provenance_json_path.read_text(encoding="utf-8")
                )
            except (OSError, json.JSONDecodeError):
                self._provenance_file_data = {}

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    def __enter__(self) -> "RateCardLoader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def _inspect_schema(self) -> None:
        if self._conn is None:
            return
        cur = self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cur.fetchall()]
        for table in tables:
            info = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            self._table_columns[table] = [row[1] for row in info]

    def _pick_col(self, table: str, candidates: List[str]) -> Optional[str]:
        cols = self._table_columns.get(table, [])
        lower_map = {c.lower(): c for c in cols}
        for cand in candidates:
            if cand.lower() in lower_map:
                return lower_map[cand.lower()]
        return None

    def _count_skus(self) -> Tuple[int, int]:
        if self._conn is None or "cloud_skus" not in self._table_columns:
            return 0, 0
        try:
            total = int(self._conn.execute("SELECT COUNT(*) FROM cloud_skus").fetchone()[0])
            c_sku = self._pick_col("cloud_skus", ["sku_id", "sku"])
            c_prov = self._pick_col("cloud_skus", ["provider", "cloud_provider"])
            if c_sku and c_prov:
                uniq = int(
                    self._conn.execute(
                        f"SELECT COUNT(DISTINCT {c_prov} || ':' || {c_sku}) FROM cloud_skus"
                    ).fetchone()[0]
                )
            else:
                uniq = total
            return total, uniq
        except sqlite3.Error:
            return 0, 0

    @property
    def is_live_db_loaded(self) -> bool:
        return self._conn is not None and self._live_sku_count > 0

    @property
    def live_sku_count(self) -> int:
        return self._live_sku_count

    @property
    def live_unique_sku_count(self) -> int:
        return self._live_unique_sku_count

    def get_provenance_summary(self) -> Dict[str, Any]:
        tables = sorted(self._table_columns.keys())
        prov_rows: List[Dict[str, Any]] = []
        if self._conn is not None and "harvest_provenance" in self._table_columns:
            try:
                rows = self._conn.execute("SELECT * FROM harvest_provenance LIMIT 50").fetchall()
                prov_rows = [dict(r) for r in rows]
            except sqlite3.Error:
                prov_rows = []
        bundle_prov = (
            self._browser_bundle.get("provenance")
            if isinstance(self._browser_bundle, dict)
            else {}
        )
        bundle_unique_skus = (
            int(bundle_prov.get("total_unique_skus", 0))
            if isinstance(bundle_prov, dict)
            else 0
        )
        return {
            "live_db_loaded": self.is_live_db_loaded,
            "db_path": str(self.db_path),
            "db_sha256": self._db_sha256,
            "live_sku_rows": self._live_sku_count,
            "live_unique_skus": self._live_unique_sku_count,
            "tables_indexed": tables,
            "browser_bundle_loaded": bool(self._browser_bundle),
            "browser_bundle_sha256": self._browser_json_sha256,
            "bundle_unique_skus": bundle_unique_skus,
            "provenance_unique_skus": self._live_unique_sku_count or bundle_unique_skus,
            "harvest_sources_count": len(prov_rows) or len(self._provenance_file_data.get("sources", [])),
        }

    def get_focus_columns(self) -> List[str]:
        cache_key = ("focus_columns",)
        if cache_key in self._cache:
            return self._cache[cache_key]
        cols: List[str] = []
        if self._conn is not None and "focus_schema" in self._table_columns:
            col_name = self._pick_col("focus_schema", ["column_name", "name", "field_name"])
            if col_name:
                try:
                    rows = self._conn.execute(f"SELECT DISTINCT {col_name} FROM focus_schema").fetchall()
                    cols = [str(r[0]) for r in rows if r[0]]
                except sqlite3.Error:
                    cols = []
        if not cols and isinstance(self._browser_bundle.get("focus_columns"), list):
            cols = [
                c["column_name"] if isinstance(c, dict) and "column_name" in c else str(c)
                for c in self._browser_bundle["focus_columns"]
            ]
        self._cache[cache_key] = cols
        return cols

    def get_statutory_rule(self, rule_code: str) -> Dict[str, Any]:
        cache_key = ("statutory", rule_code.upper())
        if cache_key in self._cache:
            return self._cache[cache_key]

        result: Dict[str, Any] = {}
        if self._conn is not None and "statutory_rules" in self._table_columns:
            code_col = self._pick_col("statutory_rules", ["rule_code", "code", "rule_id", "id"])
            if code_col:
                try:
                    row = self._conn.execute(
                        f"SELECT * FROM statutory_rules WHERE UPPER({code_col}) = ?",
                        (rule_code.upper(),),
                    ).fetchone()
                    if row is None:
                        row = self._conn.execute(
                            f"SELECT * FROM statutory_rules WHERE UPPER({code_col}) LIKE ? ORDER BY {code_col} ASC LIMIT 1",
                            (f"{rule_code.upper()}%",),
                        ).fetchone()
                    if row is None:
                        row = self._conn.execute(
                            f"SELECT * FROM statutory_rules WHERE UPPER({code_col}) LIKE ? LIMIT 1",
                            (f"%{rule_code.upper()}%",),
                        ).fetchone()
                    if row is not None:
                        result = dict(row)
                        result["_source"] = "live_sqlite"
                except sqlite3.Error:
                    result = {}

        if not result and self._browser_bundle:
            cites = self._browser_bundle.get("statutory_citations") or {}
            if isinstance(cites, dict):
                if rule_code in cites:
                    result = dict(cites[rule_code])
                    result["_source"] = "browser_rate_card_json"
                else:
                    for k, v in cites.items():
                        if rule_code.upper() in k.upper() and isinstance(v, dict):
                            result = dict(v)
                            result["_source"] = "browser_rate_card_json"
                            break

        if not result:
            v4 = self.rules.get("vector4_freight", {}).get("statutory_citations", {})
            if rule_code in v4:
                result = dict(v4[rule_code])
                result["_source"] = "rules_fallback"

        self._cache[cache_key] = result
        return result

    def _query_cloud_sku_price(
        self,
        provider: str,
        region: str,
        instance_type: Optional[str] = None,
        storage_type: Optional[str] = None,
        pricing_terms: Optional[List[str]] = None,
        lease_length: Optional[str] = None,
        service_hint: Optional[str] = None,
        unit_like: Optional[str] = None,
        purchase_option_like: Optional[str] = None,
        max_price_exclusive: Optional[Decimal] = None,
        operating_system: Optional[str] = None,
    ) -> Optional[RateLookupResult]:
        if self._conn is None or "cloud_skus" not in self._table_columns:
            return None

        t = "cloud_skus"
        c_provider = self._pick_col(t, ["provider", "cloud_provider"])
        c_region = self._pick_col(t, ["region", "location", "arm_region_name"])
        c_inst = self._pick_col(t, ["instance_type"])
        c_arm = self._pick_col(t, ["arm_sku_name", "sku_name"])
        c_storage = self._pick_col(t, ["storage_type", "usage_type", "volume_api_name", "meter_name"])
        c_term = self._pick_col(t, ["pricing_term", "term_type", "price_type"])
        c_lease = self._pick_col(t, ["lease_contract_length", "reservation_term"])
        c_popt = self._pick_col(t, ["purchase_option"])
        c_price_str = self._pick_col(t, ["price_per_unit_str"])
        c_price_num = self._pick_col(t, ["price_per_unit_usd", "unit_price_usd", "retail_price", "price_usd"])
        c_class = self._pick_col(t, ["price_classification"])
        c_sku = self._pick_col(t, ["sku_id", "sku", "meter_id"])
        c_unit = self._pick_col(t, ["unit", "unit_of_measure"])
        c_service = self._pick_col(t, ["service_code", "service_name", "product_family"])
        c_os = self._pick_col(t, ["operating_system", "os"])
        c_tenancy = self._pick_col(t, ["tenancy"])

        if not (c_provider and (c_price_str or c_price_num)):
            return None

        price_expr = c_price_str or c_price_num
        num_expr = c_price_num or c_price_str

        # Fast-path B-tree indexed query using exact composite index columns:
        #   idx_cloud_skus_instance_lookup (provider, region, instance_type, pricing_term)
        #   idx_cloud_skus_storage_lookup  (provider, region, storage_type)
        # Falls back to case-insensitive scan only if non-canonical casing is encountered.
        term_canonical_map = {
            "ondemand": "OnDemand",
            "on_demand": "OnDemand",
            "consumption": "Consumption",
            "savingsplan": "SavingsPlan",
            "savings_plan": "SavingsPlan",
            "reserved": "Reserved",
            "reservation": "Reservation",
            "spot": "Spot",
        }
        exact_terms = (
            sorted({term_canonical_map.get(pt.lower(), pt) for pt in pricing_terms})
            if pricing_terms
            else None
        )

        def _exec_query(use_exact_index: bool) -> Optional[RateLookupResult]:
            where: List[str] = [f"{num_expr} > 0"]
            params: List[Any] = []

            if use_exact_index:
                where.append(f"{c_provider} = ?")
                params.append(provider.lower())
                if region and c_region:
                    where.append(f"{c_region} = ?")
                    params.append(region.lower())
                if instance_type and c_inst:
                    where.append(f"{c_inst} = ?")
                    params.append(instance_type)
                if storage_type and c_storage:
                    where.append(f"{c_storage} = ?")
                    params.append(storage_type.lower())
                if exact_terms and c_term:
                    placeholders = ",".join("?" for _ in exact_terms)
                    where.append(f"{c_term} IN ({placeholders})")
                    params.extend(exact_terms)
            else:
                where.append(f"LOWER({c_provider}) = ?")
                params.append(provider.lower())
                if region and c_region:
                    where.append(f"LOWER({c_region}) = ?")
                    params.append(region.lower())
                if instance_type:
                    inst_clauses: List[str] = []
                    if c_inst:
                        inst_clauses.append(f"LOWER({c_inst}) = ?")
                        params.append(instance_type.lower())
                    if c_arm:
                        inst_clauses.append(f"LOWER({c_arm}) = ?")
                        params.append(instance_type.lower())
                    if inst_clauses:
                        where.append("(" + " OR ".join(inst_clauses) + ")")
                if storage_type and c_storage:
                    where.append(f"LOWER({c_storage}) LIKE ?")
                    params.append(f"%{storage_type.lower()}%")
                if pricing_terms and c_term:
                    placeholders = ",".join("?" for _ in pricing_terms)
                    where.append(f"LOWER({c_term}) IN ({placeholders})")
                    params.extend(pt.lower() for pt in pricing_terms)

            if c_class:
                where.append(f"{c_class} = 'paid'")
            if operating_system and c_os:
                where.append(f"LOWER(COALESCE({c_os}, '')) = ?")
                params.append(operating_system.lower())
            if service_hint and c_service:
                where.append(f"LOWER({c_service}) LIKE ?")
                params.append(f"%{service_hint.lower()}%")
            if unit_like and c_unit:
                where.append(f"LOWER({c_unit}) LIKE ?")
                params.append(f"%{unit_like.lower()}%")
            if lease_length and c_lease:
                where.append(f"LOWER({c_lease}) LIKE ?")
                params.append(f"%{lease_length.lower()}%")
            if purchase_option_like and c_popt:
                where.append(f"LOWER({c_popt}) LIKE ?")
                params.append(f"%{purchase_option_like.lower()}%")
            if max_price_exclusive is not None:
                where.append(f"CAST({num_expr} AS REAL) < ?")
                params.append(float(max_price_exclusive))

            order_clauses: List[str] = []
            if c_os:
                order_clauses.append(f"CASE WHEN LOWER(COALESCE({c_os},''))='linux' THEN 0 ELSE 1 END")
            if c_tenancy:
                order_clauses.append(f"CASE WHEN LOWER(COALESCE({c_tenancy},''))='shared' THEN 0 ELSE 1 END")
            if c_term and pricing_terms and len(pricing_terms) > 1:
                order_clauses.append(f"CASE WHEN LOWER(COALESCE({c_term},''))='savingsplan' THEN 0 ELSE 1 END")
            order_clauses.append(f"CAST({num_expr} AS REAL) ASC")

            sku_expr = c_sku if c_sku else "'unknown'"
            unit_expr = c_unit if c_unit else "'Hrs'"
            term_expr = c_term if c_term else "'OnDemand'"
            sql = (
                f"SELECT {price_expr} AS p, "
                f"{sku_expr} AS s, "
                f"{unit_expr} AS u, "
                f"{term_expr} AS tm "
                f"FROM {t} WHERE {' AND '.join(where)} "
                f"ORDER BY {', '.join(order_clauses)} LIMIT 1"
            )
            try:
                row = self._conn.execute(sql, params).fetchone()
                if row is not None:
                    price_dec = parse_decimal(row["p"])
                    if price_dec > ZERO:
                        return RateLookupResult(
                            unit_price_usd=price_dec,
                            sku_id=str(row["s"] or "unknown"),
                            source="live_sqlite",
                            region=region,
                            term=str(row["tm"] or "OnDemand"),
                            unit=str(row["u"] or "Hrs"),
                        )
            except sqlite3.Error:
                return None
            return None

        # Hit composite index directly in O(log N) first!
        hit = _exec_query(use_exact_index=True)
        if hit is not None:
            return hit
        # Only fall back to case-insensitive scan if non-canonical casing might exist
        if instance_type and instance_type != instance_type.lower() and provider.lower() == "aws":
            return _exec_query(use_exact_index=False)
        if instance_type and provider.lower() == "azure" and not instance_type.startswith("Standard_"):
            return _exec_query(use_exact_index=False)
        return None

    def get_compute_rates(
        self, provider: str, instance_type: str, region: str, operating_system: str = "Linux"
    ) -> Tuple[Optional[RateLookupResult], Optional[RateLookupResult]]:
        """Return (ondemand_hourly, reserved_or_sp_1yr_hourly) from live DB or browser bundle."""
        prov = provider.lower()
        os_norm = operating_system.lower()
        key = ("compute", prov, instance_type.lower(), region.lower(), os_norm)
        if key in self._cache:
            return self._cache[key]

        svc_hint = "AmazonEC2" if prov == "aws" else ("Virtual Machines" if prov == "azure" else None)
        unit_hint = "hr" if prov == "aws" else ("hour" if prov == "azure" else None)

        od = self._query_cloud_sku_price(
            provider=prov,
            region=region,
            instance_type=instance_type,
            pricing_terms=["ondemand", "consumption", "on_demand"],
            service_hint=svc_hint,
            unit_like=unit_hint,
            operating_system=os_norm,
        )

        # For 1-yr SP / RI: prefer SavingsPlan / No Upfront pure hourly terms strictly below OnDemand price
        sp = self._query_cloud_sku_price(
            provider=prov,
            region=region,
            instance_type=instance_type,
            pricing_terms=["savingsplan", "savings_plan"],
            lease_length="1",
            service_hint=svc_hint,
            unit_like=unit_hint,
            max_price_exclusive=od.unit_price_usd if od else None,
            operating_system=os_norm,
        )
        if sp is None:
            sp = self._query_cloud_sku_price(
                provider=prov,
                region=region,
                instance_type=instance_type,
                pricing_terms=["reserved", "reservation"],
                lease_length="1",
                service_hint=svc_hint,
                unit_like=unit_hint,
                purchase_option_like="no upfront" if prov == "aws" else None,
                max_price_exclusive=od.unit_price_usd if od else None,
                operating_system=os_norm,
            )
        # Fallback for Azure 1-yr Reserved annual upfront lump sum (divide by 8760 hrs/yr cleanly)
        if sp is None and prov == "azure" and od is not None:
            raw_res = self._query_cloud_sku_price(
                provider=prov,
                region=region,
                instance_type=instance_type,
                pricing_terms=["reserved", "reservation"],
                lease_length="1",
                service_hint=svc_hint,
                operating_system=os_norm,
            )
            if raw_res is not None and raw_res.unit_price_usd > od.unit_price_usd * Decimal("100"):
                eff_hr = (raw_res.unit_price_usd / Decimal("8760")).quantize(Decimal("0.000001"))
                if ZERO < eff_hr < od.unit_price_usd:
                    sp = RateLookupResult(
                        unit_price_usd=eff_hr,
                        sku_id=raw_res.sku_id,
                        source="live_sqlite",
                        region=region,
                        term="Reserved1YrEffectiveHourly",
                        unit="1 Hour",
                    )

        if od is None and self._browser_bundle:
            od = self._lookup_browser_compute(prov, instance_type, region, reserved=False)
        if sp is None and self._browser_bundle:
            sp = self._lookup_browser_compute(prov, instance_type, region, reserved=True)

        self._cache[key] = (od, sp)
        return od, sp

    def _lookup_browser_compute(
        self, provider: str, instance_type: str, region: str, reserved: bool
    ) -> Optional[RateLookupResult]:
        prov = provider.lower()
        if prov == "aws":
            section_key = "aws_ec2_reserved_1yr" if reserved else "aws_ec2_ondemand"
            section = self._browser_bundle.get(section_key)
            if isinstance(section, dict):
                reg_map = section.get(region) or {}
                if isinstance(reg_map, dict):
                    entry = reg_map.get(instance_type)
                    if isinstance(entry, dict):
                        val = (
                            entry.get("savings_plan_1yr_hr")
                            or entry.get("no_upfront_hr")
                            or entry.get("all_upfront_eff_hr")
                            if reserved
                            else entry.get("linux_shared_hr") or entry.get("ondemand_hr")
                        )
                        if val is not None:
                            dec = parse_decimal(val)
                            if dec > ZERO:
                                return RateLookupResult(
                                    unit_price_usd=dec,
                                    sku_id=str(entry.get("sku_id") or f"bundle:aws:{instance_type}:{region}"),
                                    source="browser_rate_card_json",
                                    region=region,
                                    term="Reserved1Yr" if reserved else "OnDemand",
                                    unit="Hrs",
                                )
        elif prov == "azure":
            section = self._browser_bundle.get("azure_vm_rates")
            if isinstance(section, dict):
                reg_map = section.get(region) or {}
                if isinstance(reg_map, dict):
                    entry = reg_map.get(instance_type)
                    if isinstance(entry, dict):
                        val = entry.get("reserved_1yr_eff_hr") if reserved else entry.get("ondemand_hr")
                        if val is not None:
                            dec = parse_decimal(val)
                            if dec > ZERO:
                                return RateLookupResult(
                                    unit_price_usd=dec,
                                    sku_id=str(entry.get("sku_id") or f"bundle:azure:{instance_type}:{region}"),
                                    source="browser_rate_card_json",
                                    region=region,
                                    term="Reserved1Yr" if reserved else "OnDemand",
                                    unit="Hrs",
                                )
        return None

    def get_ebs_gb_month_rate(self, storage_type: str, region: str = "us-east-1") -> RateLookupResult:
        key = ("ebs", storage_type.lower(), region.lower())
        if key in self._cache:
            return self._cache[key]

        res = self._query_cloud_sku_price(
            provider="aws",
            region=region,
            storage_type=storage_type,
            pricing_terms=["ondemand", "on_demand"],
            service_hint="AmazonEC2",
            unit_like="gb-mo",
        )
        if res is None and self._browser_bundle:
            ebs = self._browser_bundle.get("aws_ebs_gb_month", {})
            if isinstance(ebs, dict):
                reg_map = ebs.get(region)
                entry = reg_map.get(storage_type.lower()) if isinstance(reg_map, dict) else ebs.get(storage_type.lower())
                if isinstance(entry, dict):
                    val = entry.get("price_per_gb_mo")
                    sku = str(entry.get("sku_id") or f"bundle:aws:ebs:{storage_type}:{region}")
                else:
                    val = entry
                    sku = f"bundle:aws:ebs:{storage_type}:{region}"
                if val is not None:
                    dec = parse_decimal(val)
                    if dec > ZERO:
                        res = RateLookupResult(
                            unit_price_usd=dec,
                            sku_id=sku,
                            source="browser_rate_card_json",
                            region=region,
                            term="OnDemand",
                            unit="GB-Mo",
                        )
        if res is None:
            fb = self.rules.get("vector1_cloud", {}).get("fallback_rates_usd", {})
            default_price = parse_decimal(
                fb.get(f"aws_ebs_{storage_type.lower()}_gb_month", "0.08" if storage_type.lower() == "gp3" else "0.10")
            )
            res = RateLookupResult(
                unit_price_usd=default_price,
                sku_id=f"fallback:aws:ebs:{storage_type}",
                source="rules_fallback",
                region=region,
                term="OnDemand",
                unit="GB-Mo",
            )
        self._cache[key] = res
        return res

    def get_egress_per_gb_rate(
        self, provider: str, region: str = "us-east-1"
    ) -> Tuple[RateLookupResult, Decimal]:
        """Return (cloud_egress_rate_per_gb, cloudflare_r2_egress_per_gb)."""
        key = ("egress", provider.lower(), region.lower())
        if key in self._cache:
            return self._cache[key]

        r2_rate = parse_decimal(
            self.rules.get("vector1_cloud", {}).get("cloudflare_r2_egress_per_gb_usd", "0.00")
        )
        if isinstance(self._browser_bundle.get("cloudflare_r2"), dict):
            r2_val = self._browser_bundle["cloudflare_r2"].get("egress_per_gb")
            if r2_val is not None:
                r2_rate = parse_decimal(r2_val)

        res: Optional[RateLookupResult] = None

        if self._conn is not None and "egress_benchmarks" in self._table_columns:
            t = "egress_benchmarks"
            c_prov = self._pick_col(t, ["provider", "cloud_provider"])
            c_reg = self._pick_col(t, ["region", "location"])
            c_price = self._pick_col(t, ["price_per_gb_str", "price_per_gb_usd", "unit_price_usd"])
            c_num = self._pick_col(t, ["price_per_gb_usd", "unit_price_usd"]) or c_price
            c_sku = self._pick_col(t, ["sku_id", "benchmark_id"])
            c_ttype = self._pick_col(t, ["transfer_type"])
            if c_prov and c_price:
                try:
                    params: List[Any] = [provider.lower()]
                    where = [f"LOWER({c_prov}) = ?", f"CAST({c_num} AS REAL) > 0"]
                    if region and c_reg:
                        where.append(f"LOWER({c_reg}) = ?")
                        params.append(region.lower())
                    if c_ttype:
                        where.append(f"LOWER({c_ttype}) LIKE '%internet%'")
                    eg_sku_expr = c_sku if c_sku else "'egress'"
                    row = self._conn.execute(
                        f"SELECT {c_price} AS p, {eg_sku_expr} AS s "
                        f"FROM {t} WHERE {' AND '.join(where)} ORDER BY CAST({c_num} AS REAL) DESC LIMIT 1",
                        params,
                    ).fetchone()
                    if row is not None:
                        dec = parse_decimal(row["p"])
                        if dec > ZERO:
                            res = RateLookupResult(
                                unit_price_usd=dec,
                                sku_id=str(row["s"]),
                                source="live_sqlite",
                                region=region,
                                term="InternetEgress",
                                unit="GB",
                            )
                except sqlite3.Error:
                    res = None

        if res is None and self._browser_bundle:
            bkey = "aws_egress_per_gb" if provider.lower() == "aws" else "azure_egress_per_gb"
            eg = self._browser_bundle.get(bkey)
            if isinstance(eg, dict):
                reg_entry = eg.get(region)
                if isinstance(reg_entry, dict) and isinstance(reg_entry.get("internet_tiers"), list) and reg_entry["internet_tiers"]:
                    val = reg_entry["internet_tiers"][0].get("price_per_gb")
                    if val is not None:
                        dec = parse_decimal(val)
                        if dec > ZERO:
                            res = RateLookupResult(
                                unit_price_usd=dec,
                                sku_id=f"bundle:egress:{provider}:{region}",
                                source="browser_rate_card_json",
                                region=region,
                                term="InternetEgress",
                                unit="GB",
                            )

        if res is None:
            fb = self.rules.get("vector1_cloud", {}).get("fallback_rates_usd", {})
            fb_price = parse_decimal(fb.get(f"{provider.lower()}_internet_egress_gb", "0.09"))
            res = RateLookupResult(
                unit_price_usd=fb_price,
                sku_id=f"fallback:egress:{provider}",
                source="rules_fallback",
                region=region,
                term="InternetEgress",
                unit="GB",
            )

        out = (res, r2_rate)
        self._cache[key] = out
        return out
