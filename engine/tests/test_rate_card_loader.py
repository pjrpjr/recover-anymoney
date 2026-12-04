"""Core tests for RateCardLoader SQLite & browser JSON integration."""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import RateCardLoader, load_shared_rules


def _build_fixture_sqlite(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE cloud_skus (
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
            price_classification TEXT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'USD',
            effective_date TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            raw_attributes_json TEXT NOT NULL,
            provenance_id TEXT NOT NULL
        );
        CREATE TABLE egress_benchmarks (
            benchmark_id TEXT PRIMARY KEY,
            provider TEXT,
            service TEXT,
            region TEXT,
            transfer_type TEXT,
            tier_min_gb REAL,
            tier_max_gb REAL,
            price_per_gb_usd REAL,
            price_per_gb_str TEXT,
            unit TEXT,
            comparison_baseline TEXT,
            baseline_price_per_gb_usd REAL,
            savings_vs_baseline_per_gb_usd REAL,
            sku_id TEXT,
            source_url TEXT,
            effective_date TEXT
        );
        CREATE TABLE focus_schema (
            column_name TEXT,
            focus_version TEXT,
            data_type TEXT,
            nullable INTEGER,
            required INTEGER,
            category TEXT,
            description TEXT,
            source_url TEXT,
            PRIMARY KEY (column_name, focus_version)
        );
        CREATE TABLE statutory_rules (
            rule_code TEXT PRIMARY KEY,
            authority TEXT,
            citation TEXT,
            claim_window_days INTEGER,
            claim_window_anchor TEXT,
            dim_divisor INTEGER,
            dim_threshold_cu_in INTEGER,
            exclusions_json TEXT,
            summary TEXT,
            full_excerpt TEXT,
            source_url TEXT,
            effective_date TEXT
        );
        CREATE TABLE harvest_provenance (
            provenance_id TEXT PRIMARY KEY,
            source_name TEXT,
            url TEXT,
            http_status INTEGER,
            fetched_at_utc TEXT,
            byte_count INTEGER,
            sku_count INTEGER,
            unique_sku_count INTEGER,
            sha256 TEXT,
            notes TEXT
        );
        """
    )
    conn.execute(
        """INSERT INTO cloud_skus VALUES (
            'aws:ec2:SKU1:od', 'aws', 'AmazonEC2', 'SKU1', 'RC1', 'us-east-1', 'Compute Instance',
            'm6i.2xlarge', '', 'm6i', 8, 32, 'Linux', 'Shared', '', 'BoxUsage:m6i.2xlarge',
            'OnDemand', '', '', '0', 'Inf', 'Hrs', 0.384, '0.3840000000', 'paid', 'USD',
            '2026-10-01', 'Linux m6i.2xlarge', '{}', 'prov1'
        )"""
    )
    conn.execute(
        """INSERT INTO cloud_skus VALUES (
            'aws:ec2:SKU1:ri1y', 'aws', 'AmazonEC2', 'SKU1', 'RC2', 'us-east-1', 'Compute Instance',
            'm6i.2xlarge', '', 'm6i', 8, 32, 'Linux', 'Shared', '', 'BoxUsage:m6i.2xlarge',
            'Reserved', '1yr', 'No Upfront', '0', 'Inf', 'Hrs', 0.242, '0.2420000000', 'paid', 'USD',
            '2026-10-01', '1yr Reserved m6i.2xlarge', '{}', 'prov1'
        )"""
    )
    conn.execute(
        """INSERT INTO cloud_skus VALUES (
            'aws:ebs:gp2', 'aws', 'AmazonEC2', 'SKUGP2', 'RC3', 'us-east-1', 'Storage',
            '', '', '', NULL, NULL, '', '', 'gp2', 'EBS:VolumeUsage.gp2',
            'OnDemand', '', '', '0', 'Inf', 'GB-Mo', 0.10, '0.10', 'paid', 'USD',
            '2026-10-01', 'EBS gp2', '{}', 'prov1'
        )"""
    )
    conn.execute(
        """INSERT INTO cloud_skus VALUES (
            'aws:ebs:gp3', 'aws', 'AmazonEC2', 'SKUGP3', 'RC4', 'us-east-1', 'Storage',
            '', '', '', NULL, NULL, '', '', 'gp3', 'EBS:VolumeUsage.gp3',
            'OnDemand', '', '', '0', 'Inf', 'GB-Mo', 0.08, '0.08', 'paid', 'USD',
            '2026-10-01', 'EBS gp3', '{}', 'prov1'
        )"""
    )
    conn.execute(
        """INSERT INTO egress_benchmarks VALUES (
            'eg1', 'aws', 'AWSDataTransfer', 'us-east-1', 'Internet Egress', 0, 10240,
            0.09, '0.09', 'GB', 'cloudflare_r2', 0.0, 0.09, 'SKUEG1', 'https://aws.amazon.com', '2026-10-01'
        )"""
    )
    conn.execute(
        """INSERT INTO focus_schema VALUES (
            'BilledCost', '1.0', 'Decimal', 0, 1, 'Cost', 'Billed cost column', 'https://focus.finops.org'
        )"""
    )
    conn.execute(
        """INSERT INTO statutory_rules VALUES (
            '49_CFR_378_1', 'FMCSA', '49 CFR Part 378', 180, 'bill_receipt', NULL, NULL, '[]',
            'Overcharge claims', 'Full excerpt', 'https://www.ecfr.gov/current/title-49/part-378', '2026-10-01'
        )"""
    )
    conn.execute(
        """INSERT INTO harvest_provenance VALUES (
            'prov1', 'aws_ec2_us_east_1', 'https://pricing.us-east-1.amazonaws.com', 200,
            '2026-12-04T00:00:00Z', 100000, 4, 3, 'abc123', 'ok'
        )"""
    )
    conn.commit()
    conn.close()


class TestRateCardLoader(unittest.TestCase):
    def test_sqlite_schema_v6_exact_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "rate_cards.db"
            _build_fixture_sqlite(db)
            loader = RateCardLoader(db_path=db, browser_json_path=Path(tmp) / "none.json", rules=load_shared_rules())
            try:
                self.assertTrue(loader.is_live_db_loaded)
                self.assertEqual(loader.live_sku_count, 4)

                od, sp = loader.get_compute_rates("aws", "m6i.2xlarge", "us-east-1")
                self.assertIsNotNone(od)
                self.assertIsNotNone(sp)
                self.assertEqual(od.unit_price_usd, Decimal("0.3840000000"))
                self.assertEqual(sp.unit_price_usd, Decimal("0.2420000000"))
                self.assertEqual(od.source, "live_sqlite")

                gp2 = loader.get_ebs_gb_month_rate("gp2", "us-east-1")
                gp3 = loader.get_ebs_gb_month_rate("gp3", "us-east-1")
                self.assertEqual(gp2.unit_price_usd, Decimal("0.10"))
                self.assertEqual(gp3.unit_price_usd, Decimal("0.08"))

                eg, r2 = loader.get_egress_per_gb_rate("aws", "us-east-1")
                self.assertEqual(eg.unit_price_usd, Decimal("0.09"))
                self.assertEqual(r2, Decimal("0.00"))

                stat = loader.get_statutory_rule("49_CFR_378")
                self.assertEqual(stat.get("claim_window_days"), 180)
                self.assertIn("BilledCost", loader.get_focus_columns())
            finally:
                loader.close()

    def test_browser_rate_card_json_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bjson = Path(tmp) / "browser_rate_card.json"
            bjson.write_text(
                json.dumps(
                    {
                        "aws_ec2_ondemand": {
                            "us-east-1": {"m6i.xlarge": {"linux_shared_hr": "0.192", "sku_id": "BM6I"}}
                        },
                        "aws_ec2_reserved_1yr": {
                            "us-east-1": {"m6i.xlarge": {"savings_plan_1yr_hr": "0.121", "sku_id": "BM6ISP"}}
                        },
                        "aws_ebs_gb_month": {
                            "us-east-1": {"gp3": {"price_per_gb_mo": "0.08", "sku_id": "BGP3"}}
                        },
                        "cloudflare_r2": {"egress_per_gb": "0.00"},
                    }
                ),
                encoding="utf-8",
            )
            loader = RateCardLoader(db_path=Path(tmp) / "missing.db", browser_json_path=bjson, rules=load_shared_rules())
            od, sp = loader.get_compute_rates("aws", "m6i.xlarge", "us-east-1")
            self.assertEqual(od.source, "browser_rate_card_json")
            self.assertEqual(od.unit_price_usd, Decimal("0.192"))
            self.assertEqual(sp.unit_price_usd, Decimal("0.121"))
            gp3 = loader.get_ebs_gb_month_rate("gp3", "us-east-1")
            self.assertEqual(gp3.unit_price_usd, Decimal("0.08"))

    def test_provenance_summary_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "rate_cards.db"
            _build_fixture_sqlite(db)
            loader = RateCardLoader(db_path=db, browser_json_path=Path(tmp) / "none.json", rules=load_shared_rules())
            try:
                prov = loader.get_provenance_summary()
                self.assertTrue(prov["live_db_loaded"])
                self.assertEqual(len(prov["db_sha256"]), 64)
                self.assertIn("cloud_skus", prov["tables_indexed"])
                self.assertEqual(prov["harvest_sources_count"], 1)
            finally:
                loader.close()

    def test_live_expedition_db_if_present(self) -> None:
        loader = RateCardLoader(rules=load_shared_rules())
        try:
            prov = loader.get_provenance_summary()
            self.assertIn("live_db_loaded", prov)
            if loader.is_live_db_loaded:
                self.assertGreater(loader.live_sku_count, 0)
                self.assertIn("cloud_skus", prov["tables_indexed"])
        finally:
            loader.close()


if __name__ == "__main__":
    unittest.main()
