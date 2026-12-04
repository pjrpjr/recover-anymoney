#!/usr/bin/env python3
"""
Hostile Red-Team Unit Tests: Official Live Rate-Card & Provenance Substrate Audit.

Verifies >= 50,000 real live unique SKUs (AWS Bulk Price List + Azure Retail API),
anti-synthetic checks, price integrity, live HTTP provenance, statutory citations,
and browser_rate_card.json compact bundle constraints.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REDTEAM_DIR = Path(__file__).resolve().parent
if str(REDTEAM_DIR) not in sys.path:
    sys.path.insert(0, str(REDTEAM_DIR))

from audit_rate_cards import DB_PATH, run_full_rate_card_audit


class TestRedTeamRateCardsSubstrate(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.audit = run_full_rate_card_audit()
        cls.checks_by_name = {c["name"]: c for c in cls.audit["checks"]}

    def _assert_check(self, name: str) -> None:
        self.assertIn(name, self.checks_by_name, f"Audit check {name!r} did not execute (missing prerequisite artifact?)")
        chk = self.checks_by_name[name]
        self.assertTrue(chk["passed"], f"Rate-card check {name} FAILED: {chk['detail']}")

    def test_rt_rc_01_harvesters_live_http_and_isolation(self) -> None:
        self._assert_check("harvesters_live_http_code")
        self._assert_check("harvesters_isolation_and_secrets")

    @unittest.skipUnless(DB_PATH.exists(), "Full 718MB rate_cards.db is not bundled in git (reproducible via rate_cards/harvesters/)")
    def test_rt_rc_02_sqlite_50k_unique_real_skus_aws_and_azure(self) -> None:
        self._assert_check("sqlite_db_exists")
        self._assert_check("sqlite_required_tables")
        self._assert_check("cloud_skus_minimum_50k_unique")

    @unittest.skipUnless(DB_PATH.exists(), "Full 718MB rate_cards.db is not bundled in git (reproducible via rate_cards/harvesters/)")
    def test_rt_rc_03_price_integrity_and_anti_synthetic_scan(self) -> None:
        self._assert_check("cloud_skus_price_integrity")
        self._assert_check("cloud_skus_anti_synthetic_scan")
        self._assert_check("cloud_skus_real_id_format")
        self._assert_check("cloud_skus_aws_m5_large_price_sanity")

    @unittest.skipUnless(DB_PATH.exists(), "Full 718MB rate_cards.db is not bundled in git (reproducible via rate_cards/harvesters/)")
    def test_rt_rc_04_egress_focus_and_statutory_tables(self) -> None:
        self._assert_check("egress_benchmarks_populated")
        self._assert_check("focus_schema_canonical_columns")
        self._assert_check("statutory_rules_cfr_and_usps")

    def test_rt_rc_05_live_http_provenance_integrity(self) -> None:
        if DB_PATH.exists():
            self._assert_check("harvest_provenance_live_http_integrity")
        self._assert_check("provenance_json_valid")

    def test_rt_rc_06_browser_bundle_size_and_coverage(self) -> None:
        self._assert_check("browser_rate_card_bundle_integrity")


if __name__ == "__main__":
    unittest.main(verbosity=2)
