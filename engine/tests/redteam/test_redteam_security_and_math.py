#!/usr/bin/env python3
"""
Hostile Red-Team Unit Tests: Security, Numerical Precision, Compliance & Isolation.

Attacks money.py, sanitize.py, rules.json, ARCHITECTURE.md, and workspace isolation
directly. Part of the >= 30 hostile adversarial red-team suite for WISH-V2-C01.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import unittest
from decimal import Decimal
from pathlib import Path

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
ENGINE_PYTHON_DIR = EXPEDITION_ROOT / "engine" / "python"
REDTEAM_DIR = EXPEDITION_ROOT / "engine" / "tests" / "redteam"

for p in (str(ENGINE_PYTHON_DIR), str(REDTEAM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from recover_anymoney import money, sanitize
from compliance_and_security_auditor import (
    CSV_INJECTION_PAYLOADS,
    SHELL_HCL_INJECTION_PAYLOADS,
    XSS_PAYLOADS,
    audit_csv_for_formula_injection,
    audit_text_for_raw_xss,
    audit_workspace_isolation_and_secrets,
    audit_zero_upl_compliance,
)


class TestRedTeamMathAndPrecision(unittest.TestCase):
    """Hostile tests against IEEE-754 floating-point penny drift & malformed numeric inputs."""

    def test_rt_math_01_ieee754_classic_penny_drift(self) -> None:
        # 0.1 + 0.2 in float is 0.30000000000000004; must be exact 30 cents
        a = money.parse_decimal("0.1")
        b = money.parse_decimal("0.2")
        self.assertEqual(a + b, Decimal("0.3"))
        self.assertEqual(money.decimal_usd_to_cents(a + b), 30)

        # 19.99 * 100 in float is 1998.9999999999998; must be exact 1999 cents
        self.assertEqual(money.parse_usd_cents("19.99"), 1999)
        self.assertEqual(money.multiply_usd_to_cents(Decimal("12"), Decimal("19.99")), 23988)
        self.assertEqual(money.multiply_usd_to_cents(Decimal("3"), Decimal("0.07")), 21)

    def test_rt_math_02_10000_penny_accumulation_zero_drift(self) -> None:
        # Summing 10,000 items of $0.01 must equal exact $100.00 (10,000 cents)
        total_dec = sum((money.parse_decimal("0.01") for _ in range(10_000)), Decimal("0"))
        self.assertEqual(money.decimal_usd_to_cents(total_dec), 10_000)
        self.assertEqual(money.format_usd(10_000), "$100.00")

        # Sub-cent hourly cloud usage: 730 hours * $0.0034 = $2.482 -> 248 cents
        hourly_total = sum((Decimal("0.0034") for _ in range(730)), Decimal("0"))
        self.assertEqual(money.decimal_usd_to_cents(hourly_total), 248)

    def test_rt_math_03_nan_infinity_and_malformed_numbers_must_not_crash_or_propagate(self) -> None:
        # Hostile malformed numeric payloads commonly injected into dirty CSVs
        hostile_inputs = [
            "Infinity",
            "-Infinity",
            "+Infinity",
            "Inf",
            "-Inf",
            "sNaN",
            "NaN",
            float("nan"),
            float("inf"),
            float("-inf"),
        ]
        for bad in hostile_inputs:
            with self.subTest(bad=bad):
                dec = money.parse_decimal(bad)
                self.assertTrue(
                    dec.is_finite(),
                    f"parse_decimal({bad!r}) returned non-finite Decimal {dec!r} — will crash quantize/totals!",
                )
                cents = money.parse_usd_cents(bad)
                self.assertIsInstance(cents, int)
                self.assertEqual(cents, 0)

    def test_rt_math_04_negative_parentheses_and_format_usd(self) -> None:
        self.assertEqual(money.parse_usd_cents("($1,234.56)"), -123456)
        self.assertEqual(money.format_usd(-123456), "-$1,234.56")
        self.assertEqual(money.format_usd(0), "$0.00")
        self.assertEqual(money.format_usd(5), "$0.05")
        self.assertEqual(money.format_usd(-5), "-$0.05")


class TestRedTeamSecuritySanitization(unittest.TestCase):
    """Hostile AppSec tests against CSV formula injection, XSS, and HCL/Shell injection."""

    def test_rt_sec_01_csv_formula_injection_all_owasp_vectors(self) -> None:
        # Include newline, vertical-tab, form-feed, NBSP, tab, CR, leading spaces before formula chars
        extra_payloads = list(CSV_INJECTION_PAYLOADS) + [
            "\n=cmd|' /C calc'!A0",
            "\v=1+1",
            "\f=1+1",
            "\u00a0=HYPERLINK(\"https://evil.invalid\",\"x\")",
            "  +1+1",
            "  -2+3",
            "  @SUM(A1:A10)",
        ]
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["vendor_name", "amount_usd", "memo"])
        for idx, payload in enumerate(extra_payloads):
            writer.writerow(sanitize.sanitize_csv_row([payload, "-42.50", f"row-{idx}"]))

        findings = audit_csv_for_formula_injection(buf.getvalue(), "test_sanitize.csv")
        self.assertEqual(
            findings,
            [],
            f"CSV formula injection bypass detected! Unneutralized payloads: {findings}",
        )

    def test_rt_sec_02_csv_negative_number_preserved_while_formula_blocked(self) -> None:
        self.assertEqual(sanitize.sanitize_csv_cell("-42.50"), "-42.50")
        self.assertEqual(sanitize.sanitize_csv_cell("-100"), "-100")
        # Negative arithmetic formula MUST NOT pass as a plain number!
        self.assertTrue(sanitize.sanitize_csv_cell("-2+3").startswith("'"))
        self.assertTrue(sanitize.sanitize_csv_cell("+42.50").startswith("'"))

    def test_rt_sec_03_xss_escaping_and_detector_completeness(self) -> None:
        for payload in XSS_PAYLOADS:
            with self.subTest(payload=payload):
                escaped_html = sanitize.sanitize_html_text(payload)
                escaped_md = sanitize.sanitize_markdown_text(payload)
                self.assertEqual(audit_text_for_raw_xss(escaped_html, "html"), [])
                self.assertEqual(audit_text_for_raw_xss(escaped_md, "markdown"), [])
        # Also verify sanitize.contains_raw_xss catches <svg/onload=...> not just <script>/<img!
        self.assertTrue(
            sanitize.contains_raw_xss('"><svg/onload=alert(1)>'),
            "sanitize.contains_raw_xss failed to detect <svg/onload=...> XSS vector!",
        )
        self.assertTrue(
            sanitize.contains_raw_xss('<iframe src="javascript:alert(1)"></iframe>'),
            "sanitize.contains_raw_xss failed to detect <iframe javascript:> XSS vector!",
        )

    def test_rt_sec_04_aws_resource_id_allowlists_reject_shell_and_hcl_injection(self) -> None:
        for bad_id in SHELL_HCL_INJECTION_PAYLOADS:
            with self.subTest(bad_id=bad_id):
                self.assertFalse(sanitize.is_safe_aws_volume_id(bad_id))
                self.assertFalse(sanitize.is_safe_aws_nat_id(bad_id))
                self.assertFalse(sanitize.is_safe_aws_eip_alloc_id(bad_id))
                self.assertFalse(sanitize.is_safe_aws_instance_id(bad_id))
                self.assertFalse(sanitize.is_safe_aws_region(bad_id))
        # Valid IDs still pass
        self.assertTrue(sanitize.is_safe_aws_volume_id("vol-0a1b2c3d4e5f60708"))
        self.assertTrue(sanitize.is_safe_aws_nat_id("nat-0a1b2c3d4e5f60708"))
        self.assertTrue(sanitize.is_safe_aws_eip_alloc_id("eipalloc-0a1b2c3d4e5f60708"))
        self.assertTrue(sanitize.is_safe_aws_region("us-east-1"))

    def test_rt_comp_01_rules_attestation_and_zero_upl_self_consistency(self) -> None:
        rules = json.loads((EXPEDITION_ROOT / "engine" / "shared_rules" / "rules.json").read_text(encoding="utf-8"))
        attestation = rules["compliance"]["attestation_header"]
        forbidden = rules["compliance"]["forbidden_compliance_phrases"]

        # Independent hostile compliance audit of attestation must pass with 0 violations
        self.assertEqual(
            audit_zero_upl_compliance(attestation, "rules.json:attestation_header", require_disclaimers=True),
            [],
        )
        # Engine's OWN compliance checker MUST NOT self-contradict its own official attestation header!
        self_violations = sanitize.check_zero_upl_compliance(attestation, forbidden)
        self.assertEqual(
            self_violations,
            [],
            f"sanitize.check_zero_upl_compliance false-fails on its OWN attestation_header: {self_violations}",
        )

    def test_rt_comp_02_architecture_and_workspace_isolation_and_secrets(self) -> None:
        arch_text = (EXPEDITION_ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertEqual(
            audit_zero_upl_compliance(arch_text, "ARCHITECTURE.md", require_disclaimers=True),
            [],
        )
        iso_findings = audit_workspace_isolation_and_secrets(EXPEDITION_ROOT)
        self.assertEqual(
            iso_findings,
            [],
            f"Workspace isolation / secret hygiene violations: {iso_findings}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
