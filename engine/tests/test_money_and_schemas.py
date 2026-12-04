"""Core tests for exact integer-cents financial math and canonical schemas."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import sys
import unittest

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney.money import (
    apply_bps_cents,
    ceil_decimal_int,
    cents_to_decimal_usd,
    decimal_usd_to_cents,
    format_usd,
    multiply_usd_to_cents,
    parse_decimal,
    parse_usd_cents,
    ratio_bps,
)


class TestMoneyAndSchemas(unittest.TestCase):
    def test_zero_ieee754_penny_drift(self) -> None:
        # 0.1 + 0.2 in float is 0.30000000000000004; Decimal/int cents must stay exact
        a = parse_usd_cents("0.10")
        b = parse_usd_cents("0.20")
        self.assertEqual(a + b, 30)
        self.assertEqual(format_usd(a + b), "$0.30")

        # 10,000 fractional accumulations of $0.0033 = exact $33.00 (3300 cents)
        acc = sum((parse_decimal("0.0033") for _ in range(10000)), Decimal("0"))
        self.assertEqual(decimal_usd_to_cents(acc), 3300)

    def test_round_half_up_and_accounting_negatives(self) -> None:
        self.assertEqual(decimal_usd_to_cents(Decimal("0.005")), 1)
        self.assertEqual(decimal_usd_to_cents(Decimal("0.0049")), 0)
        self.assertEqual(decimal_usd_to_cents(Decimal("-0.005")), -1)
        self.assertEqual(parse_usd_cents("($1,234.56)"), -123456)
        self.assertEqual(parse_usd_cents("$12,345.67"), 1234567)

    def test_format_usd_pure_integer(self) -> None:
        self.assertEqual(format_usd(0), "$0.00")
        self.assertEqual(format_usd(5), "$0.05")
        self.assertEqual(format_usd(-5), "-$0.05")
        self.assertEqual(format_usd(123456789), "$1,234,567.89")
        self.assertEqual(cents_to_decimal_usd(1999), Decimal("19.99"))

    def test_basis_points_and_multiply_math(self) -> None:
        self.assertEqual(apply_bps_cents(10000, 1500), 1500)
        self.assertEqual(apply_bps_cents(333, 5000), 167)  # 166.5 -> ROUND_HALF_UP = 167
        self.assertEqual(ratio_bps(Decimal("12"), Decimal("50")), 2400)
        self.assertEqual(multiply_usd_to_cents(Decimal("3"), Decimal("19.995")), 5999)

    def test_ceil_decimal_int_for_carrier_dim_weight(self) -> None:
        self.assertEqual(ceil_decimal_int(Decimal("12.000")), 12)
        self.assertEqual(ceil_decimal_int(Decimal("12.001")), 13)
        self.assertEqual(ceil_decimal_int(Decimal("1728") / Decimal("139")), 13)


if __name__ == "__main__":
    unittest.main()
