"""Exact integer-cents and Decimal financial arithmetic utilities.

Strict Contract (Gen 2 Hardened):
- Never use IEEE-754 binary float for monetary math.
- All monetary totals and finding amounts are signed Python `int` cents.
- High-precision cloud unit rates use finite `decimal.Decimal` parsed directly from strings.
- Non-finite values (`NaN`, `sNaN`, `Infinity`, `-Infinity`, `float('nan')`, `float('inf')`)
  are safely neutralized to `default` / `0` and never crash or propagate.
- Rounding to cents uses `ROUND_HALF_UP`.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_HALF_UP
import math
import re
from typing import Union

ZERO = Decimal("0")
ONE_HUNDRED = Decimal("100")
CENT_QUANT = Decimal("0.01")

_CURRENCY_CLEAN_RE = re.compile(r"[,$\s]")
_NON_FINITE_TOKENS = {
    "nan",
    "+nan",
    "-nan",
    "snan",
    "+snan",
    "-snan",
    "inf",
    "+inf",
    "-inf",
    "infinity",
    "+infinity",
    "-infinity",
    "none",
    "null",
    "n/a",
    "-",
}


def parse_decimal(value: Union[str, int, float, Decimal, None], default: Decimal = ZERO) -> Decimal:
    """Parse a string/int/float/Decimal cleanly into a finite exact Decimal."""
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid financial quantity")
    if isinstance(value, Decimal):
        return value if value.is_finite() else default
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return default
        dec = Decimal(str(value))
        return dec if dec.is_finite() else default
    text = str(value).strip()
    if not text or text.lower() in _NON_FINITE_TOKENS:
        return default
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = _CURRENCY_CLEAN_RE.sub("", text)
    if not text or text.lower() in _NON_FINITE_TOKENS:
        return default
    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal value: {value!r}") from exc
    if not dec.is_finite():
        return default
    return -dec if negative else dec


def parse_decimal_safe(value: Union[str, int, float, Decimal, None], default: Decimal = ZERO) -> Decimal:
    """Parse any untrusted external cell into a finite Decimal without raising on malformed text."""
    try:
        return parse_decimal(value, default=default)
    except (ValueError, InvalidOperation):
        return default


def decimal_usd_to_cents(amount_usd: Decimal) -> int:
    """Quantize exact finite USD Decimal to signed integer cents using ROUND_HALF_UP."""
    if not isinstance(amount_usd, Decimal) or not amount_usd.is_finite():
        return 0
    quantized = amount_usd.quantize(CENT_QUANT, rounding=ROUND_HALF_UP)
    return int((quantized * ONE_HUNDRED).to_integral_exact())


def parse_usd_cents(value: Union[str, int, float, Decimal, None], default_cents: int = 0) -> int:
    """Parse a USD currency value directly into exact signed integer cents."""
    if value is None:
        return default_cents
    if isinstance(value, str) and not value.strip():
        return default_cents
    dec = parse_decimal(value, default=Decimal(default_cents) / ONE_HUNDRED)
    if not dec.is_finite():
        return default_cents
    return decimal_usd_to_cents(dec)


def parse_usd_cents_safe(value: Union[str, int, float, Decimal, None], default_cents: int = 0) -> int:
    """Parse an untrusted CSV currency value into integer cents without crashing on garbage."""
    try:
        return parse_usd_cents(value, default_cents=default_cents)
    except (ValueError, InvalidOperation):
        return default_cents


def cents_to_decimal_usd(cents: int) -> Decimal:
    """Convert integer cents to exact USD Decimal with 2 decimal places."""
    if not isinstance(cents, int) or isinstance(cents, bool):
        raise TypeError(f"cents must be int, got {type(cents).__name__}")
    return (Decimal(cents) / ONE_HUNDRED).quantize(CENT_QUANT)


def format_usd(cents: int) -> str:
    """Format signed integer cents as '$1,234.56' or '-$1,234.56' using pure integer math."""
    if not isinstance(cents, int) or isinstance(cents, bool):
        raise TypeError(f"cents must be int, got {type(cents).__name__}")
    sign = "-" if cents < 0 else ""
    abs_cents = abs(cents)
    dollars, rem = divmod(abs_cents, 100)
    return f"{sign}${dollars:,}.{rem:02d}"


def multiply_usd_to_cents(quantity: Decimal, unit_price_usd: Decimal) -> int:
    """Multiply exact Decimal quantity and unit price USD, rounding once to integer cents."""
    if not (quantity.is_finite() and unit_price_usd.is_finite()):
        return 0
    return decimal_usd_to_cents(quantity * unit_price_usd)


def apply_bps_cents(cents: int, bps: int) -> int:
    """Apply integer basis points (10000 = 100%) to integer cents with ROUND_HALF_UP."""
    raw = (Decimal(cents) * Decimal(bps)) / Decimal(10000)
    return int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def ratio_bps(numerator: Decimal, denominator: Decimal) -> int:
    """Compute integer basis points (0..10000+) of numerator / denominator."""
    if not (numerator.is_finite() and denominator.is_finite()) or denominator == ZERO:
        return 0
    raw = (numerator * Decimal(10000)) / denominator
    return int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def ceil_decimal_int(value: Decimal) -> int:
    """Ceiling of a finite Decimal to integer (used for carrier billable / DIM weight)."""
    if not value.is_finite():
        return 0
    return int(value.to_integral_value(rounding=ROUND_CEILING))
