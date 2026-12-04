"""Vector 5: Statutory & Arithmetic Discrepancies.

Evaluates:
  1. STAT_LINE_ITEM_ARITHMETIC  — Exact Decimal qty * unit_price - discount + tax != billed_line_total
  2. STAT_TAX_EXEMPT_MISCHARGE  — Sales/VAT tax improperly billed on tax-exempt entity with active cert
  3. STAT_49CFR378_WINDOW       — eCFR 49 CFR Part 378 (180-day freight overcharge claim window tracking)
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any, Dict, List, Tuple

from ..money import format_usd, multiply_usd_to_cents
from ..rate_card_loader import RateCardLoader
from ..schemas import InvoiceLineRecord, RecoveryFinding


def evaluate_statutory_vector(
    line_records: List[InvoiceLineRecord],
    rate_cards: RateCardLoader,
    rules: Dict[str, Any],
    finding_id_start: int = 1,
) -> Tuple[List[RecoveryFinding], int]:
    """Run all 3 Vector 5 deterministic arithmetic, tax-exempt, and 49 CFR 378 window checks."""
    rules_v5 = rules.get("vector5_statutory", {})
    int_tol = int(rules_v5.get("integer_qty_tolerance_cents", 0))
    frac_tol = int(rules_v5.get("fractional_qty_tolerance_cents", 1))
    window_days = int(rules_v5.get("cfr_378_window_days", 180))
    critical_days = int(rules_v5.get("cfr_378_critical_days_remaining", 14))
    urgent_days = int(rules_v5.get("cfr_378_urgent_days_remaining", 30))

    cfr_rule = rate_cards.get_statutory_rule("49_CFR_378")
    cfr_citation = cfr_rule.get("citation") or "49 CFR Part 378 (and 49 U.S.C. § 13710(a)(3)(B))"
    cfr_url = (
        cfr_rule.get("source_url")
        or "https://www.ecfr.gov/current/title-49/subtitle-B/chapter-III/subchapter-B/part-378"
    )

    findings: List[RecoveryFinding] = []
    suppressed_count = 0
    seq = finding_id_start

    for rec in line_records:
        # ------------------------------------------------------------------
        # RT-08 Pre-Check: Suppress statutorily time-barred (> 180d) freight overcharges BEFORE Rule 1
        # ------------------------------------------------------------------
        if rec.is_freight_overcharge:
            bill_date_pre = rec.carrier_invoice_date or rec.invoice_date
            as_of_pre = rec.audit_as_of_date or date.today()
            elapsed_pre = max((as_of_pre - bill_date_pre).days, 0)
            if window_days - elapsed_pre < 0:
                suppressed_count += 1
                continue

        # ------------------------------------------------------------------
        # Rule 1: STAT_LINE_ITEM_ARITHMETIC
        # ------------------------------------------------------------------
        expected_subtotal_cents = multiply_usd_to_cents(rec.quantity, rec.unit_price_usd)
        expected_total_cents = expected_subtotal_cents - rec.discount_cents + rec.tax_cents
        diff_cents = rec.billed_line_total_cents - expected_total_cents

        is_exact_int_qty = rec.quantity == rec.quantity.to_integral_value()
        tol = int_tol if is_exact_int_qty else frac_tol

        arithmetic_flagged = False
        if diff_cents > tol:
            arithmetic_flagged = True
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V5-{seq:05d}",
                    vector="V5_STATUTORY",
                    rule_code="STAT_LINE_ITEM_ARITHMETIC",
                    severity="HIGH" if diff_cents >= 10000 else "MEDIUM",
                    confidence_bps=10000,
                    title=(
                        f"Line-item arithmetic overcharge on {rec.vendor_name} "
                        f"invoice {rec.invoice_number} line {rec.line_number}"
                    ),
                    provider_or_vendor=rec.vendor_name,
                    account_or_entity=rec.invoice_number,
                    resource_or_reference_id=f"{rec.invoice_number}:L{rec.line_number}",
                    period_start=rec.invoice_date.isoformat(),
                    period_end=rec.invoice_date.isoformat(),
                    billed_cents=rec.billed_line_total_cents,
                    expected_cents=expected_total_cents,
                    recoverable_cents=diff_cents,
                    annualized_recoverable_cents=diff_cents,
                    recovery_horizon="ONE_TIME_REFUND",
                    source_rows=[rec.source_row_number],
                    source_file=rec.source_file,
                    evidence={
                        "formula": (
                            f"({rec.quantity} x ${rec.unit_price_usd}) - {format_usd(rec.discount_cents)} "
                            f"+ {format_usd(rec.tax_cents)} = {format_usd(expected_total_cents)} expected vs "
                            f"{format_usd(rec.billed_line_total_cents)} billed => {format_usd(diff_cents)} overcharge"
                        ),
                        "quantity": str(rec.quantity),
                        "unit_price_usd": str(rec.unit_price_usd),
                        "discount_cents": rec.discount_cents,
                        "tax_cents": rec.tax_cents,
                        "tolerance_cents": tol,
                    },
                    remediation_action={
                        "kind": "INVOICE_ADJUSTMENT",
                        "summary": f"Request factual invoice arithmetic correction credit memo of {format_usd(diff_cents)} from {rec.vendor_name} for {rec.invoice_number}.",
                        "params": {
                            "vendor_name": rec.vendor_name,
                            "invoice_number": rec.invoice_number,
                            "line_number": rec.line_number,
                            "overcharge": format_usd(diff_cents),
                        },
                    },
                )
            )
            seq += 1

        # ------------------------------------------------------------------
        # Rule 2: STAT_TAX_EXEMPT_MISCHARGE
        # ------------------------------------------------------------------
        if rec.tax_exempt_entity and rec.tax_cents > 0:
            if rec.tax_exempt_cert_id.strip():
                findings.append(
                    RecoveryFinding(
                        finding_id=f"RAM-V5-{seq:05d}",
                        vector="V5_STATUTORY",
                        rule_code="STAT_TAX_EXEMPT_MISCHARGE",
                        severity="HIGH" if rec.tax_cents >= 10000 else "MEDIUM",
                        confidence_bps=9900,
                        title=(
                            f"Tax charged on tax-exempt invoice {rec.invoice_number} "
                            f"({rec.vendor_name}, cert {rec.tax_exempt_cert_id})"
                        ),
                        provider_or_vendor=rec.vendor_name,
                        account_or_entity=rec.tax_exempt_cert_id,
                        resource_or_reference_id=f"{rec.invoice_number}:L{rec.line_number}:TAX",
                        period_start=rec.invoice_date.isoformat(),
                        period_end=rec.invoice_date.isoformat(),
                        billed_cents=rec.tax_cents,
                        expected_cents=0,
                        recoverable_cents=rec.tax_cents,
                        annualized_recoverable_cents=rec.tax_cents,
                        recovery_horizon="ONE_TIME_REFUND",
                        source_rows=[rec.source_row_number],
                        source_file=rec.source_file,
                        evidence={
                            "formula": (
                                f"Entity holds active exemption certificate '{rec.tax_exempt_cert_id}'; "
                                f"billed tax {format_usd(rec.tax_cents)} vs $0.00 expected"
                            ),
                            "tax_exempt_cert_id": rec.tax_exempt_cert_id,
                            "tax_rate_bps": rec.tax_rate_bps,
                        },
                        remediation_action={
                            "kind": "INVOICE_ADJUSTMENT",
                            "summary": f"Provide exemption certificate {rec.tax_exempt_cert_id} to {rec.vendor_name} and request tax credit memo of {format_usd(rec.tax_cents)}.",
                            "params": {
                                "vendor_name": rec.vendor_name,
                                "invoice_number": rec.invoice_number,
                                "cert_id": rec.tax_exempt_cert_id,
                                "tax_refund": format_usd(rec.tax_cents),
                            },
                        },
                    )
                )
                seq += 1
            else:
                # Missing certificate ID -> cannot confirm valid exemption without cert on file
                suppressed_count += 1

        # ------------------------------------------------------------------
        # Rule 3: STAT_49CFR378_WINDOW (standalone freight overcharge window tracker)
        # ------------------------------------------------------------------
        if rec.is_freight_overcharge:
            bill_date = rec.carrier_invoice_date or rec.invoice_date
            as_of = rec.audit_as_of_date or date.today()
            elapsed = max((as_of - bill_date).days, 0)
            remaining = window_days - elapsed
            deadline = bill_date + timedelta(days=window_days)

            if remaining < 0:
                window_status = "EXPIRED_>180D"
                suppressed_count += 1
                continue

            if remaining <= critical_days:
                window_status = "CRITICAL_<=14D"
                severity = "HIGH"
            elif remaining <= urgent_days:
                window_status = "URGENT_<=30D"
                severity = "HIGH"
            else:
                window_status = "OPEN"
                severity = "MEDIUM"

            # Avoid double-counting dollars if arithmetic already captured the exact variance
            claim_cents = 0 if arithmetic_flagged else max(0, rec.billed_line_total_cents - expected_total_cents)
            if not arithmetic_flagged and claim_cents == 0 and rec.billed_line_total_cents > 0:
                claim_cents = rec.billed_line_total_cents

            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V5-{seq:05d}",
                    vector="V5_STATUTORY",
                    rule_code="STAT_49CFR378_WINDOW",
                    severity=severity,
                    confidence_bps=9900,
                    title=(
                        f"49 CFR Part 378 freight overcharge claim window ({window_status}: "
                        f"{remaining}d left) — {rec.carrier_name} {rec.tracking_or_pro_number}"
                    ),
                    provider_or_vendor=rec.carrier_name or rec.vendor_name,
                    account_or_entity=rec.invoice_number,
                    resource_or_reference_id=rec.tracking_or_pro_number or rec.invoice_number,
                    period_start=bill_date.isoformat(),
                    period_end=deadline.isoformat(),
                    billed_cents=rec.billed_line_total_cents,
                    expected_cents=max(0, rec.billed_line_total_cents - claim_cents),
                    recoverable_cents=claim_cents,
                    annualized_recoverable_cents=claim_cents,
                    recovery_horizon="STATUTORY_CLAIM",
                    source_rows=[rec.source_row_number],
                    source_file=rec.source_file,
                    evidence={
                        "formula": (
                            f"Freight bill {bill_date.isoformat()} -> 180-day statutory contestation deadline "
                            f"{deadline.isoformat()} ({remaining} days remaining as of {as_of.isoformat()})"
                        ),
                        "statutory_citation": cfr_citation,
                        "source_url": cfr_url,
                        "cfr_378_window": {
                            "citation": cfr_citation,
                            "source_url": cfr_url,
                            "window_days": window_days,
                            "invoice_date": bill_date.isoformat(),
                            "as_of_date": as_of.isoformat(),
                            "days_elapsed": elapsed,
                            "days_remaining": remaining,
                            "statutory_deadline_date": deadline.isoformat(),
                            "window_status": window_status,
                        },
                    },
                    remediation_action={
                        "kind": "CARRIER_CLAIM",
                        "summary": f"File freight overcharge claim with {rec.carrier_name or rec.vendor_name} before {deadline.isoformat()} under 49 CFR Part 378.",
                        "params": {
                            "carrier": rec.carrier_name or rec.vendor_name,
                            "invoice_number": rec.invoice_number,
                            "deadline_date": deadline.isoformat(),
                            "days_remaining": remaining,
                        },
                    },
                )
            )
            seq += 1

    return findings, suppressed_count
