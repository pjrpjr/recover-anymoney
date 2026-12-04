"""Vector 4: Parcel & Freight Overcharges (UPS / FedEx / USPS / LTL — Gen 2 Hardened).

Evaluates:
  1. FREIGHT_LATE_GSR             — Late-delivery Guaranteed Service Refund (GSR) eligibility
  2. FREIGHT_DIM_WEIGHT_ERROR     — Dimensional weight arithmetic miscalculation vs official/contract divisor
  3. FREIGHT_RESIDENTIAL_MISCLASS — Commercial-address residential surcharge misclassification
  4. FREIGHT_VOID_LABEL_BILLED    — Manifested-not-shipped / voided labels still billed
  5. FREIGHT_DUPLICATE_TRACKING   — Duplicate primary freight charges on identical tracking number

Gen 2 Hardening:
  - RT-07: Free-text normalized keyword/substring carrier delay exception matching
           (weather, act of god, flood, receiver/business closed, incorrect/missing address,
           customs clearance/inspection, force majeure, etc.) + real exception logged in evidence.
  - RT-08: Suppress statutorily time-barred (> 180-day 49 CFR Part 378) claims across ALL rules
           before booking active recoverable dollars.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..money import ZERO, ceil_decimal_int, decimal_usd_to_cents, format_usd
from ..rate_card_loader import RateCardLoader
from ..schemas import ParcelShipmentRecord, RecoveryFinding

_DEFAULT_NON_GSR_KEYWORDS = (
    "weather",
    "storm",
    "snow",
    "blizzard",
    "flood",
    "hurricane",
    "tornado",
    "wildfire",
    "earthquake",
    "force majeure",
    "act of god",
    "natural disaster",
    "catastrophe",
    "receiver closed",
    "recipient closed",
    "business closed",
    "closed on",
    "unavailable",
    "refused",
    "bad address",
    "incorrect address",
    "invalid address",
    "incomplete address",
    "address correction",
    "suite missing",
    "suite number missing",
    "insufficient address",
    "customs",
    "clearance",
    "brokerage",
    "inspection",
    "customer request",
    "security delay",
    "regulatory",
    "strike",
    "work stoppage",
    "government action",
    "missed delivery",
)


def _is_non_gsr_exception(raw_exception: str, rules_v4: Dict[str, Any]) -> bool:
    """RT-07: Match free-text & coded carrier delay exceptions that void GSR eligibility."""
    norm = re.sub(r"[^a-z0-9]+", " ", (raw_exception or "").lower()).strip()
    if not norm or norm in {"none", "na", "n a", "null", "0", "ok", "carrier delay", "late", "service failure"}:
        return False
    kws = [
        re.sub(r"[^a-z0-9]+", " ", str(k).lower()).strip()
        for k in (rules_v4.get("non_gsr_exception_keywords") or rules_v4.get("non_gsr_exception_codes") or _DEFAULT_NON_GSR_KEYWORDS)
    ]
    return any(kw and kw in norm for kw in kws)


def _is_in_peak_gsr_suspension(carrier: str, ship_date: Optional[date], rules_v4: Dict[str, Any]) -> bool:
    if ship_date is None:
        return False
    windows = rules_v4.get("peak_gsr_suspension_windows", [])
    mmdd = ship_date.strftime("%m-%d")
    for w in windows:
        if w.get("carrier", "").upper() == carrier.upper():
            start = w.get("start_mmdd", "")
            end = w.get("end_mmdd", "")
            if start and end and start <= mmdd <= end:
                return True
    return False


def _is_gsr_eligible_service(service_level: str, rules_v4: Dict[str, Any]) -> bool:
    low = service_level.strip().lower()
    eligible = [s.lower() for s in rules_v4.get("gsr_eligible_services", [])]
    return any(tok in low for tok in eligible)


def _attach_49cfr378_metadata(
    invoice_date: date,
    as_of_date: date,
    cfr_rule: Dict[str, Any],
    window_days: int = 180,
) -> Dict[str, Any]:
    elapsed = max((as_of_date - invoice_date).days, 0)
    remaining = window_days - elapsed
    deadline = invoice_date + timedelta(days=window_days)
    if remaining < 0:
        status = "EXPIRED_>180D"
    elif remaining <= 14:
        status = "CRITICAL_<=14D"
    elif remaining <= 30:
        status = "URGENT_<=30D"
    else:
        status = "OPEN"
    return {
        "citation": cfr_rule.get("citation") or "49 CFR Part 378 (and 49 U.S.C. § 13710(a)(3)(B))",
        "source_url": cfr_rule.get("source_url")
        or "https://www.ecfr.gov/current/title-49/subtitle-B/chapter-III/subchapter-B/part-378",
        "window_days": window_days,
        "invoice_date": invoice_date.isoformat(),
        "as_of_date": as_of_date.isoformat(),
        "days_elapsed": elapsed,
        "days_remaining": remaining,
        "statutory_deadline_date": deadline.isoformat(),
        "window_status": status,
    }


def _is_cfr378_expired(audit_as_of: Optional[date], cfr_meta: Dict[str, Any]) -> bool:
    """RT-08: Return True if audit_as_of_date proves claim is statutorily time-barred (> 180 days)."""
    return audit_as_of is not None and int(cfr_meta.get("days_remaining", 0)) < 0


def evaluate_freight_vector(
    records: List[ParcelShipmentRecord],
    rate_cards: RateCardLoader,
    rules: Dict[str, Any],
    finding_id_start: int = 1,
) -> Tuple[List[RecoveryFinding], int]:
    """Run all 5 Vector 4 deterministic parcel & freight overcharge checks."""
    rules_v4 = rules.get("vector4_freight", {})
    rules_v5 = rules.get("vector5_statutory", {})
    default_divisors = rules_v4.get("default_dim_divisors", {"UPS": 139, "FEDEX": 139, "USPS": 166})
    gsr_windows = rules_v4.get("gsr_claim_window_days", {"UPS": 15, "FEDEX": 15, "USPS": 30})
    cfr_window_days = int(rules_v5.get("cfr_378_window_days", 180))

    cfr_rule = rate_cards.get_statutory_rule("49_CFR_378")
    usps_dmm_rule = rate_cards.get_statutory_rule("USPS_DMM_604_9_5_5")

    findings: List[RecoveryFinding] = []
    suppressed_count = 0
    seq = finding_id_start

    by_tracking: Dict[Tuple[str, str], List[ParcelShipmentRecord]] = defaultdict(list)
    for rec in records:
        key = (rec.carrier.upper(), rec.tracking_number.strip().upper())
        by_tracking[key].append(rec)

    tracking_credit_cents: Dict[Tuple[str, str], int] = {}
    for key, grp in by_tracking.items():
        cred = sum(
            abs(r.billed_cents)
            for r in grp
            if r.billed_cents < 0 or r.charge_type.upper() in {"CREDIT", "REFUND"}
        )
        tracking_credit_cents[key] = cred

    fully_refunded_trackings: Set[Tuple[str, str]] = set()

    for key, grp in sorted(by_tracking.items()):
        carrier, tracking = key
        if not tracking:
            continue
        pos_rows = [
            r
            for r in grp
            if r.billed_cents > 0 and r.charge_type.upper() not in {"CREDIT", "REFUND"}
        ]
        if not pos_rows:
            continue

        available_credit = tracking_credit_cents.get(key, 0)
        total_pos_cents = sum(r.billed_cents for r in pos_rows)
        net_tracking_cents = total_pos_cents - available_credit

        if net_tracking_cents <= 0:
            suppressed_count += 1
            continue

        # ==================================================================
        # Rule 5: FREIGHT_DUPLICATE_TRACKING
        # ==================================================================
        freight_rows = [r for r in pos_rows if r.charge_type.upper() == "FREIGHT"]
        if len(freight_rows) >= 2:
            ordered_fr = sorted(freight_rows, key=lambda r: (r.invoice_date, r.source_row_number))
            anchor = ordered_fr[0]
            dup_gross = sum(r.billed_cents for r in ordered_fr[1:])
            dup_net = max(0, dup_gross - available_credit)
            if dup_net > 0:
                as_of = anchor.audit_as_of_date or max(r.invoice_date for r in ordered_fr)
                cfr_meta = _attach_49cfr378_metadata(anchor.invoice_date, as_of, cfr_rule, cfr_window_days)
                if _is_cfr378_expired(anchor.audit_as_of_date, cfr_meta):
                    suppressed_count += 1
                else:
                    available_credit = max(0, available_credit - dup_gross)
                    findings.append(
                        RecoveryFinding(
                            finding_id=f"RAM-V4-{seq:05d}",
                            vector="V4_FREIGHT",
                            rule_code="FREIGHT_DUPLICATE_TRACKING",
                            severity="HIGH",
                            confidence_bps=9900,
                            title=f"Duplicate {carrier} freight billing ({len(ordered_fr)}x) on tracking {tracking}",
                            provider_or_vendor=carrier,
                            account_or_entity=anchor.invoice_number,
                            resource_or_reference_id=tracking,
                            period_start=min(r.invoice_date for r in ordered_fr).isoformat(),
                            period_end=max(r.invoice_date for r in ordered_fr).isoformat(),
                            billed_cents=sum(r.billed_cents for r in ordered_fr),
                            expected_cents=anchor.billed_cents,
                            recoverable_cents=dup_net,
                            annualized_recoverable_cents=dup_net,
                            recovery_horizon="STATUTORY_CLAIM",
                            source_rows=[r.source_row_number for r in ordered_fr],
                            source_file=anchor.source_file,
                            evidence={
                                "formula": (
                                    f"Tracking {tracking} billed {len(ordered_fr)}x for primary freight "
                                    f"across invoices {', '.join(r.invoice_number for r in ordered_fr)} => "
                                    f"{format_usd(dup_net)} net duplicate refund"
                                ),
                                "statutory_citation": cfr_meta["citation"],
                                "cfr_378_window": cfr_meta,
                            },
                            remediation_action={
                                "kind": "CARRIER_CLAIM",
                                "summary": f"Submit duplicate-payment claim to {carrier} for tracking {tracking} under 49 CFR Part 378.",
                                "params": {
                                    "carrier": carrier,
                                    "tracking_number": tracking,
                                    "invoice_numbers": [r.invoice_number for r in ordered_fr],
                                    "claim_amount": format_usd(dup_net),
                                },
                            },
                        )
                    )
                    seq += 1
            else:
                suppressed_count += 1

        # ==================================================================
        # Rule 4: FREIGHT_VOID_LABEL_BILLED
        # ==================================================================
        void_rows = [
            r
            for r in pos_rows
            if r.manifest_status in {"voided", "manifested_not_shipped"}
            and r.first_scan_date is None
            and r.actual_delivery_date is None
        ]
        if void_rows:
            anchor = void_rows[0]
            void_gross = sum(r.billed_cents for r in void_rows)
            void_net = max(0, void_gross - available_credit)
            if void_net > 0:
                as_of = anchor.audit_as_of_date or anchor.invoice_date
                cfr_meta = _attach_49cfr378_metadata(anchor.invoice_date, as_of, cfr_rule, cfr_window_days)
                if _is_cfr378_expired(anchor.audit_as_of_date, cfr_meta):
                    suppressed_count += 1
                    continue
                fully_refunded_trackings.add(key)
                findings.append(
                    RecoveryFinding(
                        finding_id=f"RAM-V4-{seq:05d}",
                        vector="V4_FREIGHT",
                        rule_code="FREIGHT_VOID_LABEL_BILLED",
                        severity="HIGH",
                        confidence_bps=9900,
                        title=f"Voided / manifested-not-shipped {carrier} label still billed ({tracking})",
                        provider_or_vendor=carrier,
                        account_or_entity=anchor.invoice_number,
                        resource_or_reference_id=tracking,
                        period_start=(anchor.ship_date or anchor.invoice_date).isoformat(),
                        period_end=anchor.invoice_date.isoformat(),
                        billed_cents=void_gross,
                        expected_cents=0,
                        recoverable_cents=void_net,
                        annualized_recoverable_cents=void_net,
                        recovery_horizon="STATUTORY_CLAIM",
                        source_rows=[r.source_row_number for r in void_rows],
                        source_file=anchor.source_file,
                        evidence={
                            "formula": (
                                f"Label status '{anchor.manifest_status}' with zero carrier origin scan and no delivery; "
                                f"net billed {format_usd(void_net)} eligible for full void credit"
                            ),
                            "statutory_citation": cfr_meta["citation"],
                            "cfr_378_window": cfr_meta,
                        },
                        remediation_action={
                            "kind": "CARRIER_CLAIM",
                            "summary": f"Request unused/voided label refund of {format_usd(void_net)} from {carrier} for tracking {tracking}.",
                            "params": {
                                "carrier": carrier,
                                "tracking_number": tracking,
                                "invoice_number": anchor.invoice_number,
                                "claim_amount": format_usd(void_net),
                            },
                        },
                    )
                )
                seq += 1
                continue
            else:
                suppressed_count += 1
                continue

        # ==================================================================
        # Rule 1: FREIGHT_LATE_GSR (RT-07 Free-Text Exception Hardened)
        # ==================================================================
        gsr_claimed_for_tracking = False
        if freight_rows:
            primary = sorted(freight_rows, key=lambda r: (r.invoice_date, r.source_row_number))[0]
            if (
                primary.guaranteed_delivery_date is not None
                and primary.actual_delivery_date is not None
                and primary.actual_delivery_date > primary.guaranteed_delivery_date
                and _is_gsr_eligible_service(primary.service_level, rules_v4)
            ):
                # RT-07: Free-text normalized carrier exception guard
                if _is_non_gsr_exception(primary.delay_exception_code, rules_v4):
                    suppressed_count += 1
                elif _is_in_peak_gsr_suspension(carrier, primary.ship_date or primary.invoice_date, rules_v4):
                    suppressed_count += 1
                else:
                    gsr_window_days = int(gsr_windows.get(carrier, 15))
                    as_of = primary.audit_as_of_date or primary.invoice_date
                    days_since_delivery = (as_of - primary.actual_delivery_date.date()).days
                    cfr_meta = _attach_49cfr378_metadata(primary.invoice_date, as_of, cfr_rule, cfr_window_days)
                    if (
                        (primary.audit_as_of_date is not None and days_since_delivery > gsr_window_days)
                        or _is_cfr378_expired(primary.audit_as_of_date, cfr_meta)
                    ):
                        suppressed_count += 1
                    else:
                        gsr_net = max(0, primary.billed_cents - available_credit)
                        if gsr_net > 0:
                            gsr_claimed_for_tracking = True
                            late_minutes = int(
                                (primary.actual_delivery_date - primary.guaranteed_delivery_date).total_seconds() // 60
                            )
                            citation = (
                                usps_dmm_rule.get("citation") or "USPS Domestic Mail Manual (DMM) 604.9.5.5"
                                if carrier == "USPS"
                                else f"{carrier} Service Guarantee (GSR) — {gsr_window_days}-day filing window"
                            )
                            actual_exc = primary.delay_exception_code.strip() or "NONE"
                            findings.append(
                                RecoveryFinding(
                                    finding_id=f"RAM-V4-{seq:05d}",
                                    vector="V4_FREIGHT",
                                    rule_code="FREIGHT_LATE_GSR",
                                    severity="HIGH",
                                    confidence_bps=9800,
                                    title=(
                                        f"Late-delivery GSR refund ({late_minutes} min late) on "
                                        f"{carrier} {primary.service_level} ({tracking})"
                                    ),
                                    provider_or_vendor=carrier,
                                    account_or_entity=primary.invoice_number,
                                    resource_or_reference_id=tracking,
                                    period_start=(primary.ship_date or primary.invoice_date).isoformat(),
                                    period_end=primary.actual_delivery_date.date().isoformat(),
                                    billed_cents=primary.billed_cents,
                                    expected_cents=0,
                                    recoverable_cents=gsr_net,
                                    annualized_recoverable_cents=gsr_net,
                                    recovery_horizon="STATUTORY_CLAIM",
                                    source_rows=[primary.source_row_number],
                                    source_file=primary.source_file,
                                    evidence={
                                        "formula": (
                                            f"Guaranteed {primary.guaranteed_delivery_date.isoformat()} vs actual "
                                            f"{primary.actual_delivery_date.isoformat()} (+{late_minutes} min late, "
                                            f"exception={actual_exc}) => 100% GSR refund {format_usd(gsr_net)}"
                                        ),
                                        "delay_exception_code": actual_exc,
                                        "service_level": primary.service_level,
                                        "late_minutes": late_minutes,
                                        "gsr_window_days": gsr_window_days,
                                        "statutory_citation": citation,
                                        "cfr_378_window": cfr_meta,
                                    },
                                    remediation_action={
                                        "kind": "CARRIER_CLAIM",
                                        "summary": f"File GSR late-delivery refund request with {carrier} for tracking {tracking} ({format_usd(gsr_net)}).",
                                        "params": {
                                            "carrier": carrier,
                                            "tracking_number": tracking,
                                            "invoice_number": primary.invoice_number,
                                            "service_level": primary.service_level,
                                            "claim_amount": format_usd(gsr_net),
                                            "citation": citation,
                                        },
                                    },
                                )
                            )
                            seq += 1
                        else:
                            suppressed_count += 1

        # ==================================================================
        # Rule 2: FREIGHT_DIM_WEIGHT_ERROR
        # ==================================================================
        if not gsr_claimed_for_tracking:
            for rec in pos_rows:
                if rec.charge_type.upper() not in {"FREIGHT", "DIM_ADJUSTMENT"}:
                    continue
                if rec.length_in <= ZERO or rec.width_in <= ZERO or rec.height_in <= ZERO or rec.billed_weight_lb <= ZERO:
                    continue

                if rec.contract_dim_divisor and rec.contract_dim_divisor > 0:
                    divisor = rec.contract_dim_divisor
                    div_source = f"contract_dim_divisor:{divisor}"
                else:
                    stat_dim = rate_cards.get_statutory_rule(f"{carrier}_DIM_WEIGHT")
                    if stat_dim.get("dim_divisor"):
                        divisor = int(stat_dim["dim_divisor"])
                        div_source = f"{stat_dim.get('_source', 'live_sqlite')}:{carrier}_DIM_WEIGHT({divisor})"
                    else:
                        divisor = int(default_divisors.get(carrier, 139))
                        div_source = f"default_carrier_divisor:{divisor}"

                cubic_in = rec.length_in * rec.width_in * rec.height_in
                if carrier == "USPS" and cubic_in <= Decimal("1728"):
                    expected_dim_lb = 0
                else:
                    expected_dim_lb = ceil_decimal_int(cubic_in / Decimal(divisor))

                actual_ceil_lb = ceil_decimal_int(rec.actual_weight_lb) if rec.actual_weight_lb > ZERO else 1
                expected_billable_lb = max(actual_ceil_lb, expected_dim_lb)

                if rec.billed_weight_lb > Decimal(expected_billable_lb):
                    excess_lb = rec.billed_weight_lb - Decimal(expected_billable_lb)
                    if rec.expected_base_rate_cents is not None:
                        overcharge = max(0, rec.billed_cents - rec.expected_base_rate_cents)
                        expected_cents = rec.expected_base_rate_cents
                    elif rec.rate_per_lb_cents is not None and rec.rate_per_lb_cents > 0:
                        overcharge = min(
                            rec.billed_cents,
                            decimal_usd_to_cents(excess_lb * Decimal(rec.rate_per_lb_cents) / Decimal(100)),
                        )
                        expected_cents = rec.billed_cents - overcharge
                    else:
                        expected_cents = decimal_usd_to_cents(
                            (Decimal(rec.billed_cents) * Decimal(expected_billable_lb))
                            / (rec.billed_weight_lb * Decimal(100))
                        )
                        overcharge = max(0, rec.billed_cents - expected_cents)

                    overcharge_net = max(0, overcharge - available_credit)
                    if overcharge_net > 0:
                        as_of = rec.audit_as_of_date or rec.invoice_date
                        cfr_meta = _attach_49cfr378_metadata(rec.invoice_date, as_of, cfr_rule, cfr_window_days)
                        if _is_cfr378_expired(rec.audit_as_of_date, cfr_meta):
                            suppressed_count += 1
                            break
                        findings.append(
                            RecoveryFinding(
                                finding_id=f"RAM-V4-{seq:05d}",
                                vector="V4_FREIGHT",
                                rule_code="FREIGHT_DIM_WEIGHT_ERROR",
                                severity="MEDIUM" if overcharge_net < 5000 else "HIGH",
                                confidence_bps=9800,
                                title=(
                                    f"DIM weight arithmetic overcharge on {carrier} {tracking} "
                                    f"(billed {rec.billed_weight_lb} lb vs expected {expected_billable_lb} lb)"
                                ),
                                provider_or_vendor=carrier,
                                account_or_entity=rec.invoice_number,
                                resource_or_reference_id=tracking,
                                period_start=(rec.ship_date or rec.invoice_date).isoformat(),
                                period_end=rec.invoice_date.isoformat(),
                                billed_cents=rec.billed_cents,
                                expected_cents=expected_cents,
                                recoverable_cents=overcharge_net,
                                annualized_recoverable_cents=overcharge_net,
                                recovery_horizon="STATUTORY_CLAIM",
                                source_rows=[rec.source_row_number],
                                source_file=rec.source_file,
                                evidence={
                                    "formula": (
                                        f"ceil(({rec.length_in}x{rec.width_in}x{rec.height_in})/{divisor})={expected_dim_lb} lb, "
                                        f"actual={actual_ceil_lb} lb => expected billable={expected_billable_lb} lb vs "
                                        f"billed {rec.billed_weight_lb} lb => {format_usd(overcharge_net)} overcharge"
                                    ),
                                    "divisor": divisor,
                                    "divisor_source": div_source,
                                    "expected_billable_lb": expected_billable_lb,
                                    "billed_weight_lb": str(rec.billed_weight_lb),
                                    "statutory_citation": cfr_meta["citation"],
                                    "cfr_378_window": cfr_meta,
                                },
                                remediation_action={
                                    "kind": "CARRIER_CLAIM",
                                    "summary": f"Submit DIM weight overcharge adjustment claim to {carrier} for tracking {tracking} under 49 CFR Part 378.",
                                    "params": {
                                        "carrier": carrier,
                                        "tracking_number": tracking,
                                        "invoice_number": rec.invoice_number,
                                        "claim_amount": format_usd(overcharge_net),
                                    },
                                },
                            )
                        )
                        seq += 1
                    break

        # ==================================================================
        # Rule 3: FREIGHT_RESIDENTIAL_MISCLASS
        # ==================================================================
        for rec in pos_rows:
            if rec.charge_type.upper() != "RESIDENTIAL_SURCHARGE":
                continue
            addr = rec.destination_address_type.lower()
            if addr in {"commercial", "commercial_dock"} and rec.commercial_verified:
                surcharge_net = max(0, rec.billed_cents - available_credit)
                if surcharge_net > 0:
                    as_of = rec.audit_as_of_date or rec.invoice_date
                    cfr_meta = _attach_49cfr378_metadata(rec.invoice_date, as_of, cfr_rule, cfr_window_days)
                    if _is_cfr378_expired(rec.audit_as_of_date, cfr_meta):
                        suppressed_count += 1
                        continue
                    findings.append(
                        RecoveryFinding(
                            finding_id=f"RAM-V4-{seq:05d}",
                            vector="V4_FREIGHT",
                            rule_code="FREIGHT_RESIDENTIAL_MISCLASS",
                            severity="MEDIUM",
                            confidence_bps=9700,
                            title=f"Residential delivery surcharge misapplied to verified commercial address ({carrier} {tracking})",
                            provider_or_vendor=carrier,
                            account_or_entity=rec.invoice_number,
                            resource_or_reference_id=tracking,
                            period_start=(rec.ship_date or rec.invoice_date).isoformat(),
                            period_end=rec.invoice_date.isoformat(),
                            billed_cents=rec.billed_cents,
                            expected_cents=0,
                            recoverable_cents=surcharge_net,
                            annualized_recoverable_cents=surcharge_net,
                            recovery_horizon="STATUTORY_CLAIM",
                            source_rows=[rec.source_row_number],
                            source_file=rec.source_file,
                            evidence={
                                "formula": (
                                    f"Verified commercial address ('{addr}', commercial_verified=true) billed "
                                    f"residential surcharge of {format_usd(surcharge_net)}"
                                ),
                                "destination_address_type": addr,
                                "statutory_citation": cfr_meta["citation"],
                                "cfr_378_window": cfr_meta,
                            },
                            remediation_action={
                                "kind": "CARRIER_CLAIM",
                                "summary": f"Dispute residential surcharge on verified commercial delivery {tracking} with {carrier} ({format_usd(surcharge_net)}).",
                                "params": {
                                    "carrier": carrier,
                                    "tracking_number": tracking,
                                    "invoice_number": rec.invoice_number,
                                    "claim_amount": format_usd(surcharge_net),
                                },
                            },
                        )
                    )
                    seq += 1
            else:
                suppressed_count += 1

    return findings, suppressed_count
