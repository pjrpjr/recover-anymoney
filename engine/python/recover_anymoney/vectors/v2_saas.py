"""Vector 2: SaaS Seat Creep & Silent Renewal Hikes.

Evaluates:
  1. SAAS_POST_OFFBOARDING_SEAT — Active billed seat after employee termination/offboarding
  2. SAAS_ZOMBIE_SEAT           — Inactive paid seat exceeding inactivity threshold
  3. SAAS_DUPLICATE_SEAT        — Same user billed across multiple workspaces of same vendor
  4. SAAS_SILENT_RENEWAL_HIKE   — Unexplained unit-price increase on identical tier at renewal
"""

from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
from typing import Any, Dict, List, Set, Tuple

from ..money import format_usd, ratio_bps
from ..schemas import RecoveryFinding, SaasInvoiceRecord, SaasSeatRecord


def _norm_email(email: str) -> str:
    return email.strip().lower()


def _norm_vendor(vendor: str) -> str:
    return " ".join(vendor.strip().lower().split())


def evaluate_saas_vector(
    seat_records: List[SaasSeatRecord],
    invoice_records: List[SaasInvoiceRecord],
    rules: Dict[str, Any],
    finding_id_start: int = 1,
) -> Tuple[List[RecoveryFinding], int]:
    """Run all 4 Vector 2 deterministic SaaS seat & renewal hike checks."""
    rules_v2 = rules.get("vector2_saas", {})
    zombie_days = int(rules_v2.get("zombie_inactive_days", 60))
    grace_days = int(rules_v2.get("offboarding_grace_days", 7))
    min_hike_bps = int(rules_v2.get("silent_hike_min_bps", 500))
    excluded_statuses = {s.lower() for s in rules_v2.get("excluded_employment_statuses", [])}
    excluded_roles = {r.lower() for r in rules_v2.get("excluded_zombie_roles", [])}
    admin_prefixes = tuple(p.lower() for p in rules_v2.get("admin_email_prefixes", []))

    findings: List[RecoveryFinding] = []
    suppressed_count = 0
    seq = finding_id_start

    # Track seats already claimed as post-offboarding so zombie/duplicate won't double count
    claimed_seat_ids: Set[str] = set()

    # ==================================================================
    # Rule 1: SAAS_POST_OFFBOARDING_SEAT
    # ==================================================================
    for rec in seat_records:
        if rec.monthly_cost_cents <= 0 or rec.prorated:
            continue
        status = rec.employment_status.lower()
        if status in {"terminated", "offboarded", "separated", "inactive_employee"}:
            if rec.legal_hold:
                suppressed_count += 1
                continue
            if rec.termination_date is not None:
                days_since_term = (rec.audit_as_of_date - rec.termination_date).days
                if days_since_term <= grace_days:
                    suppressed_count += 1
                    continue
            else:
                days_since_term = grace_days + 1

            claimed_seat_ids.add(rec.record_id)
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V2-{seq:05d}",
                    vector="V2_SAAS",
                    rule_code="SAAS_POST_OFFBOARDING_SEAT",
                    severity="HIGH",
                    confidence_bps=9900,
                    title=f"Post-offboarding billed {rec.vendor} seat for {rec.user_email}",
                    provider_or_vendor=rec.vendor,
                    account_or_entity=rec.workspace_id,
                    resource_or_reference_id=f"{rec.vendor}:{rec.workspace_id}:{rec.user_email}",
                    period_start=rec.billing_period,
                    period_end=rec.audit_as_of_date.isoformat(),
                    billed_cents=rec.monthly_cost_cents,
                    expected_cents=0,
                    recoverable_cents=rec.monthly_cost_cents,
                    annualized_recoverable_cents=rec.monthly_cost_cents * 12,
                    recovery_horizon="RECURRING_MONTHLY",
                    source_rows=[rec.source_row_number],
                    source_file=rec.source_file,
                    evidence={
                        "formula": (
                            f"Employee terminated {rec.termination_date.isoformat() if rec.termination_date else 'prior'} "
                            f"({days_since_term} days before {rec.audit_as_of_date.isoformat()}); "
                            f"seat still billed {format_usd(rec.monthly_cost_cents)}/mo"
                        ),
                        "user_email": rec.user_email,
                        "employment_status": rec.employment_status,
                        "workspace_id": rec.workspace_id,
                    },
                    remediation_action={
                        "kind": "SAAS_DEPROVISION",
                        "summary": f"Deprovision {rec.user_email} from {rec.vendor} ({rec.workspace_id}) and request credit memo for post-termination billing.",
                        "params": {
                            "vendor": rec.vendor,
                            "workspace_id": rec.workspace_id,
                            "user_email": rec.user_email,
                        },
                    },
                )
            )
            seq += 1

    # ==================================================================
    # Rule 2: SAAS_ZOMBIE_SEAT
    # ==================================================================
    for rec in seat_records:
        if rec.record_id in claimed_seat_ids:
            continue
        if rec.monthly_cost_cents <= 0 or rec.prorated:
            continue
        if rec.legal_hold or rec.employment_status.lower() in excluded_statuses:
            suppressed_count += 1
            continue
        if rec.role.lower() in excluded_roles:
            suppressed_count += 1
            continue

        if rec.last_active_date is None:
            inactive_days = zombie_days + 1
        else:
            inactive_days = (rec.audit_as_of_date - rec.last_active_date).days

        if inactive_days >= zombie_days:
            claimed_seat_ids.add(rec.record_id)
            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V2-{seq:05d}",
                    vector="V2_SAAS",
                    rule_code="SAAS_ZOMBIE_SEAT",
                    severity="MEDIUM" if rec.monthly_cost_cents < 10000 else "HIGH",
                    confidence_bps=9600,
                    title=f"Zombie inactive {rec.vendor} seat ({inactive_days}d inactive) for {rec.user_email}",
                    provider_or_vendor=rec.vendor,
                    account_or_entity=rec.workspace_id,
                    resource_or_reference_id=f"{rec.vendor}:{rec.workspace_id}:{rec.user_email}",
                    period_start=rec.billing_period,
                    period_end=rec.audit_as_of_date.isoformat(),
                    billed_cents=rec.monthly_cost_cents,
                    expected_cents=0,
                    recoverable_cents=rec.monthly_cost_cents,
                    annualized_recoverable_cents=rec.monthly_cost_cents * 12,
                    recovery_horizon="RECURRING_MONTHLY",
                    source_rows=[rec.source_row_number],
                    source_file=rec.source_file,
                    evidence={
                        "formula": (
                            f"Last active {rec.last_active_date.isoformat() if rec.last_active_date else 'NEVER'} "
                            f"({inactive_days} days >= {zombie_days}d threshold); billed {format_usd(rec.monthly_cost_cents)}/mo"
                        ),
                        "user_email": rec.user_email,
                        "inactive_days": inactive_days,
                        "seat_tier": rec.seat_tier,
                    },
                    remediation_action={
                        "kind": "SAAS_DEPROVISION",
                        "summary": f"Reclaim or downgrade inactive {rec.vendor} seat for {rec.user_email} in {rec.workspace_id}.",
                        "params": {
                            "vendor": rec.vendor,
                            "workspace_id": rec.workspace_id,
                            "user_email": rec.user_email,
                        },
                    },
                )
            )
            seq += 1

    # ==================================================================
    # Rule 3: SAAS_DUPLICATE_SEAT (Cross-workspace duplicate paid seats)
    # ==================================================================
    dup_groups: Dict[Tuple[str, str, str], List[SaasSeatRecord]] = defaultdict(list)
    for rec in seat_records:
        if rec.monthly_cost_cents <= 0 or rec.prorated:
            continue
        if rec.record_id in claimed_seat_ids:
            continue
        if rec.legal_hold:
            continue
        user_key = _norm_email(rec.user_email) or rec.employee_id.strip().lower()
        if not user_key:
            continue
        dup_groups[(_norm_vendor(rec.vendor), user_key, rec.billing_period)].append(rec)

    for (v_norm, user_key, period), group in sorted(dup_groups.items()):
        if len(group) < 2:
            continue
        # Check if legitimate cross-environment admin account (e.g. admin@ in prod + staging/sandbox)
        envs = {g.workspace_env.lower() for g in group}
        is_admin = any(
            g.role.lower() == "admin" or _norm_email(g.user_email).startswith(admin_prefixes)
            for g in group
        )
        distinct_non_prod_env = len(envs) >= 2 and bool(envs & {"staging", "sandbox", "dev", "qa", "test"})
        if is_admin and distinct_non_prod_env:
            suppressed_count += 1
            continue

        # Sort descending by cost; retain highest-tier primary seat, flag redundant duplicate seats
        ordered = sorted(group, key=lambda r: (-r.monthly_cost_cents, r.source_row_number))
        primary = ordered[0]
        duplicates = ordered[1:]
        dup_cents = sum(d.monthly_cost_cents for d in duplicates)
        total_cents = sum(g.monthly_cost_cents for g in ordered)
        workspaces = [g.workspace_id for g in ordered]

        findings.append(
            RecoveryFinding(
                finding_id=f"RAM-V2-{seq:05d}",
                vector="V2_SAAS",
                rule_code="SAAS_DUPLICATE_SEAT",
                severity="HIGH" if dup_cents >= 5000 else "MEDIUM",
                confidence_bps=9700,
                title=f"Duplicate {primary.vendor} seats ({len(ordered)}x) for {primary.user_email}",
                provider_or_vendor=primary.vendor,
                account_or_entity=",".join(workspaces),
                resource_or_reference_id=f"{primary.vendor}:{primary.user_email}",
                period_start=period,
                period_end=primary.audit_as_of_date.isoformat(),
                billed_cents=total_cents,
                expected_cents=primary.monthly_cost_cents,
                recoverable_cents=dup_cents,
                annualized_recoverable_cents=dup_cents * 12,
                recovery_horizon="RECURRING_MONTHLY",
                source_rows=[g.source_row_number for g in ordered],
                source_file=primary.source_file,
                evidence={
                    "formula": (
                        f"User {primary.user_email} billed across {len(ordered)} workspaces ({', '.join(workspaces)}): "
                        f"total {format_usd(total_cents)} - 1 retained seat {format_usd(primary.monthly_cost_cents)} = "
                        f"{format_usd(dup_cents)}/mo recoverable"
                    ),
                    "workspaces": workspaces,
                    "duplicate_count": len(duplicates),
                },
                remediation_action={
                    "kind": "SAAS_DEPROVISION",
                    "summary": f"Consolidate {primary.user_email} to single {primary.vendor} workspace ({primary.workspace_id}) and remove redundant seats.",
                    "params": {
                        "vendor": primary.vendor,
                        "retain_workspace": primary.workspace_id,
                        "remove_workspaces": [d.workspace_id for d in duplicates],
                        "user_email": primary.user_email,
                    },
                },
            )
        )
        seq += 1

    # ==================================================================
    # Rule 4: SAAS_SILENT_RENEWAL_HIKE (RT-05: Implicit Proration & Cadence Normalization)
    # ==================================================================
    def _cycle_months(days: int) -> Decimal:
        """Map exact inclusive billing-cycle days to canonical months without calendar-length jitter."""
        if 27 <= days <= 32:
            return Decimal("1")
        if 88 <= days <= 93:
            return Decimal("3")
        if 178 <= days <= 186:
            return Decimal("6")
        if 360 <= days <= 367:
            return Decimal("12")
        return Decimal(days) / Decimal("30.4375")

    inv_groups: Dict[Tuple[str, str], List[SaasInvoiceRecord]] = defaultdict(list)
    for inv in invoice_records:
        if inv.prorated or inv.unit_price_cents <= 0 or inv.seat_count <= 0:
            continue
        inv_groups[(_norm_vendor(inv.vendor), inv.contract_id.strip().lower())].append(inv)

    for (v_norm, contract_id), invs in sorted(inv_groups.items()):
        if len(invs) < 2:
            continue
        ordered = sorted(invs, key=lambda i: (i.billing_period_start, i.source_row_number))
        for prev, curr in zip(ordered, ordered[1:]):
            # Strict Tier-Upgrade Guard: intentional tier upgrades (Pro -> Enterprise) are NOT silent hikes
            if prev.plan_tier.strip().lower() != curr.plan_tier.strip().lower():
                suppressed_count += 1
                continue

            # RT-05 Guard 1: Inclusive billing cycle days & implicit short-cycle proration (< 25 days)
            prev_days = (prev.billing_period_end - prev.billing_period_start).days + 1
            curr_days = (curr.billing_period_end - curr.billing_period_start).days + 1
            if prev_days < 25 or curr_days < 25:
                suppressed_count += 1
                continue

            # RT-05 Guard 2: Normalize both cycles to equivalent monthly unit price (Monthly <-> Annual switch safe!)
            prev_months = _cycle_months(prev_days)
            curr_months = _cycle_months(curr_days)
            prev_monthly_unit_cents_dec = Decimal(prev.unit_price_cents) / prev_months
            curr_monthly_unit_cents_dec = Decimal(curr.unit_price_cents) / curr_months

            if curr_monthly_unit_cents_dec <= prev_monthly_unit_cents_dec:
                suppressed_count += 1
                continue

            delta_monthly = curr_monthly_unit_cents_dec - prev_monthly_unit_cents_dec
            hike_bps = ratio_bps(delta_monthly, prev_monthly_unit_cents_dec)
            if hike_bps < min_hike_bps:
                continue

            # Expected unit price scaled cleanly to curr's exact billing cadence
            expected_unit_cents = int((prev_monthly_unit_cents_dec * curr_months).quantize(Decimal("1")))
            delta_unit = curr.unit_price_cents - expected_unit_cents
            if delta_unit <= 0:
                continue

            cycles_per_year = max(1, int((Decimal("12") / curr_months).quantize(Decimal("1"))))
            billed_cents = curr.unit_price_cents * curr.seat_count
            expected_cents = expected_unit_cents * curr.seat_count
            overcharge_cents = delta_unit * curr.seat_count

            findings.append(
                RecoveryFinding(
                    finding_id=f"RAM-V2-{seq:05d}",
                    vector="V2_SAAS",
                    rule_code="SAAS_SILENT_RENEWAL_HIKE",
                    severity="HIGH" if overcharge_cents >= 25000 else "MEDIUM",
                    confidence_bps=9500,
                    title=(
                        f"Silent {hike_bps/100:.1f}% unit-price renewal hike on {curr.vendor} "
                        f"({curr.plan_tier}, contract {curr.contract_id})"
                    ),
                    provider_or_vendor=curr.vendor,
                    account_or_entity=curr.contract_id,
                    resource_or_reference_id=f"{curr.vendor}:{curr.contract_id}:{curr.billing_period_start.isoformat()}",
                    period_start=curr.billing_period_start.isoformat(),
                    period_end=curr.billing_period_end.isoformat(),
                    billed_cents=billed_cents,
                    expected_cents=expected_cents,
                    recoverable_cents=overcharge_cents,
                    annualized_recoverable_cents=overcharge_cents * cycles_per_year,
                    recovery_horizon="RECURRING_MONTHLY" if cycles_per_year > 1 else "ONE_TIME_REFUND",
                    source_rows=[prev.source_row_number, curr.source_row_number],
                    source_file=curr.source_file,
                    evidence={
                        "formula": (
                            f"Same tier '{curr.plan_tier}' (cadence-normalized): monthly-eq unit price rose "
                            f"{format_usd(int(prev_monthly_unit_cents_dec.quantize(Decimal('1'))))} -> "
                            f"{format_usd(int(curr_monthly_unit_cents_dec.quantize(Decimal('1'))))} (+{hike_bps/100:.2f}%) "
                            f"across {curr.seat_count} seats = {format_usd(overcharge_cents)} variance"
                        ),
                        "prior_unit_price_cents": prev.unit_price_cents,
                        "new_unit_price_cents": curr.unit_price_cents,
                        "prev_cycle_days": prev_days,
                        "curr_cycle_days": curr_days,
                        "hike_bps": hike_bps,
                        "seat_count": curr.seat_count,
                    },
                    remediation_action={
                        "kind": "VENDOR_CREDIT_MEMO",
                        "summary": f"Request factual renewal rate reconciliation & legacy-rate credit memo from {curr.vendor} for contract {curr.contract_id}.",
                        "params": {
                            "vendor": curr.vendor,
                            "contract_id": curr.contract_id,
                            "plan_tier": curr.plan_tier,
                            "prior_unit_price": format_usd(expected_unit_cents),
                            "billed_unit_price": format_usd(curr.unit_price_cents),
                        },
                    },
                )
            )
            seq += 1

    return findings, suppressed_count
