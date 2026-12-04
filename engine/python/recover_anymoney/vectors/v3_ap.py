"""Vector 3: Accounts Payable (AP) Duplicate Vendor Invoices & Billing Errors.

Evaluates:
  1. AP_EXACT_DUPLICATE          — Same vendor, exact invoice number, identical positive amount
  2. AP_FUZZY_INVOICE_DUPLICATE  — Normalized/fuzzy invoice number duplicates within proximity window
  3. AP_DUAL_CHANNEL_DOUBLE_PAY  — Same vendor & amount paid via two distinct channels (e.g. CARD + ACH)
  4. AP_PO_CONTRACT_OVERCHARGE   — Billed unit price exceeding active PO/MSA contracted unit price

Built-in Accounting Precision Safeguards:
  - Pre-pass Credit Memo / Reversal Netting (reversed invoices with matching negative credits are netted out)
  - Recurring Monthly Retainer Guard (rent, audit, insurance spaced ~25-35 days apart)
  - Milestone / Installment Guard (e.g. INV-500-1 vs INV-500-2 with distinct milestones)
  - Multi-Branch / Multi-PO / Multi-BOL Same-Day Shipment Guard
"""

from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..money import decimal_usd_to_cents, format_usd
from ..schemas import ApTransactionRecord, PoContractRate, RecoveryFinding

_LEADING_INV_PREFIX_RE = re.compile(r"^(?:inv(?:oice)?|bill|doc|ref|no)[#:\-\s_]*", re.IGNORECASE)
_TRAILING_COPY_SUFFIX_RE = re.compile(
    r"(?:[\-\s_]*(?:dup(?:licate)?|copy|rev(?:ised)?|resend|reissue|r\d*|\(\d+\))|(?<=\d)[a-z])$",
    re.IGNORECASE,
)
_MILESTONE_SUFFIX_RE = re.compile(r"[-/](\d{1,2})$")


def _norm_vendor(rec: ApTransactionRecord) -> str:
    raw = rec.vendor_id or rec.vendor_name
    cleaned = re.sub(r"[^a-z0-9]+", " ", raw.strip().lower()).strip()
    return cleaned


def _norm_exact_invoice(inv: str) -> str:
    return inv.strip().upper()


def _fuzzy_invoice_root(inv: str) -> str:
    """Normalize invoice variants (INV-001042 vs INV1042 vs 001042-DUP) while preserving milestones (INV-500-1 vs INV-500-2)."""
    s = inv.strip()
    if not s:
        return ""
    # Preserve explicit trailing numeric milestone segment like -1, -2, /1, /2
    milestone_suffix = ""
    m = _MILESTONE_SUFFIX_RE.search(s)
    if m:
        milestone_suffix = f"-m{int(m.group(1))}"
        s = s[: m.start()]
    s = _LEADING_INV_PREFIX_RE.sub("", s)
    s = _TRAILING_COPY_SUFFIX_RE.sub("", s)
    # Strip punctuation & spaces
    alnum = re.sub(r"[^a-zA-Z0-9]", "", s).lower()
    # Strip leading zeros if purely numeric (001042 -> 1042)
    if alnum.isdigit():
        alnum = alnum.lstrip("0") or "0"
    return alnum + milestone_suffix


def _is_distinct_shipment_or_branch(a: ApTransactionRecord, b: ApTransactionRecord) -> bool:
    """Return True if two AP records clearly represent distinct POs, BOLs, or branches."""
    if a.po_number and b.po_number and a.po_number.strip().upper() != b.po_number.strip().upper():
        return True
    if a.bol_number and b.bol_number and a.bol_number.strip().upper() != b.bol_number.strip().upper():
        return True
    if (
        a.branch_or_location
        and b.branch_or_location
        and a.branch_or_location.strip().lower() != b.branch_or_location.strip().lower()
    ):
        return True
    return False


def _is_split_partial_payment_pair(
    a: ApTransactionRecord,
    b: ApTransactionRecord,
    rules_v3: Dict[str, Any],
) -> bool:
    """RT-06 Guard: Suppress legitimate split / partial payments (e.g. 50% deposit + 50% balance on same invoice)."""
    memo_a = a.memo.strip().lower()
    memo_b = b.memo.strip().lower()
    if not (memo_a and memo_b and memo_a != memo_b):
        return False
    split_kws = [
        k.lower()
        for k in rules_v3.get(
            "split_payment_keywords",
            ["partial", "split", "tranche", "installment", "deposit", "balance", "final", "progress", "1 of ", "2 of ", "part 1", "part 2", "50%"],
        )
    ]
    a_hit = any(kw in memo_a for kw in split_kws)
    b_hit = any(kw in memo_b for kw in split_kws)
    if not (a_hit or b_hit):
        return False
    p1 = a.payment_date or a.invoice_date
    p2 = b.payment_date or b.invoice_date
    # Either distinct payment dates OR both memos explicitly declare distinct partial tranches
    return p1 != p2 or (a_hit and b_hit)


def _is_recurring_or_milestone_pair(
    a: ApTransactionRecord,
    b: ApTransactionRecord,
    rules_v3: Dict[str, Any],
) -> bool:
    """Detect legitimate recurring monthly retainers or milestone installments."""
    min_days = int(rules_v3.get("recurring_retainer_min_days", 25))
    max_days = int(rules_v3.get("recurring_retainer_max_days", 35))
    rec_kws = [k.lower() for k in rules_v3.get("recurring_memo_keywords", [])]
    ms_kws = [k.lower() for k in rules_v3.get("milestone_keywords", [])]

    day_gap = abs((b.invoice_date - a.invoice_date).days)
    # 1. Explicit recurring flag with distinct dates
    if (a.is_recurring_contract or b.is_recurring_contract) and day_gap >= min_days:
        return True
    # 2. Monthly retainer cadence (~25-35 days apart) with distinct invoice numbers
    if min_days <= day_gap <= max_days and _norm_exact_invoice(a.invoice_number) != _norm_exact_invoice(b.invoice_number):
        return True
    # 3. Recurring keywords in memo with >= 20d gap
    memo_a = a.memo.lower()
    memo_b = b.memo.lower()
    if day_gap >= 20 and any(kw in memo_a or kw in memo_b for kw in rec_kws):
        return True
    # 4. Milestone / installment invoices with distinct memos or distinct milestone suffixes
    if (
        any(kw in memo_a or kw in memo_b for kw in ms_kws)
        and memo_a != memo_b
        and _norm_exact_invoice(a.invoice_number) != _norm_exact_invoice(b.invoice_number)
    ):
        return True
    return False


def _net_credit_memos_and_reversals(
    records: List[ApTransactionRecord],
) -> Tuple[List[ApTransactionRecord], int]:
    """Filter out void/reversed entries and net positive invoices offset by matching credit memos."""
    suppressed = 0
    positives: List[ApTransactionRecord] = []
    credits: List[ApTransactionRecord] = []

    for rec in records:
        st = rec.status.lower()
        if st in {"void", "voided", "reversed", "cancelled", "canceled"}:
            suppressed += 1
            continue
        if rec.amount_cents < 0 or st == "credit_memo" or rec.payment_channel == "CREDIT_MEMO":
            credits.append(rec)
        elif rec.amount_cents > 0:
            positives.append(rec)

    # Index positives by (vendor_norm, amount_cents) for O(1) amortized credit-memo matching
    pos_by_vendor_amt: Dict[Tuple[str, int], List[ApTransactionRecord]] = defaultdict(list)
    for pos in positives:
        pos_by_vendor_amt[(_norm_vendor(pos), pos.amount_cents)].append(pos)

    cancelled_pos_ids: Set[str] = set()
    for cr in credits:
        cr_vendor = _norm_vendor(cr)
        cr_abs = abs(cr.amount_cents)
        candidates = pos_by_vendor_amt.get((cr_vendor, cr_abs), [])
        if not candidates:
            continue
        cr_inv = _norm_exact_invoice(cr.invoice_number)
        cr_root = _fuzzy_invoice_root(cr.invoice_number)
        matched = False
        for pos in candidates:
            if pos.record_id in cancelled_pos_ids:
                continue
            pos_inv = _norm_exact_invoice(pos.invoice_number)
            if (
                (cr_inv and pos_inv == cr_inv)
                or (cr_root and _fuzzy_invoice_root(pos.invoice_number) == cr_root)
                or (pos_inv and pos_inv in cr.memo.upper())
            ):
                cancelled_pos_ids.add(pos.record_id)
                suppressed += 1
                matched = True
                break
        if not matched:
            for pos in candidates:
                if pos.record_id in cancelled_pos_ids:
                    continue
                if abs((cr.invoice_date - pos.invoice_date).days) <= 30:
                    cancelled_pos_ids.add(pos.record_id)
                    suppressed += 1
                    break

    active = [p for p in positives if p.record_id not in cancelled_pos_ids]
    return active, suppressed


def evaluate_ap_vector(
    transactions: List[ApTransactionRecord],
    po_contracts: List[PoContractRate],
    rules: Dict[str, Any],
    finding_id_start: int = 1,
) -> Tuple[List[RecoveryFinding], int]:
    """Run all 4 Vector 3 deterministic AP duplicate & PO contract overcharge checks."""
    rules_v3 = rules.get("vector3_ap", {})
    fuzzy_window_days = int(rules_v3.get("fuzzy_duplicate_window_days", 21))
    dual_channel_window_days = int(rules_v3.get("dual_channel_window_days", 14))

    active_txs, suppressed_count = _net_credit_memos_and_reversals(transactions)
    findings: List[RecoveryFinding] = []
    seq = finding_id_start
    claimed_dup_ids: Set[str] = set()

    # ==================================================================
    # Rule 1: AP_EXACT_DUPLICATE
    # ==================================================================
    # RT-G3-03: Multi-line batch voucher guard (e.g. municipal 46-meter utility or grant batch sharing one
    # voucher+date with heterogeneous line amounts): exclude ALL lines of that heterogeneous batch voucher
    # from Rules 1, 2, AND 3 via claimed_dup_ids so equal-rate sibling lines never fall through to fuzzy!
    voucher_amounts_by_date: Dict[Tuple[str, str, Any], Set[int]] = defaultdict(set)
    for tx in active_txs:
        inv_ex = _norm_exact_invoice(tx.invoice_number)
        if inv_ex:
            voucher_amounts_by_date[(_norm_vendor(tx), inv_ex, tx.payment_date or tx.invoice_date)].add(tx.amount_cents)

    for tx in active_txs:
        inv_ex = _norm_exact_invoice(tx.invoice_number)
        if inv_ex:
            vkey = (_norm_vendor(tx), inv_ex, tx.payment_date or tx.invoice_date)
            if len(voucher_amounts_by_date.get(vkey, set())) >= 2:
                claimed_dup_ids.add(tx.record_id)
                suppressed_count += 1

    exact_groups: Dict[Tuple[str, str, int], List[ApTransactionRecord]] = defaultdict(list)
    for tx in active_txs:
        if tx.record_id in claimed_dup_ids:
            continue
        inv_exact = _norm_exact_invoice(tx.invoice_number)
        if not inv_exact:
            continue
        exact_groups[(_norm_vendor(tx), inv_exact, tx.amount_cents)].append(tx)

    for (v_norm, inv_exact, amt_cents), grp in sorted(exact_groups.items()):
        if len(grp) < 2:
            continue
        ordered = sorted(grp, key=lambda t: (t.invoice_date, t.source_row_number))
        anchor = ordered[0]
        dups: List[ApTransactionRecord] = []
        for cand in ordered[1:]:
            if _is_distinct_shipment_or_branch(anchor, cand):
                suppressed_count += 1
                continue
            if _is_split_partial_payment_pair(anchor, cand, rules_v3):
                suppressed_count += 1
                continue
            dups.append(cand)
        if not dups:
            continue

        all_involved = [anchor] + dups
        for item in all_involved:
            claimed_dup_ids.add(item.record_id)

        # Check if this exact duplicate was actually paid via dual channels -> tag accordingly
        channels = {t.payment_channel for t in all_involved}
        if len(channels) >= 2 and ("CARD" in channels):
            rule_code = "AP_DUAL_CHANNEL_DOUBLE_PAY"
            title = (
                f"Dual-channel double payment ({' + '.join(sorted(channels))}) on "
                f"{anchor.vendor_name} invoice {anchor.invoice_number}"
            )
            formula = (
                f"Invoice {anchor.invoice_number} paid {len(all_involved)}x via {', '.join(sorted(channels))} "
                f"for {format_usd(amt_cents)} each => {format_usd(amt_cents * len(dups))} duplicate overpayment"
            )
        else:
            rule_code = "AP_EXACT_DUPLICATE"
            title = f"Exact duplicate AP invoice {anchor.invoice_number} ({anchor.vendor_name})"
            formula = (
                f"Vendor '{anchor.vendor_name}' invoice {anchor.invoice_number} paid {len(all_involved)}x "
                f"at {format_usd(amt_cents)} => {format_usd(amt_cents * len(dups))} duplicate payment"
            )

        rec_cents = amt_cents * len(dups)
        findings.append(
            RecoveryFinding(
                finding_id=f"RAM-V3-{seq:05d}",
                vector="V3_AP",
                rule_code=rule_code,
                severity="HIGH",
                confidence_bps=9900,
                title=title,
                provider_or_vendor=anchor.vendor_name,
                account_or_entity=anchor.vendor_id,
                resource_or_reference_id=anchor.invoice_number,
                period_start=min(t.invoice_date for t in all_involved).isoformat(),
                period_end=max(t.invoice_date for t in all_involved).isoformat(),
                billed_cents=amt_cents * len(all_involved),
                expected_cents=amt_cents,
                recoverable_cents=rec_cents,
                annualized_recoverable_cents=rec_cents,
                recovery_horizon="ONE_TIME_REFUND",
                source_rows=[t.source_row_number for t in all_involved],
                source_file=anchor.source_file,
                evidence={
                    "formula": formula,
                    "invoice_numbers": [t.invoice_number for t in all_involved],
                    "payment_channels": [t.payment_channel for t in all_involved],
                    "payment_dates": [
                        (t.payment_date or t.invoice_date).isoformat() for t in all_involved
                    ],
                },
                remediation_action={
                    "kind": "VENDOR_CREDIT_MEMO",
                    "summary": f"Request factual refund or credit memo of {format_usd(rec_cents)} from {anchor.vendor_name} for duplicate payment on {anchor.invoice_number}.",
                    "params": {
                        "vendor_name": anchor.vendor_name,
                        "invoice_number": anchor.invoice_number,
                        "duplicate_amount": format_usd(rec_cents),
                    },
                },
            )
        )
        seq += 1

    # ==================================================================
    # Rule 2: AP_FUZZY_INVOICE_DUPLICATE
    # ==================================================================
    fuzzy_groups: Dict[Tuple[str, str, int], List[ApTransactionRecord]] = defaultdict(list)
    for tx in active_txs:
        if tx.record_id in claimed_dup_ids:
            continue
        root = _fuzzy_invoice_root(tx.invoice_number)
        if not root:
            continue
        fuzzy_groups[(_norm_vendor(tx), root, tx.amount_cents)].append(tx)

    for (v_norm, root, amt_cents), grp in sorted(fuzzy_groups.items()):
        if len(grp) < 2:
            continue
        ordered = sorted(grp, key=lambda t: (t.invoice_date, t.source_row_number))
        anchor = ordered[0]
        dups: List[ApTransactionRecord] = []
        for cand in ordered[1:]:
            if _is_distinct_shipment_or_branch(anchor, cand):
                suppressed_count += 1
                continue
            if _is_split_partial_payment_pair(anchor, cand, rules_v3):
                suppressed_count += 1
                continue
            if _is_recurring_or_milestone_pair(anchor, cand, rules_v3):
                suppressed_count += 1
                continue
            if abs((cand.invoice_date - anchor.invoice_date).days) > fuzzy_window_days:
                suppressed_count += 1
                continue
            dups.append(cand)
        if not dups:
            continue

        all_involved = [anchor] + dups
        for item in all_involved:
            claimed_dup_ids.add(item.record_id)
        rec_cents = amt_cents * len(dups)
        findings.append(
            RecoveryFinding(
                finding_id=f"RAM-V3-{seq:05d}",
                vector="V3_AP",
                rule_code="AP_FUZZY_INVOICE_DUPLICATE",
                severity="HIGH",
                confidence_bps=9600,
                title=(
                    f"Normalized/fuzzy duplicate AP invoices "
                    f"({', '.join(t.invoice_number for t in all_involved)}) for {anchor.vendor_name}"
                ),
                provider_or_vendor=anchor.vendor_name,
                account_or_entity=anchor.vendor_id,
                resource_or_reference_id=f"{anchor.invoice_number} / {dups[0].invoice_number}",
                period_start=min(t.invoice_date for t in all_involved).isoformat(),
                period_end=max(t.invoice_date for t in all_involved).isoformat(),
                billed_cents=amt_cents * len(all_involved),
                expected_cents=amt_cents,
                recoverable_cents=rec_cents,
                annualized_recoverable_cents=rec_cents,
                recovery_horizon="ONE_TIME_REFUND",
                source_rows=[t.source_row_number for t in all_involved],
                source_file=anchor.source_file,
                evidence={
                    "formula": (
                        f"Normalized invoice root '{root}' paid {len(all_involved)}x within "
                        f"{abs((dups[-1].invoice_date - anchor.invoice_date).days)} days for "
                        f"{format_usd(amt_cents)} each => {format_usd(rec_cents)} duplicate"
                    ),
                    "normalized_root": root,
                    "invoice_numbers": [t.invoice_number for t in all_involved],
                },
                remediation_action={
                    "kind": "VENDOR_CREDIT_MEMO",
                    "summary": f"Verify invoice variants {', '.join(t.invoice_number for t in all_involved)} with {anchor.vendor_name} and request {format_usd(rec_cents)} credit memo.",
                    "params": {
                        "vendor_name": anchor.vendor_name,
                        "invoice_numbers": [t.invoice_number for t in all_involved],
                        "duplicate_amount": format_usd(rec_cents),
                    },
                },
            )
        )
        seq += 1

    # ==================================================================
    # Rule 3: AP_DUAL_CHANNEL_DOUBLE_PAY (e.g., Card + ACH same vendor & amount)
    # ==================================================================
    dc_groups: Dict[Tuple[str, int], List[ApTransactionRecord]] = defaultdict(list)
    for tx in active_txs:
        if tx.record_id in claimed_dup_ids:
            continue
        dc_groups[(_norm_vendor(tx), tx.amount_cents)].append(tx)

    for (v_norm, amt_cents), grp in sorted(dc_groups.items()):
        if len(grp) < 2:
            continue
        ordered = sorted(grp, key=lambda t: ((t.payment_date or t.invoice_date), t.source_row_number))
        used_local: Set[str] = set()
        for i, first in enumerate(ordered):
            if first.record_id in used_local:
                continue
            for second in ordered[i + 1 :]:
                if second.record_id in used_local:
                    continue
                if first.payment_channel == second.payment_channel:
                    continue
                # Dual-channel requires at least one card/electronic channel mismatch (e.g. CARD vs ACH/WIRE/CHECK)
                ch_pair = {first.payment_channel, second.payment_channel}
                if not ("CARD" in ch_pair and bool(ch_pair & {"ACH", "WIRE", "CHECK"})):
                    continue
                if _is_distinct_shipment_or_branch(first, second):
                    suppressed_count += 1
                    continue
                if _is_split_partial_payment_pair(first, second, rules_v3):
                    suppressed_count += 1
                    continue
                if _is_recurring_or_milestone_pair(first, second, rules_v3):
                    suppressed_count += 1
                    continue
                d1 = first.payment_date or first.invoice_date
                d2 = second.payment_date or second.invoice_date
                if abs((d2 - d1).days) > dual_channel_window_days:
                    continue

                used_local.add(first.record_id)
                used_local.add(second.record_id)
                claimed_dup_ids.add(first.record_id)
                claimed_dup_ids.add(second.record_id)

                findings.append(
                    RecoveryFinding(
                        finding_id=f"RAM-V3-{seq:05d}",
                        vector="V3_AP",
                        rule_code="AP_DUAL_CHANNEL_DOUBLE_PAY",
                        severity="HIGH",
                        confidence_bps=9500,
                        title=(
                            f"Dual-channel double payment ({first.payment_channel} + {second.payment_channel}) "
                            f"to {first.vendor_name} for {format_usd(amt_cents)}"
                        ),
                        provider_or_vendor=first.vendor_name,
                        account_or_entity=first.vendor_id,
                        resource_or_reference_id=f"{first.invoice_number} / {second.invoice_number}",
                        period_start=min(d1, d2).isoformat(),
                        period_end=max(d1, d2).isoformat(),
                        billed_cents=amt_cents * 2,
                        expected_cents=amt_cents,
                        recoverable_cents=amt_cents,
                        annualized_recoverable_cents=amt_cents,
                        recovery_horizon="ONE_TIME_REFUND",
                        source_rows=[first.source_row_number, second.source_row_number],
                        source_file=first.source_file,
                        evidence={
                            "formula": (
                                f"Identical {format_usd(amt_cents)} paid via {first.payment_channel} ({d1.isoformat()}) "
                                f"and {second.payment_channel} ({d2.isoformat()}) within {abs((d2 - d1).days)} days"
                            ),
                            "channels": [first.payment_channel, second.payment_channel],
                            "invoice_numbers": [first.invoice_number, second.invoice_number],
                        },
                        remediation_action={
                            "kind": "VENDOR_CREDIT_MEMO",
                            "summary": f"Confirm dual-channel payment ({first.payment_channel} & {second.payment_channel}) with {first.vendor_name} and request {format_usd(amt_cents)} refund.",
                            "params": {
                                "vendor_name": first.vendor_name,
                                "channels": [first.payment_channel, second.payment_channel],
                                "duplicate_amount": format_usd(amt_cents),
                            },
                        },
                    )
                )
                seq += 1
                break

    # ==================================================================
    # Rule 4: AP_PO_CONTRACT_OVERCHARGE
    # ==================================================================
    if po_contracts:
        po_exact_idx: Dict[Tuple[str, str, str], PoContractRate] = {}
        po_vendor_sku_idx: Dict[Tuple[str, str], List[PoContractRate]] = defaultdict(list)
        for c in po_contracts:
            v_key = re.sub(r"[^a-z0-9]+", " ", (c.vendor_id or c.vendor_name).strip().lower()).strip()
            sku_key = c.item_sku.strip().upper()
            if c.po_number:
                po_exact_idx[(v_key, c.po_number.strip().upper(), sku_key)] = c
            po_vendor_sku_idx[(v_key, sku_key)].append(c)

        for tx in active_txs:
            if tx.unit_price_cents is None or not tx.item_sku or tx.quantity <= Decimal("0"):
                continue
            v_key = _norm_vendor(tx)
            sku_key = tx.item_sku.strip().upper()
            contract: Optional[PoContractRate] = None
            if tx.po_number:
                contract = po_exact_idx.get((v_key, tx.po_number.strip().upper(), sku_key))
            if contract is None:
                for cand in po_vendor_sku_idx.get((v_key, sku_key), []):
                    if cand.effective_start and tx.invoice_date < cand.effective_start:
                        continue
                    if cand.effective_end and tx.invoice_date > cand.effective_end:
                        continue
                    contract = cand
                    break
            if contract is None:
                continue
            if tx.unit_price_cents > contract.contract_unit_price_cents:
                delta_unit_usd = Decimal(tx.unit_price_cents - contract.contract_unit_price_cents) / Decimal(100)
                overcharge_cents = decimal_usd_to_cents(delta_unit_usd * tx.quantity)
                expected_cents = decimal_usd_to_cents(
                    (Decimal(contract.contract_unit_price_cents) / Decimal(100)) * tx.quantity
                )
                billed_line_cents = decimal_usd_to_cents(
                    (Decimal(tx.unit_price_cents) / Decimal(100)) * tx.quantity
                )
                if overcharge_cents > 0:
                    findings.append(
                        RecoveryFinding(
                            finding_id=f"RAM-V3-{seq:05d}",
                            vector="V3_AP",
                            rule_code="AP_PO_CONTRACT_OVERCHARGE",
                            severity="HIGH" if overcharge_cents >= 10000 else "MEDIUM",
                            confidence_bps=9900,
                            title=(
                                f"PO contract unit-price overcharge on {tx.vendor_name} "
                                f"invoice {tx.invoice_number} (SKU {tx.item_sku})"
                            ),
                            provider_or_vendor=tx.vendor_name,
                            account_or_entity=tx.po_number or tx.vendor_id,
                            resource_or_reference_id=f"{tx.invoice_number}:{tx.item_sku}",
                            period_start=tx.invoice_date.isoformat(),
                            period_end=tx.invoice_date.isoformat(),
                            billed_cents=billed_line_cents,
                            expected_cents=expected_cents,
                            recoverable_cents=overcharge_cents,
                            annualized_recoverable_cents=overcharge_cents,
                            recovery_horizon="ONE_TIME_REFUND",
                            source_rows=[tx.source_row_number],
                            source_file=tx.source_file,
                            evidence={
                                "formula": (
                                    f"SKU {tx.item_sku} qty {tx.quantity}: billed {format_usd(tx.unit_price_cents)}/unit vs "
                                    f"PO {contract.po_number} rate {format_usd(contract.contract_unit_price_cents)}/unit => "
                                    f"{format_usd(overcharge_cents)} overcharge"
                                ),
                                "po_number": contract.po_number,
                                "item_sku": tx.item_sku,
                                "quantity": str(tx.quantity),
                                "billed_unit_price_cents": tx.unit_price_cents,
                                "contract_unit_price_cents": contract.contract_unit_price_cents,
                            },
                            remediation_action={
                                "kind": "VENDOR_CREDIT_MEMO",
                                "summary": f"Request PO rate adjustment credit memo of {format_usd(overcharge_cents)} from {tx.vendor_name} referencing PO {contract.po_number}.",
                                "params": {
                                    "vendor_name": tx.vendor_name,
                                    "invoice_number": tx.invoice_number,
                                    "po_number": contract.po_number,
                                    "item_sku": tx.item_sku,
                                    "overcharge": format_usd(overcharge_cents),
                                },
                            },
                        )
                    )
                    seq += 1

    return findings, suppressed_count
