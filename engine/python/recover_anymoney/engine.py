"""Core deterministic 5-vector AuditEngine orchestrator."""

from __future__ import annotations

from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Sequence, Union

from .parsers import (
    detect_csv_dataset_kind,
    parse_ap_ledger_csv,
    parse_cloud_csv,
    parse_parcel_freight_csv,
    parse_po_contracts_csv,
    parse_saas_invoices_csv,
    parse_saas_seats_csv,
    parse_statutory_lines_csv,
)
from .rate_card_loader import RateCardLoader
from .schemas import (
    ApTransactionRecord,
    AuditReport,
    CloudUsageRecord,
    InvoiceLineRecord,
    ParcelShipmentRecord,
    PoContractRate,
    RecoveryFinding,
    SaasInvoiceRecord,
    SaasSeatRecord,
)
from .vectors import (
    evaluate_ap_vector,
    evaluate_cloud_vector,
    evaluate_freight_vector,
    evaluate_saas_vector,
    evaluate_statutory_vector,
)

ENGINE_VERSION = "2.0.0-gen2"


def load_shared_rules(rules_path: Optional[Path] = None) -> Dict[str, Any]:
    if rules_path is None:
        rules_path = Path(__file__).resolve().parents[2] / "shared_rules" / "rules.json"
    return json.loads(Path(rules_path).read_text(encoding="utf-8"))


class AuditEngine:
    """Deterministic 5-vector billing reconciliation engine."""

    def __init__(
        self,
        rate_cards: Optional[RateCardLoader] = None,
        rules: Optional[Dict[str, Any]] = None,
        rules_path: Optional[Path] = None,
    ) -> None:
        self.rules = rules if rules is not None else load_shared_rules(rules_path)
        self.rate_cards = rate_cards if rate_cards is not None else RateCardLoader(rules=self.rules)

    def audit_records(
        self,
        cloud_records: Sequence[CloudUsageRecord] = (),
        saas_seats: Sequence[SaasSeatRecord] = (),
        saas_invoices: Sequence[SaasInvoiceRecord] = (),
        ap_transactions: Sequence[ApTransactionRecord] = (),
        po_contracts: Sequence[PoContractRate] = (),
        parcel_shipments: Sequence[ParcelShipmentRecord] = (),
        statutory_lines: Sequence[InvoiceLineRecord] = (),
        input_files: Optional[List[Dict[str, Any]]] = None,
        total_rows_override: Optional[int] = None,
    ) -> AuditReport:
        t0 = time.perf_counter()

        all_findings: List[RecoveryFinding] = []
        suppressed = 0

        if cloud_records:
            f1, s1 = evaluate_cloud_vector(list(cloud_records), self.rate_cards, self.rules)
            all_findings.extend(f1)
            suppressed += s1

        if saas_seats or saas_invoices:
            f2, s2 = evaluate_saas_vector(list(saas_seats), list(saas_invoices), self.rules)
            all_findings.extend(f2)
            suppressed += s2

        if ap_transactions:
            f3, s3 = evaluate_ap_vector(list(ap_transactions), list(po_contracts), self.rules)
            all_findings.extend(f3)
            suppressed += s3

        if parcel_shipments:
            f4, s4 = evaluate_freight_vector(list(parcel_shipments), self.rate_cards, self.rules)
            all_findings.extend(f4)
            suppressed += s4

        if statutory_lines:
            f5, s5 = evaluate_statutory_vector(list(statutory_lines), self.rate_cards, self.rules)
            all_findings.extend(f5)
            suppressed += s5

        # Exact integer-cents aggregation (never float)
        vector_totals: Dict[str, int] = {
            "V1_CLOUD": 0,
            "V2_SAAS": 0,
            "V3_AP": 0,
            "V4_FREIGHT": 0,
            "V5_STATUTORY": 0,
        }
        rule_counts: Counter[str] = Counter()
        total_recoverable = 0
        total_annualized = 0

        for f in all_findings:
            vector_totals[f.vector] = vector_totals.get(f.vector, 0) + f.recoverable_cents
            rule_counts[f.rule_code] += 1
            total_recoverable += f.recoverable_cents
            total_annualized += f.annualized_recoverable_cents

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        total_rows = (
            total_rows_override
            if total_rows_override is not None
            else (
                len(cloud_records)
                + len(saas_seats)
                + len(saas_invoices)
                + len(ap_transactions)
                + len(po_contracts)
                + len(parcel_shipments)
                + len(statutory_lines)
            )
        )

        attestation = self.rules.get("compliance", {}).get("attestation_header", "")

        return AuditReport(
            engine_version=ENGINE_VERSION,
            generated_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            compliance_attestation=attestation,
            rate_card_provenance=self.rate_cards.get_provenance_summary(),
            input_files=input_files or [],
            total_rows_processed=total_rows,
            elapsed_ms=elapsed_ms,
            total_recoverable_cents=total_recoverable,
            total_annualized_recoverable_cents=total_annualized,
            vector_totals_cents=vector_totals,
            rule_counts=dict(sorted(rule_counts.items())),
            findings=all_findings,
            suppressed_count=suppressed,
        )

    def audit_files(self, file_paths: Sequence[Union[str, Path]]) -> AuditReport:
        """Auto-detect and audit one or more billing/invoice CSV files."""
        t0 = time.perf_counter()
        cloud_records: List[CloudUsageRecord] = []
        saas_seats: List[SaasSeatRecord] = []
        saas_invoices: List[SaasInvoiceRecord] = []
        ap_transactions: List[ApTransactionRecord] = []
        po_contracts: List[PoContractRate] = []
        parcel_shipments: List[ParcelShipmentRecord] = []
        statutory_lines: List[InvoiceLineRecord] = []

        input_meta: List[Dict[str, Any]] = []
        total_rows = 0

        for raw_p in file_paths:
            p = Path(raw_p)
            with p.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = csv.reader(fh)
                headers = next(reader, [])
            kind = detect_csv_dataset_kind(headers)
            size_bytes = p.stat().st_size

            if kind in {"aws_cur", "focus", "azure_cost", "gcp_billing"}:
                recs, cnt = parse_cloud_csv(p, kind)
                cloud_records.extend(recs)
            elif kind == "saas_seats":
                recs, cnt = parse_saas_seats_csv(p)
                saas_seats.extend(recs)
            elif kind == "saas_invoices":
                recs, cnt = parse_saas_invoices_csv(p)
                saas_invoices.extend(recs)
            elif kind == "ap_ledger":
                recs, cnt = parse_ap_ledger_csv(p)
                ap_transactions.extend(recs)
            elif kind == "po_contracts":
                recs, cnt = parse_po_contracts_csv(p)
                po_contracts.extend(recs)
            elif kind == "parcel_freight":
                recs, cnt = parse_parcel_freight_csv(p)
                parcel_shipments.extend(recs)
            elif kind == "statutory_lines":
                recs, cnt = parse_statutory_lines_csv(p)
                statutory_lines.extend(recs)
            else:
                cnt = 0

            total_rows += cnt
            input_meta.append(
                {
                    "file": p.name,
                    "detected_format": kind,
                    "rows": cnt,
                    "bytes": size_bytes,
                }
            )

        report = self.audit_records(
            cloud_records=cloud_records,
            saas_seats=saas_seats,
            saas_invoices=saas_invoices,
            ap_transactions=ap_transactions,
            po_contracts=po_contracts,
            parcel_shipments=parcel_shipments,
            statutory_lines=statutory_lines,
            input_files=input_meta,
            total_rows_override=total_rows,
        )
        # Include file I/O + parsing time in elapsed_ms
        report.elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return report
