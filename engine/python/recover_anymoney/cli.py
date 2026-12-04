"""Command-line interface for Recover-AnyMoney deterministic 5-vector engine."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from .engine import AuditEngine
from .money import format_usd
from .rate_card_loader import RateCardLoader
from .workpaper_compiler import WorkpaperCompiler


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recover_anymoney",
        description="Deterministic 5-Vector Billing Reconciliation & Workpaper Pack Engine (Zero-UPL / Zero-Custody)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit one or more billing/invoice CSV files")
    p_audit.add_argument("files", nargs="+", help="Input CSV files (CUR, FOCUS, Azure, GCP, SaaS, AP, Parcel, Invoices)")
    p_audit.add_argument("--db", default=None, help="Optional path to rate_cards.db")
    p_audit.add_argument("--workpaper-dir", default=None, help="Optional output directory to compile full Workpaper Pack")
    p_audit.add_argument("--zip", action="store_true", help="Also emit zip archive of Workpaper Pack")
    p_audit.add_argument("--json-out", default=None, help="Optional path to save AuditReport JSON")

    p_rates = sub.add_parser("rate-info", help="Print loaded official rate-card database provenance & SKU counts")
    p_rates.add_argument("--db", default=None, help="Optional path to rate_cards.db")

    args = parser.parse_args(argv)

    if args.command == "rate-info":
        loader = RateCardLoader(db_path=Path(args.db) if args.db else None)
        print(json.dumps(loader.get_provenance_summary(), indent=2, sort_keys=True))
        loader.close()
        return 0

    if args.command == "audit":
        loader = RateCardLoader(db_path=Path(args.db) if args.db else None)
        engine = AuditEngine(rate_cards=loader)
        report = engine.audit_files(args.files)

        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

        if args.workpaper_dir:
            compiler = WorkpaperCompiler(rules=engine.rules)
            compiler.compile(report, Path(args.workpaper_dir), create_zip=args.zip)

        summary = {
            "engine_version": report.engine_version,
            "rows_processed": report.total_rows_processed,
            "elapsed_ms": report.elapsed_ms,
            "findings_count": len(report.findings),
            "suppressed_count": report.suppressed_count,
            "total_recoverable_usd": format_usd(report.total_recoverable_cents),
            "total_annualized_usd": format_usd(report.total_annualized_recoverable_cents),
            "vector_totals_usd": {k: format_usd(v) for k, v in report.vector_totals_cents.items()},
            "rule_counts": report.rule_counts,
            "live_db_loaded": report.rate_card_provenance.get("live_db_loaded"),
            "live_unique_skus": report.rate_card_provenance.get("live_unique_skus"),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        loader.close()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
