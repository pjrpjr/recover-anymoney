"""Multi-MB Benchmark Runner — measures throughput, precision, recall, and FPR across >= 12 datasets."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Set, Tuple

# Ensure recover_anymoney package is importable
ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from benchmark_generator import generate_all_datasets
from recover_anymoney import AuditEngine, RateCardLoader, format_usd


def run_benchmarks(datasets_dir: Path | None = None, regenerate: bool = False) -> Dict[str, Any]:
    ds_dir = datasets_dir or (Path(__file__).resolve().parent / "datasets")
    manifest_path = ds_dir / "ground_truth_manifest.json"
    if regenerate or not manifest_path.is_file():
        manifest = generate_all_datasets(ds_dir)
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    loader = RateCardLoader()
    engine = AuditEngine(rate_cards=loader)

    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_rows = 0
    total_bytes = 0
    total_recoverable_cents = 0
    per_dataset_results: List[Dict[str, Any]] = []

    t_all_start = time.perf_counter()
    for ds in manifest["datasets"]:
        files = [ds_dir / ds["file"]] + [ds_dir / af for af in ds.get("aux_files", [])]
        t0 = time.perf_counter()
        report = engine.audit_files(files)
        dt_sec = time.perf_counter() - t0

        expected_pairs: Set[Tuple[str, str]] = {
            (g["rule_code"], g["ref"]) for g in ds["ground_truth"]
        }
        detected_pairs: Set[Tuple[str, str]] = {
            (f.rule_code, f.resource_or_reference_id) for f in report.findings
        }

        tp = len(expected_pairs & detected_pairs)
        fp = len(detected_pairs - expected_pairs)
        fn = len(expected_pairs - detected_pairs)

        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_rows += ds["rows"]
        total_bytes += ds["bytes"]
        total_recoverable_cents += report.total_recoverable_cents

        mb = ds["bytes"] / (1024 * 1024)
        per_dataset_results.append(
            {
                "file": ds["file"],
                "vector": ds["vector"],
                "size_mb": round(mb, 2),
                "rows": ds["rows"],
                "elapsed_sec": round(dt_sec, 3),
                "throughput_mb_sec": round(mb / max(dt_sec, 0.001), 2),
                "expected": len(expected_pairs),
                "detected": len(detected_pairs),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "recoverable_usd": format_usd(report.total_recoverable_cents),
                "fp_examples": sorted(list(detected_pairs - expected_pairs))[:5],
                "fn_examples": sorted(list(expected_pairs - detected_pairs))[:5],
            }
        )

    total_elapsed = time.perf_counter() - t_all_start
    precision = (total_tp / (total_tp + total_fp)) if (total_tp + total_fp) > 0 else 1.0
    recall = (total_tp / (total_tp + total_fn)) if (total_tp + total_fn) > 0 else 1.0
    # FPR measured against clean negative rows
    clean_rows = max(total_rows - (total_tp + total_fn), 1)
    fpr = total_fp / clean_rows
    total_mb = total_bytes / (1024 * 1024)

    summary = {
        "datasets_evaluated": len(per_dataset_results),
        "total_mb": round(total_mb, 2),
        "total_rows": total_rows,
        "total_elapsed_sec": round(total_elapsed, 3),
        "aggregate_throughput_mb_sec": round(total_mb / max(total_elapsed, 0.001), 2),
        "aggregate_rows_per_sec": int(total_rows / max(total_elapsed, 0.001)),
        "total_tp": total_tp,
        "total_fp": total_fp,
        "total_fn": total_fn,
        "precision_pct": round(precision * 100.0, 4),
        "recall_pct": round(recall * 100.0, 4),
        "fpr_pct": round(fpr * 100.0, 6),
        "total_recoverable_cents": total_recoverable_cents,
        "total_recoverable_usd": format_usd(total_recoverable_cents),
        "rate_card_provenance": loader.get_provenance_summary(),
        "per_dataset": per_dataset_results,
    }
    loader.close()

    results_path = ds_dir / "benchmark_results.json"
    results_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    regen = "--regenerate" in sys.argv
    res = run_benchmarks(regenerate=regen)
    print(json.dumps({k: v for k, v in res.items() if k != "per_dataset"}, indent=2))
    for d in res["per_dataset"]:
        print(
            f"  {d['file']:35s} {d['size_mb']:5.2f} MB | {d['rows']:6d} rows | "
            f"{d['elapsed_sec']:5.3f}s ({d['throughput_mb_sec']:5.1f} MB/s) | "
            f"TP={d['tp']} FP={d['fp']} FN={d['fn']} | {d['recoverable_usd']}"
        )
