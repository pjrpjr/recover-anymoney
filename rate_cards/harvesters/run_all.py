#!/usr/bin/env python3
"""Master reproducible runner for all Recover-AnyMoney live rate-card harvesters & bundle compiler."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run_step(script: str, extra: list[str] | None = None) -> None:
    cmd = [sys.executable, "-u", str(HERE / script)] + (extra or [])
    print(f"=== Running: {' '.join(cmd)} ===", flush=True)
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{script} exited with code {proc.returncode}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--aws-regions", default="us-east-1,us-west-2,eu-west-1")
    ap.add_argument("--azure-regions", default="eastus,westus2,westeurope")
    ap.add_argument("--skip-aws", action="store_true")
    ap.add_argument("--skip-azure", action="store_true")
    args = ap.parse_args()

    if not args.skip_aws:
        run_step(
            "harvest_aws.py",
            [
                "--regions",
                args.aws_regions,
                "--services",
                "AWSDataTransfer,AmazonS3,AmazonVPC,AmazonEFS,AmazonRDS,AmazonElastiCache",
                "--skip-savings-plans",
            ],
        )
        run_step(
            "harvest_aws.py",
            [
                "--regions",
                args.aws_regions.split(",")[0],
                "--services",
                "AmazonEC2",
                "--skip-savings-plans",
            ],
        )
    if not args.skip_azure:
        run_step("harvest_azure.py", ["--regions", args.azure_regions, "--workers", "3"])

    run_step("harvest_focus.py")
    run_step("harvest_cloudflare.py")
    run_step("harvest_statutory.py")
    run_step("build_bundle.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
