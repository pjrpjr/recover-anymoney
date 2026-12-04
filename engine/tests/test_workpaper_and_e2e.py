"""Core tests for WorkpaperCompiler, sanitization, Zero-UPL compliance, and E2E CLI."""

from __future__ import annotations

import csv
from datetime import date, datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ENGINE_PY = Path(__file__).resolve().parents[1] / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, WorkpaperCompiler, load_shared_rules
from recover_anymoney.sanitize import check_zero_upl_compliance, contains_raw_xss
from recover_anymoney.schemas import (
    ApTransactionRecord,
    CloudUsageRecord,
    ParcelShipmentRecord,
)


class TestWorkpaperAndE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = load_shared_rules()
        self.engine = AuditEngine(rules=self.rules)
        self.compiler = WorkpaperCompiler(rules=self.rules)

    def tearDown(self) -> None:
        self.engine.rate_cards.close()

    def _sample_multi_vector_report(self):
        cloud = [
            CloudUsageRecord(
                "c:2", "aws", "aws_cur", "acct-1", "vol-0123456789abcdef0", "orphan",
                "AmazonEC2", "EBS:VolumeUsage.gp3", "CreateVolume", "SKU1", "us-east-1",
                "", "gp3", "OnDemand", "Usage", Decimal("500"), "GB-Mo",
                Decimal("40.00"), Decimal("40.00"), Decimal("40.00"),
                datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc),
                attachment_state="unattached", unattached_days=30, source_file="cur.csv", source_row_number=2,
            ),
            CloudUsageRecord(
                "c:3", "aws", "aws_cur", "acct-1", "vol-0abcdef0123456789", "legacy-gp2",
                "AmazonEC2", "EBS:VolumeUsage.gp2", "CreateVolume", "SKU2", "us-east-1",
                "", "gp2", "OnDemand", "Usage", Decimal("1000"), "GB-Mo",
                Decimal("100.00"), Decimal("100.00"), Decimal("100.00"),
                datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc),
                attachment_state="attached", source_file="cur.csv", source_row_number=3,
            ),
            CloudUsageRecord(
                "c:4", "aws", "aws_cur", "acct-1", "egress-1", "cdn-origin",
                "AWSDataTransfer", "USE1-DataTransfer-Out-Bytes", "GetObject", "SKU3", "us-east-1",
                "", "", "OnDemand", "Usage", Decimal("5000"), "GB",
                Decimal("450.00"), Decimal("450.00"), Decimal("450.00"),
                datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc),
                source_file="cur.csv", source_row_number=4,
            ),
        ]
        ap = [
            ApTransactionRecord("a:2", "V1", "VendorA", "INV-1", date(2026, 10, 5), date(2026, 10, 6), None, 50000, source_file="ap.csv", source_row_number=2),
            ApTransactionRecord("a:3", "V1", "VendorA", "INV-1", date(2026, 10, 5), date(2026, 10, 8), None, 50000, source_file="ap.csv", source_row_number=3),
        ]
        freight = [
            ParcelShipmentRecord(
                "f:2", "USPS", "INV-USPS-1", date(2026, 10, 18), "94055110001", "Priority Mail Express",
                date(2026, 10, 14), datetime(2026, 10, 15, 18, 0, tzinfo=timezone.utc),
                datetime(2026, 10, 16, 10, 0, tzinfo=timezone.utc), "NONE", "delivered",
                date(2026, 10, 14), Decimal("2"), Decimal("2"), charge_type="FREIGHT",
                billed_cents=3400, audit_as_of_date=date(2026, 10, 22), source_file="usps.csv", source_row_number=2,
            )
        ]
        return self.engine.audit_records(cloud_records=cloud, ap_transactions=ap, parcel_shipments=freight)

    def test_compile_full_workpaper_pack_and_zip(self) -> None:
        report = self._sample_multi_vector_report()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "pack_01"
            res = self.compiler.compile(report, out_dir, create_zip=True)
            expected_files = {
                "00_EXECUTIVE_SUMMARY.md",
                "01_DISPUTE_LINE_ITEMS.csv",
                "02_remediation.tf",
                "03_cloud_remediation.sh",
                "04_CARRIER_CLAIM_SCHEDULE.csv",
                "04_CARRIER_CLAIM_SCHEDULE.md",
                "05_VENDOR_CREDIT_MEMO_TEMPLATES.md",
                "06_AUDIT_REPORT.json",
                "COMPLIANCE_ATTESTATION.txt",
            }
            self.assertEqual(set(res["files"]), expected_files)
            self.assertTrue((out_dir / "MANIFEST_SHA256.json").is_file())
            self.assertTrue(Path(res["zip_path"]).is_file())
            with zipfile.ZipFile(res["zip_path"]) as zf:
                names = {Path(n).name for n in zf.namelist()}
                self.assertTrue(expected_files.issubset(names))

    def test_csv_formula_injection_and_xss_neutralization(self) -> None:
        malicious_ap = [
            ApTransactionRecord("a:2", "V1", "=cmd|' /C calc'!A0", "+1+1", date(2026, 10, 5), date(2026, 10, 6), None, 20000, source_file="ap.csv", source_row_number=2),
            ApTransactionRecord("a:3", "V1", "=cmd|' /C calc'!A0", "+1+1", date(2026, 10, 5), date(2026, 10, 7), None, 20000, source_file="ap.csv", source_row_number=3),
            ApTransactionRecord("a:4", "V2", "<img src=x onerror=alert(1)>", "@SUM(A1:A5)", date(2026, 10, 5), date(2026, 10, 6), None, 15000, source_file="ap.csv", source_row_number=4),
            ApTransactionRecord("a:5", "V2", "<img src=x onerror=alert(1)>", "@SUM(A1:A5)", date(2026, 10, 5), date(2026, 10, 7), None, 15000, source_file="ap.csv", source_row_number=5),
        ]
        rep = self.engine.audit_records(ap_transactions=malicious_ap)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "sec_pack"
            self.compiler.compile(rep, out_dir)
            with (out_dir / "01_DISPUTE_LINE_ITEMS.csv").open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 2)
            for row in rows:
                for col in ("provider_or_vendor", "resource_or_reference_id"):
                    val = row[col]
                    self.assertFalse(
                        val.startswith(("=", "+", "@")),
                        f"Unneutralized CSV formula cell in {col}: {val!r}",
                    )
            md_vendor = (out_dir / "05_VENDOR_CREDIT_MEMO_TEMPLATES.md").read_text(encoding="utf-8")
            md_exec = (out_dir / "00_EXECUTIVE_SUMMARY.md").read_text(encoding="utf-8")
            self.assertFalse(contains_raw_xss(md_vendor))
            self.assertFalse(contains_raw_xss(md_exec))
            self.assertIn("&lt;img", md_vendor)

    def test_terraform_and_cli_script_injection_quarantine_and_snapshot_safety(self) -> None:
        cloud = [
            # Valid unattached volume -> must emit snapshot BEFORE delete + DRY_RUN=1 default
            CloudUsageRecord(
                "c:2", "aws", "aws_cur", "acct-1", "vol-0123456789abcdef0", "orphan",
                "AmazonEC2", "EBS:VolumeUsage.gp3", "CreateVolume", "SKU1", "us-east-1",
                "", "gp3", "OnDemand", "Usage", Decimal("500"), "GB-Mo",
                Decimal("40.00"), Decimal("40.00"), Decimal("40.00"),
                datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc),
                attachment_state="unattached", unattached_days=30,
            ),
            # Malicious volume ID injection payload -> must be QUARANTINED, never executed!
            CloudUsageRecord(
                "c:3", "aws", "aws_cur", "acct-1", "vol-123; rm -rf /", "evil",
                "AmazonEC2", "EBS:VolumeUsage.gp2", "CreateVolume", "SKU2", "us-east-1",
                "", "gp2", "OnDemand", "Usage", Decimal("500"), "GB-Mo",
                Decimal("50.00"), Decimal("50.00"), Decimal("50.00"),
                datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc),
                attachment_state="attached",
            ),
        ]
        rep = self.engine.audit_records(cloud_records=cloud)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "tf_pack"
            self.compiler.compile(rep, out_dir)
            sh_text = (out_dir / "03_cloud_remediation.sh").read_text(encoding="utf-8")
            tf_text = (out_dir / "02_remediation.tf").read_text(encoding="utf-8")
            self.assertIn("DRY_RUN=1", sh_text)
            self.assertLess(sh_text.index("create-snapshot"), sh_text.index("delete-volume"))
            self.assertNotIn("rm -rf /", sh_text)
            self.assertNotIn("rm -rf /", tf_text)
            self.assertIn("QUARANTINED", tf_text)

    def test_zero_upl_zero_custody_compliance_across_all_outputs(self) -> None:
        report = self._sample_multi_vector_report()
        forbidden = self.rules["compliance"]["forbidden_compliance_phrases"]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "upl_pack"
            self.compiler.compile(report, out_dir)
            for p in out_dir.iterdir():
                if p.suffix in {".md", ".txt", ".csv", ".tf", ".sh"}:
                    txt = p.read_text(encoding="utf-8")
                    self.assertEqual(check_zero_upl_compliance(txt, forbidden), [], f"UPL hit in {p.name}")

    def test_cli_end_to_end_audit_and_workpaper(self) -> None:
        ds = Path(__file__).resolve().parent / "datasets" / "12_statutory_invoices_cfr378.csv"
        if not ds.is_file():
            self.skipTest("Benchmark dataset not generated yet")
        with tempfile.TemporaryDirectory() as tmp:
            wp_dir = Path(tmp) / "cli_wp"
            proc = subprocess.run(
                [
                    sys.executable, "-m", "recover_anymoney.cli", "audit",
                    str(ds), "--workpaper-dir", str(wp_dir),
                ],
                cwd=str(ENGINE_PY),
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["findings_count"], 30)
            self.assertTrue((wp_dir / "00_EXECUTIVE_SUMMARY.md").is_file())


if __name__ == "__main__":
    unittest.main()
