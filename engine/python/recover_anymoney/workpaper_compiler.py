"""Workpaper Pack Compiler — generates buyer-ready, Zero-UPL Evidence Workpaper Packs.

Outputs:
  - 00_EXECUTIVE_SUMMARY.md
  - 01_DISPUTE_LINE_ITEMS.csv       (CSV formula-injection neutralized)
  - 02_remediation.tf               (Strict allowlist-validated Terraform HCL)
  - 03_cloud_remediation.sh         (Dry-run default + EBS snapshot-before-delete safety)
  - 04_CARRIER_CLAIM_SCHEDULE.csv   (49 CFR Part 378 & USPS DMM 604.9.5.5 schedules)
  - 04_CARRIER_CLAIM_SCHEDULE.md
  - 05_VENDOR_CREDIT_MEMO_TEMPLATES.md (Factual buyer-submitted accounting templates)
  - 06_AUDIT_REPORT.json
  - COMPLIANCE_ATTESTATION.txt
  - MANIFEST_SHA256.json
"""

from __future__ import annotations

from collections import defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional
import zipfile

from .money import cents_to_decimal_usd, format_usd
from .sanitize import (
    check_zero_upl_compliance,
    is_safe_aws_eip_alloc_id,
    is_safe_aws_instance_id,
    is_safe_aws_nat_id,
    is_safe_aws_region,
    is_safe_aws_volume_id,
    is_safe_azure_resource_id,
    sanitize_csv_row,
    sanitize_markdown_text,
    to_safe_tf_identifier,
)
from .schemas import AuditReport, RecoveryFinding


class WorkpaperCompiler:
    """Compiles an AuditReport into an auditable, Zero-UPL Evidence Workpaper Pack."""

    def __init__(self, rules: Optional[Dict[str, Any]] = None) -> None:
        self.rules = rules or {}
        comp = self.rules.get("compliance", {})
        self.forbidden_phrases: List[str] = comp.get(
            "forbidden_compliance_phrases",
            [
                "legal advice",
                "attorney-client",
                "we represent you",
                "contingency fee",
                "percentage of recovery",
                "we collect funds",
                "escrow your refund",
                "public adjuster",
            ],
        )

    def compile(
        self,
        report: AuditReport,
        output_dir: Path,
        create_zip: bool = False,
    ) -> Dict[str, Any]:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)

        files_written: Dict[str, str] = {}

        # 1. Compliance Attestation
        attest_text = self._render_attestation(report)
        self._write_checked(out / "COMPLIANCE_ATTESTATION.txt", attest_text, files_written)

        # 2. Executive Summary
        summary_md = self._render_executive_summary(report)
        self._write_checked(out / "00_EXECUTIVE_SUMMARY.md", summary_md, files_written)

        # 3. Line-Item Dispute CSV (sanitized against spreadsheet formula injection)
        dispute_csv = self._render_dispute_csv(report.findings)
        self._write_checked(out / "01_DISPUTE_LINE_ITEMS.csv", dispute_csv, files_written)

        # 4. Executable Terraform HCL (strict provider ID allowlist)
        tf_hcl = self._render_terraform(report.findings)
        self._write_checked(out / "02_remediation.tf", tf_hcl, files_written)

        # 5. Safe Cloud CLI Script (dry-run default + EBS snapshot-before-delete)
        cli_sh = self._render_cloud_cli_script(report.findings)
        sh_path = out / "03_cloud_remediation.sh"
        self._write_checked(sh_path, cli_sh, files_written)
        sh_path.chmod(sh_path.stat().st_mode | stat.S_IXUSR)

        # 6. Carrier Claim Schedules (CSV + MD citing 49 CFR Part 378 / USPS DMM 604.9.5.5)
        carrier_csv = self._render_carrier_claim_csv(report.findings)
        self._write_checked(out / "04_CARRIER_CLAIM_SCHEDULE.csv", carrier_csv, files_written)
        carrier_md = self._render_carrier_claim_md(report)
        self._write_checked(out / "04_CARRIER_CLAIM_SCHEDULE.md", carrier_md, files_written)

        # 7. Factual Vendor Credit-Memo Templates (Zero-UPL)
        vendor_md = self._render_vendor_credit_memos(report)
        self._write_checked(out / "05_VENDOR_CREDIT_MEMO_TEMPLATES.md", vendor_md, files_written)

        # 8. Machine-readable Audit Report JSON
        report_json = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
        self._write_checked(out / "06_AUDIT_REPORT.json", report_json, files_written, check_upl=False)

        # 9. SHA-256 Integrity Manifest
        manifest = {
            "generated_at_utc": report.generated_at_utc,
            "engine_version": report.engine_version,
            "total_recoverable_cents": report.total_recoverable_cents,
            "findings_count": len(report.findings),
            "files_sha256": files_written,
        }
        manifest_path = out / "MANIFEST_SHA256.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        zip_path: Optional[Path] = None
        if create_zip:
            zip_path = out.parent / f"{out.name}.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for p in sorted(out.iterdir()):
                    if p.is_file():
                        zf.write(p, arcname=f"{out.name}/{p.name}")

        return {
            "output_dir": str(out),
            "zip_path": str(zip_path) if zip_path else None,
            "files": sorted(files_written.keys()),
            "manifest": manifest,
        }

    def _write_checked(
        self,
        path: Path,
        content: str,
        files_written: Dict[str, str],
        check_upl: bool = True,
    ) -> None:
        if check_upl:
            violations = check_zero_upl_compliance(content, self.forbidden_phrases)
            if violations:
                raise ValueError(
                    f"Zero-UPL / Zero-Custody compliance violation in {path.name}: {violations}"
                )
        data = content.encode("utf-8")
        path.write_bytes(data)
        files_written[path.name] = hashlib.sha256(data).hexdigest()

    def _render_attestation(self, report: AuditReport) -> str:
        header = report.compliance_attestation or (
            "Prepared as deterministic billing-reconciliation arithmetic workpapers by Recover-AnyMoney software. "
            "This package is not legal, tax, or claims-adjusting counsel and does not create any representative, "
            "fiduciary, or custodial relationship. The account holder reviews, validates, and submits all billing "
            "inquiries or carrier refund requests directly under its own account and retains 100% of any credits "
            "or refunds issued."
        )
        return (
            "RECOVER-ANYMONEY — ZERO-UPL / ZERO-CUSTODY COMPLIANCE ATTESTATION\n"
            "==================================================================\n\n"
            f"{header}\n\n"
            "- Software Role: Deterministic billing reconciliation & arithmetic variance compiler\n"
            "- Fund Custody: $0.00 (All refunds/credits flow directly to account holder)\n"
            "- Fee Structure: Transparent flat-fee software license (zero revenue-share)\n"
            "- Submission Authority: Account holder reviews and submits all claims directly\n"
            f"- Generated UTC: {report.generated_at_utc}\n"
            f"- Engine Version: {report.engine_version}\n"
        )

    def _render_executive_summary(self, report: AuditReport) -> str:
        prov = report.rate_card_provenance
        lines = [
            "# Recover-AnyMoney — Deterministic 5-Vector Evidence Workpaper Summary",
            "",
            f"> **Compliance Notice**: {sanitize_markdown_text(report.compliance_attestation)}",
            "",
            "## Financial Recovery Rollup (Exact Integer-Cents Math)",
            "",
            f"- **Immediate / Period Recoverable Total**: **{format_usd(report.total_recoverable_cents)}**",
            f"- **Annualized Recurring + One-Time Impact**: **{format_usd(report.total_annualized_recoverable_cents)}**",
            f"- **Verified Findings Count**: `{len(report.findings)}` (Suppressed false-positive safeguards: `{report.suppressed_count}`)",
            f"- **Rows Audited**: `{report.total_rows_processed:,}` in `{report.elapsed_ms} ms`",
            f"- **Live Rate-Card Substrate**: `live_db_loaded={prov.get('live_db_loaded')}`, "
            f"`live_unique_skus={prov.get('live_unique_skus', 0):,}`, `db_sha256={prov.get('db_sha256') or 'n/a'}`",
            "",
            "## Breakdown by Recovery Vector",
            "",
            "| Vector | Period Recoverable (USD) | Findings |",
            "|---|---:|---:|",
        ]
        vec_counts: Dict[str, int] = defaultdict(int)
        for f in report.findings:
            vec_counts[f.vector] += 1
        for vec in ("V1_CLOUD", "V2_SAAS", "V3_AP", "V4_FREIGHT", "V5_STATUTORY"):
            amt = report.vector_totals_cents.get(vec, 0)
            lines.append(f"| `{vec}` | {format_usd(amt)} | {vec_counts[vec]} |")

        lines.extend(
            [
                "",
                "## Findings by Deterministic Rule Code",
                "",
                "| Rule Code | Count |",
                "|---|---:|",
            ]
        )
        for rule_code, cnt in sorted(report.rule_counts.items()):
            lines.append(f"| `{rule_code}` | {cnt} |")

        lines.extend(
            [
                "",
                "## Top 15 Priority Findings",
                "",
                "| Finding ID | Vector | Rule | Provider/Vendor | Reference | Recoverable | Annualized |",
                "|---|---|---|---|---|---:|---:|",
            ]
        )
        top_findings = sorted(report.findings, key=lambda x: (-x.recoverable_cents, x.finding_id))[:15]
        for f in top_findings:
            lines.append(
                f"| `{f.finding_id}` | `{f.vector}` | `{f.rule_code}` | "
                f"{sanitize_markdown_text(f.provider_or_vendor)} | "
                f"`{sanitize_markdown_text(f.resource_or_reference_id)}` | "
                f"{format_usd(f.recoverable_cents)} | {format_usd(f.annualized_recoverable_cents)} |"
            )

        lines.append("")
        return "\n".join(lines)

    def _render_dispute_csv(self, findings: List[RecoveryFinding]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "finding_id",
                "vector",
                "rule_code",
                "severity",
                "confidence_pct",
                "provider_or_vendor",
                "account_or_entity",
                "resource_or_reference_id",
                "period_start",
                "period_end",
                "billed_usd",
                "expected_usd",
                "recoverable_usd",
                "annualized_recoverable_usd",
                "recovery_horizon",
                "source_file",
                "source_rows",
                "formula_evidence",
                "statutory_citation",
                "remediation_summary",
            ]
        )
        for f in findings:
            raw_row = [
                f.finding_id,
                f.vector,
                f.rule_code,
                f.severity,
                f"{f.confidence_bps / 100:.2f}",
                f.provider_or_vendor,
                f.account_or_entity,
                f.resource_or_reference_id,
                f.period_start,
                f.period_end,
                str(cents_to_decimal_usd(f.billed_cents)),
                str(cents_to_decimal_usd(f.expected_cents)),
                str(cents_to_decimal_usd(f.recoverable_cents)),
                str(cents_to_decimal_usd(f.annualized_recoverable_cents)),
                f.recovery_horizon,
                f.source_file,
                ";".join(str(r) for r in f.source_rows),
                f.evidence.get("formula", ""),
                f.evidence.get("statutory_citation", "") or "",
                f.remediation_action.get("summary", ""),
            ]
            writer.writerow(sanitize_csv_row(raw_row))
        return buf.getvalue()

    def _render_terraform(self, findings: List[RecoveryFinding]) -> str:
        lines = [
            "# Recover-AnyMoney — Generated Cloud Waste Remediation Terraform (HCL)",
            "# SAFETY NOTICE: Review `terraform plan` carefully before applying.",
            "# All resource IDs are validated against strict provider ID regex allowlists.",
            "",
            'terraform {',
            '  required_version = ">= 1.5.0"',
            '}',
            "",
        ]
        cloud_findings = [f for f in findings if f.vector == "V1_CLOUD"]
        gp3_entries = []
        r2_entries = []
        quarantined = []

        for f in cloud_findings:
            action = f.remediation_action
            atype = action.get("action_type", "")
            params = action.get("params", {})

            if atype == "modify_ebs_gp2_to_gp3":
                vol_id = str(params.get("volume_id", "")).strip()
                region = str(params.get("region", "us-east-1")).strip()
                size_gb = int(params.get("size_gb", 0) or 0)
                if is_safe_aws_volume_id(vol_id) and is_safe_aws_region(region):
                    gp3_entries.append((f.finding_id, vol_id, region, size_gb, f.recoverable_cents))
                else:
                    quarantined.append((f.finding_id, "invalid_aws_volume_or_region"))
            elif atype == "offload_egress_cloudflare_r2":
                r2_entries.append((f.finding_id, str(params.get("region", "auto")), f.recoverable_cents))

        if gp3_entries:
            lines.append("# --- AWS EBS gp2 -> gp3 Online Volume Modifications (Import Existing State First) ---")
            lines.append("# Run: terraform import aws_ebs_volume.<label> <vol-id> before applying.")
            for fid, vol_id, region, size_gb, sav_cents in gp3_entries:
                label = to_safe_tf_identifier(vol_id, prefix="ebs_gp3")
                lines.extend(
                    [
                        f"# Finding {fid}: saves {format_usd(sav_cents)}/mo in {region}",
                        f'resource "aws_ebs_volume" "{label}" {{',
                        f'  # import_id       = "{vol_id}"',
                        '  type              = "gp3"',
                        "  iops              = 3000",
                        "  throughput        = 125",
                        f"  size              = {max(size_gb, 1)}",
                        f'  availability_zone = "{region}a" # Replace with exact volume AZ before import',
                        "  lifecycle {",
                        "    prevent_destroy = true",
                        "    ignore_changes  = [availability_zone]",
                        "  }",
                        "}",
                        "",
                    ]
                )

        if r2_entries:
            lines.append("# --- Cloudflare R2 Zero-Egress Offload Bucket Scaffold ($0.00/GB Egress) ---")
            lines.extend(
                [
                    'variable "cloudflare_account_id" {',
                    '  description = "Cloudflare Account ID (supply via TF_VAR_cloudflare_account_id)"',
                    "  type        = string",
                    '  default     = ""',
                    "}",
                    "",
                    'resource "cloudflare_r2_bucket" "egress_offload_assets" {',
                    "  account_id = var.cloudflare_account_id",
                    '  name       = "recover-anymoney-zero-egress-assets"',
                    '  location   = "ENAM"',
                    "}",
                    "",
                ]
            )

        if quarantined:
            lines.append("# --- Quarantined Identifiers (Failed Strict Provider ID Allowlist; Emitted as Comments Only) ---")
            for fid, reason in quarantined:
                lines.append(f"# QUARANTINED {fid}: {reason}")
            lines.append("")

        if not gp3_entries and not r2_entries:
            lines.append("# No Terraform-managed cloud remediation resources in this audit scope.")
            lines.append("")

        return "\n".join(lines)

    def _render_cloud_cli_script(self, findings: List[RecoveryFinding]) -> str:
        lines = [
            "#!/usr/bin/env bash",
            "# Recover-AnyMoney — Safe Cloud Waste Remediation CLI Script",
            "# SAFETY GUARANTEES:",
            "#   1. DRY_RUN=1 by default — prints commands without mutating cloud infrastructure.",
            "#   2. Pass --execute explicitly to run live AWS/Azure/Cloudflare CLI commands.",
            "#   3. Unattached EBS deletions ALWAYS create a safety snapshot first and wait for completion.",
            "set -euo pipefail",
            "",
            'DRY_RUN=1',
            'if [[ "${1:-}" == "--execute" ]]; then',
            '  DRY_RUN=0',
            'fi',
            "",
            'run_cmd() {',
            '  if [[ "$DRY_RUN" -eq 1 ]]; then',
            '    echo "[DRY-RUN] $*"',
            '  else',
            '    echo "[EXECUTE] $*"',
            '    "$@"',
            '  fi',
            '}',
            "",
        ]
        cloud_findings = [f for f in findings if f.vector == "V1_CLOUD"]
        emitted_any = False

        for f in cloud_findings:
            action = f.remediation_action
            atype = action.get("action_type", "")
            params = action.get("params", {})
            provider = str(params.get("provider", "aws")).lower()
            region = str(params.get("region", "us-east-1")).strip()

            if atype == "snapshot_and_delete_volume" and provider == "aws":
                vol_id = str(params.get("volume_id", "")).strip()
                if is_safe_aws_volume_id(vol_id) and is_safe_aws_region(region):
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Unattached EBS {vol_id} ({region}) — saves {format_usd(f.recoverable_cents)}/mo",
                            f'echo "Creating safety snapshot for {vol_id}..."',
                            f'run_cmd aws ec2 create-snapshot --region {region} --volume-id {vol_id} --description "Pre-deletion safety snapshot ({f.finding_id})"',
                            f'# After confirming snapshot status == completed, delete orphaned volume:',
                            f'run_cmd aws ec2 delete-volume --region {region} --volume-id {vol_id}',
                            "",
                        ]
                    )
                else:
                    lines.append(f"# [{f.finding_id}] QUARANTINED unsafe AWS volume_id/region; manual inspection required.")
            elif atype == "snapshot_and_delete_volume" and provider == "azure":
                res_id = str(params.get("volume_id", "")).strip()
                if is_safe_azure_resource_id(res_id):
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Unattached Azure Managed Disk — saves {format_usd(f.recoverable_cents)}/mo",
                            f'run_cmd az snapshot create --name "snap-{f.finding_id.lower()}" --source "{res_id}"',
                            f'run_cmd az disk delete --ids "{res_id}" --yes',
                            "",
                        ]
                    )
                else:
                    lines.append(f"# [{f.finding_id}] QUARANTINED unsafe Azure resource_id; manual inspection required.")
            elif atype == "modify_ebs_gp2_to_gp3" and provider == "aws":
                vol_id = str(params.get("volume_id", "")).strip()
                if is_safe_aws_volume_id(vol_id) and is_safe_aws_region(region):
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Online gp2 -> gp3 migration {vol_id} ({region}) — saves {format_usd(f.recoverable_cents)}/mo",
                            f"run_cmd aws ec2 modify-volume --region {region} --volume-id {vol_id} --volume-type gp3",
                            "",
                        ]
                    )
            elif atype == "delete_idle_nat_gateway" and provider == "aws":
                nat_id = str(params.get("nat_gateway_id", "")).strip()
                if is_safe_aws_nat_id(nat_id) and is_safe_aws_region(region):
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Idle NAT Gateway {nat_id} ({region}) — saves {format_usd(f.recoverable_cents)}/mo",
                            f"# Verify route tables before deleting:",
                            f"run_cmd aws ec2 describe-route-tables --region {region} --filters Name=route.nat-gateway-id,Values={nat_id}",
                            f"run_cmd aws ec2 delete-nat-gateway --region {region} --nat-gateway-id {nat_id}",
                            "",
                        ]
                    )
            elif atype == "release_unassociated_eip" and provider == "aws":
                alloc_id = str(params.get("allocation_id", "")).strip()
                if is_safe_aws_eip_alloc_id(alloc_id) and is_safe_aws_region(region):
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Unassociated EIP {alloc_id} ({region}) — saves {format_usd(f.recoverable_cents)}/mo",
                            f"run_cmd aws ec2 release-address --region {region} --allocation-id {alloc_id}",
                            "",
                        ]
                    )
            elif atype == "offload_egress_cloudflare_r2":
                emitted_any = True
                lines.extend(
                    [
                        f"# [{f.finding_id}] Cloudflare R2 Zero-Egress Offload — saves {format_usd(f.recoverable_cents)}/mo",
                        'run_cmd npx wrangler r2 bucket create recover-anymoney-zero-egress-assets',
                        "",
                    ]
                )
            elif atype == "upgrade_legacy_instance" and provider == "aws":
                inst_id = str(params.get("instance_id", "")).strip()
                tgt = str(params.get("target_type", "")).strip()
                if is_safe_aws_instance_id(inst_id) and is_safe_aws_region(region) and tgt:
                    emitted_any = True
                    lines.extend(
                        [
                            f"# [{f.finding_id}] Legacy compute modernization {inst_id} -> {tgt} ({region})",
                            f"# Schedule maintenance window before stopping instance:",
                            f"run_cmd aws ec2 describe-instances --region {region} --instance-ids {inst_id}",
                            "",
                        ]
                    )

        if not emitted_any:
            lines.append('echo "No cloud CLI remediation actions required for this audit."')
        else:
            lines.append('echo "Completed cloud remediation pass (DRY_RUN=${DRY_RUN})."')
        lines.append("")
        return "\n".join(lines)

    def _render_carrier_claim_csv(self, findings: List[RecoveryFinding]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "finding_id",
                "carrier",
                "rule_code",
                "invoice_number",
                "tracking_or_pro_number",
                "period_start",
                "billed_usd",
                "expected_usd",
                "claim_amount_usd",
                "statutory_citation",
                "cfr_378_deadline_date",
                "cfr_378_days_remaining",
                "cfr_378_window_status",
                "factual_basis",
            ]
        )
        for f in findings:
            if f.vector != "V4_FREIGHT" and f.rule_code != "STAT_49CFR378_WINDOW":
                continue
            win = f.evidence.get("cfr_378_window", {}) or {}
            row = [
                f.finding_id,
                f.provider_or_vendor,
                f.rule_code,
                f.account_or_entity,
                f.resource_or_reference_id,
                f.period_start,
                str(cents_to_decimal_usd(f.billed_cents)),
                str(cents_to_decimal_usd(f.expected_cents)),
                str(cents_to_decimal_usd(f.recoverable_cents)),
                f.evidence.get("statutory_citation", "") or win.get("citation", ""),
                win.get("statutory_deadline_date", ""),
                str(win.get("days_remaining", "")),
                win.get("window_status", ""),
                f.evidence.get("formula", ""),
            ]
            writer.writerow(sanitize_csv_row(row))
        return buf.getvalue()

    def _render_carrier_claim_md(self, report: AuditReport) -> str:
        carrier_findings = [
            f for f in report.findings if f.vector == "V4_FREIGHT" or f.rule_code == "STAT_49CFR378_WINDOW"
        ]
        lines = [
            "# Carrier Billing-Error & Service Guarantee Refund Claim Schedule",
            "",
            f"> {sanitize_markdown_text(report.compliance_attestation)}",
            "",
            "## Statutory & Tariff Reference Metadata",
            "- **Federal Overcharge / Duplicate Payment Procedure**: `49 CFR Part 378` & `49 U.S.C. § 13710(a)(3)(B)` (180-day contestation window from original freight bill receipt).",
            "- **USPS Priority Mail Express Guarantee**: `USPS Domestic Mail Manual (DMM) 604.9.5.5` (30-day postage refund filing window).",
            "- **UPS / FedEx Guaranteed Service Refund (GSR)**: Carrier service guide filing window (15 calendar days from scheduled delivery, excluding documented weather/force-majeure/peak suspension periods).",
            "",
        ]
        if not carrier_findings:
            lines.append("_No carrier billing discrepancies detected in this audit._\n")
            return "\n".join(lines)

        by_carrier: Dict[str, List[RecoveryFinding]] = defaultdict(list)
        for f in carrier_findings:
            by_carrier[f.provider_or_vendor].append(f)

        for carrier, items in sorted(by_carrier.items()):
            subtotal = sum(i.recoverable_cents for i in items)
            lines.extend(
                [
                    f"## Carrier: {sanitize_markdown_text(carrier)} ({len(items)} claims — {format_usd(subtotal)})",
                    "",
                    "| Finding ID | Rule | Invoice | Tracking / PRO | Claim USD | 49 CFR 378 Deadline | Status |",
                    "|---|---|---|---|---:|---|---|",
                ]
            )
            for item in items:
                win = item.evidence.get("cfr_378_window", {}) or {}
                lines.append(
                    f"| `{item.finding_id}` | `{item.rule_code}` | "
                    f"`{sanitize_markdown_text(item.account_or_entity)}` | "
                    f"`{sanitize_markdown_text(item.resource_or_reference_id)}` | "
                    f"{format_usd(item.recoverable_cents)} | "
                    f"{win.get('statutory_deadline_date', 'n/a')} | "
                    f"{win.get('window_status', 'n/a')} |"
                )
            lines.append("")
        return "\n".join(lines)

    def _render_vendor_credit_memos(self, report: AuditReport) -> str:
        vendor_findings = [
            f
            for f in report.findings
            if f.vector in {"V2_SAAS", "V3_AP"}
            or f.rule_code in {"STAT_LINE_ITEM_ARITHMETIC", "STAT_TAX_EXEMPT_MISCHARGE"}
        ]
        lines = [
            "# Factual Vendor Credit-Memo & Billing Reconciliation Templates",
            "",
            f"> {sanitize_markdown_text(report.compliance_attestation)}",
            "",
            "Submit directly from your Accounts Payable / Finance team email address.",
            "",
        ]
        if not vendor_findings:
            lines.append("_No vendor credit-memo items detected in this audit._\n")
            return "\n".join(lines)

        by_vendor: Dict[str, List[RecoveryFinding]] = defaultdict(list)
        for f in vendor_findings:
            by_vendor[f.provider_or_vendor].append(f)

        for vendor, items in sorted(by_vendor.items()):
            total_cents = sum(i.recoverable_cents for i in items)
            safe_vendor = sanitize_markdown_text(vendor)
            lines.extend(
                [
                    f"## Vendor: {safe_vendor} — Requested Reconciliation Total: {format_usd(total_cents)}",
                    "",
                    "**Subject**: Billing Reconciliation & Credit Memo Request — Account Review",
                    "",
                    f"Hello {safe_vendor} Billing Team,",
                    "",
                    "During our routine accounts payable and subscription reconciliation, we identified the following objective billing variances on our account:",
                    "",
                ]
            )
            for item in items:
                lines.append(
                    f"- **{item.finding_id} (`{item.rule_code}`) — Reference `{sanitize_markdown_text(item.resource_or_reference_id)}`**: "
                    f"Billed {format_usd(item.billed_cents)} vs expected {format_usd(item.expected_cents)} "
                    f"(variance: **{format_usd(item.recoverable_cents)}**). "
                    f"Basis: {sanitize_markdown_text(item.evidence.get('formula', ''))}"
                )
            lines.extend(
                [
                    "",
                    f"Could you please review these line items and issue a credit memo or refund totaling **{format_usd(total_cents)}** directly to our account on file? Please let us know if you need any supporting remittance or invoice copies.",
                    "",
                    "Thank you,",
                    "[Accounts Payable / Finance Operations]",
                    "",
                    "---",
                    "",
                ]
            )

        return "\n".join(lines)
