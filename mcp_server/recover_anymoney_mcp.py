"""Recover-AnyMoney Authoritative Stdio MCP Server (JSON-RPC 2.0).

Exposes 5 security-hardened tools backed by `v2.0.0-gen2` Python engine & live 181,769-SKU SQLite DB:
  1. `audit_billing_csv`
  2. `lookup_official_rate_card`
  3. `compile_workpaper_pack`
  4. `generate_remediation_terraform`
  5. `creem_checkout_and_webhook`

Zero shell execution (`subprocess` / `os.system` never called). Strict path confinement enforced.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

EXP_ROOT = Path(__file__).resolve().parents[1]
ENGINE_PY = EXP_ROOT / "engine" / "python"
if str(ENGINE_PY) not in sys.path:
    sys.path.insert(0, str(ENGINE_PY))

from recover_anymoney import AuditEngine, RateCardLoader, WorkpaperCompiler, format_usd, load_shared_rules

from .creem_adapter import CreemAdapter, TIER_CATALOG, verify_redirect_signature
from .security import (
    SecurityError,
    resolve_safe_input_path,
    resolve_safe_output_dir,
    validate_provider,
    validate_region,
    validate_rule_code,
    validate_sku_token,
    validate_tier,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "recover-anymoney-mcp",
    "version": "3.0.0-gen3",
}


TOOLS_MANIFEST: List[Dict[str, Any]] = [
    {
        "name": "audit_billing_csv",
        "description": "Audit one or more local CSV billing exports (AWS CUR, FinOps FOCUS, Azure, GCP, SaaS, AP, UPS/FedEx/USPS, Statutory) inside allowed workspace roots using exact integer-cents Gen-2 rules and live 181k+ official SKUs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "include_findings": {"type": "boolean", "default": True},
                "max_findings": {"type": "integer", "default": 200},
            },
            "required": ["files"],
        },
    },
    {
        "name": "lookup_official_rate_card",
        "description": "Query official live SQLite rate_cards.db (181,769 unique AWS/Azure/Cloudflare SKUs, egress benchmarks, FOCUS columns, and eCFR 49 CFR Part 378 / USPS DMM statutory rules).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["compute", "ebs", "egress", "statutory", "provenance"]},
                "provider": {"type": "string", "default": "aws"},
                "region": {"type": "string", "default": "us-east-1"},
                "instance_type": {"type": "string"},
                "storage_type": {"type": "string"},
                "rule_code": {"type": "string"},
            },
            "required": ["kind"],
        },
    },
    {
        "name": "compile_workpaper_pack",
        "description": "Run a 5-vector audit on local CSV files and compile a complete Zero-UPL / Zero-Custody Evidence Workpaper Pack (OWASP-safe CSVs, allowlisted Terraform, DRY_RUN=1 CLI script, 49 CFR 378 carrier schedules, factual vendor credit memos, SHA-256 manifest).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "output_dir": {"type": "string"},
                "create_zip": {"type": "boolean", "default": False},
            },
            "required": ["files", "output_dir"],
        },
    },
    {
        "name": "generate_remediation_terraform",
        "description": "Audit cloud billing CSV files and return strict allowlist-validated Terraform HCL (`remediation.tf`) and `DRY_RUN=1` snapshot-safe cloud CLI remediation script without mutating infrastructure.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
            "required": ["files"],
        },
    },
    {
        "name": "creem_checkout_and_webhook",
        "description": "Flat-fee Creem MoR checkout session creator, HMAC-SHA256 webhook signature verifier, redirect signature verifier, and catalog lookup ($495/$995/$1,495 + $299/mo; zero customer billing rows transmitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["catalog", "create_checkout", "verify_webhook", "verify_redirect", "sandbox_e2e_probe"],
                },
                "tier": {"type": "string"},
                "audit_sha256": {"type": "string"},
                "success_url": {"type": "string"},
                "raw_body": {"type": "string"},
                "signature": {"type": "string"},
                "redirect_params": {"type": "object"},
            },
            "required": ["action"],
        },
    },
]


class RecoverAnyMoneyMCPService:
    """Core MCP tool dispatcher shared by Stdio JSON-RPC 2.0 and Loopback HTTP API."""

    def __init__(
        self,
        allowed_roots: Optional[List[Path]] = None,
        db_path: Optional[Path] = None,
        creem_adapter: Optional[CreemAdapter] = None,
    ) -> None:
        self.allowed_roots = [Path(r).resolve() for r in (allowed_roots or [EXP_ROOT])]
        self.rules = load_shared_rules()
        self.rate_cards = RateCardLoader(db_path=db_path, rules=self.rules)
        self.engine = AuditEngine(rate_cards=self.rate_cards, rules=self.rules)
        self.compiler = WorkpaperCompiler(rules=self.rules)
        self.creem = creem_adapter or CreemAdapter()

    def close(self) -> None:
        self.rate_cards.close()

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(arguments, dict):
            raise SecurityError("Tool arguments must be a JSON object")

        if name == "audit_billing_csv":
            raw_files = arguments.get("files")
            if not isinstance(raw_files, list) or not raw_files:
                raise SecurityError("'files' must be a non-empty list of file paths")
            safe_paths = [resolve_safe_input_path(f, self.allowed_roots) for f in raw_files]
            report = self.engine.audit_files(safe_paths)
            include_findings = bool(arguments.get("include_findings", True))
            max_findings = max(0, min(int(arguments.get("max_findings", 200)), 2000))
            out: Dict[str, Any] = {
                "engine_version": report.engine_version,
                "total_rows_processed": report.total_rows_processed,
                "elapsed_ms": report.elapsed_ms,
                "findings_count": len(report.findings),
                "suppressed_count": report.suppressed_count,
                "total_recoverable_cents": report.total_recoverable_cents,
                "total_recoverable_usd": format_usd(report.total_recoverable_cents),
                "total_annualized_recoverable_cents": report.total_annualized_recoverable_cents,
                "total_annualized_recoverable_usd": format_usd(report.total_annualized_recoverable_cents),
                "vector_totals_cents": report.vector_totals_cents,
                "rule_counts": report.rule_counts,
                "rate_card_provenance": report.rate_card_provenance,
                "compliance_attestation": report.compliance_attestation,
            }
            if include_findings:
                out["findings"] = [f.to_dict() for f in report.findings[:max_findings]]
            return out

        if name == "lookup_official_rate_card":
            kind = str(arguments.get("kind", "")).strip().lower()
            if kind == "provenance":
                return self.rate_cards.get_provenance_summary()
            if kind == "compute":
                prov = validate_provider(arguments.get("provider", "aws"))
                reg = validate_region(arguments.get("region", "us-east-1"))
                inst = validate_sku_token(arguments.get("instance_type", ""))
                od, sp = self.rate_cards.get_compute_rates(prov, inst, reg)
                return {
                    "provider": prov,
                    "region": reg,
                    "instance_type": inst,
                    "ondemand_hourly_usd": str(od.unit_price_usd) if od else None,
                    "ondemand_sku_id": od.sku_id if od else None,
                    "ondemand_source": od.source if od else None,
                    "reserved_or_sp_1yr_hourly_usd": str(sp.unit_price_usd) if sp else None,
                    "reserved_or_sp_sku_id": sp.sku_id if sp else None,
                    "reserved_or_sp_source": sp.source if sp else None,
                }
            if kind == "ebs":
                reg = validate_region(arguments.get("region", "us-east-1"))
                st = validate_sku_token(arguments.get("storage_type", "gp3"))
                res = self.rate_cards.get_ebs_gb_month_rate(st, reg)
                return {
                    "provider": "aws",
                    "region": reg,
                    "storage_type": st,
                    "price_per_gb_month_usd": str(res.unit_price_usd),
                    "sku_id": res.sku_id,
                    "source": res.source,
                }
            if kind == "egress":
                prov = validate_provider(arguments.get("provider", "aws"))
                reg = validate_region(arguments.get("region", "us-east-1"))
                eg, r2 = self.rate_cards.get_egress_per_gb_rate(prov, reg)
                return {
                    "provider": prov,
                    "region": reg,
                    "cloud_egress_per_gb_usd": str(eg.unit_price_usd),
                    "cloudflare_r2_egress_per_gb_usd": str(r2),
                    "sku_id": eg.sku_id,
                    "source": eg.source,
                }
            if kind == "statutory":
                rc = validate_rule_code(arguments.get("rule_code", "49_CFR_378"))
                return self.rate_cards.get_statutory_rule(rc)
            raise SecurityError(f"Unsupported rate-card lookup kind: {kind!r}")

        if name == "compile_workpaper_pack":
            raw_files = arguments.get("files")
            if not isinstance(raw_files, list) or not raw_files:
                raise SecurityError("'files' must be a non-empty list")
            safe_paths = [resolve_safe_input_path(f, self.allowed_roots) for f in raw_files]
            safe_out = resolve_safe_output_dir(str(arguments.get("output_dir", "")), self.allowed_roots)
            create_zip = bool(arguments.get("create_zip", False))
            report = self.engine.audit_files(safe_paths)
            compiled = self.compiler.compile(report, safe_out, create_zip=create_zip)
            return {
                "ok": True,
                "output_dir": compiled["output_dir"],
                "zip_path": compiled["zip_path"],
                "files": compiled["files"],
                "findings_count": len(report.findings),
                "total_recoverable_cents": report.total_recoverable_cents,
                "total_recoverable_usd": format_usd(report.total_recoverable_cents),
                "manifest": compiled["manifest"],
            }

        if name == "generate_remediation_terraform":
            raw_files = arguments.get("files")
            if not isinstance(raw_files, list) or not raw_files:
                raise SecurityError("'files' must be a non-empty list")
            safe_paths = [resolve_safe_input_path(f, self.allowed_roots) for f in raw_files]
            report = self.engine.audit_files(safe_paths)
            tf_hcl = self.compiler._render_terraform(report.findings)
            cli_sh = self.compiler._render_cloud_cli_script(report.findings)
            return {
                "ok": True,
                "cloud_findings_count": sum(1 for f in report.findings if f.vector == "V1_CLOUD"),
                "cloud_recoverable_usd": format_usd(report.vector_totals_cents.get("V1_CLOUD", 0)),
                "remediation_tf": tf_hcl,
                "cloud_remediation_sh": cli_sh,
            }

        if name == "creem_checkout_and_webhook":
            action = str(arguments.get("action", "")).strip().lower()
            if action == "catalog":
                return {
                    "ok": True,
                    "mode": self.creem.mode,
                    "zero_custody": True,
                    "zero_contingency": True,
                    "tiers": {
                        k: {
                            "name": v["name"],
                            "price_cents": v["price_cents"],
                            "price_usd": format_usd(v["price_cents"]),
                            "billing_type": v["billing_type"],
                            "billing_period": v.get("billing_period"),
                        }
                        for k, v in TIER_CATALOG.items()
                    },
                }
            if action == "create_checkout":
                tier = validate_tier(arguments.get("tier", "midmarket_995"))
                audit_sha = str(arguments.get("audit_sha256", "preview-session"))
                success_url = arguments.get("success_url")
                return self.creem.create_checkout(tier=tier, audit_sha256=audit_sha, success_url=success_url)
            if action == "verify_webhook":
                # RT-G3-02: Strictly ignore any caller-supplied secret; verify ONLY against server-side secret.
                raw_body = str(arguments.get("raw_body", "")).encode("utf-8")
                sig = str(arguments.get("signature", ""))
                return self.creem.process_webhook(raw_body, sig, webhook_secret_override=None)
            if action == "verify_redirect":
                # RT-G3-02: Strictly ignore any caller-supplied api_key; verify ONLY against server-side api_key.
                params = arguments.get("redirect_params") or {}
                sig = str(arguments.get("signature", ""))
                if not self.creem._api_key:
                    return {"ok": False, "valid_signature": False, "error": "CREEM_API_KEY not configured on server"}
                valid = verify_redirect_signature(params, sig, self.creem._api_key)
                return {"ok": valid, "valid_signature": valid}
            if action == "sandbox_e2e_probe":
                tier = validate_tier(arguments.get("tier", "midmarket_995"))
                return self.creem.run_sandbox_e2e_probe(tier=tier)
            raise SecurityError(f"Unsupported creem action: {action!r}")

        raise SecurityError(f"Unknown tool: {name!r}")

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": request.get("id") if isinstance(request, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
            }
        req_id = request.get("id")
        method = str(request.get("method", ""))
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST}}
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            try:
                payload = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except SecurityError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Security validation error: {exc}"},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": f"Tool execution error: {exc}"},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_stdio_loop(service: RecoverAnyMoneyMCPService) -> int:
    """Standard newline-delimited JSON-RPC 2.0 MCP stdio transport."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = service.handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Recover-AnyMoney Stdio MCP Server (JSON-RPC 2.0)")
    parser.add_argument("--allowed-root", action="append", default=None, help="Allowed workspace root(s)")
    parser.add_argument("--db", default=None, help="Optional path to rate_cards.db")
    args = parser.parse_args(argv)

    roots = [Path(r) for r in args.allowed_root] if args.allowed_root else None
    svc = RecoverAnyMoneyMCPService(allowed_roots=roots, db_path=Path(args.db) if args.db else None)
    try:
        return run_stdio_loop(svc)
    finally:
        svc.close()


if __name__ == "__main__":
    sys.exit(main())
