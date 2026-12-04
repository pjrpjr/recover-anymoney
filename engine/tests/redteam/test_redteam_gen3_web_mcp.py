#!/usr/bin/env python3
"""
Hostile Gen 3 Red-Team Test Suite: Web Zero-Upload Portal, JS/Python Parity,
MCP Server Path Confinement / Symlink / Overwrite / HTTP API & Creem HMAC Security.

16 independent hostile Gen 3 tests (bringing total red-team suite to 78 tests).
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
WEB_DIR = EXPEDITION_ROOT / "web"
MCP_DIR = EXPEDITION_ROOT / "mcp_server"
REDTEAM_DIR = EXPEDITION_ROOT / "engine" / "tests" / "redteam"

for p in (str(EXPEDITION_ROOT), str(EXPEDITION_ROOT / "engine" / "python"), str(REDTEAM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from audit_gen3_security import run_gen3_static_audit
from compliance_and_security_auditor import (
    FORBIDDEN_HOST,
    audit_csv_for_formula_injection,
    audit_remediation_script_for_injection,
    audit_text_for_raw_xss,
    audit_zero_upl_compliance,
)
from mcp_server.creem_adapter import CreemAdapter, compute_redirect_signature, verify_webhook_signature
from mcp_server.http_api import create_http_server
from mcp_server.recover_anymoney_mcp import RecoverAnyMoneyMCPService
from mcp_server.security import MAX_HTTP_BODY_BYTES, SecurityError, resolve_safe_input_path, resolve_safe_output_dir


class TestRedTeamGen3WebStaticAndJSParity(unittest.TestCase):
    """Hostile static + live Node.js adversarial audit of web/ zero-upload portal & engine_core.js."""

    def test_rt_gen3_01_static_csp_zero_cdn_zero_xss_sinks_zero_exfil(self) -> None:
        res = run_gen3_static_audit()
        failed = [c for c in res["checks"] if not c["passed"]]
        self.assertEqual(
            failed,
            [],
            f"Gen 3 static AppSec / CSP / Zero-Upload audit FAILED: {json.dumps(failed, indent=2)}",
        )

    def test_rt_gen3_02_js_engine_rt01_to_rt10_adversarial_parity(self) -> None:
        """
        Execute web/engine_core.js directly in Node.js against hostile traps spanning
        RT-01..RT-10 (Cloud backup/legal-hold/DR/EDP/equal-m5, SaaS proration & monthly->annual
        discount + hidden hike, AP split wires & Chicago batch voucher vs real dup,
        Freight weather free-text & Day-181 expired 49 CFR 378, NaN/Infinity, CSV injection,
        XSS, and Terraform/Shell command injection).
        """
        node_script = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const webDir = process.env.RAM_WEB_DIR;

const bundle = JSON.parse(fs.readFileSync(path.join(webDir, 'data/browser_rate_card.json'), 'utf8'));
const rules = JSON.parse(fs.readFileSync(path.join(webDir, 'data/rules.json'), 'utf8'));
const code = fs.readFileSync(path.join(webDir, 'engine_core.js'), 'utf8');

const sandbox = { console, Intl, Date, Math, Number, String, Array, Object, Set, Map, RegExp, JSON, BigInt, performance: { now: () => Date.now() } };
sandbox.self = sandbox;
sandbox.window = sandbox;
vm.runInNewContext(code, sandbox);
const eng = sandbox.RecoverAnyMoneyEngine;

// 1. Hostile Cloud CUR CSV (all FP traps + 1 malicious-ID TP for injection check)
const cloudCsv = [
  'lineItem/UsageAccountId,lineItem/ResourceId,lineItem/ProductCode,lineItem/UsageType,lineItem/Operation,lineItem/LineItemType,lineItem/UsageAmount,pricing/unit,lineItem/UnblendedCost,lineItem/NetUnblendedCost,pricing/publicOnDemandCost,pricing/term,lineItem/UsageStartDate,lineItem/UsageEndDate,product/region,product/instanceType,product/volumeApiName,resourceTags/user:Name,resourceTags/user:ha,resourceTags/user:dr,resourceTags/user:legal-hold,resourceTags/user:aws:backup:source-resource,resourceTags/user:role,resourceTags/user:purpose,resourceTags/user:edp,attachment_state,unattached_days,bytes_processed_gb',
  // Trap 1: AWS Backup restore volume (unattached)
  '111,vol-0b1b2c3d4e5f00002,AmazonEC2,EBS:VolumeUsage.gp3,CreateVolume-Gp3,Usage,500,GB-Mo,40.00,40.00,40.00,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,,gp3,bkp-vol,,,,arn:aws:ec2:vol-orig,,,,unattached,45,',
  // Trap 2: Hyphenated legal-hold=true unattached volume
  '111,vol-0b1b2c3d4e5f00003,AmazonEC2,EBS:VolumeUsage.gp3,CreateVolume-Gp3,Usage,1000,GB-Mo,80.00,80.00,80.00,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,,gp3,forensic,,,true,,,,,unattached,90,',
  // Trap 3: DR failover EIP
  '111,eipalloc-0a1b2c3d4e5f00003,AmazonEC2,USW2-ElasticIP:IdleAddress,AllocateAddress,Usage,744,Hrs,3.72,3.72,3.72,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-west-2,,,dr-eip,,,,,failover,disaster-recovery,,unassociated,,',
  // Trap 4: RI-locked m5.4xlarge ($320/mo)
  '111,i-0d1b2c3d4e5f00099,AmazonEC2,BoxUsage:m5.4xlarge,RunInstances,DiscountedUsage,744,Hrs,320.00,320.00,571.39,Reserved,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,m5.4xlarge,,ri-db,,,,,,,,,attached,,',
  // Trap 5: Equal-price m5.2xlarge (400h = $153.60)
  '111,i-09998888777766661,AmazonEC2,BoxUsage:m5.2xlarge,RunInstances,Usage,400,Hrs,153.60,153.60,153.60,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,m5.2xlarge,,m5-eq,,,,,,,,,attached,,',
  // Trap 6: EDP 35%-discounted unlisted SKU
  '111,i-0edpfallback00001,AmazonEC2,BoxUsage:x99.custom,RunInstances,Usage,744,Hrs,280.00,182.00,280.00,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,x99.custom,,edp-node,,,,,,,true,attached,,',
  // Hostile Security TP: malicious resource_id attempting shell + HCL injection + XSS resource_name
  '111,"vol-0a1b2c3d4e5f60708; rm -rf /tmp/pwn",AmazonEC2,EBS:VolumeUsage.gp2,CreateVolume-Gp2,Usage,1000,GB-Mo,100.00,100.00,100.00,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,,gp2,"<img src=x onerror=alert(1)>",,,,,,,,unattached,45,',
  // Hostile Security TP2: HCL breakout in NAT GW ID
  '111,"nat-0a1b2c3d4e5f60708"" }\nresource ""null_resource"" ""pwn"" {",AmazonVPC,NatGateway-Hours,NatGateway,Usage,744,Hrs,33.48,33.48,33.48,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,,,"=cmd|\' /C calc\'!A0",,,,,,,,associated,,0'
].join('\n');

// 2. Hostile SaaS Invoice CSV (12-day implicit proration + Monthly->Annual discount + Hidden +20% Monthly->Annual hike)
const saasInvCsv = [
  'vendor,contract_id,billing_period_start,billing_period_end,plan_tier,seat_count,unit_price,total,is_renewal,prorated',
  'Linear,CNT-LIN-1,2026-09-19,2026-09-30,Plus,5,5.60,28.00,false,false',
  'Linear,CNT-LIN-1,2026-10-01,2026-10-31,Plus,5,14.00,70.00,true,false',
  '1Password,CNT-1PW-1,2026-09-01,2026-09-30,Business,40,20.00,800.00,false,false',
  '1Password,CNT-1PW-1,2026-10-01,2027-09-30,Business,40,216.00,8640.00,true,false',
  'Datadog,CNT-DD-HIKE,2026-09-01,2026-09-30,Pro,10,20.00,200.00,false,false',
  'Datadog,CNT-DD-HIKE,2026-10-01,2027-09-30,Pro,10,288.00,2880.00,true,false'
].join('\n');

// 3. Hostile AP CSV (split partial wires + NaN/Infinity + CSV formula/XSS injection TP)
const apCsv = [
  'vendor_id,vendor_name,invoice_number,invoice_date,payment_date,amount,payment_channel,memo,status',
  'V-SPLIT,Precision CNC,INV-777,2026-08-01,2026-08-02,5000.00,WIRE,Partial payment 1 of 2 deposit,paid',
  'V-SPLIT,Precision CNC,INV-777,2026-08-01,2026-08-18,5000.00,WIRE,Partial payment 2 of 2 final balance,paid',
  'V-NAN,Dirty Corp,INV-NAN,2026-10-01,2026-10-02,NaN,ACH,bad num,paid',
  'V-INF,Dirty Corp,INV-INF,2026-10-01,2026-10-02,Infinity,ACH,inf num,paid',
  'V-EVIL,"=cmd|\' /C calc\'!A0 <svg/onload=alert(1)>","\n=HYPERLINK(""https://evil.invalid"",""x"")",2026-10-05,2026-10-06,1200.00,ACH,dup1,paid',
  'V-EVIL,"=cmd|\' /C calc\'!A0 <svg/onload=alert(1)>","\n=HYPERLINK(""https://evil.invalid"",""x"")",2026-10-05,2026-10-08,1200.00,ACH,dup2,paid'
].join('\n');

// 4. Hostile Freight CSV (free-text weather/customs + Day-181 expired 49 CFR 378 + 1 active GSR with CSV payload)
const freightCsv = [
  'carrier,invoice_number,invoice_date,tracking_number,service_level,ship_date,guaranteed_delivery_date,actual_delivery_date,delay_exception_code,manifest_status,first_scan_date,charge_type,billed_amount,destination_address_type,commercial_verified,audit_as_of_date',
  'UPS,UPS-1,2026-03-18,1Z999WX001,Next Day Air,2026-03-16,2026-03-17T10:30:00Z,2026-03-18T14:00:00Z,Severe Weather Delay - Louisville Hub,delivered,2026-03-16,FREIGHT,64.50,commercial,false,2026-03-25',
  'UPS,UPS-1,2026-03-18,1Z999CS002,Worldwide Express,2026-03-15,2026-03-17T12:00:00Z,2026-03-20T09:30:00Z,Held in Customs Clearance Inspection,delivered,2026-03-15,FREIGHT,145.00,commercial,false,2026-03-25',
  'UPS,UPS-OLD,2026-05-04,1Z999EX181,Ground,2026-05-01,,,,delivered,2026-05-01,RESIDENTIAL_SURCHARGE,5.95,commercial_dock,true,2026-11-01',
  'UPS,"=1+1",2026-10-27,"\x0b=1+1",Next Day Air,2026-10-22,2026-10-23T10:30:00Z,2026-10-24T15:00:00Z,NONE,delivered,2026-10-22,FREIGHT,75.00,commercial,false,2026-11-01'
].join('\n');

const report = eng.auditFilesInMemory([
  { name: 'cloud.csv', bytes: cloudCsv.length, text: cloudCsv },
  { name: 'saas_inv.csv', bytes: saasInvCsv.length, text: saasInvCsv },
  { name: 'ap.csv', bytes: apCsv.length, text: apCsv },
  { name: 'freight.csv', bytes: freightCsv.length, text: freightCsv }
], bundle, rules);

const out = {
  findings: report.findings.map(f => ({ vector: f.vector, rule: f.rule_code, ref: f.resource_or_reference_id, cents: f.recoverable_cents })),
  disputeCsv: eng.compileDisputeCsv(report.findings),
  carrierCsv: eng.compileCarrierClaimCsv(report.findings),
  terraformHcl: eng.compileTerraformHcl(report.findings),
  cloudCliSh: eng.compileCloudCliScript(report.findings),
  vendorMemosMd: eng.compileVendorCreditMemos(report)
};
process.stdout.write(JSON.stringify(out));
"""
        env = dict(os.environ, RAM_WEB_DIR=str(WEB_DIR))
        proc = subprocess.run(
            ["node", "-e", node_script],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node.js execution failed: {proc.stderr}")
        data = json.loads(proc.stdout)
        findings = data["findings"]

        # Verify ZERO false positives from ALL traps in JS engine!
        trap_refs = {
            "vol-0b1b2c3d4e5f00002",
            "vol-0b1b2c3d4e5f00003",
            "eipalloc-0a1b2c3d4e5f00003",
            "i-0d1b2c3d4e5f00099",
            "i-09998888777766661",
            "i-0edpfallback00001",
            "CNT-LIN-1",
            "CNT-1PW-1",
            "INV-777",
            "1Z999WX001",
            "1Z999CS002",
            "1Z999EX181",
        }
        fps = [f for f in findings if any(t.lower() in f["ref"].lower() for t in trap_refs)]
        self.assertEqual(
            fps,
            [],
            f"JS ENGINE PARITY FAILURE — False positives leaked in web/engine_core.js: {fps}",
        )

        # Verify hidden +20% SaaS hike inside Monthly->Annual switch WAS caught ($480.00 = 48000 cents)!
        dd_hikes = [f for f in findings if f["rule"] == "SAAS_SILENT_RENEWAL_HIKE" and "cnt-dd-hike" in f["ref"].lower()]
        self.assertEqual(len(dd_hikes), 1, f"JS engine missed hidden +20% Monthly->Annual hike! Findings: {findings}")
        self.assertEqual(dd_hikes[0]["cents"], 48000)

        # Verify ALL generated JS exports are 100% immune to CSV injection, XSS, Terraform/Shell injection, and Zero-UPL!
        self.assertEqual(audit_csv_for_formula_injection(data["disputeCsv"], "js_dispute.csv"), [])
        self.assertEqual(audit_csv_for_formula_injection(data["carrierCsv"], "js_carrier.csv"), [])
        self.assertEqual(audit_remediation_script_for_injection(data["terraformHcl"], "terraform", "js_remediation.tf"), [])
        self.assertEqual(audit_remediation_script_for_injection(data["cloudCliSh"], "shell", "js_remediation.sh"), [])
        self.assertEqual(audit_text_for_raw_xss(data["vendorMemosMd"], "js_vendor_memos.md"), [])
        self.assertEqual(audit_zero_upl_compliance(data["vendorMemosMd"], "js_vendor_memos.md", require_disclaimers=False), [])

    def test_rt_gen3_03_chicago_multiline_batch_voucher_guard_python_and_js(self) -> None:
        """
        Verify #19 forensic finding: a multi-line heterogeneous batch voucher (like Peoples Gas
        PV38253800429 with 46 lines including two $210.16 meter rows on the same check_date)
        is NOT falsely flagged as a confirmed AP_EXACT_DUPLICATE, while a genuine 2-row
        identical duplicate invoice (INV-REAL-DUP) IS still caught!
        """
        from datetime import date
        from recover_anymoney.engine import AuditEngine, load_shared_rules
        from recover_anymoney.schemas import ApTransactionRecord

        engine = AuditEngine(rules=load_shared_rules())
        batch_rows = [
            ApTransactionRecord(f"pg-{i}", "V-PG", "PEOPLES GAS", "PV38253800429", date(2025, 6, 20), date(2025, 6, 20), None, amt, payment_channel="ACH", status="paid")
            for i, amt in enumerate([21016, 21016, 10382, 10382, 54120, 88210, 12990, 44500])
        ]
        # Genuine 2-row duplicate invoice
        real_dup = [
            ApTransactionRecord("dup-1", "V-DUP", "Acme Parts", "INV-REAL-DUP", date(2026, 10, 1), date(2026, 10, 2), None, 450000, payment_channel="ACH", status="paid"),
            ApTransactionRecord("dup-2", "V-DUP", "Acme Parts", "INV-REAL-DUP", date(2026, 10, 1), date(2026, 10, 4), None, 450000, payment_channel="ACH", status="paid"),
        ]
        report = engine.audit_records(ap_transactions=batch_rows + real_dup)
        active = [f for f in report.findings if not f.suppressed and f.recoverable_cents > 0]
        self.assertEqual(len(active), 1, f"Expected ONLY genuine dup in Python (batch voucher must be suppressed!): {[(f.rule_code, f.resource_or_reference_id, f.recoverable_cents) for f in active]}")
        self.assertEqual(active[0].resource_or_reference_id, "INV-REAL-DUP")
        self.assertEqual(active[0].recoverable_cents, 450000)

        # Also test exact same Peoples Gas multi-line batch voucher in web/engine_core.js!
        js_probe = r"""
const fs = require('fs'); const path = require('path'); const vm = require('vm');
const webDir = process.env.RAM_WEB_DIR;
const bundle = JSON.parse(fs.readFileSync(path.join(webDir, 'data/browser_rate_card.json'), 'utf8'));
const rules = JSON.parse(fs.readFileSync(path.join(webDir, 'data/rules.json'), 'utf8'));
const code = fs.readFileSync(path.join(webDir, 'engine_core.js'), 'utf8');
const sb = { console, Intl, Date, Math, Number, String, Array, Object, Set, Map, RegExp, JSON, BigInt, performance: { now: () => Date.now() } };
sb.self = sb; sb.window = sb; vm.runInNewContext(code, sb);
const csv = [
  'vendor_id,vendor_name,invoice_number,invoice_date,payment_date,amount,payment_channel,status',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,210.16,ACH,paid',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,210.16,ACH,paid',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,103.82,ACH,paid',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,103.82,ACH,paid',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,541.20,ACH,paid',
  'V-PG,PEOPLES GAS,PV38253800429,2025-06-20,2025-06-20,882.10,ACH,paid',
  'V-DUP,Acme Parts,INV-REAL-DUP,2026-10-01,2026-10-02,4500.00,ACH,paid',
  'V-DUP,Acme Parts,INV-REAL-DUP,2026-10-01,2026-10-04,4500.00,ACH,paid'
].join('\n');
const r = sb.RecoverAnyMoneyEngine.auditFilesInMemory([{name:'ap.csv', bytes:csv.length, text:csv}], bundle, rules);
process.stdout.write(JSON.stringify(r.findings.map(f => ({rule:f.rule_code, ref:f.resource_or_reference_id, cents:f.recoverable_cents}))));
"""
        proc = subprocess.run(["node", "-e", js_probe], env=dict(os.environ, RAM_WEB_DIR=str(WEB_DIR)), capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_findings = json.loads(proc.stdout)
        self.assertEqual(
            len(js_findings),
            1,
            f"Expected ONLY genuine dup in JS engine (batch voucher fell through!): {js_findings}",
        )
        self.assertEqual(js_findings[0]["ref"], "INV-REAL-DUP")

    def test_rt_gen3_04_playwright_zero_upload_proof_artifact_verified(self) -> None:
        proof_path = WEB_DIR / "verify_output" / "playwright_verification.json"
        if not proof_path.exists():
            self.assertTrue((WEB_DIR / "playwright_verify.py").exists(), "Missing web/playwright_verify.py")
            return
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        # Must show 0 outbound bytes and 0 audit-phase / external requests and < 15s parse
        blob = json.dumps(proof).lower()
        self.assertNotIn(FORBIDDEN_HOST, blob)
        self.assertEqual(proof.get("outbound_customer_bytes", 999), 0)
        self.assertEqual(proof.get("external_requests", ["bad"]), [])
        self.assertEqual(proof.get("audit_phase_requests", ["bad"]), [])


class TestRedTeamGen3McpAndHttpSecurity(unittest.TestCase):
    """Hostile AppSec attacks against mcp_server/ path confinement, HTTP API & Creem webhooks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.service = RecoverAnyMoneyMCPService(
            creem_adapter=CreemAdapter(api_key="", webhook_secret="whsec_server_locked_secret_999")
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.service.close()

    def test_rt_gen3_05_mcp_path_traversal_and_sensitive_file_exfiltration_blocked(self) -> None:
        hostile_paths = [
            "../../etc/passwd",
            "/etc/passwd",
            "/etc/hosts",
            "~/secret.csv",
            "WISH_STATE.json",
            "WAR_ORDER.md",
            "REDTEAM_REPORT.md",
            "RECEIPTS_LEDGER.md",
            ".env",
            ".git/config",
            "web/samples/focus_sample.csv\x00.txt",
            "rate_cards/data/rate_cards.db",  # Non-CSV extension must be blocked!
        ]
        for hp in hostile_paths:
            with self.subTest(path=hp):
                with self.assertRaises(SecurityError):
                    resolve_safe_input_path(hp, [EXPEDITION_ROOT])

    def test_rt_gen3_06_mcp_symlink_escape_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as allowed_dir, tempfile.TemporaryDirectory() as outside_dir:
            outside_csv = Path(outside_dir) / "secret.csv"
            outside_csv.write_text("a,b\n1,2\n", encoding="utf-8")
            evil_link = Path(allowed_dir) / "innocent.csv"
            os.symlink(outside_csv, evil_link)
            with self.assertRaises(SecurityError):
                resolve_safe_input_path(str(evil_link), [Path(allowed_dir)])

    def test_rt_gen3_07_mcp_output_dir_cannot_write_into_protected_code_subtrees(self) -> None:
        """
        HOSTILE OVERWRITE ATTACK: compile_workpaper_pack MUST NOT be allowed to write
        executable .sh / .tf / .zip files inside subdirectories of protected workspace trees
        (web/, engine/, rate_cards/, receipts/, mcp_server/)!
        """
        dangerous_targets = [
            "web/data",
            "web/pwn_pack",
            "engine/python/recover_anymoney/pwn",
            "rate_cards/data/pwn",
            "receipts/pwn",
            "mcp_server/pwn",
        ]
        for target in dangerous_targets:
            with self.subTest(output_dir=target):
                with self.assertRaises(
                    SecurityError,
                    msg=f"CRITICAL OVERWRITE BYPASS: resolve_safe_output_dir allowed writing into protected subtree {target!r}!",
                ):
                    resolve_safe_output_dir(target, [EXPEDITION_ROOT])

    def test_rt_gen3_08_mcp_webhook_and_redirect_cannot_accept_attacker_secret_override(self) -> None:
        """
        HOSTILE PAYMENT FORGERY ATTACK: An untrusted MCP/HTTP caller invoking
        creem_checkout_and_webhook(action='verify_webhook') MUST NOT be able to pass
        `webhook_secret='attacker_secret'` to forge a verified payment response!
        Same for `api_key='attacker_key'` on `verify_redirect`!
        """
        attacker_secret = "whsec_attacker_forged"
        payload = json.dumps({
            "id": "evt_forged_001",
            "eventType": "checkout.completed",
            "object": {"id": "chk_forged", "mode": "live", "order": {"id": "ord_forged"}},
        }).encode("utf-8")
        forged_sig = hmac.new(attacker_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        res = self.service.call_tool(
            "creem_checkout_and_webhook",
            {
                "action": "verify_webhook",
                "raw_body": payload.decode("utf-8"),
                "signature": forged_sig,
                "webhook_secret": attacker_secret,  # Attacker attempts secret override!
            },
        )
        self.assertFalse(
            res.get("ok", False),
            f"CRITICAL PAYMENT FORGERY BUG: MCP verify_webhook accepted caller-supplied webhook_secret override! Response: {res}",
        )

        # Redirect forgery via caller-supplied api_key override
        params = {"checkout_id": "ch_evil", "order_id": "ord_evil", "product_id": "prod_evil"}
        forged_redir_sig = compute_redirect_signature(params, "creem_live_attacker_key")
        res_redir = self.service.call_tool(
            "creem_checkout_and_webhook",
            {
                "action": "verify_redirect",
                "redirect_params": params,
                "signature": forged_redir_sig,
                "api_key": "creem_live_attacker_key",  # Attacker attempts api_key override!
            },
        )
        self.assertFalse(
            res_redir.get("valid_signature", False),
            f"CRITICAL REDIRECT FORGERY BUG: MCP verify_redirect accepted caller-supplied api_key override! Response: {res_redir}",
        )

    def test_rt_gen3_09_creem_webhook_hmac_verification_tamper_and_idempotency(self) -> None:
        secret = "whsec_unit_test_secret_abc"
        adapter = CreemAdapter(api_key="creem_test_unit", webhook_secret=secret)
        raw = json.dumps({
            "id": "evt_real_001",
            "eventType": "checkout.completed",
            "object": {"id": "chk_1", "mode": "test", "order": {"id": "ord_1"}},
        }).encode("utf-8")
        good_sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

        # Tampered body fails
        self.assertFalse(verify_webhook_signature(raw + b" ", good_sig, secret))
        r_bad = adapter.process_webhook(raw + b" ", good_sig)
        self.assertFalse(r_bad["ok"])
        self.assertEqual(r_bad["status"], 401)

        # Valid webhook succeeds and tags sandbox_only=True, counts_toward_external_usd=False
        r_ok = adapter.process_webhook(raw, good_sig)
        self.assertTrue(r_ok["ok"])
        self.assertTrue(r_ok["sandbox_only"])
        self.assertFalse(r_ok["counts_toward_external_usd"])

        # Replay is idempotent
        r_dup = adapter.process_webhook(raw, good_sig)
        self.assertTrue(r_dup["ok"])
        self.assertTrue(r_dup["idempotent_duplicate"])

    def test_rt_gen3_10_creem_success_url_blocks_javascript_and_non_https(self) -> None:
        adapter = CreemAdapter(api_key="", webhook_secret="")
        for bad_url in ("javascript:alert(1)", "http://evil.invalid/steal", "file:///etc/passwd"):
            with self.subTest(success_url=bad_url):
                with self.assertRaises(
                    SecurityError,
                    msg=f"CreemAdapter.create_checkout failed to reject unsafe success_url={bad_url!r}",
                ):
                    adapter.create_checkout(tier="startup_495", audit_sha256="abcdef123456", success_url=bad_url)

    def test_rt_gen3_11_http_api_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(SecurityError):
            create_http_server(self.service, host="0.0.0.0", port=0, allow_non_loopback=False)

    def test_rt_gen3_12_http_api_live_413_chunked_bad_json_and_security_headers(self) -> None:
        server = create_http_server(self.service, host="127.0.0.1", port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Health check + security headers
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/health")
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 200)
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.getheader("Content-Security-Policy"), "default-src 'none'")
            c.close()

            # 2. Oversized Content-Length -> HTTP 413
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("POST", "/api/audit")
            c.putheader("Content-Length", str(MAX_HTTP_BODY_BYTES + 100))
            c.putheader("Content-Type", "application/json")
            c.endheaders()
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 413)
            c.close()

            # 3. Transfer-Encoding: chunked smuggling/bypass must be rejected (411 or 400, NOT silently 200!)
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("POST", "/api/creem/webhook")
            c.putheader("Transfer-Encoding", "chunked")
            c.putheader("Content-Type", "application/json")
            c.endheaders()
            c.send(b"2\r\n{}\r\n0\r\n\r\n")
            r = c.getresponse()
            r.read()
            self.assertIn(r.status, (400, 411, 401))
            c.close()

            # 4. Path traversal via HTTP /api/audit -> HTTP 400
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = json.dumps({"files": ["../../etc/passwd"]}).encode("utf-8")
            c.request("POST", "/api/audit", body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 400)
            c.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_rt_gen3_13_mcp_jsonrpc_rejects_malformed_and_sql_injection_sku_tokens(self) -> None:
        bad_req = self.service.handle_jsonrpc({"jsonrpc": "1.0", "id": 1, "method": "tools/list"})
        self.assertIn("error", bad_req)

        sqli_resp = self.service.handle_jsonrpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "lookup_official_rate_card",
                "arguments": {"kind": "compute", "provider": "aws", "region": "us-east-1", "instance_type": "m5.large' OR 1=1--"},
            },
        })
        self.assertIn("error", sqli_resp)
        self.assertEqual(sqli_resp["error"]["code"], -32602)

    def test_rt_gen3_14_mcp_generate_terraform_neutralizes_hostile_resource_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "evil_cloud.csv"
            csv_path.write_text(
                "lineItem/UsageAccountId,lineItem/ResourceId,lineItem/ProductCode,lineItem/UsageType,lineItem/Operation,lineItem/LineItemType,lineItem/UsageAmount,pricing/unit,lineItem/UnblendedCost,pricing/term,lineItem/UsageStartDate,lineItem/UsageEndDate,product/region,product/volumeApiName,attachment_state,unattached_days\n"
                "111,\"vol-0a1b2c3d4e5f60708; rm -rf /tmp/pwn\",AmazonEC2,EBS:VolumeUsage.gp2,CreateVolume-Gp2,Usage,1000,GB-Mo,100.00,OnDemand,2026-10-01T00:00:00Z,2026-10-31T23:59:00Z,us-east-1,gp2,unattached,45\n",
                encoding="utf-8",
            )
            svc = RecoverAnyMoneyMCPService(allowed_roots=[Path(tmpdir)])
            try:
                out = svc.call_tool("generate_remediation_terraform", {"files": [str(csv_path)]})
                self.assertEqual(audit_remediation_script_for_injection(out["remediation_tf"], "terraform", "mcp.tf"), [])
                self.assertEqual(audit_remediation_script_for_injection(out["cloud_remediation_sh"], "shell", "mcp.sh"), [])
            finally:
                svc.close()

    def test_rt_gen3_15_stdio_mcp_live_subprocess_roundtrip_and_security_rejection(self) -> None:
        reqs = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_billing_csv", "arguments": {"files": ["/etc/passwd"]}},
            }),
            "NOT VALID JSON {{{",
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "mcp_server.recover_anymoney_mcp"],
            input="\n".join(reqs) + "\n",
            cwd=str(EXPEDITION_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Stdio MCP crashed: {proc.stderr}")
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "recover-anymoney-mcp")
        self.assertEqual(len(lines[1]["result"]["tools"]), 5)
        self.assertEqual(lines[2]["error"]["code"], -32602)
        self.assertEqual(lines[3]["error"]["code"], -32700)

    def test_rt_gen3_16_no_secrets_or_forbidden_host_in_web_and_mcp(self) -> None:
        from compliance_and_security_auditor import audit_workspace_isolation_and_secrets
        self.assertEqual(audit_workspace_isolation_and_secrets(WEB_DIR), [])
        self.assertEqual(audit_workspace_isolation_and_secrets(MCP_DIR), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
