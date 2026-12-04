"""Comprehensive Functional & AppSec Tests for Recover-AnyMoney Gen 3 MCP & HTTP Server."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib import error as urlerror
from urllib import request as urlrequest

EXP_ROOT = Path(__file__).resolve().parents[1]
if str(EXP_ROOT) not in sys.path:
    sys.path.insert(0, str(EXP_ROOT))

from mcp_server.creem_adapter import CreemAdapter, compute_redirect_signature, verify_redirect_signature, verify_webhook_signature
from mcp_server.http_api import create_http_server
from mcp_server.recover_anymoney_mcp import RecoverAnyMoneyMCPService
from mcp_server.security import SecurityError, resolve_safe_input_path


class TestMcpAndHttpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self.tmp_dir.name).resolve()
        self.sample_csv = EXP_ROOT / "web" / "samples" / "sample_aws_cur_waste.csv"
        self.service = RecoverAnyMoneyMCPService(
            allowed_roots=[EXP_ROOT, self.tmp_root],
            creem_adapter=CreemAdapter(api_key="", webhook_secret="local_unit_hmac_fixture_key"),
        )

    def tearDown(self) -> None:
        self.service.close()
        self.tmp_dir.cleanup()

    def test_mcp_jsonrpc_initialize_and_tools_list(self) -> None:
        init = self.service.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "recover-anymoney-mcp")
        tl = self.service.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = {t["name"] for t in tl["result"]["tools"]}
        self.assertEqual(
            names,
            {
                "audit_billing_csv",
                "lookup_official_rate_card",
                "compile_workpaper_pack",
                "generate_remediation_terraform",
                "creem_checkout_and_webhook",
            },
        )

    def test_mcp_audit_and_rate_lookup_and_terraform(self) -> None:
        res = self.service.call_tool("audit_billing_csv", {"files": [str(self.sample_csv)]})
        self.assertEqual(res["findings_count"], 7)
        self.assertGreater(res["total_recoverable_cents"], 100000)

        rc = self.service.call_tool(
            "lookup_official_rate_card",
            {"kind": "compute", "provider": "aws", "region": "us-east-1", "instance_type": "m5.large"},
        )
        self.assertEqual(rc["ondemand_hourly_usd"], "0.096")

        tf = self.service.call_tool("generate_remediation_terraform", {"files": [str(self.sample_csv)]})
        self.assertIn('resource "aws_ebs_volume"', tf["remediation_tf"])
        self.assertIn("DRY_RUN=1", tf["cloud_remediation_sh"])

    def test_mcp_compile_workpaper_pack(self) -> None:
        wp_out = self.tmp_root / "wp_test_pack"
        res = self.service.call_tool(
            "compile_workpaper_pack",
            {"files": [str(self.sample_csv)], "output_dir": str(wp_out), "create_zip": True},
        )
        self.assertTrue(res["ok"])
        self.assertTrue((wp_out / "02_remediation.tf").is_file())
        self.assertTrue(Path(res["zip_path"]).is_file())

    def test_security_path_traversal_symlink_and_sensitive_files_blocked(self) -> None:
        for bad in [
            "../../../etc/passwd",
            "/etc/passwd",
            "~/secrets.csv",
            "foo.csv\x00.txt",
            str(EXP_ROOT / "WISH_STATE.json"),
            str(EXP_ROOT / "WAR_ORDER.md"),
            str(EXP_ROOT / ".env"),
        ]:
            with self.assertRaises(SecurityError, msg=f"Should block: {bad}"):
                resolve_safe_input_path(bad, [EXP_ROOT])

        # Symlink pointing outside allowed roots MUST be blocked
        sym = self.tmp_root / "escape.csv"
        os.symlink("/etc/hosts", sym)
        with self.assertRaises(SecurityError):
            resolve_safe_input_path(str(sym), [self.tmp_root])

        # SQL/shell injection in SKU lookup MUST be blocked
        with self.assertRaises(SecurityError):
            self.service.call_tool(
                "lookup_official_rate_card",
                {"kind": "compute", "provider": "aws", "region": "us-east-1", "instance_type": "m5.large'; DROP TABLE cloud_skus;--"},
            )

    def test_creem_webhook_hmac_and_redirect_signature(self) -> None:
        secret = "local_unit_hmac_fixture_key"
        raw = json.dumps({"id": "evt_1001", "eventType": "checkout.completed", "object": {"id": "ord_1", "mode": "test"}}).encode("utf-8")
        good_sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

        self.assertTrue(verify_webhook_signature(raw, good_sig, secret))
        self.assertFalse(verify_webhook_signature(raw, "deadbeef" * 8, secret))

        r1 = self.service.creem.process_webhook(raw, good_sig)
        self.assertTrue(r1["ok"])
        self.assertFalse(r1["idempotent_duplicate"])
        self.assertTrue(r1["sandbox_only"])
        self.assertFalse(r1["counts_toward_external_usd"])

        # Replay idempotency check
        r2 = self.service.creem.process_webhook(raw, good_sig)
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["idempotent_duplicate"])

        # Redirect signature check (omitting null subscription_id on one-time pack)
        params = {"checkout_id": "chk_1", "order_id": "ord_1", "customer_id": "cus_1", "subscription_id": None, "product_id": "prod_1"}
        rsig = compute_redirect_signature(params, "local_redirect_salt_fixture")
        self.assertTrue(verify_redirect_signature(params, rsig, "local_redirect_salt_fixture"))
        self.assertFalse(verify_redirect_signature(params, "0" * 64, "local_redirect_salt_fixture"))

    def test_http_api_loopback_endpoints_and_413_and_401(self) -> None:
        # Refuses non-loopback bind without explicit flag
        with self.assertRaises(SecurityError):
            create_http_server(self.service, host="198.51.100.1", port=0)

        server = create_http_server(self.service, host="127.0.0.1", port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # GET /health
            with urlrequest.urlopen(f"{base}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                if health.get("live_db_loaded"):
                    self.assertGreaterEqual(health["live_unique_skus"], 50000)
                else:
                    self.assertTrue(health.get("browser_bundle_loaded"))
                    self.assertGreaterEqual(health.get("provenance_unique_skus", 0), 50000)

            # POST /api/audit
            req = urlrequest.Request(
                f"{base}/api/audit",
                data=json.dumps({"files": [str(self.sample_csv)]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlrequest.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["findings_count"], 7)

            # POST /api/audit with traversal -> HTTP 400
            bad_req = urlrequest.Request(
                f"{base}/api/audit",
                data=json.dumps({"files": ["../../../etc/passwd"]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urlerror.HTTPError) as ctx:
                urlrequest.urlopen(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()

            # POST /api/creem/webhook with bad signature -> HTTP 401
            bad_wh = urlrequest.Request(
                f"{base}/api/creem/webhook",
                data=b'{"id":"evt_bad","eventType":"checkout.completed"}',
                headers={"Content-Type": "application/json", "creem-signature": "bad"},
                method="POST",
            )
            with self.assertRaises(urlerror.HTTPError) as ctx2:
                urlrequest.urlopen(bad_wh, timeout=5)
            self.assertEqual(ctx2.exception.code, 401)
            ctx2.exception.close()

            # Oversized Content-Length (> 2 MiB) -> HTTP 413 cleanly rejected without reading body
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.putrequest("POST", "/api/audit")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(2 * 1024 * 1024 + 64))
                conn.endheaders()
                resp413 = conn.getresponse()
                resp413.read()
                self.assertEqual(resp413.status, 413)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
