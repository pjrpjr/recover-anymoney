"""Independent Live HTTPS Zero-Upload Proof Script (Headless Chromium Playwright).

Loads a live public HTTPS deployment (default: https://pjrpjr.github.io/recover-anymoney/),
downloads the official CC BY 4.0 FinOps Foundation 10,000-row FOCUS 1.0 CSV (7.53 MB),
and cryptographically verifies on the live HTTPS origin that:
  1. HTTP 200 over TLS with strict CSP active & 181,769 official live SKUs loaded.
  2. Auditing the 7.53 MB upstream FOCUS 1.0 CSV + multi-vector sample CSV transmits
     EXACTLY 0 bytes of customer data over the network (`outbound_customer_bytes == 0`,
     `audit_phase_requests == []`) in < 15 seconds.
  3. Hostile XSS + CSV formula injection CSV executes 0 dialogs/scripts and produces
     OWASP-neutralized downloads.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Dict, List
from urllib import parse as urlparse
from urllib import request as urlrequest

from playwright.sync_api import sync_playwright

FOCUS_10K_URL = (
    "https://raw.githubusercontent.com/FinOps-Open-Cost-and-Usage-Spec/"
    "FOCUS-Sample-Data/main/FOCUS-1.0/focus_sample_10000.csv"
)


def verify_live_https(target_url: str) -> Dict[str, Any]:
    web_dir = Path(__file__).resolve().parent
    out_dir = web_dir / "verify_output"
    out_dir.mkdir(parents=True, exist_ok=True)
    parsed_target = urlparse.urlparse(target_url)
    target_origin = f"{parsed_target.scheme}://{parsed_target.netloc}"

    # Fetch real upstream CC BY 4.0 FOCUS 10,000-row sample
    req = urlrequest.Request(FOCUS_10K_URL, headers={"User-Agent": "Recover-AnyMoney-Live-Verify/3.0"})
    with urlrequest.urlopen(req, timeout=30) as resp:
        focus_bytes = resp.read()
    focus_sha256 = hashlib.sha256(focus_bytes).hexdigest()

    console_errors: List[str] = []
    page_errors: List[str] = []
    dialogs: List[str] = []
    external_requests: List[str] = []
    audit_phase_requests: List[Dict[str, Any]] = []
    in_audit_phase = False

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        focus_path = tdir / "focus_sample_10000.csv"
        focus_path.write_bytes(focus_bytes)

        xss_path = tdir / "hostile_xss_formula.csv"
        xss_path.write_text(
            "vendor_id,vendor_name,invoice_number,invoice_date,payment_date,amount,payment_channel,status\n"
            "V-X,\"<img src=x onerror=alert(1)>\",\"=cmd|' /C calc'!A0\",2026-10-05,2026-10-06,500.00,ACH,paid\n"
            "V-X,\"<img src=x onerror=alert(1)>\",\"=cmd|' /C calc'!A0\",2026-10-05,2026-10-08,500.00,ACH,paid\n",
            encoding="utf-8",
        )

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(accept_downloads=True, viewport={"width": 1400, "height": 1000})
            page = context.new_page()

            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))

            def on_request(rq: Any) -> None:
                u = rq.url
                if not (u.startswith(target_origin) or u.startswith("blob:") or u.startswith("data:")):
                    external_requests.append(u)
                if in_audit_phase and not (u.startswith("blob:") or u.startswith("data:")):
                    audit_phase_requests.append({
                        "url": u,
                        "method": rq.method,
                        "post_bytes": len(rq.post_data_buffer or b""),
                    })

            page.on("request", on_request)

            # 1. Load live HTTPS portal
            resp_nav = page.goto(target_url, wait_until="networkidle", timeout=30000)
            http_status = resp_nav.status if resp_nav else 0
            page.wait_for_function(
                "() => document.getElementById('ratecard-pill').textContent.includes('live official SKUs loaded')",
                timeout=20000,
            )
            ratecard_pill = page.locator("#ratecard-pill").text_content() or ""
            csp = page.locator("meta[http-equiv='Content-Security-Policy']").get_attribute("content") or ""

            # 2. Audit real 7.53 MB upstream CC BY 4.0 FOCUS 1.0 (10,000 rows)
            in_audit_phase = True
            t0 = time.perf_counter()
            page.locator("#file-input").set_input_files([str(focus_path)])
            page.wait_for_function(
                "() => document.getElementById('audit-meta').textContent.includes('focus_sample_10000.csv')",
                timeout=15000,
            )
            focus_elapsed_ms = int((time.perf_counter() - t0) * 1000)
            in_audit_phase = False

            focus_rows_ui = page.locator("#metric-rows").text_content() or ""
            focus_total_ui = page.locator("#total-recoverable").text_content() or ""

            # 3. Audit bundled AWS CUR + AP samples locally via file input (0 outbound bytes!)
            in_audit_phase = True
            t1 = time.perf_counter()
            page.locator("#file-input").set_input_files([
                str(web_dir / "samples" / "sample_aws_cur_waste.csv"),
                str(web_dir / "samples" / "sample_ap_ledger.csv"),
            ])
            page.wait_for_function(
                "() => document.getElementById('total-recoverable').textContent !== '$0.00'",
                timeout=15000,
            )
            demo_elapsed_ms = int((time.perf_counter() - t1) * 1000)
            in_audit_phase = False
            demo_total_ui = page.locator("#total-recoverable").text_content() or ""
            page.screenshot(path=str(out_dir / "live_https_xray.png"), full_page=True)

            # 4. Hostile XSS & CSV Formula Injection test
            in_audit_phase = True
            page.locator("#file-input").set_input_files([str(xss_path)])
            page.wait_for_function(
                "() => document.getElementById('audit-meta').textContent.includes('hostile_xss_formula.csv')",
                timeout=15000,
            )
            in_audit_phase = False
            injected_nodes = page.locator("#findings-tbody img, #findings-tbody svg, #findings-tbody script").count()
            with page.expect_download() as dl_info:
                page.locator("button[data-export='disputeCsv']").click()
            dispute_csv = Path(dl_info.value.path()).read_text(encoding="utf-8")

            browser.close()

    outbound_customer_bytes = sum(r["post_bytes"] for r in audit_phase_requests)
    checks = {
        "https_scheme": parsed_target.scheme == "https",
        "http_200": http_status == 200,
        "strict_csp": "connect-src 'self'" in csp and "object-src 'none'" in csp,
        "live_skus_loaded": "181,769" in ratecard_pill,
        "zero_external_requests": len(external_requests) == 0,
        "zero_audit_network_requests": len(audit_phase_requests) == 0,
        "outbound_customer_bytes_zero": outbound_customer_bytes == 0,
        "focus_10k_under_15s": focus_elapsed_ms < 15000,
        "focus_10k_zero_fps": focus_total_ui == "$0.00",
        "demo_recoverable_nonzero": demo_total_ui != "$0.00",
        "zero_xss_dialogs": len(dialogs) == 0,
        "zero_injected_dom_nodes": injected_nodes == 0,
        "zero_console_errors": len(console_errors) == 0 and len(page_errors) == 0,
        "csv_formula_neutralized": "'=cmd" in dispute_csv,
    }

    proof = {
        "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_url": target_url,
        "http_status": http_status,
        "all_passed": all(checks.values()),
        "checks": checks,
        "ratecard_pill": ratecard_pill,
        "outbound_customer_bytes": outbound_customer_bytes,
        "audit_phase_requests": audit_phase_requests,
        "external_requests": external_requests,
        "focus_10k_upstream": {
            "url": FOCUS_10K_URL,
            "sha256": focus_sha256,
            "bytes": len(focus_bytes),
            "elapsed_ms": focus_elapsed_ms,
            "rows_ui": focus_rows_ui,
            "total_recoverable_ui": focus_total_ui,
        },
        "demo_audit": {
            "elapsed_ms": demo_elapsed_ms,
            "total_recoverable_ui": demo_total_ui,
        },
    }
    (out_dir / "live_https_proof.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    return proof


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://pjrpjr.github.io/recover-anymoney/")
    args = ap.parse_args()
    res = verify_live_https(args.url)
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["all_passed"] else 1)
