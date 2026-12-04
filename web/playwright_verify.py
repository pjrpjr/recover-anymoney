"""Real Headless Chromium Playwright Zero-Upload & Performance Verification.

Proves (with zero mocks):
  1. Strict CSP active, zero console errors, zero external third-party requests.
  2. Multi-MB billing CSV upload (AWS CUR 2.53 MB + AP Ledger 2.50 MB = 5.03 MB) runs
     100% client-side in < 15s with outbound_customer_bytes == 0 & audit_network_requests == 0.
  3. Official CC BY 4.0 FinOps Foundation `focus_sample_10000.csv` (7.53 MB, 10,000 real rows)
     parses in < 15s with outbound_customer_bytes == 0 and 0 false positives.
  4. Hostile XSS & CSV Formula Injection payload CSV triggers 0 alert/dialog executions
     and produces OWASP-neutralized Dispute CSV download.
  5. Saves machine-readable JSON proof + full-page visual screenshot to `web/verify_output/`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List

from playwright.sync_api import sync_playwright


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return


def _start_static_server(web_dir: Path) -> tuple[ThreadingHTTPServer, str]:
    handler = partial(_QuietHandler, directory=str(web_dir))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, f"http://127.0.0.1:{port}"


def run_verification() -> Dict[str, Any]:
    web_dir = Path(__file__).resolve().parent
    exp_root = web_dir.parent
    out_dir = web_dir / "verify_output"
    out_dir.mkdir(parents=True, exist_ok=True)

    cur_csv = exp_root / "engine" / "tests" / "datasets" / "01_aws_cur_compute_storage.csv"
    ap_csv = exp_root / "engine" / "tests" / "datasets" / "08_ap_ledger_quickbooks.csv"
    focus_10k = exp_root / "rate_cards" / "data" / "focus_samples" / "focus_sample_10000.csv"

    assert cur_csv.is_file(), f"Missing {cur_csv}"
    assert ap_csv.is_file(), f"Missing {ap_csv}"
    assert focus_10k.is_file(), f"Missing {focus_10k}"

    server, base_url = _start_static_server(web_dir)
    console_errors: List[str] = []
    page_errors: List[str] = []
    dialogs_triggered: List[str] = []
    external_requests: List[str] = []
    audit_phase_requests: List[Dict[str, Any]] = []
    in_audit_phase = False

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(accept_downloads=True, viewport={"width": 1400, "height": 1000})
            page = context.new_page()

            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("dialog", lambda d: (dialogs_triggered.append(d.message), d.dismiss()))

            def on_request(req: Any) -> None:
                url = req.url
                if not (url.startswith(base_url) or url.startswith("blob:") or url.startswith("data:")):
                    external_requests.append(url)
                if in_audit_phase and not (url.startswith("blob:") or url.startswith("data:")):
                    post_data = req.post_data_buffer or b""
                    audit_phase_requests.append({
                        "url": url,
                        "method": req.method,
                        "post_bytes": len(post_data),
                    })

            page.on("request", on_request)

            # 1. Load portal and wait for official rate cards + Web Worker initialization
            page.goto(f"{base_url}/index.html", wait_until="networkidle")
            page.wait_for_function(
                "() => document.getElementById('ratecard-pill').textContent.includes('live official SKUs loaded')",
                timeout=15000,
            )
            ratecard_pill = page.locator("#ratecard-pill").text_content() or ""
            csp_content = page.locator("meta[http-equiv='Content-Security-Policy']").get_attribute("content") or ""

            # 2. Multi-MB Benchmark Upload (5.03 MB combined: AWS CUR + AP Ledger) with strict network monitoring
            in_audit_phase = True
            t0 = time.perf_counter()
            page.locator("#file-input").set_input_files([str(cur_csv), str(ap_csv)])
            page.wait_for_selector("#results-section:not(.hidden)", timeout=15000)
            page.wait_for_function(
                "() => document.getElementById('total-recoverable').textContent !== '$0.00'",
                timeout=15000,
            )
            multi_mb_elapsed_ms = int((time.perf_counter() - t0) * 1000)
            in_audit_phase = False

            multi_mb_total_usd = page.locator("#total-recoverable").text_content() or ""
            multi_mb_rows = page.locator("#metric-rows").text_content() or ""
            multi_mb_outbound_ui = page.locator("#metric-outbound-bytes").text_content() or ""
            multi_mb_counts = page.locator("#total-counts").text_content() or ""

            # Capture visual proof screenshot of dollarized X-Ray screen
            screenshot_path = out_dir / "xray_proof_screen.png"
            page.screenshot(path=str(screenshot_path), full_page=True)

            # Test local Blob downloads (Dispute CSV + Terraform + Dry-Run CLI)
            with page.expect_download() as dl_csv_info:
                page.locator("button[data-export='disputeCsv']").click()
            dl_csv_path = dl_csv_info.value.path()
            dl_csv_text = Path(dl_csv_path).read_text(encoding="utf-8")

            with page.expect_download() as dl_tf_info:
                page.locator("button[data-export='terraformHcl']").click()
            dl_tf_text = Path(dl_tf_info.value.path()).read_text(encoding="utf-8")

            with page.expect_download() as dl_sh_info:
                page.locator("button[data-export='cloudCliSh']").click()
            dl_sh_text = Path(dl_sh_info.value.path()).read_text(encoding="utf-8")

            # 3. Official 7.53 MB CC BY 4.0 FinOps Foundation `focus_sample_10000.csv`
            in_audit_phase = True
            t1 = time.perf_counter()
            page.locator("#file-input").set_input_files([str(focus_10k)])
            page.wait_for_function(
                "() => document.getElementById('audit-meta').textContent.includes('focus_sample_10000.csv')",
                timeout=15000,
            )
            focus_10k_elapsed_ms = int((time.perf_counter() - t1) * 1000)
            in_audit_phase = False

            focus_10k_rows = page.locator("#metric-rows").text_content() or ""
            focus_10k_total = page.locator("#total-recoverable").text_content() or ""
            focus_10k_counts = page.locator("#total-counts").text_content() or ""

            # 4. Hostile XSS & CSV Formula Injection CSV upload
            with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as tmpf:
                tmpf.write(
                    "vendor_id,vendor_name,invoice_number,invoice_date,payment_date,amount,payment_channel,status\n"
                    "V-XSS,\"<img src=x onerror=alert(1)>\",\"=cmd|' /C calc'!A0\",2026-10-05,2026-10-06,500.00,ACH,paid\n"
                    "V-XSS,\"<img src=x onerror=alert(1)>\",\"=cmd|' /C calc'!A0\",2026-10-05,2026-10-08,500.00,ACH,paid\n"
                    "V-SVG,\"<svg/onload=alert(2)>\",\"+1+1\",2026-10-05,2026-10-06,250.00,ACH,paid\n"
                    "V-SVG,\"<svg/onload=alert(2)>\",\"+1+1\",2026-10-05,2026-10-08,250.00,ACH,paid\n"
                )
                xss_csv_path = Path(tmpf.name)

            try:
                in_audit_phase = True
                page.locator("#file-input").set_input_files([str(xss_csv_path)])
                page.wait_for_function(
                    f"() => document.getElementById('audit-meta').textContent.includes('{xss_csv_path.name}')",
                    timeout=15000,
                )
                in_audit_phase = False

                with page.expect_download() as dl_xss_csv_info:
                    page.locator("button[data-export='disputeCsv']").click()
                xss_dispute_csv = Path(dl_xss_csv_info.value.path()).read_text(encoding="utf-8")
                # Check rendered DOM does not contain live img/svg injected nodes inside tbody
                injected_dom_nodes = page.locator("#findings-tbody img, #findings-tbody svg, #findings-tbody script").count()
            finally:
                xss_csv_path.unlink(missing_ok=True)

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    outbound_customer_bytes = sum(r["post_bytes"] for r in audit_phase_requests)
    csv_formula_neutralized = ("'=cmd" in xss_dispute_csv) and ("'+1+1" in xss_dispute_csv)
    tf_valid = 'resource "aws_ebs_volume"' in dl_tf_text and "prevent_destroy = true" in dl_tf_text
    sh_valid = "DRY_RUN=1" in dl_sh_text and dl_sh_text.index("create-snapshot") < dl_sh_text.index("delete-volume")

    checks = {
        "strict_csp_present": "connect-src 'self'" in csp_content and "object-src 'none'" in csp_content,
        "zero_external_requests": len(external_requests) == 0,
        "zero_audit_network_requests": len(audit_phase_requests) == 0,
        "outbound_customer_bytes_zero": outbound_customer_bytes == 0,
        "multi_mb_under_15s": multi_mb_elapsed_ms < 15000,
        "focus_10k_under_15s": focus_10k_elapsed_ms < 15000,
        "focus_10k_zero_fps": focus_10k_total == "$0.00",
        "zero_xss_dialogs": len(dialogs_triggered) == 0,
        "zero_injected_dom_nodes": injected_dom_nodes == 0,
        "zero_console_errors": len(console_errors) == 0 and len(page_errors) == 0,
        "csv_formula_neutralized": csv_formula_neutralized,
        "workpaper_tf_and_sh_valid": tf_valid and sh_valid,
    }

    result = {
        "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "all_passed": all(checks.values()),
        "checks": checks,
        "ratecard_pill": ratecard_pill,
        "outbound_customer_bytes": outbound_customer_bytes,
        "audit_phase_requests": audit_phase_requests,
        "external_requests": external_requests,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "dialogs_triggered": dialogs_triggered,
        "multi_mb_benchmark": {
            "files": [cur_csv.name, ap_csv.name],
            "combined_mb": round((cur_csv.stat().st_size + ap_csv.stat().st_size) / (1024 * 1024), 2),
            "elapsed_ms": multi_mb_elapsed_ms,
            "rows_ui": multi_mb_rows,
            "total_recoverable_ui": multi_mb_total_usd,
            "findings_and_suppressed_ui": multi_mb_counts,
            "outbound_bytes_ui": multi_mb_outbound_ui,
            "dispute_csv_lines": len(dl_csv_text.strip().splitlines()),
        },
        "focus_10k_official_cc_by_4": {
            "file": focus_10k.name,
            "size_mb": round(focus_10k.stat().st_size / (1024 * 1024), 2),
            "elapsed_ms": focus_10k_elapsed_ms,
            "rows_ui": focus_10k_rows,
            "total_recoverable_ui": focus_10k_total,
            "findings_and_suppressed_ui": focus_10k_counts,
        },
        "screenshot_path": str(out_dir / "xray_proof_screen.png"),
    }

    (out_dir / "playwright_verification.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    return result


if __name__ == "__main__":
    res = run_verification()
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["all_passed"] else 1)
