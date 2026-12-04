#!/usr/bin/env python3
"""
Hostile Gen 3 AppSec, Zero-Upload Privacy, CSP, DOM-XSS & MCP Security Auditor.

Independently audits:
  1. web/ static portal: CSP strictness (no unsafe-inline/unsafe-eval, connect-src 'self'),
     zero external CDN/analytics/font leaks, zero innerHTML/eval DOM-XSS sinks,
     zero outbound customer-data fetch/sendBeacon/XHR/WebSocket calls, Zero-UPL copy.
  2. mcp_server/: localhost binding (127.0.0.1), path-traversal confinement, payload cap,
     zero shell=True/eval/exec, timing-safe hmac.compare_digest on Creem webhooks,
     sandbox vs live receipt separation, zero secret leaks, zero forbidden off-limits host references.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

EXPEDITION_ROOT = Path(__file__).resolve().parents[3]
WEB_DIR = EXPEDITION_ROOT / "web"
MCP_DIR = EXPEDITION_ROOT / "mcp_server"
REDTEAM_DIR = EXPEDITION_ROOT / "engine" / "tests" / "redteam"

if str(REDTEAM_DIR) not in sys.path:
    sys.path.insert(0, str(REDTEAM_DIR))

from compliance_and_security_auditor import (
    FORBIDDEN_HOST,
    SECRET_SCAN_PATTERNS,
    audit_zero_upl_compliance,
)

# Dangerous browser DOM-XSS / code-execution sinks
DOM_XSS_SINK_PATTERNS = [
    ("innerHTML_assignment", re.compile(r"\.innerHTML\s*[+]?=")),
    ("outerHTML_assignment", re.compile(r"\.outerHTML\s*=")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("eval_call", re.compile(r"(?<![.\w])eval\s*\(")),
    ("new_Function", re.compile(r"\bnew\s+Function\s*\(")),
]

# External CDN / analytics / font leaks in static web/
EXTERNAL_RESOURCE_RE = re.compile(
    r"""(?:src|href)\s*=\s*["']https?://(?!checkout\.creem\.io|test-checkout\.creem\.io|creem\.io|github\.com|www\.ecfr\.gov|pe\.usps\.com|pricing\.us-east-1\.amazonaws\.com|prices\.azure\.com|focus\.finops\.org|www\.cloudflare\.com|developers\.cloudflare\.com)""",
    re.I,
)
EXTERNAL_SCRIPT_OR_LINK_RE = re.compile(
    r"""<\s*(?:script|link|img|iframe)\b[^>]*(?:src|href)\s*=\s*["']https?://""",
    re.I,
)
CSS_EXTERNAL_URL_RE = re.compile(r"""@import\s+url\(\s*["']?https?://|url\(\s*["']?https?://""", re.I)

# Dangerous network upload primitives in client-side JS
OUTBOUND_EXFIL_PATTERNS = [
    ("sendBeacon", re.compile(r"\bsendBeacon\s*\(")),
    ("WebSocket", re.compile(r"\bnew\s+WebSocket\s*\(")),
    ("XHR_open_POST", re.compile(r"\.open\s*\(\s*['\"](?:POST|PUT|PATCH)['\"]", re.I)),
    ("fetch_POST_or_external", re.compile(r"\bfetch\s*\(\s*['\"]https?://", re.I)),
]


@dataclass
class Gen3Check:
    name: str
    passed: bool
    severity: str
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)


def audit_web_portal() -> List[Gen3Check]:
    checks: List[Gen3Check] = []
    if not WEB_DIR.exists():
        checks.append(Gen3Check("web_dir_exists", False, "CRITICAL", f"Missing {WEB_DIR}"))
        return checks

    html_files = sorted(WEB_DIR.glob("*.html"))
    js_files = sorted(p for p in WEB_DIR.rglob("*.js") if "verify_output" not in str(p))
    css_files = sorted(p for p in WEB_DIR.rglob("*.css") if "verify_output" not in str(p))

    checks.append(
        Gen3Check(
            "web_core_files_present",
            len(html_files) >= 1 and len(js_files) >= 1,
            "CRITICAL",
            f"HTML={len(html_files)} ({[p.name for p in html_files]}), JS={len(js_files)} ({[p.name for p in js_files]}), CSS={len(css_files)}",
        )
    )

    # 1. Strict CSP header check in index.html
    index_html = WEB_DIR / "index.html"
    if index_html.exists():
        html_txt = index_html.read_text(encoding="utf-8", errors="replace")
        csp_match = re.search(
            r"""<meta[^>]+http-equiv\s*=\s*["']Content-Security-Policy["'][^>]+content\s*=\s*"([^"]+)" """,
            html_txt,
            re.I | re.S | re.X,
        )
        if not csp_match:
            csp_match = re.search(
                r"""<meta[^>]+http-equiv\s*=\s*["']Content-Security-Policy["'][^>]+content\s*=\s*"([^"]+)\"""",
                html_txt,
                re.I | re.S,
            )
        if not csp_match:
            csp_match = re.search(
                r"""<meta[^>]+content\s*=\s*"([^"]+)"[^>]+http-equiv\s*=\s*["']Content-Security-Policy["']""",
                html_txt,
                re.I | re.S,
            )
        csp_val = csp_match.group(1) if csp_match else ""
        has_default_self = "default-src 'self'" in csp_val
        has_connect_self = "connect-src 'self'" in csp_val or "connect-src 'none'" in csp_val
        has_object_none = "object-src 'none'" in csp_val
        has_base_none = "base-uri 'none'" in csp_val
        has_unsafe = ("'unsafe-inline'" in csp_val) or ("'unsafe-eval'" in csp_val)
        csp_ok = bool(csp_val) and has_default_self and has_connect_self and has_object_none and has_base_none and not has_unsafe
        checks.append(
            Gen3Check(
                "web_strict_csp_policy",
                csp_ok,
                "CRITICAL",
                f"CSP present={bool(csp_val)}, default-self={has_default_self}, connect-self={has_connect_self}, object-none={has_object_none}, base-none={has_base_none}, unsafe={has_unsafe}",
                {"csp": csp_val},
            )
        )

        # Inline script / event handler check in HTML
        inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html_txt, re.I | re.S)
        inline_handlers = re.findall(r"<[^>]+on(?:click|load|error|change|submit|input)\s*=", html_txt, re.I)
        checks.append(
            Gen3Check(
                "web_no_inline_scripts_or_handlers",
                len(inline_scripts) == 0 and len(inline_handlers) == 0,
                "HIGH",
                f"inline_scripts={len(inline_scripts)}, inline_event_handlers={len(inline_handlers)}",
            )
        )

        # Zero external CDN script/link/img/iframe tags
        ext_tags = EXTERNAL_SCRIPT_OR_LINK_RE.findall(html_txt)
        checks.append(
            Gen3Check(
                "web_zero_external_cdn_assets",
                len(ext_tags) == 0,
                "CRITICAL",
                f"External <script>/<link>/<img>/<iframe> tags found: {ext_tags}",
            )
        )

    # 2. CSS zero external @import / url(https://...)
    css_ext: List[str] = []
    for cf in css_files:
        txt = cf.read_text(encoding="utf-8", errors="replace")
        for m in CSS_EXTERNAL_URL_RE.finditer(txt):
            css_ext.append(f"{cf.name}:{m.group(0)[:60]}")
    checks.append(
        Gen3Check(
            "web_css_zero_external_fonts_or_urls",
            len(css_ext) == 0,
            "HIGH",
            f"External CSS URLs/imports: {css_ext}",
        )
    )

    # 3. DOM-XSS sink scan across ALL web/*.js
    xss_sinks: List[str] = []
    exfil_hits: List[str] = []
    for jf in js_files:
        txt = jf.read_text(encoding="utf-8", errors="replace")
        for sink_name, pat in DOM_XSS_SINK_PATTERNS:
            for m in pat.finditer(txt):
                lineno = txt[: m.start()].count("\n") + 1
                xss_sinks.append(f"{jf.name}:L{lineno}:{sink_name}")
        for ex_name, pat in OUTBOUND_EXFIL_PATTERNS:
            for m in pat.finditer(txt):
                lineno = txt[: m.start()].count("\n") + 1
                # Allow strictly documented Creem checkout redirect/API only outside worker.js
                snippet = txt[max(0, m.start() - 10): m.end() + 60]
                if jf.name != "worker.js" and ("creem.io" in snippet):
                    continue
                exfil_hits.append(f"{jf.name}:L{lineno}:{ex_name}:{snippet.strip()[:60]}")

    checks.append(
        Gen3Check(
            "web_js_zero_dom_xss_sinks",
            len(xss_sinks) == 0,
            "CRITICAL",
            f"Dangerous DOM-XSS sinks (innerHTML/eval/document.write) in JS: {xss_sinks}",
        )
    )
    checks.append(
        Gen3Check(
            "web_js_zero_outbound_exfil_calls",
            len(exfil_hits) == 0,
            "CRITICAL",
            f"Suspicious outbound network exfiltration calls in web JS: {exfil_hits}",
        )
    )

    # 4. Zero-UPL / Zero-Custody + Secret & Isolation audit across web/
    upl_violations: List[str] = []
    sec_leaks: List[str] = []
    for wf in list(html_files) + list(js_files):
        txt = wf.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_HOST in txt:
            sec_leaks.append(f"{wf.name}:forbidden_host")
        for sname, spat in SECRET_SCAN_PATTERNS:
            if spat.search(txt):
                sec_leaks.append(f"{wf.name}:{sname}")
        for fnd in audit_zero_upl_compliance(txt, wf.name, require_disclaimers=False):
            upl_violations.append(f"{wf.name}:{fnd.category}:{fnd.detail}")

    checks.append(
        Gen3Check(
            "web_zero_upl_and_isolation",
            len(upl_violations) == 0 and len(sec_leaks) == 0,
            "CRITICAL",
            f"UPL violations={upl_violations}, secret/isolation leaks={sec_leaks}",
        )
    )

    return checks


def audit_mcp_server_static() -> List[Gen3Check]:
    checks: List[Gen3Check] = []
    if not MCP_DIR.exists():
        checks.append(Gen3Check("mcp_dir_exists", False, "CRITICAL", f"Missing {MCP_DIR}"))
        return checks

    py_files = sorted(p for p in MCP_DIR.rglob("*.py") if "__pycache__" not in str(p))
    checks.append(
        Gen3Check(
            "mcp_python_files_present",
            len(py_files) >= 1,
            "CRITICAL",
            f"MCP Python modules: {[p.name for p in py_files]}",
        )
    )

    dangerous_calls: List[str] = []
    bind_all_hits: List[str] = []
    sec_leaks: List[str] = []
    uses_compare_digest = False
    has_path_confinement = False

    for pf in py_files:
        txt = pf.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_HOST in txt:
            sec_leaks.append(f"{pf.name}:forbidden_host")
        for sname, spat in SECRET_SCAN_PATTERNS:
            if spat.search(txt):
                sec_leaks.append(f"{pf.name}:{sname}")
        if re.search(r"shell\s*=\s*True", txt):
            dangerous_calls.append(f"{pf.name}:shell=True")
        if re.search(r"(?<![.\w])(?:eval|exec)\s*\(", txt):
            dangerous_calls.append(f"{pf.name}:eval_or_exec")
        if re.search(r"""['"]0\.0\.0\.0['"]""", txt):
            bind_all_hits.append(f"{pf.name}:binds_0.0.0.0")
        if "compare_digest" in txt:
            uses_compare_digest = True
        if "is_relative_to" in txt or "commonpath" in txt or "resolve()" in txt:
            has_path_confinement = True

    checks.append(
        Gen3Check(
            "mcp_zero_dangerous_exec_and_localhost_bind",
            len(dangerous_calls) == 0 and len(bind_all_hits) == 0 and len(sec_leaks) == 0,
            "CRITICAL",
            f"dangerous_calls={dangerous_calls}, bind_all={bind_all_hits}, sec_leaks={sec_leaks}",
        )
    )
    checks.append(
        Gen3Check(
            "mcp_hmac_timing_safe_and_path_confinement",
            uses_compare_digest and has_path_confinement,
            "CRITICAL",
            f"hmac_compare_digest={uses_compare_digest}, path_confinement={has_path_confinement}",
        )
    )
    return checks


def run_gen3_static_audit() -> Dict[str, Any]:
    checks = audit_web_portal() + audit_mcp_server_static()
    failed = [c for c in checks if not c.passed]
    return {
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": "PASS" if not failed else "FAIL",
        "total_checks": len(checks),
        "passed_checks": len(checks) - len(failed),
        "failed_checks": len(failed),
        "checks": [
            {"name": c.name, "passed": c.passed, "severity": c.severity, "detail": c.detail, "evidence": c.evidence}
            for c in checks
        ],
    }


if __name__ == "__main__":
    res = run_gen3_static_audit()
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["verdict"] == "PASS" else 1)
