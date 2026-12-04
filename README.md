# Recover-AnyMoney

**Zero-Upload 15-Second Deterministic 5-Vector Billing Reconciliation & Workpaper Engine**

- **Live Zero-Upload HTTPS Portal**: **https://pjrpjr.github.io/recover-anymoney/**
- **Privacy Guarantee (IM-11)**: 100% browser-local HTML5 / Web Worker parsing — **0 customer billing bytes uploaded** (verifiable in browser DevTools Network tab & automated Playwright CI).
- **Compliance Boundary (Zero-UPL / Zero-Custody / Zero-Contingency)**: Deterministic billing-reconciliation arithmetic software only. Zero legal advice or claims representation, **$0 fund custody**, and zero percentage-of-recovery splits — buyers submit claims directly under their own accounts and keep 100% of recovered cash.

---

## 1. Five Deterministic Recovery Vectors

| Vector | Supported Exports | Provable Billing Discrepancies Audited |
|---|---|---|
| **V1 · Cloud Infrastructure** | AWS CUR, FinOps FOCUS v1.0+, Azure Cost Export, GCP Billing | Orphaned/unattached EBS & Managed Disks (with AWS Backup / Legal Hold / DR guards), `gp2 -> gp3` upgrades, idle NAT Gateways & unassociated EIPs, steady-state OnDemand vs. 1-Yr Savings Plan / RI gap (EDP/bursty/Spot safe), proven legacy-gen compute rate drops (RI-lock safe), public internet egress vs. Cloudflare R2 `$0/GB` (RDS Multi-AZ safe). |
| **V2 · SaaS Seat Creep** | Okta / HRIS / Ramp / Brex / QuickBooks | Post-offboarding billed seats (`legal_hold` safe), zombie inactive seats (`on_leave` / service-account safe), duplicate cross-workspace seats (prod+staging admin safe), silent unit-price renewal hikes (tier-upgrade, `<25d` implicit proration, and Monthly->Annual cadence-switch safe). |
| **V3 · AP Duplicate Invoices** | QuickBooks, NetSuite, Ramp, Brex, Municipal/ERP AP | Exact duplicate invoices (credit-memo netting, split/partial wire payment guard, heterogeneous multi-line batch-voucher guard), normalized/fuzzy invoice-number duplicates (milestone & monthly retainer safe), dual-channel (`CARD` + `ACH`/`WIRE`) double payments (distinct branch/PO/BOL safe), PO contract unit-price overcharges. |
| **V4 · Parcel & Freight** | UPS, FedEx, USPS Commercial / eVS | Late-delivery Guaranteed Service Refund (GSR) eligibility citing `USPS DMM 604.9.5.5` (free-text weather/act-of-god/receiver-closed/bad-address/customs & Nov–Dec peak suspension safe), DIM weight arithmetic errors (honoring custom negotiated `166`/`194` divisors & USPS `1,728 cu in` floor), verified commercial-dock residential surcharge misclassifications, manifested-not-shipped voided labels, duplicate tracking numbers. |
| **V5 · Statutory & Arithmetic** | Generic Vendor & Freight Invoices | Exact integer-cents / `Decimal` (`ROUND_HALF_UP`) `qty * unit_price - discount + tax` arithmetic verification, tax-exempt certificate mischarges, and federal **49 CFR Part 378 / 49 U.S.C. § 13710(a)(3)(B)** 180-day freight contestation window tracking (automatically suppressing time-barred `>180d` claims). |

---

## 2. Verified Engineering & Red-Team Scorecard

| Gate Dimension | Verified Result | Evidence |
|---|---|---|
| **Official Live Unique SKUs Indexed** | **`181,769`** (`133,430` paid; `353,348` rows; `46` live HTTP 200 sources) | `rate_cards/data/browser_rate_card.json` (`182.7 KB` gz) & `rate_cards/data/provenance.json` |
| **Adversarial Precision / FPR / Recall** | **`100.00%` Precision · `0.0000%` FPR · `100.00%` Recall** | `2,468`-row hostile CPA/FinOps/Freight benchmark (`REDTEAM_REPORT.md`) |
| **Independent Automated Test Suite** | **`122 / 122` PASS** (`-W error::ResourceWarning` zero warnings) | `38` core + `78` hostile red-team + `6` MCP/HTTP + Node.js JS parity |
| **Multi-MB Throughput (`31.37 MB`, `189,071` rows)** | **`9.32s` total** (`TP=339`, `FP=0`, `FN=0`) | `engine/tests/run_benchmarks.py` |
| **Browser Zero-Upload Proof (Playwright Chromium)** | **`0 bytes` uploaded · `358 ms`** on real `7.53 MB` CC BY 4.0 `focus_sample_10000.csv` | `web/playwright_verify.py` & `.github/workflows/verify-live-https.yml` |
| **Security & Zero-UPL Compliance** | **`0` CSV/XSS/Terraform/Shell/Path-Traversal/NaN-Inf/UPL bugs** | Strict CSP, zero `innerHTML`, OWASP CSV neutralization, allowlisted HCL/Bash |

---

## 3. Quickstart

### A. Zero-Upload Browser Portal (No Server Required)
Open **https://pjrpjr.github.io/recover-anymoney/** or serve `web/` locally:
```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```
Drop any AWS CUR, FOCUS v1.0+, Azure, GCP, SaaS, AP, or UPS/FedEx/USPS CSV. Watch the DevTools Network tab stay at **0 bytes uploaded**.

### B. Python CLI & Workpaper Pack Compiler (Zero External Dependencies)
```bash
PYTHONPATH=engine/python python3 -m recover_anymoney.cli audit \
  web/samples/sample_aws_cur_waste.csv \
  web/samples/sample_ap_ledger.csv \
  --workpaper-dir ./workpaper_out --zip
```

### C. Stdio MCP Server & Loopback HTTP API
```bash
# Stdio MCP JSON-RPC 2.0 server (Claude Desktop / Cursor / Antigravity)
python3 -m mcp_server.recover_anymoney_mcp

# Loopback HTTP JSON API (strictly bound to 127.0.0.1:8765)
python3 -m mcp_server.http_api --host 127.0.0.1 --port 8765
```

### D. Run Tests & Open Public Benchmarks
```bash
# Core + MCP + Node.js parity tests
PYTHONPATH=engine/python:engine/tests python3 -W error::ResourceWarning -m unittest discover -s engine/tests -p "test_*.py" -v
python3 -W error::ResourceWarning -m unittest mcp_server/test_mcp_server.py -v
node web/test_js_engine.mjs

# Reproducible public third-party benchmark (FinOps FOCUS 1.0 + SF Vouchers + Chicago Payments)
python3 benchmark_suite/run_public_benchmarks.py
```

### E. Reproduce Full 181,769-SKU Official SQLite Database
See [`rate_cards/README.md`](rate_cards/README.md) to rebuild `rate_cards/data/rate_cards.db` directly from official live AWS, Azure, Cloudflare, FinOps FOCUS, eCFR Title 49, and USPS DMM public endpoints.

---

## 4. Architecture & Audit Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Exact 5-vector canonical schemas, integer-cents math contract, Gen 2 hardening changelog (`RT-01..RT-11`), and security boundaries.
- [`RECON_REPORT.md`](RECON_REPORT.md) — Official rate-card provenance, 181,769-SKU harvest breakdown, Chicago municipal AP forensic analysis, and Creem MoR API/webhook specification.
- [`REDTEAM_REPORT.md`](REDTEAM_REPORT.md) — Independent adversarial CPA / FinOps / Freight / AppSec red-team report covering Gen 1, Gen 2, and Gen 3 sign-offs.
