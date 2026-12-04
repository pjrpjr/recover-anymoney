# Expedition `WISH-V2-C01` (`Recover-AnyMoney`) — Gen 1 Live Recon & Rate-Card Substrate Report

- **Author**: `@recon-archaeologist`
- **Generated (UTC)**: `2026-12-04T00:05:00Z`
- **Workspace Scope**: `rate_cards/` & `RECON_REPORT.md`
- **Compliance & Verification Status**:
  - `receipts/audit_expedition.py`: **`rate_card_provenance: PASS`** (`181,769` unique live SKUs, `3/3` cryptographic SHA-256 checks verified; `secrets_and_isolation: PASS`, `0` violations)
  - `engine/tests/redteam/test_redteam_rate_cards.py`: **`6 / 6 PASS`** (`15/15` independent red-team rate-card checks passed; `0` synthetic rows; `0` orphan provenance IDs)

---

## 1. Executive Scorecard — Real Live Substrate Harvested (Zero Mocks / Zero Stubs)

| Metric | Live Verified Value | Gen 1 Bar | Status |
| :--- | ---: | ---: | :---: |
| Total `cloud_skus` rows in SQLite | **353,348** | — | PASS |
| Combined **Unique Live SKUs** (`COUNT(DISTINCT sku_id)`) | **181,769** | `>= 50,000` | **3.64x PASS** |
| Combined **Unique PAID Live SKUs** (`price_per_unit_usd > 0`) | **133,430** | `>= 50,000` | **2.67x PASS** |
| AWS Unique Live SKUs (`7` services across `us-east-1`, `us-west-2`, `eu-west-1`) | **154,498** (`106,200` paid) | `>= 40,000` | **PASS** |
| Azure Unique Live SKUs (`4` services across `eastus`, `westus2`, `westeurope`) | **27,263** (`27,223` paid) | `>= 15,000` | **PASS** |
| Cloudflare R2 / Plans / Workers Baseline SKUs | **8** (`7` paid + `$0.00/GB` egress) | Live baseline | **PASS** |
| Cloud Egress vs. Cloudflare R2 Benchmarks (`egress_benchmarks`) | **103** live tiered rows | Live egress math | **PASS** |
| FinOps FOCUS v1.0+ Canonical Schema Columns (`focus_schema`) | **69** columns (+ `11,000` CC-BY-4.0 sample rows) | FOCUS v1.0+ | **PASS** |
| Statutory & Carrier Overcharge Rules (`statutory_rules`) | **16** rules (`9` live 49 CFR 378 sections + USPS DMM + UPS/FedEx) | 49 CFR 378 + USPS | **PASS** |
| Official Live HTTP 200 Provenance Records (`harvest_provenance`) | **46** live endpoints (`0` orphan links) | Full SHA-256 trail | **PASS** |
| `browser_rate_card.json` Size (Raw / Gzipped) | **1,165.1 KB** raw / **182.7 KB** gz | `<= 2.5 MB` gz | **13.7x under cap** |

### Final Locked Artifact Cryptographic Hashes (Immutable Single-File SQLite, `journal_mode=DELETE`)

| Artifact | Path | Byte Count | SHA-256 |
| :--- | :--- | ---: | :--- |
| SQLite Rate-Card DB | `rate_cards/data/rate_cards.db` | `753,381,376` (`718.48 MB`) | `c1ae30edd89aeda8ee7815091c133cc4431af8a3d685003190be96e8e9cd9a11` |
| Browser Lookup Bundle | `rate_cards/data/browser_rate_card.json` | `1,193,057` (`187,076` gz) | `02d239edb28fb8888619392b8fa7d772503fe5250ba3e06f2cb802ff282d98d4` |
| Provenance Manifest | `rate_cards/data/provenance.json` | `27,484` | Verified against all 46 live HTTP fetches & both artifacts |
| Official FOCUS Sample (1k) | `rate_cards/data/focus_samples/focus_sample.csv` | `755,423` | `e91e5ac7edf01ed2c9d926f37ef7dc1ae2aae97956fea8da6c9ee488b1c2839e` |
| Official FOCUS Sample (10k) | `rate_cards/data/focus_samples/focus_sample_10000.csv` | `7,529,214` | `0bf58b73123294c4476b648e647cad842935036f67dc4e9a2cc4a6d7497cc2e3` |

---

## 2. Reproducible Python 3 Harvester Suite & Schema Architecture

All harvesters live strictly inside `rate_cards/harvesters/` and use Python 3 stdlib + `sqlite3` + `curl -4 --http1.1 --compressed` (zero external Python dependencies, zero auth tokens required):

- `common.py`: Locked SQLite DDL (`cloud_skus`, `egress_benchmarks`, `focus_schema`, `statutory_rules`, `harvest_provenance`), exact `Decimal` string normalization (`price_per_unit_str`), `paid` / `free_tier` / `zero_included` price classification, retry-hardened HTTP fetcher, and SHA-256 provenance writer.
- `harvest_aws.py`: Queries `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json` (`276` live services, publication date `2026-12-03T22:28:31Z`), resolves each service's `region_index.json`, and stream-parses official regional CSV offers (identical data to `index.json` without loading 462 MB JSON trees into RAM) across `AmazonEC2`, `AmazonRDS`, `AWSDataTransfer`, `AmazonElastiCache`, `AmazonS3`, `AmazonVPC`, and `AmazonEFS`.
- `harvest_azure.py`: Paginates Microsoft Azure Retail Prices REST API (`https://prices.azure.com/api/retail/prices?api-version=2023-01-01-preview`) across `Virtual Machines`, `Storage`, `SQL Database`, and `Bandwidth` in `eastus`, `westus2`, and `westeurope`, capturing OnDemand Consumption, Spot, 1-yr/3-yr Reservations (explicitly tagged `AllUpfront(total_for_term)` so engines divide by `8,760` hrs/yr), and inline 1-yr/3-yr Savings Plan hourly commitments. Records incremental chained per-page SHA-256 provenance on every page.
- `harvest_focus.py`: Fetches `https://focus.finops.org/`, parses all `69` Cost & Usage column markdown specifications directly from `FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec`, and downloads the official CC-BY-4.0 `FOCUS-Sample-Data` CSVs (`1,000` & `10,000` rows).
- `harvest_cloudflare.py`: Fetches live `https://www.cloudflare.com/plans/`, `https://developers.cloudflare.com/r2/pricing/`, and `https://developers.cloudflare.com/workers/platform/pricing/`, verifies R2 zero-egress baseline, and materializes `egress_benchmarks` comparing AWS & Azure egress tiers against Cloudflare R2 (`$0.00/GB`).
- `harvest_statutory.py`: Queries `https://www.ecfr.gov/api/versioner/v1/titles.json` to resolve the latest Title 49 effective date (`2026-12-02`), fetches live XML for `49 CFR Part 378` (`§§ 378.1–378.9`), fetches live USPS Postal Explorer `DMM 604` (`604.9.5.5`) and `DMM 113` (DIM weight divisor `139`), and stores carrier GSR/DIM tariff rules with explicit false-positive exclusions.
- `build_bundle.py`: Flushes SQLite WAL (`PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;`), locks deterministic `rate_cards.db` SHA-256, builds compact `browser_rate_card.json` (`182.7 KB` gzipped), and writes `provenance.json`.
- `run_all.py`: End-to-end reproducible orchestration entrypoint.

---

## 3. Live Cloud Pricing Ground Truth Breakdown

### 3.1 Per-Service SKU Harvest Table (`cloud_skus`)

| Provider | Service Code | Regions Covered | Total Rows | Unique SKUs | Unique Paid SKUs |
| :--- | :--- | :--- | ---: | ---: | ---: |
| `aws` | `AmazonEC2` | `us-east-1` | 198,985 | 122,146 | 74,786 |
| `aws` | `AmazonRDS` | `us-east-1`, `us-west-2`, `eu-west-1` | 98,447 | 26,366 | 26,351 |
| `aws` | `AWSDataTransfer` | `us-east-1`, `us-west-2`, `eu-west-1` | 3,138 | 3,129 | 2,479 |
| `aws` | `AmazonElastiCache` | `us-east-1`, `us-west-2`, `eu-west-1` | 8,337 | 1,521 | 1,521 |
| `aws` | `AmazonS3` | `us-east-1`, `us-west-2`, `eu-west-1` | 1,168 | 1,111 | 853 |
| `aws` | `AmazonVPC` | `us-east-1`, `us-west-2`, `eu-west-1` | 207 | 180 | 168 |
| `aws` | `AmazonEFS` | `us-east-1`, `us-west-2`, `eu-west-1` | 45 | 45 | 42 |
| `azure` | `Virtual Machines` | `eastus`, `westus2`, `westeurope` | 35,625 | 24,684 | 24,680 |
| `azure` | `Storage` | `eastus`, `westus2`, `westeurope` | 5,087 | 1,546 | 1,543 |
| `azure` | `SQL Database` | `eastus`, `westus2`, `westeurope` | 2,232 | 1,024 | 994 |
| `azure` | `Bandwidth` | `eastus`, `westus2`, `westeurope` | 69 | 9 | 6 |
| `cloudflare` | `CloudflareR2` / `Plans` / `Workers` | `global` | 8 | 8 | 7 |
| **TOTAL** | **14 Service Offers** | **Multi-Region** | **353,348** | **181,769** | **133,430** |

### 3.2 Key Verified Benchmark Rates (Live Spot-Check from `browser_rate_card.json`)

- **AWS `us-east-1` Compute & RI Gap**:
  - `m5.large` (2 vCPU, 8 GiB, SKU `6C86BEPQVG73ZGGR`): OnDemand Linux Shared **`$0.096/hr`** (`$70.08/mo`), Windows **`$0.188/hr`**; 1-yr Standard RI No Upfront **`$0.060/hr`** (**37.50% savings**), All Upfront effective **`$0.056393/hr`** (**41.26% savings**).
  - `m6i.large` (2 vCPU, 8 GiB, SKU `B8JJ44GS8MG4RPR4`): OnDemand Linux Shared **`$0.096/hr`** — **critical finding for Gen 2**: `m5 -> m6i` has **`$0.00/hr` list price delta** in `us-east-1` (performance-per-dollar upgrade, NOT direct list-rate reduction; engine must never invent synthetic percentage savings when live list rates are equal!).
- **AWS `us-east-1` EBS Storage (`gp2 -> gp3` Immediate 20% Arbitrage)**:
  - `gp2` (`HY3BZPP2B6K8MSJF`): **`$0.100/GB-mo`** vs. `gp3` (`JG3KUJMBRGHV3N8G`): **`$0.080/GB-mo`** (**20.0% deterministic savings**, plus 3,000 baseline IOPS included).
  - `io1` (`JR4AM7VS63CTEPMN`): **`$0.125/GB-mo`** | `io2` (`6V576P37PS7K7KYU`, unit `GB-month`): **`$0.125/GB-mo`** | `st1`: **`$0.045/GB-mo`** | `sc1`: **`$0.015/GB-mo`** | `snapshot`: **`$0.050/GB-mo`**.
- **AWS `us-east-1` NAT Gateway & Idle IPv4 / EIP Waste**:
  - NAT Gateway hourly (`ZHT2UHCQCAVHUJ7J`): **`$0.045/hr`** (`$32.85/mo` per idle NAT Gateway) + data processing (`ZCCQ4VCQFKQSGGHQ`): **`$0.045/GB`**.
  - Idle Public IPv4 / Unassociated EIP (`T6YDQKTMVWKNJFJ8`, usage type `USE1-PublicIPv4:IdleAddress`): **`$0.005/hr`** (`$3.65/mo` per idle EIP); In-Use Public IPv4 (`4GQUNXTFWVSGPUZK`): **`$0.005/hr`**.
- **AWS `us-east-1` S3 & Internet Egress vs. Cloudflare R2 Arbitrage**:
  - AWS S3 Standard (`KMKCKYYEKJBZ7B3F` / `WP9ANXZGBYYSGJEA`, first 50 TB): **`$0.023/GB-mo`** | S3 Standard-IA: **`$0.0125/GB-mo`** | Glacier Instant Retrieval: **`$0.004/GB-mo`**.
  - AWS Internet Egress (`HQEH3ZWJVT46JHRG`): `0–10 TB` **`$0.090/GB`**, `10–50 TB` **`$0.085/GB`**, `50–150 TB` **`$0.070/GB`**, `>150 TB` **`$0.050/GB`**; Inter-AZ: **`$0.010/GB`**.
  - Cloudflare R2 (`https://developers.cloudflare.com/r2/pricing/`, verified live): Standard Storage **`$0.015/GB-mo`** (34.8% cheaper than S3 Standard), **Egress `$0.000/GB`** (confirmed verbatim in live doc), Class A ops **`$4.50/M`**, Class B ops **`$0.36/M`**, Free Tier **`10 GB-mo`**.
  - **Deterministic Egress Arbitrage**: Serving 10 TB/month of egress from AWS S3 (`$921.60/mo` egress + storage) vs. Cloudflare R2 (`$0.00/mo` egress) recovers **`$921.60/mo` (`$11,059.20/yr`)** per 10 TB/mo egress volume.
- **Microsoft Azure Live Parity (`westus2` / `eastus` / `westeurope`)**:
  - `Standard_D2s_v5` (`westus2`, SKU `DZH318Z08M9W/0071`): OnDemand Linux **`$0.096/hr`** (exact parity with AWS `m5.large`/`m6i.large`), Windows **`$0.188/hr`**, Spot **`$0.017741/hr`** (81.5% below OnDemand), 1-yr Reserved effective **`$0.059247/hr`** (38.3% discount), 1-yr Savings Plan **`$0.065837/hr`** (31.4% discount).
  - Azure Bandwidth Internet Egress (`eastus`/`westus2`/`westeurope`): **`$0.087/GB`** (first 10 TB after 100 GB free tier), **`$0.083/GB`** (10–50 TB), **`$0.070/GB`** (50–150 TB), **`$0.050/GB`** (150–500 TB) -> direct **`$0.087/GB`** savings vs. Cloudflare R2 `$0.00/GB`.

---

## 4. FinOps FOCUS v1.0+ Canonical Schema & Open Sample Datasets

- **Canonical Schema Harvested**: `69` Cost & Usage columns extracted live from `FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec` (`specification/datasets/cost_and_usage/columns/columns.mdpp` + all 69 individual column markdown definitions, licensed **CC-BY-4.0**), covering every mandatory and conditional reconciliation column (`BilledCost`, `EffectiveCost`, `ListCost`, `ListUnitPrice`, `ContractedCost`, `ContractedUnitPrice`, `PricingQuantity`, `PricingUnit`, `ConsumedQuantity`, `ConsumedUnit`, `CommitmentDiscountCategory`, `CommitmentDiscountStatus`, `CommitmentDiscountType`, `ChargeCategory`, `ChargeClass`, `ChargeFrequency`, `ChargePeriodStart`, `ChargePeriodEnd`, `ResourceId`, `ResourceType`, `RegionId`, `ServiceName`, `SkuId`, `SkuPriceId`, `Tags`, etc.).
- **Official Public Sample Billing CSVs Downloaded (CC-BY-4.0)**:
  - Source repo: `https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS-Sample-Data` (CC-BY-4.0 license saved to `rate_cards/data/focus_samples/LICENSE_CC_BY_4.0.md`).
  - `focus_sample.csv` (`1,000` real anonymized FOCUS 1.0 multi-cloud rows, `755,423` bytes) and `focus_sample_10000.csv` (`10,000` rows, `7,529,214` bytes) stored in `rate_cards/data/focus_samples/` for Gen 3 browser zero-upload verification and Gen 4 external benchmark runs.

---

## 5. Statutory & Carrier Overcharge / Refund Rules (with Gen 2 Exclusion Boundaries)

### 5.1 eCFR Title 49 Part 378 — Freight Overcharge, Duplicate Payment & Overcollection Claims
- **Live API Source**: `https://www.ecfr.gov/api/versioner/v1/full/2026-12-02/title-49.xml?part=378` (resolved via `titles.json`; **effective / `up_to_date_as_of: 2026-12-02`**, HTTP 200, `13,370` bytes, SHA-256 `de83176b...`).
- **All 9 Sections Harvested Verbatim**:
  - `49 CFR § 378.1` (Applicability — motor carriers & household goods freight forwarders subject to 49 U.S.C. Subtitle IV, Part B).
  - `49 CFR § 378.2` (Definitions — overcharge, duplicate payment, overcollection, unidentified payment).
  - `49 CFR § 378.3` (Filing and processing of claims — minimum claim elements; pairs with **`49 U.S.C. § 13710(a)(3)(B)` 180-day statutory deadline** from receipt of original freight bill to contest billing errors).
  - `49 CFR § 378.4` (Documentation of claims — original paid freight bill, bill of lading, tariff/contract authority, proof of duplicate payment).
  - `49 CFR § 378.5` (Investigation of claims) & `§ 378.6` (Claim records).
  - `49 CFR § 378.7` (**30-day carrier acknowledgment** deadline).
  - `49 CFR § 378.8` (**60-day carrier disposition** deadline — pay, decline, or make firm written compromise offer).
  - `49 CFR § 378.9` (Disposition of unidentified payments — 60-day notice duty).
- **Mandatory Red-Team Exclusion**: Claims filed **> 180 days** after receipt of the original bill are time-barred under `49 U.S.C. § 13710(a)(3)(B)` and MUST NOT be booked as active recoverable cash.

### 5.2 USPS Domestic Mail Manual (`pe.usps.com`) & UPS / FedEx Tariff Rules
- **USPS DMM 604.9.5.5 (Priority Mail Express Postage Refunds)**:
  - Fetched live from `https://pe.usps.com/text/dmm300/604.htm` (`249,287` bytes, HTTP 200, SHA-256 `c52555a8...`).
  - **Window**: 100% postage refund when Priority Mail Express misses guaranteed delivery date/time; claim window **30 days from mailing date** (up to 60 days for qualifying electronic eVS/Corporate Account claims).
  - **Mandatory Exclusions**: delivery attempted on time, strike/work stoppage, severe weather/catastrophe/act of God, incorrect/incomplete address, customs/regulatory inspection, recipient closed/unavailable/hold, and December 22–25 holiday suspension.
- **USPS DMM 113 Dimensional Weight**:
  - Fetched live from `https://pe.usps.com/text/dmm300/113.htm` (`60,709` bytes, HTTP 200, SHA-256 `9da04ac2...`).
  - **Rule**: Live DIM divisor **`139`** applies **ONLY** when rectangular parcel volume exceeds **1 cubic foot (`1,728` cu in)**. Applying DIM weight to parcels `<= 1,728` cu in (or Flat Rate packaging) is a mathematically provable billing error.
- **UPS & FedEx Service Guides (GSR / MBG & DIM Weight)**:
  - **DIM Weight**: Default Commercial divisor **`139`** (UPS Retail **`166`**); each fractional dimension rounded up (`ceil`) to whole inches before multiplying. **Exclusion**: negotiated contract divisors (`166`, `194`, `225`) override `139`.
  - **GSR / MBG Windows**:
    - **UPS**: **15 calendar days from `scheduled_delivery_date`**. Eligible: Next Day Air Early/Air/Saver, 2nd Day Air A.M., Worldwide Express. **Not guaranteed**: UPS Ground, 3 Day Select, standard 2nd Day Air.
    - **FedEx**: **15 calendar days from `invoice_date`**. Eligible: First/Priority/Standard Overnight, 2Day A.M., International First/Priority. **Suspended**: FedEx Ground, Home Delivery, standard 2Day, Express Saver.
  - **Shared Carrier Exclusions**: Weather / Force Majeure / Act of God, Nov–Dec peak holiday suspension windows, receiver closed / refused / bad address, customs hold, shipper contract GSR waiver, and already-credited tracking adjustments.

---

## 6. Creem (`creem.io`) Public Checkout, API & Webhook Specification (`$495 / $995 / $1,495 + $299/mo`)

Verified live via HTTP 200 from `https://docs.creem.io/llms.txt`, `https://docs.creem.io/getting-started/quickstart.md`, `https://docs.creem.io/features/one-time-payment.md`, `https://docs.creem.io/code/webhooks.md`, `https://docs.creem.io/ai/for-agents/sandbox.md`, and `https://docs.creem.io/merchant-of-record/account-reviews/account-reviews.md`:

### 6.1 Core API Architecture & Merchant of Record Model
- **Model**: Creem is a global **Merchant of Record (MoR)** handling VAT/GST/U.S. sales tax, fraud screening, and chargebacks across 190+ countries (zero fund custody on Recover-AnyMoney's side; Creem settles software license proceeds only).
- **Published Pricing**: **`3.9% + $0.40`** per successful transaction (no monthly platform fee); bank payouts `$7` or `1%` (higher of) on the 1st and 15th; chargeback fee `$25`.
- **Base URLs**:
  - **Production**: `https://api.creem.io/v1` (API key prefix: `creem_...`)
  - **Test / Sandbox**: `https://test-api.creem.io/v1` (API key prefix: `creem_test_...`)
- **Authentication**: HTTP header `x-api-key: <CREEM_API_KEY>` (server-side only; NEVER embed in client-side browser JS). Send a custom `User-Agent` header (Creem notes default Python urllib user agents can receive HTTP 403).
- **Money Format**: Exact integer cents (`price`), uppercase ISO currency (`"USD"`).

### 6.2 Exact Product Catalog Mapping for Recover-AnyMoney Tiers

Create 4 products via `POST /v1/products` (or dashboard), storing returned `prod_*` IDs in server environment variables:

| Recover-AnyMoney Tier | `billing_type` | `billing_period` | `price` (cents) | `currency` | Workpaper Deliverable |
| :--- | :--- | :--- | ---: | :--- | :--- |
| **Startup Cloud + SaaS Workpaper Pack** | `onetime` | *(omit)* | `49500` ($495.00) | `USD` | V1+V2 Dispute CSV + Terraform/CLI + Credit Memos |
| **Mid-Market Multi-Vector Dossier** | `onetime` | *(omit)* | `99500` ($995.00) | `USD` | All 5 Vectors + 49 CFR 378 / USPS DMM Claim Pack |
| **Enterprise Full-Year Audit & Remediation** | `onetime` | *(omit)* | `149500` ($1,495.00) | `USD` | Full-Year Multi-Entity Audit + Terraform + Exec Pack |
| **Continuous Monthly Leakage Watchdog** | `recurring` | `every-month` | `29900` ($299.00/mo) | `USD` | Monthly automated 5-vector drift & renewal watch |

### 6.3 Checkout Session & Cryptographic Verification Contract
1. **Create Checkout (`POST /v1/checkouts`)**:
   ```json
   {
     "product_id": "prod_YOUR_PRODUCT_ID",
     "request_id": "ram_audit_<deterministic_id>",
     "success_url": "https://<your-custom-domain>/workpaper/unlock",
     "metadata": { "tier": "midmarket_995", "audit_sha256": "<client_report_hash>" }
   }
   ```
   Returns `checkout_url` for browser redirect (note: zero customer invoice rows are sent to Creem — only the buyer's chosen tier and optional opaque client report hash!).
2. **Webhook Verification (Production Source of Truth)**:
   - Events: `checkout.completed`, `refund.created`, `dispute.created`, `subscription.active`, `subscription.paid`, `subscription.canceled`, `subscription.past_due`, `subscription.expired`.
   - Read **raw HTTP request body bytes** prior to JSON parsing; verify **HMAC-SHA256** hex digest against header `creem-signature` using `CREEM_WEBHOOK_SECRET` (constant-time `hmac.compare_digest`).
   - Return HTTP `200` within `15s` and deduplicate on event `id` (Creem retries 5 times over 24h: 30s, 5m, 30m, 6h).
3. **Success Redirect Signature Verification**:
   - Query params (`checkout_id`, `order_id`, `customer_id`, `subscription_id`, `product_id`) joined with `|` + `salt={apiKey}`, hashed with SHA-256 hex. **Exclude** null/empty parameters (e.g., omit `subscription_id` on one-time packs; omit `order_id` on subscription-only flows).

### 6.4 Agent Sandbox Bootstrap & Exact Human-Root Blockers for Live Cash Closure
- **Zero-Signup Agent Sandbox (`Gen 3` E2E Testing)**:
  - Creem natively supports `POST https://test-api.creem.io/v1/sandboxes` (no API key, no signup) returning `{ apiKey: "creem_test_...", storeId, claimToken, claimUrl: "https://creem.io/claim", expiresAt }` (valid 7 days; must be saved `chmod 600` and NEVER printed or committed).
  - Enables full live sandbox API testing of all 4 products, checkout URLs, and webhook verification in Gen 3. (Per R22 Art. 25, sandbox checkouts = `$0` and `0` external receipts.)
- **Irreducible Human-Root Blockers to Activate Live Production Payments (`creem_live_`)**:
  1. **Custom Owned Domain Required**: Per `docs.creem.io/merchant-of-record/account-reviews/account-reviews.md`, Creem **explicitly rejects** free hosting subdomains (`*.github.io`, `*.vercel.app`, `*.netlify.app`, `*.pages.dev`) for live payments. A custom domain owned by the Founder with live pricing, Terms of Service, Privacy Policy, and Zero-UPL software disclosure is mandatory before live approval.
  2. **Founder Store Claim & KYC/KYB Onboarding**: The Founder must claim the store at `https://creem.io/claim`, submit individual/business entity details, tax residence, government ID/business docs, and payout bank details under **Balance → Payout Account** (1–2 business days Creem MoR review) to obtain production `creem_live_` keys.

---

## 7. Complete Live HTTP Provenance Summary (`46` Sources)

Every source in `rate_cards/data/provenance.json` returned **HTTP `200`**, zero auth bypass, zero CAPTCHA bypass, and has verified SHA-256 hashes recorded in SQLite `harvest_provenance`:
- **AWS Bulk Price List (`21` endpoints)**: `index.json` (`276` offers, `91,918 B`) + `AmazonEC2` `us-east-1` (`303,751,392 B`, `122,146` SKUs) + `AmazonRDS` `3` regions (`58.36 MB`, `26,366` SKUs) + `AWSDataTransfer` `3` regions (`1.48 MB`, `3,129` SKUs) + `AmazonElastiCache` `3` regions (`3.82 MB`, `1,521` SKUs) + `AmazonS3` `3` regions (`511 KB`, `1,111` SKUs) + `AmazonVPC` `3` regions (`94 KB`, `180` SKUs) + `AmazonEFS` `3` regions (`18 KB`, `45` SKUs) + `ComputeSavingsPlan` region index (`16.7 KB`).
- **Microsoft Azure Retail Prices REST API (`12` regional slices)**: `Virtual Machines` (`eastus`, `westus2`, `westeurope`), `Storage` (`3` regions), `SQL Database` (`3` regions), `Bandwidth` (`3` regions) — `24.18 MB` JSON across `47` paginated API responses (`27,263` unique regional SKUs).
- **Cloudflare Public Pricing (`3` endpoints)**: `/plans/` (`738,930 B`), `/r2/pricing/` (`143,791 B`), `/workers/platform/pricing/` (`281,622 B`).
- **FinOps FOCUS (`6` endpoints)**: `focus.finops.org` (`106,192 B`), `columns.mdpp` + `69` column specs (`240,441 B`), CC-BY-4.0 license + `focus_sample.csv` (`755,423 B`, `1,000` rows) + `focus_sample_10000.csv` (`7,529,214 B`, `10,000` rows).
- **Statutory Government Endpoints (`4` endpoints)**: eCFR `titles.json` (`8,033 B`), eCFR `title-49.xml?part=378` effective `2026-12-02` (`13,370 B`, `9` sections), USPS Postal Explorer `DMM 604` (`249,287 B`), USPS Postal Explorer `DMM 113` (`60,709 B`).

---

## 8. Gen 3 / Gen 4 Real-World Ground Truth Verification (`2026-12-04T00:31Z`)

### 8.1 CPA Forensic Audit of the 5 City of Chicago Payments Clusters (`data.cityofchicago.org/resource/s4vu-giwb`)

Raw upstream Socrata metadata (`https://data.cityofchicago.org/api/views/s4vu-giwb.json`, `rowsUpdatedAt: 1796290270`) confirms the City of Chicago Payments open-data export publishes **only 6 columns**: `voucher_number`, `amount`, `check_date`, `department_name`, `contract_number`, and `vendor_name`. It **omits** `line_number`, `fund_code`, `account_code`, `meter_id`, `project_id`, `vendor_invoice_number`, and `check_number`.

Querying ALL `63` upstream rows across the 5 voucher clusters previously flagged in the first-500 slice (`$855,344.70`) proves with **100% CPA forensic certainty** that **NONE of the 5 same-voucher clusters can be classified as a confirmed duplicate payment**:

| Voucher Number | Vendor / Contract / Dept | Check Date | Total Rows on Voucher | Flagged Repeated Amounts | Principal-CPA Forensic Verdict |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `PV38253800429` | `PEOPLES GAS` / `DV` / *(blank)* | `06/20/2025` | **46 rows** | `$210.16` (x2), `$103.82` (x2) alongside 42 other amounts (`$105.05`..`$11,705.37`) | **NOT DUPLICATE (Multi-Line Consolidated Utility Voucher)**: 46 municipal building gas meters paid on one single voucher; identical base-rate meter lines collide solely because Socrata strips `meter_id`/`line_number`. |
| `PVCI24CI304355` | `SOMERCOR 504, INC.` / `3718` / `PLANNING & DEVELOPMENT` | `01/07/2025` | **10 rows** | `$162,000.00` (x3), `$81,000.00` (x2) + 5 other amounts (`$8,114.40`..`$148,609.08`) | **NOT DUPLICATE (Batched SBIF Small-Business Grant Disbursements)**: SomerCor 504 administers Chicago SBIF grants; `$162,000 = $150,000 cap + 8% admin fee` and `$81,000 = $75,000 + 8% admin fee`. Distinct TIF/project rows batched on one voucher (`project_id` stripped). |
| `PVCI25CI702656` | `RON SMITH & ASSOCIATES, INC.` / `305137` / `OFFICE OF PUBLIC SAFETY ADMINISTRATION` | `09/18/2025` | **3 rows** | `$163,143.00` (x3) | **AMBIGUOUS (`NEEDS_ERP_LINE_VERIFICATION`)**: Single `voucher_number` + single `check_date`; standard municipal ERP multi-fund / multi-grant accounting split (`3 x $163,143 = $489,429`) with `fund_code` omitted. |
| `PV88248801913` | `USALCO LLC` / `DV` / *(blank)* | `01/29/2025` | **2 rows** | `$204,498.54` (x2) | **AMBIGUOUS (`NEEDS_ERP_LINE_VERIFICATION`)**: Single Direct Voucher (`DV`) + single check date; water-treatment chemical supplier (could be 2 filtration plant accounting lines OR duplicate voucher line; requires underlying vendor invoice #s). |
| `PVCI25CI402542` | `AIR ONE EQUIPMENT INC` / `32900` / `CHICAGO FIRE DEPARTMENT` | `08/29/2025` | **2 rows** | `$350.00` (x2) | **AMBIGUOUS (`NEEDS_ERP_LINE_VERIFICATION`)**: Single voucher + single check date; likely 2 equipment line items or 2 firehouse fund distributions on contract `32900`. |

#### Real Cross-Voucher Anomaly Discovery (5,000-Row Upstream Scan)
By contrast, filtering `5,000` live Chicago rows for **distinct voucher numbers** (`v1 != v2`) sharing identical `vendor_name`, identical `contract_number`, and identical **non-round penny amounts `>= $1,000`** paid within `<= 7` days surfaced **18 genuine cross-voucher review candidates**, led by:
- **`INFOR PUBLIC SECTOR INC`** (Contract `347805`, `DEPARTMENT OF TECHNOLOGY AND INNOVATION`, `10/06/2026`): **5 consecutive distinct vouchers** `PVCI26CI102502`, `PVCI26CI102503`, `PVCI26CI102504`, `PVCI26CI102505`, `PVCI26CI102506`, each for exact non-round **`$424,855.28`** (`$2,124,276.40` total).
- **`LAWNDALE CHRISTIAN HEALTH CENTER`** (Contract `343148`, `CHICAGO DEPARTMENT OF PUBLIC HEALTH`, `10/05/2026`): consecutive distinct vouchers `CVIP264103420` & `CVIP264103421`, each **`$6,292.28`**.
- **`PROJECT VIDA INC`** (Contract `340006`, `CHICAGO DEPARTMENT OF PUBLIC HEALTH`, `10/05/2026`): consecutive distinct vouchers `CVIP264103240` & `CVIP264103241`, each **`$1,026.26`**.

**CPA Architecture & Truth Discipline Takeaways**:
1. **R22 Art. 25 Guard**: Never claim the 5 same-voucher Chicago clusters (`$855,344.70`) as confirmed duplicate overpayments in Gen 4 external reports. Document this exact forensic finding as proof of Recover-AnyMoney's conservative CPA discipline!
2. **Engine Hardening Guidance (`v3_ap.py`)**: When a buyer-side batch/payment voucher ID (`PV*` / `voucher_number`) appears multiple times on the **exact same `check_date`** — especially alongside heterogeneous line amounts on that same voucher (like `PV38253800429` or `PVCI24CI304355`) and without distinct `payment_id`/`check_number`/`vendor_invoice_number` — downgrade from `AP_EXACT_DUPLICATE` to **`NEEDS_ERP_LINE_VERIFICATION`** (zero active cash booked until line-level ERP fields are present). Reserve confirmed `AP_EXACT_DUPLICATE` for distinct payment events (`payment_date`, `check_number`, `payment_channel`, or distinct `voucher_number` paying the same vendor invoice).

---

### 8.2 Live Non-Destructive HTTP Verification of Creem API Endpoints (`2026-12-04T00:25Z`)

Verified live via `curl -4 --http1.1` (zero secrets created, zero sandbox accounts leaked, zero fake receipts):

| Probe | Live HTTP Status | Observed Server / Payload Proof |
| :--- | :--- | :--- |
| `OPTIONS https://test-api.creem.io/v1/sandboxes` | **`204 No Content`** | `Server: cloudflare`, `access-control-allow-methods: GET,HEAD,PUT,PATCH,POST,DELETE`, `CF-RAY: a646acd64c2d1ae6-ORD` |
| `GET https://test-api.creem.io/v1/sandboxes` | **`404 Not Found`** | `{"statusCode":404,"timestamp":"2026-12-04T00:25:45.111Z","path":"/v1/sandboxes"}` (confirms `POST`-only sandbox creation route) |
| `GET https://test-api.creem.io/v1/products` | **`401 Unauthorized`** | `{"trace_id":"b5885875-f3d2-4be1-b954-ea53847bbeee","status":401,"error":"Unauthorized","message":["API Key is missing"]}` |
| `GET https://api.creem.io/v1/products` | **`401 Unauthorized`** | `{"trace_id":"ececf0ea-648a-4873-b081-5bafdab30e5f","status":401,"error":"Unauthorized","message":["API Key is missing"]}` |
| `HEAD https://creem.io/claim` | **`308 Permanent Redirect`** | `Location: https://www.creem.io/claim` (`Server: Vercel`, `Strict-Transport-Security: max-age=63072000`) |

---

### 8.3 Live Open-Source FinOps GitHub Issue Recon (Zero-Duplicate-PR / Governance Audit)

Inspected live via `gh` CLI & GitHub REST API (`2026-12-04T00:26Z–00:31Z`):

| Repository | Issue | Open PR Conflict? | Governance Gate | Assessment |
| :--- | :--- | :---: | :--- | :--- |
| `opencost/opencost` | `#4252` AWS RI lookup panics on 1st of month | **YES — PR `#4253` OPEN** | CNCF DCO | **SKIP** — already actively fixed in `#4253`; do not spam duplicate PR. |
| `opencost/opencost` | `#4251` KubeModel `.bingen` export mismatch | **YES — PR `#4255` OPEN** | CNCF DCO | **SKIP** — already fixed in `#4255`. |
| `opencost/opencost` | `#4240` `/assets` returns 500 on bad filter | **YES — PR `#4241` OPEN** | CNCF DCO | **SKIP** — already fixed in `#4241`. |
| `finopsfoundation/focus_validator` | `#201` Non-applicable conditional column rules run | **YES — PR `#207` OPEN** | Linux Foundation **EasyCLA** | **SKIP** — already fixed in `#207`. |
| `finopsfoundation/focus_validator` | **`#204`** `FormatNumeric` accepts `"+333"` & `"35.2E+7"` violating FOCUS `NumericFormat` | **NO OPEN PR** | Linux Foundation **EasyCLA** | **TOP CANDIDATE** (pending Founder EasyCLA sign-off): directly aligned with Recover-AnyMoney's strict decimal/FOCUS billing parser; small, deterministic, zero-noise fix + unit tests. |
| `finopsfoundation/focus_validator` | **`#197`** Case-sensitive file extension detection & `--data-format` ignored | **NO OPEN PR** | Linux Foundation **EasyCLA** | **STRONG CANDIDATE** (pending Founder EasyCLA): clean deterministic CLI/parser bugfix. |
| `finopsfoundation/focus_validator` | **`#199`** Model download has no timeout (hangs indefinitely) | **NO OPEN PR** | Linux Foundation **EasyCLA** | **STRONG CANDIDATE** (pending Founder EasyCLA): clean reliability fix. |
| `finopsfoundation/focus_validator` | **`#191`** Numeric/boolean in enum column crashes with uncaught `duckdb.ConversionException` | **NO OPEN PR** | Linux Foundation **EasyCLA** | **STRONG CANDIDATE** (pending Founder EasyCLA): high-value validation crash fix. |

**Strategic Gen-4 External Proof Guidance**: Because all 3 recent OpenCost bug issues (`#4252`, `#4251`, `#4240`) already have open PRs and `finopsfoundation/focus_validator` requires Founder EasyCLA sign-off, Gen-4 third-party receipts should prioritize: (1) public **GitHub Pages HTTPS deployment + GitHub Actions `ubuntu-latest` independent runner verification** of our Playwright `0-bytes-uploaded` proof and real CC-BY-4.0 `FOCUS-Sample-Data` / CPA-hardened municipal benchmarks, (2) Founder-authorized EasyCLA PR on `finopsfoundation/focus_validator#204` (only after Founder signs EasyCLA), and (3) Founder-approved opt-in operator audits + live Creem checkout once custom domain + MoR KYC complete.

### 8.4 Extended Non-EasyCLA FinOps OSS Sweep (`2026-12-04T01:14Z`)

To verify honestly whether any clean, unclaimed, non-EasyCLA FinOps/cloud-cost bug exists for a non-spammy PR, we audited 4 additional active repositories via `gh` CLI:

- **`opencost/opencost`** (6,843 stars, Apache-2.0, CNCF DCO): Every recent deterministic bug issue already has an active open PR awaiting review (`#4252 -> PR #4253`, `#4251 -> PR #4255`, `#4240 -> PR #4241`, `#4227 -> PR #4228`, `#4222 -> PR #4223`, `#4220 -> PR #4221`). Remaining `#4198` (GCP Hyperdisk + AWS EBS provisioned IOPS billing) is a major multi-provider feature, not a small bugfix.
- **`cloud-custodian/cloud-custodian`** (6,122 stars, Apache-2.0, CNCF): Directly relevant `#11369` (*Orphan EBS snapshot detection for disabled AMIs*) ALREADY has open PR `#11370`; `#11387` ALREADY has open PR `#11388`.
- **`infracost/infracost`** (12,632 stars, Apache-2.0): `0` open public issues (`2` open PRs only).
- **`tailwarden/komiser`** (4,151 stars, `NOASSERTION` license): Low-activity/stale backlog (newest issue `2025-05-16`, `30+` unmerged PRs).

**Honest Verdict**: There is **NO** clean, unclaimed, non-EasyCLA bug in OpenCost, Cloud Custodian, Infracost, or Komiser worth opening a PR on without duplicating existing contributors' work. `finopsfoundation/focus_validator#204` (`FormatNumeric` accepting `"+333"` / `"35.2E+7"`) remains the sole crisp, unclaimed FinOps billing bug — gated cleanly on Founder Linux Foundation EasyCLA sign-off. For immediate Gen-4 external verification without spam, prioritize public **GitHub Pages HTTPS + GitHub Actions `ubuntu-latest` independent Playwright & FOCUS/SF/Chicago benchmark runs** plus the **Founder Launch Kit** (`rate_cards/FOUNDER_LAUNCH_KIT.md`).
