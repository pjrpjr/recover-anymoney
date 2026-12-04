# Recover-AnyMoney (`WISH-V2-C01`) — System Architecture & Engineering Specification

**Version**: Gen 2.0 (Post-Red-Team Hardened Engine — RT-01..RT-11 Remediated)  
**Owner**: `@systems-architect`  
**Workspace Root**: Repository root (`./`)

---

## 1. Executive Architectural Overview

**Recover-AnyMoney** is a deterministic, five-vector financial reconciliation and billing-discrepancy audit engine built on two twin runtimes sharing a single declarative rule contract (`engine/shared_rules/rules.json`) and a live official rate-card substrate (`rate_cards/data/rate_cards.db` & `rate_cards/data/browser_rate_card.json`):

1. **Authoritative Python 3 Engine (`engine/python/recover_anymoney/`)**:
   - Zero external dependencies beyond Python 3 stdlib (`csv`, `json`, `sqlite3`, `decimal`, `hashlib`, `datetime`, `re`, `dataclasses`, `io`, `zipfile`).
   - Streaming O(1)-row ingestion (single-pass normalization + bounded entity indexes) capable of auditing multi-megabyte AWS CUR, FinOps FOCUS v1.0+, Azure Cost Export, GCP Billing Export, SaaS/IdP, AP Ledger, and UPS/FedEx/USPS invoice datasets in seconds.
   - Compiles complete **Flat-Fee Self-Submitted Evidence Workpaper Packs** via `workpaper_compiler.py`.
2. **Gen 3 Zero-Upload Client-Side Browser Engine (`web/` — scaffolded in Gen 3 after Gen 2 Red-Team signoff)**:
   - Pure HTML5/ES2022/WebWorker local scanner ingesting user CSV/JSON files strictly inside browser memory (`FileReader` / `ReadableStream`).
   - Enforces **IM-11 Browser-Local Cryptographic Privacy**: zero customer rows, filenames, vendor names, or amounts ever leave the client browser (`connect-src 'none'` CSP on scanner worker, verifiable via DevTools Network tab).
   - Consumes `rate_cards/data/browser_rate_card.json` (<= 2.5 MB static bundle) and `engine/shared_rules/rules.json`.
3. **Gen 3 JSON / MCP Audit Server (`mcp_server/` — built in Gen 3)**:
   - Local stdio/HTTP JSON-RPC MCP server exposing deterministic `audit_billing_file`, `compile_workpaper_pack`, and `lookup_official_sku_rate` tools against the local SQLite rate-card database.

```
                   ┌──────────────────────────────────────────┐
                   │   Official Live Rate-Card Substrate      │
                   │  (@recon-archaeologist — >=50,000 SKUs)  │
                   │  • rate_cards/data/rate_cards.db (SQLite)│
                   │  • rate_cards/data/browser_rate_card.json│
                   │  • rate_cards/data/provenance.json       │
                   └────────────────────┬─────────────────────┘
                                        │ Read-Only Verified Provenance
                                        ▼
┌────────────────────────┐   ┌──────────────────────────────────────────┐
│  Shared Rule Contract  │──▶│  Deterministic 5-Vector Audit Engine     │
│  engine/shared_rules/  │   │  (Exact Integer-Cents / Decimal Math)    │
│  rules.json            │   │                                          │
└────────────────────────┘   │  Parsers: CUR | FOCUS | Azure | GCP |    │
                             │           SaaS/IdP | AP | UPS/FedEx/USPS │
                             │                                          │
                             │  V1 Cloud Waste & Rate Discrepancies     │
                             │  V2 SaaS Seat Creep & Silent Hikes       │
                             │  V3 AP Duplicate Invoices & PO Errors    │
                             │  V4 Parcel & Freight Overcharges         │
                             │  V5 Statutory & Arithmetic Discrepancies │
                             └────────────────────┬─────────────────────┘
                                                  │
                                                  ▼
                             ┌──────────────────────────────────────────┐
                             │  Workpaper Pack Compiler (Zero-UPL)      │
                             │  • Sanitized Line-Item Dispute CSVs      │
                             │  • Executable remediation.tf (Terraform) │
                             │  • Dry-Run + Snapshot AWS/Azure/CF CLIs  │
                             │  • 49 CFR 378 / USPS DMM Claim Schedules │
                             │  • Factual Vendor Credit-Memo Templates  │
                             │  • Zero-UPL / Zero-Custody Attestation   │
                             └──────────────────────────────────────────┘
```

---

## 2. Exact Integer-Cents Financial Math Contract

IEEE-754 binary floating-point (`float`) arithmetic MUST NEVER be used for monetary accumulation, comparison, multiplication, or rounding (preventing `0.1 + 0.2 == 0.30000000000000004` penny drift across 100,000+ CUR rows).

### 2.1 Representation & Precision Rules (`money.py`)
1. **Monetary Totals & Findings (`cents: int`)**:
   - Every billed total, expected total, overcharge, monthly recovery estimate, annualized recovery estimate, and summary rollup is stored and summed exclusively as signed **64-bit Python `int` cents** (`$1.00 == 100`).
2. **Sub-Cent Cloud Unit Rates (`Decimal`, 10 decimal places)**:
   - Cloud per-hour, per-GB, and per-request rates (e.g., `$0.0000004` per request or `$0.0800` per GB-month) are parsed directly from strings into `decimal.Decimal` (never `float`).
   - Exact line-item arithmetic is evaluated in `Decimal` (`qty_dec * unit_price_dec`) and quantized to integer cents at the line-item or finding boundary using **`ROUND_HALF_UP`** (`Decimal('0.01')`).
3. **Sub-Cent Micro-Cents Accumulation for Multi-Row Cloud Usage**:
   - For high-granularity hourly CUR/FOCUS rows (where individual hourly rows may cost `$0.0034`), per-resource totals accumulate in exact `Decimal` USD before quantizing once per resource-period to integer `cents` via `ROUND_HALF_UP`. This prevents 730 hourly rounding errors from compounding into phantom dollar variance.
4. **Penny Tolerance Policy**:
   - Line-item arithmetic checks (`V5`) permit an explicit configurable rounding tolerance (`default = 1 cent`, i.e., `$0.01`) only when fractional quantities (`qty` with > 2 decimal places) exist; integer-quantity line items enforce exact `0-cent` tolerance.
5. **Formatting**:
   - Display formatting (`format_usd(cents)`) is strictly derived from integer division/modulo (`cents // 100`, `abs(cents) % 100`) — never `f"{cents/100:.2f}"` on floats.

---

## 3. Strict Zero-UPL & Zero-Custody Compliance Boundary

Recover-AnyMoney operates exclusively as **deterministic billing-reconciliation arithmetic and accounting workpaper software**.

### 3.1 Hard Compliance Prohibitions (Enforced in Code, Templates & Output Tests)
| Prohibition | Enforcement Mechanism |
|---|---|
| **Zero Unauthorized Practice of Law (UPL)** | No output file, workpaper, template, or UI element may claim legal representation, offer legal advice, characterize findings as legal determinations, threaten litigation, or imply an attorney-client relationship. Carrier schedules cite public statutes (`49 CFR Part 378`, `USPS DMM 604.9.5.5`) purely as factual statutory reference metadata for the buyer's own administrative filing. |
| **Zero Public-Adjuster / Tax-Preparer / Collections Posture** | Templates are strictly **factual vendor credit-memo requests** and **objective variance schedules** sent directly by the buyer's own finance/ops team. No debt-collection language, no third-party demand letters, no filing tax returns on behalf of clients. |
| **Zero Fund Custody (`$0` Custody)** | Recover-AnyMoney never receives, holds, escrows, intercepts, or routes recovered funds or carrier/vendor credits. 100% of refunds and credits flow directly to the buyer's own vendor/carrier/cloud account. |
| **Zero Contingency Cuts** | Monetization is strictly transparent flat-fee software licensing (`$495` / `$995` / `$1,495` Workpaper Pack + optional `$299/mo` monitoring subscription via Creem). Zero percentage-of-recovery or contingency fee language anywhere in product outputs. |

### 3.2 Mandatory Workpaper Attestation Block
Every compiled Workpaper Pack includes `COMPLIANCE_ATTESTATION.txt` and embeds a standard factual header stating:
> *Prepared as deterministic billing-reconciliation arithmetic workpapers by Recover-AnyMoney software. This package is not legal, tax, or public-adjusting advice and does not create any representative, fiduciary, or custodial relationship. The account holder reviews, validates, and submits all billing inquiries or carrier refund requests directly under its own account and retains 100% of any credits or refunds issued.*

---

## 4. Exact Canonical Data Schemas (All 5 Recovery Vectors)

All raw vendor exports are normalized by streaming parsers (`parsers.py`) into typed canonical dataclasses (`schemas.py`). Every canonical record preserves `source_file`, `source_row_number`, and `record_id` for 100% line-item traceability in exported dispute CSVs.

### 4.1 Universal Finding Output Schema (`RecoveryFinding`)
```json
{
  "finding_id": "RAM-V1-00001",
  "vector": "V1_CLOUD | V2_SAAS | V3_AP | V4_FREIGHT | V5_STATUTORY",
  "rule_code": "CLOUD_GP2_TO_GP3",
  "severity": "HIGH | MEDIUM | LOW",
  "confidence_bps": 9800,
  "title": "Human-readable objective variance title",
  "provider_or_vendor": "AWS | Azure | GCP | Okta/Slack | Acme Logistics | UPS | FedEx | USPS",
  "account_or_entity": "prod-us-east-1",
  "resource_or_reference_id": "vol-0abc123456789def0",
  "period_start": "2026-10-01",
  "period_end": "2026-10-31",
  "billed_cents": 100000,
  "expected_cents": 80000,
  "recoverable_cents": 20000,
  "annualized_recoverable_cents": 240000,
  "recovery_horizon": "ONE_TIME_REFUND | RECURRING_MONTHLY | STATUTORY_CLAIM",
  "source_rows": [42, 43],
  "source_file": "aws_cur_oct.csv",
  "evidence": {
    "formula": "1000 GB * ($0.10/GB gp2 - $0.08/GB gp3) = $20.00/mo",
    "rate_card_source": "rate_cards.db:cloud_skus (AWS Bulk Price List)",
    "rate_card_sku": "HY3BZPP2B6K88888",
    "statutory_citation": null
  },
  "remediation_action": {
    "kind": "TERRAFORM_CLI | SAAS_DEPROVISION | VENDOR_CREDIT_MEMO | CARRIER_CLAIM | INVOICE_ADJUSTMENT",
    "summary": "Modify EBS volume type from gp2 to gp3 online without downtime.",
    "params": { "volume_id": "vol-0abc123456789def0", "region": "us-east-1", "size_gb": 1000 }
  },
  "suppressed": false,
  "suppression_reason": null
}
```
Note: `confidence_bps` is integer basis points (`0`..`10000`, where `10000 == 100.00%`) to avoid floating-point scores.

---

### 4.2 Vector 1 — Cloud Infrastructure Waste & Rate Discrepancies (`V1_CLOUD`)

#### Supported Native Export Formats
1. **AWS Cost and Usage Report (CUR)** (`lineItem/*`, `product/*`, `pricing/*`, `reservation/*`, `savingsPlan/*`, `resourceTags/*`)
2. **FinOps FOCUS v1.0 / v1.1** (`ProviderName`, `BillingAccountId`, `ResourceId`, `ResourceName`, `ResourceType`, `ServiceName`, `SkuId`, `RegionId`, `PricingCategory`, `ChargeCategory`, `UsageQuantity`, `UsageUnit`, `BilledCost`, `EffectiveCost`, `ListCost`, `ListUnitPrice`, `ChargePeriodStart`, `ChargePeriodEnd`, `Tags`)
3. **Microsoft Azure Cost Management Export** (`MeterCategory`, `MeterSubCategory`, `MeterName`, `ResourceId`, `ResourceLocation`, `Quantity`, `UnitOfMeasure`, `CostInBillingCurrency`, `EffectivePrice`, `PricingModel`, `BenefitName`, `Date`, `Tags`)
4. **GCP Cloud Billing Export** (`service.description`, `sku.id`, `sku.description`, `location.region`, `resource.name`, `usage.amount`, `usage.unit`, `cost`, `credits`, `usage_start_time`, `usage_end_time`, `labels`)

#### Canonical `CloudUsageRecord` Schema
| Field | Type | Description |
|---|---|---|
| `record_id` | `str` | Deterministic row identifier (`file:row`) |
| `provider` | `str` | `aws` \| `azure` \| `gcp` \| `cloudflare` |
| `source_format` | `str` | `aws_cur` \| `focus` \| `azure_cost` \| `gcp_billing` |
| `account_id` | `str` | Cloud account / subscription / project ID |
| `resource_id` | `str` | ARN, EBS volume ID, EIP allocation ID, NAT GW ID, VM ID, bucket |
| `resource_name` | `str` | Friendly name (sanitized on output) |
| `service_code` | `str` | Normalized service (`AmazonEC2`, `AmazonEBS`, `AmazonVPC`, `AmazonS3`, `AmazonRDS`, `VirtualMachines`, `ManagedDisks`, `Bandwidth`, etc.) |
| `usage_type` | `str` | Raw usage type (e.g. `EBS:VolumeUsage.gp2`, `NatGateway-Hours`, `DataTransfer-Out-Bytes`, `BoxUsage:m5.2xlarge`) |
| `operation` | `str` | Operation (e.g. `CreateVolume-Gp2`, `RunInstances`, `NatGateway`) |
| `sku_id` | `str` | Provider SKU ID (mapped to `rate_cards.db`) |
| `region` | `str` | Normalized region (`us-east-1`, `eastus`, `us-central1`, etc.) |
| `instance_type` | `str` | Compute instance SKU (`m5.2xlarge`, `Standard_D4s_v3`, etc.) |
| `storage_type` | `str` | Volume/disk tier (`gp2`, `gp3`, `io1`, `Standard_LRS`, `Premium_LRS`) |
| `pricing_term` | `str` | `OnDemand` \| `Reserved` \| `SavingsPlan` \| `Spot` \| `CommittedUse` \| `EDP` |
| `charge_category` | `str` | `Usage` \| `Purchase` \| `Credit` \| `Refund` \| `Tax` \| `Adjustment` |
| `usage_quantity` | `Decimal` | Exact quantity (`Hours`, `GB-Mo`, `GB`, etc.) |
| `usage_unit` | `str` | Unit string |
| `billed_cost_usd` | `Decimal` | Exact billed cost (never float) |
| `effective_cost_usd` | `Decimal` | Amortized effective cost if provided (FOCUS/Azure) |
| `list_cost_usd` | `Decimal` | List price cost if provided |
| `period_start` | `datetime` | UTC ISO-8601 period start |
| `period_end` | `datetime` | UTC ISO-8601 period end |
| `attachment_state` | `str` | `attached` \| `unattached` \| `available` \| `associated` \| `unassociated` \| `unknown` |
| `bytes_processed` | `Optional[Decimal]` | Optional telemetry metric (e.g., NAT GW processed GB, EBS IOPS) |
| `tags` | `dict[str, str]` | Parsed resource tags / labels (normalized lowercase keys/values) |

#### Vector 1 Deterministic Detection Rules
1. **`CLOUD_UNATTACHED_EBS`**:
   - Trigger: EBS volume (`EBS:VolumeUsage*`) or Azure Managed Disk (`Managed Disks`) with explicit `attachment_state in {"unattached", "available", "orphaned"}` (or `unattached_days >= 14`) and `billed_cost_usd > 0`.
   - Exclusion guards: Skip volumes tagged for immutable backup/DR/compliance retention (`backup:immutable`, `dr:warm`, `retention`, `legal_hold`).
   - Recovery math: 100% of monthly billed cost (`billed_cents`) after verifying snapshot safety before deletion in remediation scripts.
2. **`CLOUD_GP2_TO_GP3`**:
   - Trigger: AWS EBS `gp2` volume (`usage_type` contains `gp2` or `storage_type == 'gp2'`) with billed storage cost > `$0.00`.
   - Rate-card grounding: Queries live `rate_cards.db` (`cloud_skus`) for regional `gp2` $/GB-mo vs `gp3` $/GB-mo (default fallback `$0.10` -> `$0.08`, 20% storage reduction; includes free 3,000 IOPS & 125 MB/s baseline on gp3).
   - Recovery math: `max(0, billed_cents - expected_gp3_cents)` (accounting for provisioned IOPS > 3,000 if specified).
3. **`CLOUD_IDLE_NAT_EIP`**:
   - Trigger A (Idle NAT Gateway): `NatGateway-Hours` resource with `hours >= 168` (>= 7 days) and total `NatGateway-Bytes` / `bytes_processed == 0` (or `< 0.01 GB` processed across period).
   - Trigger B (Unassociated EIP): `ElasticIP:IdleAddress` or `attachment_state == 'unassociated'` with billed cost > 0.
   - Exclusion guards: Skip resources explicitly tagged `ha:standby` or `dr:warm`.
   - Rate-card grounding: Live AWS NAT Gateway hourly rate (~`$0.045/hr` in `us-east-1`) and EIP idle hourly rate (`$0.005/hr`).
4. **`CLOUD_ONDEMAND_SP_RI_GAP`**:
   - Trigger: Compute instance (`RunInstances` / `VirtualMachines`) running strictly on `pricing_term == 'OnDemand'` with **steady-state utilization >= 70% of period hours** (e.g. `>= 504` hours in a 720-hr month; never triggers on bursty/batch jobs or Spot/RI/SP-covered usage).
   - Exclusion guards: Skip `Spot`, `Reserved`, `SavingsPlan`, `CommittedUse`, `EDP` (or when effective unit rate is already `<= 1yr_sp_rate * 1.03`), and skip `dr:warm` / `ha:standby` / ephemeral batch tags.
   - Rate-card grounding: Queries live `rate_cards.db` for exact `instance_type` + `region` OnDemand vs 1-Year No-Upfront Compute Savings Plan / Standard RI rate (conservative fallback discount factor from `rules.json` only if specific SKU lacks 1yr term in DB, flagged in evidence).
5. **`CLOUD_LEGACY_GEN_COMPUTE`**:
   - Trigger: Running legacy generation instance families (`m4`, `m5`, `c4`, `c5`, `r4`, `r5`, `t2`, `i3`, `Standard_D*_v2`, `Standard_D*_v3`) where official newer generation (`m6i`/`m7i`, `c6i`/`c7i`, `r6i`/`r7i`, `t3`/`t3a`, `Standard_D*_v5`) exists in `rate_cards.db` at lower $/vCPU-hr or superior price-performance.
   - Recovery math: Exact rate delta between current SKU price and current-gen equivalent from `rate_cards.db` (only flagged when direct unit-price reduction > 0 OR documented legacy penalty threshold >= 5%).
6. **`CLOUD_EGRESS_VS_R2`**:
   - Trigger: Public Internet Egress (`DataTransfer-Out-Bytes` / `Bandwidth` Internet Egress, strictly excluding intra-region / cross-AZ RDS replication `DataTransfer-Regional-Bytes`!) exceeding threshold (e.g., `>= 1,000 GB/month` or `>= $90/mo` egress bill) billed at cloud egress tier (e.g., `$0.09/GB` AWS, `$0.087/GB` Azure).
   - Rate-card grounding: Compares live `egress_benchmarks` from `rate_cards.db` against Cloudflare R2 `$0.00/GB` egress baseline (subtracting R2 storage cost `$0.015/GB-mo` if object storage volume is provided to ensure net savings are strictly positive).

---

### 4.3 Vector 2 — SaaS Seat Creep & Silent Renewal Hikes (`V2_SAAS`)

#### Supported Input Exports
- IdP / HRIS Roster + SaaS License Usage CSV/JSON (Okta, Google Workspace, Entra ID, BambooHR/Rippling)
- Spend / Card / GL SaaS Invoice Exports (Ramp, Brex, QuickBooks, NetSuite)

#### Canonical `SaasSeatRecord` & `SaasInvoiceRecord` Schemas
- **`SaasSeatRecord`**: `record_id`, `vendor`, `workspace_id`, `user_email`, `employee_id`, `employment_status` (`active`|`terminated`|`offboarded`|`on_leave`|`contractor`), `termination_date`, `last_active_date`, `audit_as_of_date`, `seat_tier`, `monthly_cost_cents`, `prorated` (`bool`), `legal_hold` (`bool`), `role` (`user`|`admin`|`service_account`), `source_file`, `source_row_number`.
- **`SaasInvoiceRecord`**: `record_id`, `vendor`, `contract_id`, `billing_period_start`, `billing_period_end`, `plan_tier`, `seat_count`, `unit_price_cents`, `total_cents`, `is_renewal` (`bool`), `prorated` (`bool`), `source_file`, `source_row_number`.

#### Vector 2 Deterministic Detection Rules
1. **`SAAS_ZOMBIE_SEAT`**:
   - Active paid seat (`monthly_cost_cents > 0`) where `(audit_as_of_date - last_active_date).days >= 60` (configurable in `rules.json`, default 60 days).
   - Exclusions: `employment_status == 'on_leave'`, `legal_hold == True`, `role == 'service_account'`, or seat already flagged under `SAAS_POST_OFFBOARDING_SEAT` (no double counting!).
2. **`SAAS_DUPLICATE_SEAT`**:
   - Same normalized `user_email` (or `employee_id`) billed > 1 active paid seat under the same `vendor` across multiple `workspace_id`s in the same billing period.
   - Exclusions: Explicit cross-environment admin roles (`role == 'admin'` or `admin@`/`security@` across `prod` + `staging`/`sandbox` when workspaces are distinct environments), or mid-month prorated migration rows (`prorated == True`).
   - Recovery math: Sum of duplicate seat costs minus the 1 retained seat.
3. **`SAAS_POST_OFFBOARDING_SEAT`**:
   - Paid seat billed for a user with `employment_status in {'terminated', 'offboarded'}` where `termination_date` precedes the billing date by `> grace_days` (default 7 days).
   - Exclusions: `legal_hold == True` (litigation/compliance hold mailboxes/archives).
4. **`SAAS_SILENT_RENEWAL_HIKE`**:
   - Compares consecutive billing periods for the same `(vendor, contract_id)` with **identical `plan_tier`** (strictly excluding intentional tier upgrades like `Pro -> Enterprise`!) and non-prorated full cycles: flags when `new_unit_price_cents > prior_unit_price_cents` by `>= 5%` (500 bps) without an approved tier upgrade.
   - Recovery math: `(new_unit_price_cents - prior_unit_price_cents) * seat_count` per cycle (and annualized).

---

### 4.4 Vector 3 — AP Duplicate Vendor Invoices & Billing Errors (`V3_AP`)

#### Supported Input Exports
- QuickBooks Online / Desktop AP Bill & Payment Ledger CSV
- NetSuite Vendor Bill & Payment Register CSV
- Ramp / Brex Bill Pay + Corporate Card Transaction Exports
- Optional PO / MSA Contract Rate Table CSV

#### Canonical `ApTransactionRecord` & `PoContractRate` Schemas
- **`ApTransactionRecord`**: `record_id`, `vendor_id`, `vendor_name`, `invoice_number`, `invoice_date`, `payment_date`, `due_date`, `amount_cents`, `currency`, `payment_channel` (`ACH`|`WIRE`|`CHECK`|`CARD`|`CREDIT_MEMO`), `po_number`, `bol_number`, `branch_or_location`, `item_sku`, `quantity` (`Decimal`), `unit_price_cents`, `memo`, `is_recurring_contract` (`bool`), `status` (`paid`|`void`|`reversed`|`credit_memo`), `source_file`, `source_row_number`.
- **`PoContractRate`**: `vendor_id`, `po_number`, `item_sku`, `contract_unit_price_cents`, `effective_start`, `effective_end`.

#### Vector 3 Deterministic Detection Rules
*Pre-Pass Credit Memo & Reversal Netting*: Before duplicate detection, any invoice whose net amount across matching `(vendor, invoice_number)` is `<= 0` (e.g., an invoice paired with a matching negative `CREDIT_MEMO` or `reversed` adjustment) is netted out so already-refunded items are NEVER flagged!
1. **`AP_EXACT_DUPLICATE`**:
   - Two or more active paid records with identical normalized `vendor_name`/`vendor_id`, identical non-empty `invoice_number`, and identical positive `amount_cents`.
   - Recovery math: Sum of duplicate payments `(count - 1) * amount_cents`.
2. **`AP_FUZZY_INVOICE_DUPLICATE`**:
   - Same normalized vendor, identical `amount_cents > 0`, distinct raw invoice strings that normalize to the same canonical root (stripping prefixes `INV`/`BILL`/`#`, punctuation, whitespace, leading zeros, trailing copy suffixes like `-DUP`, `-R`, `A`, `(1)`) within `<= 21 days` of each other.
   - Exclusions: Legitimate milestone/installment invoices (e.g. `INV-500-1` vs `INV-500-2` where memo/milestone differs or dates reflect scheduled installments), legitimate recurring monthly retainers spaced ~27-33 days apart (or tagged recurring), and distinct `po_number`/`bol_number`/`branch_or_location` shipments.
3. **`AP_DUAL_CHANNEL_DOUBLE_PAY`**:
   - Same normalized vendor, identical `amount_cents > 0`, paid via **two different payment channels** (e.g., `CARD` + `ACH` or `CARD` + `WIRE`/`CHECK`) within `<= 14 days` (or matching invoice number), without distinct PO/BOL/branch identifiers.
   - Recovery math: Exact duplicate payment `amount_cents`.
4. **`AP_PO_CONTRACT_OVERCHARGE`**:
   - Invoice line item linked to a `PoContractRate` (by `po_number` + `item_sku` or active vendor contract SKU within `[effective_start, effective_end]`) where `billed_unit_price_cents > contract_unit_price_cents`.
   - Recovery math: `round_half_up((billed_unit_price - contract_unit_price) * quantity)`.

---

### 4.5 Vector 4 — Parcel & Freight Overcharges (`V4_FREIGHT`)

#### Supported Input Exports
- UPS Billing Data (CSV 250-column or standard summary export)
- FedEx Billing Online Invoice CSV
- USPS Commercial / eVS / Stamps.com / ShipStation Invoice CSV

#### Canonical `ParcelShipmentRecord` Schema
| Field | Type | Description |
|---|---|---|
| `record_id` | `str` | Row ID |
| `carrier` | `str` | `UPS` \| `FEDEX` \| `USPS` \| `FREIGHT_LTL` |
| `invoice_number` | `str` | Carrier invoice number |
| `invoice_date` | `date` | Invoice date |
| `tracking_number` | `str` | Normalized tracking number |
| `service_level` | `str` | e.g. `Next Day Air`, `Priority Overnight`, `Priority Mail Express`, `Ground` |
| `ship_date` | `date` | Manifest/ship date |
| `guaranteed_delivery_date` | `Optional[datetime]` | Scheduled guaranteed delivery timestamp |
| `actual_delivery_date` | `Optional[datetime]` | Actual delivery timestamp |
| `delay_exception_code` | `str` | e.g. `NONE`, `WEATHER`, `FORCE_MAJEURE`, `RECEIVER_CLOSED`, `BAD_ADDRESS`, `CUSTOMS_HOLD` |
| `manifest_status` | `str` | `delivered` \| `in_transit` \| `manifested_not_shipped` \| `voided` |
| `first_scan_date` | `Optional[date]` | Carrier origin acceptance scan date (empty if never tendered) |
| `actual_weight_lb` | `Decimal` | Scale weight in lbs |
| `billed_weight_lb` | `Decimal` | Weight billed by carrier in lbs |
| `length_in` / `width_in` / `height_in` | `Decimal` | Package dimensions in inches |
| `contract_dim_divisor` | `Optional[int]` | Negotiated DIM divisor (default `139` UPS/FedEx, `166` USPS; honors custom `166`/`194` if specified) |
| `charge_type` | `str` | `FREIGHT` \| `RESIDENTIAL_SURCHARGE` \| `DIM_ADJUSTMENT` \| `FUEL` \| `CREDIT` \| `REFUND` |
| `billed_cents` | `int` | Signed integer cents (negative for carrier credits/refunds) |
| `expected_base_rate_cents` | `Optional[int]` | Optional rate-per-lb or expected weight-tier cost |
| `rate_per_lb_cents` | `Optional[int]` | Optional marginal rate per lb for DIM delta |
| `destination_address_type` | `str` | `commercial` \| `commercial_dock` \| `residential` \| `home_office` \| `unknown` |
| `commercial_verified` | `bool` | Verified commercial loading dock / business zone flag |
| `source_file` | `str` | Source filename |
| `source_row_number` | `int` | 1-based CSV row |

#### Vector 4 Deterministic Detection Rules
*Pre-Pass Credit Netting*: Tracking numbers that already have a corresponding negative `CREDIT`/`REFUND` adjustment offsetting the disputed charge are netted before flagging.
1. **`FREIGHT_LATE_GSR`**:
   - Trigger: GSR-eligible service level (`UPS Next Day Air`, `FedEx Priority Overnight`, `USPS Priority Mail Express`, etc.) where `actual_delivery_date > guaranteed_delivery_date` (by > grace tolerance, e.g. >= 1 minute for express air / guaranteed commit time).
   - Exclusion guards:
     - Any non-carrier exception (`WEATHER`, `FORCE_MAJEURE`, `ACT_OF_GOD`, `RECEIVER_CLOSED`, `BAD_ADDRESS`, `CUSTOMS_HOLD`, `CUSTOMER_REQUEST`).
     - Peak holiday GSR suspension windows (configurable in `rules.json`, e.g., UPS/FedEx peak suspension dates in Nov–Dec).
     - Already past carrier GSR claim filing deadline (15 calendar days UPS/FedEx; 30 days USPS Priority Mail Express under DMM 604.9.5.5) -> if expired, still tracked as `EXPIRED_WINDOW` info or suppressed from recoverable dollars!
   - Recovery math: 100% of eligible base freight charge (`billed_cents`), citing `USPS DMM 604.9.5.5` or carrier GSR service guide.
2. **`FREIGHT_DIM_WEIGHT_ERROR`**:
   - Trigger: Package with positive `length_in`, `width_in`, `height_in` where `expected_dim_weight = ceil((L * W * H) / divisor)` (using `contract_dim_divisor` if present, else carrier official divisor from `rate_cards.db`: `139` UPS/FedEx, `166` USPS). Flagged when `billed_weight_lb > max(ceil(actual_weight_lb), expected_dim_weight)`.
   - Recovery math: Exact difference between billed freight and expected weight-tier freight (using `expected_base_rate_cents` or `(billed_weight - expected_billable_weight) * rate_per_lb_cents`, or proportional weight ratio if marginal rate absent).
3. **`FREIGHT_RESIDENTIAL_MISCLASS`**:
   - Trigger: `RESIDENTIAL_SURCHARGE` (`billed_cents > 0`) applied to a destination explicitly verified as commercial (`destination_address_type in {'commercial', 'commercial_dock'}` AND `commercial_verified == True`, excluding unverified `home_office` LLCs).
   - Recovery math: 100% of erroneous residential surcharge (`billed_cents`).
4. **`FREIGHT_VOID_LABEL_BILLED`**:
   - Trigger: `manifest_status in {'voided', 'manifested_not_shipped'}` AND `first_scan_date is None` AND `actual_delivery_date is None` AND net `billed_cents > 0` (no offsetting void credit).
   - Recovery math: 100% of net billed charge (`billed_cents`).
5. **`FREIGHT_DUPLICATE_TRACKING`**:
   - Trigger: Same `(carrier, tracking_number)` billed `> 1` positive primary `FREIGHT` charge across same or multiple invoices without an offsetting negative credit line.
   - Recovery math: Excess duplicate freight charge(s).

---

### 4.6 Vector 5 — Statutory & Arithmetic Discrepancies (`V5_STATUTORY`)

#### Canonical `InvoiceLineRecord` Schema
- `record_id`, `vendor_name`, `invoice_number`, `invoice_date`, `line_number`, `description`, `quantity` (`Decimal`), `unit_price_usd` (`Decimal`), `discount_cents` (`int`), `tax_rate_bps` (`int`), `tax_cents` (`int`), `billed_line_total_cents` (`int`), `tax_exempt_entity` (`bool`), `tax_exempt_cert_id` (`str`), `is_freight_overcharge` (`bool`), `carrier_invoice_date` (`Optional[date]`), `audit_as_of_date` (`date`), `source_file`, `source_row_number`.

#### Vector 5 Deterministic Detection Rules
1. **`STAT_LINE_ITEM_ARITHMETIC`**:
   - Computes `expected_subtotal_cents = round_half_up(quantity * unit_price_usd * 100)`.
   - Computes `expected_total_cents = expected_subtotal_cents - discount_cents + tax_cents`.
   - Flags when `billed_line_total_cents - expected_total_cents > tolerance_cents` (overcharge) — strictly deterministic penny math.
2. **`STAT_TAX_EXEMPT_MISCHARGE`**:
   - Flags when `tax_exempt_entity == True` AND `bool(tax_exempt_cert_id.strip())` AND `tax_cents > 0` (sales/use tax improperly billed despite active exemption certificate on file).
   - Recovery math: 100% of improperly collected `tax_cents`.
3. **`STAT_49CFR378_WINDOW`**:
   - Evaluates freight overcharge/duplicate-payment claims (both standalone Vector 5 freight-bill rows and cross-linked Vector 4 freight/parcel findings) against **49 CFR Part 378** (eCFR Title 49 — *Procedures Governing the Processing, Investigation, and Disposition of Overcharge, Duplicate Payment, or Overcollection Claims*) and **49 U.S.C. § 13710(a)(3)(B)** (`180-day` contestation window from receipt of original carrier bill).
   - Computes exact `days_elapsed`, `days_remaining = 180 - days_elapsed`, `statutory_deadline_date`, and urgency tier (`CRITICAL_<=14D`, `URGENT_<=30D`, `OPEN`, `EXPIRED_>180D`), attaching live eCFR citation metadata from `rate_cards.db`.

---

## 5. Rate-Card Integration Contract (`rate_card_loader.py`)

`rate_card_loader.py` consumes `@recon-archaeologist`'s live artifacts read-only:
1. Primary authoritative store: `rate_cards/data/rate_cards.db` (SQLite, >= 50,000 real live AWS + Azure SKUs; reproducible via `rate_cards/harvesters/harvest_all.py`).
2. Secondary compact bundle: `rate_cards/data/browser_rate_card.json`.
3. Provenance manifest: `rate_cards/data/provenance.json`.

### Schema Introspection & Resilience
- On load, `RateCardLoader` inspects `sqlite_master` and `PRAGMA table_info(...)` on `cloud_skus`, `egress_benchmarks`, `focus_schema`, `statutory_rules`, and `harvest_provenance`.
- Supports fast indexed lookups:
  - `get_aws_ec2_rates(instance_type, region)` -> returns `(ondemand_hourly_dec, reserved_1yr_hourly_dec, sku_id)`
  - `get_aws_ebs_rate(storage_type, region)` -> returns `(gb_month_dec, sku_id)`
  - `get_azure_vm_rates(arm_sku_name, region)` -> returns `(ondemand_hourly_dec, reserved_1yr_hourly_dec, sku_id)`
  - `get_egress_rate(provider, region)` -> returns `(per_gb_dec, cloudflare_r2_baseline_dec)`
  - `get_statutory_rule(rule_code)` -> returns citation, claim window days, DIM divisor, official source URL.
  - `get_provenance_summary()` -> total unique SKUs, SHA-256 hashes, fetch timestamps.
- Every rate-grounded finding embeds `rate_card_source`, `rate_card_sku`, and `rate_card_sha256` directly in `evidence`.

---

## 6. Workpaper Pack Compiler (`workpaper_compiler.py`)

Given an `AuditReport`, `WorkpaperCompiler` outputs a self-contained directory (and optional `.zip` archive) ready for buyer self-submission:

| Artifact | Purpose & Safety Guarantees |
|---|---|
| `00_EXECUTIVE_SUMMARY.md` | Dollarized 5-vector rollup (integer-cents exact), rate-card provenance, Zero-UPL/Zero-Custody attestation, and priority remediation checklist. |
| `01_DISPUTE_LINE_ITEMS.csv` | Complete itemized findings CSV with formula-injection neutralization (OWASP prefixing of `=`, `+`, `-`, `@`, `\t`, `\r`) and full `source_file:row` traceability. |
| `02_remediation.tf` | Executable Terraform HCL for verified AWS/Azure/Cloudflare remediation (EBS `gp2 -> gp3` migration, unassociated EIP release, R2 bucket egress offloading scaffolding). All identifiers validated against strict regex allowlists (`^[a-zA-Z0-9_.:/-]+$`). |
| `03_cloud_remediation.sh` | Safe executable bash script (`set -euo pipefail`) with **`DRY_RUN=1` default**, pre-deletion **EBS snapshot creation** (`aws ec2 create-snapshot`) before removing any unattached volume, and explicit `--execute` confirmation flag. |
| `04_CARRIER_CLAIM_SCHEDULE.csv` & `.md` | Carrier-grouped billing-error & GSR refund claim schedules citing `49 CFR Part 378` (180-day window + exact deadline dates) and `USPS DMM 604.9.5.5` (Priority Mail Express guarantee). |
| `05_VENDOR_CREDIT_MEMO_TEMPLATES.md` | Factual, non-adversarial accounting credit-memo request templates for SaaS (zombie/post-offboarding/renewal hikes) and AP (duplicate invoices, dual-channel double payments, PO rate overcharges) ready for buyer's own AP/Finance email. Zero legal threats, zero UPL claims. |
| `06_AUDIT_REPORT.json` | Machine-readable canonical JSON report with SHA-256 integrity manifest (`MANIFEST_SHA256.json`). |

---

## 7. Security & Input Sanitization Architecture (`sanitize.py`)

1. **CSV Formula Injection Defense**: Any string cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (including after leading whitespace) is neutralized with a leading single quote (`'`) before CSV serialization, while preserving numeric columns strictly as validated numeric literals.
2. **HTML / Markdown / XSS Escaping**: All untrusted vendor names, resource names, tags, and memos are escaped via `html.escape(..., quote=True)` before any HTML rendering or browser display, and dangerous `<script>`/`onerror=` payloads are neutralized in Markdown/template outputs.
3. **Terraform & Shell Injection Defense**: Resource IDs (`vol-...`, `nat-...`, `eipalloc-...`, `i-...`, region codes) interpolated into `.tf` or `.sh` scripts MUST match strict provider ID regex patterns (`^vol-[0-9a-f]{8,17}$`, `^us-[a-z]+-\d$`, etc.). Malicious or malformed resource IDs are quarantined as comments only and NEVER emitted as executable commands.

---

## 8. Gen 3 Blueprint Notes (`web/` & `mcp_server/` — Deferred Until Gen 2 Signoff)

*Per Expedition governance, Gen 3 implementation begins ONLY after `@hostile-redteam` completes Gen 2 adversarial testing and signs off on precision >= 98.0%, FPR < 1.0%, 0 security bugs, and 0 Zero-UPL violations.*

- **`web/` (Zero-Upload 15-Second Leakage X-Ray Portal)**:
  - Static site deployable to HTTPS (GitHub Pages / Cloudflare Pages) with strict CSP (`default-src 'self'; connect-src 'self' https://api.creem.io;`).
  - WebWorker runs pure-JS mirror of `engine/shared_rules/rules.json` against `browser_rate_card.json` on dragged/dropped CSVs with zero network requests during audit (`0 bytes uploaded` verifiable in DevTools).
  - Displays instant 5-vector dollarized X-Ray (< 15s on multi-MB CSVs) + flat-fee Creem checkout tiers (`$495` Startup Cloud+SaaS, `$995` Mid-Market 4-Vector, `$1,495` Enterprise Full-Year + Terraform Pack, `$299/mo` Continuous Watchdog).
- **`mcp_server/` (Local Billing-Audit MCP Endpoint)**:
  - Exposes `recover_anymoney_audit`, `recover_anymoney_compile_workpaper`, and `recover_anymoney_rate_lookup` over standard MCP JSON-RPC stdio/HTTP using the exact Gen-2 hardened Python engine.

---

## 9. Gen 2 Adversarial Hardening Changelog (`RT-01` .. `RT-11`)

Following `@hostile-redteam`'s Gen 1 audit (`REDTEAM_REPORT.md`), the following 11 architectural remediations were implemented in `engine/` (`v2.0.0-gen2`) and `engine/shared_rules/rules.json`:

1. **RT-01 (Cloud Tag Normalization & Protection)**: Normalized `-` / whitespace to `_` across all tag keys/values; expanded guards for AWS Backup (`aws:backup:*`), `legal-hold`/`legal_hold`, `litigation_hold`, `role=failover`, `purpose=disaster-recovery`, `warm-standby`, and `active-passive` across EBS, NAT, EIP, and EC2.
2. **RT-02 (Standard RI / CUD Lock Protection)**: Excluded `Reserved`, `CommittedUse`, and `Spot` from `CLOUD_LEGACY_GEN_COMPUTE` to eliminate RI double-billing risk (retaining Compute `SavingsPlan` & `OnDemand` which float across families).
3. **RT-03 (EDP / Private Pricing Fallback Guard)**: Added `ondemand_list_usd` tracking, `edp`/`ppa`/`private_pricing` tag suppression, and list-cost baseline derivation so unlisted/GCP EDP workloads are never double-discounted on fallback.
4. **RT-04 (Zero-Delta Legacy Dollar Suppression)**: Prohibited speculative legacy efficiency percentages whenever both current and target SKUs exist in live official rate cards with `tgt_od >= curr_od` (e.g., equal-priced `m5 -> m6i`); applied residual post-SP baseline to prevent overlapping SP + Legacy overcounting.
5. **RT-05 (SaaS Implicit Proration & Billing-Cadence Normalization)**: Enforced inclusive billing-cycle day count (`< 25 days` automatically suppressed as implicit proration even when `prorated=False`) and canonical cycle-month normalization (`1`/`3`/`6`/`12` months) so Monthly -> Annual prepaid discounts are never misread as silent hikes.
6. **RT-06 (AP Split / Partial Wire Settlement Guard)**: Added distinct-memo + distinct-date split/partial payment suppression (`Partial payment 1 of 2` / `2 of 2`, deposit vs. balance) across AP duplicate rules.
7. **RT-07 (Freight Free-Text Carrier Delay Exception Matching)**: Replaced exact enum equality with normalized free-text keyword matching covering weather/storm/flood/act-of-god, receiver/business closed, incorrect/incomplete address, and customs clearance/inspection, while preserving the real exception text in `evidence`.
8. **RT-08 (49 CFR Part 378 Time-Barred Claim Suppression)**: Enforced the 180-day federal freight contestation window prior to booking active recoverable dollars across all Vector 4 rules and Vector 5 freight rows (`EXPIRED_>180D` -> `$0` active cash).
9. **RT-09 (Finite Financial Arithmetic & Dirty-CSV Resilience)**: Hardened `money.py` and `parsers.py` with `is_finite()` / `math.isfinite()` guards so `NaN`, `sNaN`, `Infinity`, `-Inf`, and malformed CSV numbers never raise unhandled `decimal.InvalidOperation`.
10. **RT-10 (Complete OWASP CSV Formula Injection Defense)**: Extended `sanitize_csv_cell()` to neutralize leading `\n`, `\r`, `\t`, `\x0b`, `\x0c`, all control chars `< 0x20`, and Unicode whitespace/BOM before formula triggers (`=`, `+`, `-`, `@`).
11. **RT-11 (Complete Raw XSS Detector)**: Expanded `contains_raw_xss()` to detect `<script>`, `<svg>`, `<iframe>`, `<object>`, `<embed>`, inline `on*=` event handlers (`<svg/onload=...>`), and `javascript:`/`vbscript:`/`data:text/html` URI schemes.

