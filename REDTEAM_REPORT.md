# Hostile Red-Team Audit Report — Expedition `WISH-V2-C01` (`Recover-AnyMoney`)

- **Auditor Role**: `@hostile-redteam` (Independent Principal CPA, Enterprise FinOps Controller, Freight Claims Auditor & AppSec Researcher)
- **Audit Scope**:
  1. Official Live Rate-Card & Provenance Substrate (`rate_cards/`)
  2. Gen 1 Deterministic 5-Vector Engine, Shared Rules & Workpaper Compiler (`engine/python/recover_anymoney/`, `engine/shared_rules/rules.json`)
  3. Zero-UPL / Zero-Custody / Zero-Contingency Compliance, AppSec Sanitization & Workspace Isolation
- **Gen 1 Audit Timestamp (UTC)**: `2026-12-03T23:57:03Z`
- **Gen 2 Re-Audit Timestamp (UTC)**: `2026-12-04T00:21:47Z`
- **Gate Verdicts**:
  - **Rate-Card Substrate (`rate_cards/`)**: **PASS (`15 / 15` checks — `181,769` sealed immutable unique SKUs, `db_sha256_match=True`)**
  - **Gen 1 Engine (`v1.0.0-gen1`)**: **FAIL (`80.00%` Precision, `10` FPs, `11` root-cause defects `RT-01..RT-11`)**
  - **Gen 2 Engine (`v2.0.0-gen2`)**: **SIGNED OFF FOR GEN 3 (`100 / 100` tests PASS, `100.00%` Precision, `0.0000%` FPR, `100.00%` Recall, `0` Security / Zero-UPL Bugs)**
  - **Gen 3 Web Portal & MCP Server (`v3.0.0-gen3`)**: **SIGNED OFF FOR GEN 3 PUBLIC HTTPS DEPLOYMENT & GEN 4 (`122 / 122` total tests PASS, `11 / 11` static AppSec/CSP/Zero-Upload PASS, all `RT-G3-01..RT-G3-05` CLOSED)**

---

## 1. Executive Scorecard (Gen 1 Baseline vs. Gen 2 Release Gate)

| Gate Dimension | Target Bar | Gen 1 Self-Tests (`@systems-architect`) | Gen 1 Hostile Red-Team (`@hostile-redteam`) | Gen 1 Status |
|---|---|---|---|---|
| **Live Unique Real SKUs** | `>= 50,000` | `64,762` (mid-harvest) | **`192,015`** (`154,498` AWS + `37,509` Azure + `8` CF; `143,646` paid) | **PASS** |
| **Synthetic / Stub SKUs** | `0` | N/A | **`0 / 2,000`** sampled; `100.0%` real SKU ID format | **PASS** |
| **Live HTTP Provenance** | 100% official HTTP 200 | N/A | **`45 / 45`** HTTP 200 across 8 official domains + SHA-256 | **PASS** |
| **Browser Rate-Card Bundle** | `<= 2.5 MB` gzipped | N/A | **`230.6 KB`** gzipped (`1.44 MB` raw, 18 canonical keys) | **PASS** |
| **Hostile Test Suite (56 tests)** | `56 / 56 PASS` (`0` fail/err) | `38 / 38` (own tests) | **`33 / 56 PASS` (`22` failures + `1` unhandled crash)** *(after `rate_cards` finish; `11` engine test failures + `1` crash)* | **FAIL** |
| **Adversarial Precision (2,468 rows)** | **`>= 98.00%`** | `100.00%` | **`80.00%`** (`TP=40/40`, **`FP=10`**, `FN=0`, `TN=2418`) | **FAIL (-18.0%)** |
| **Adversarial False-Positive Rate** | `< 1.00%` | `0.00%` | `0.4119%` (`10 / 2428` negatives; **fails precision gate**) | **WARN** |
| **Adversarial Recall (Anti-Gaming)** | `>= 95.00%` | `100.00%` | `100.00%` (`40 / 40` genuine subtle TPs caught) | **PASS** |
| **Security & Injection Bugs** | **`0`** | `0` | **`3`** (CSV `\n`/`\v`/`\f` bypass; `NaN`/`Inf` DoS crash; incomplete `contains_raw_xss`) | **FAIL** |
| **Zero-UPL / Custody / Isolation** | **`0` violations** | `0` | **`0` violations** (`0` UPL, `0` secrets, `0` forbidden off-limits host references) | **PASS** |

> **Key Takeaway**: `@systems-architect`'s Gen 1 engine scored `100.0%` precision on its own benchmark generator, yet collapsed to **`80.00%` Precision** with **10 false positives totaling `$8,392.22` in bogus recovery claims** (plus `$5,000.00` split-payment AP FP, `$155.95` statutorily time-barred freight claims, `$25.60/mo` RI-locked migration risk, `$50.96/mo` EDP fallback double-discount, `$12.29/mo` phantom equal-price legacy claim, an unhandled `decimal.InvalidOperation` crash on `Infinity`/`NaN`, and OWASP CSV formula injection bypasses via `\n`/`\v`/`\f`) under realistic enterprise hostile traps. **This proves why Gen 2 adversarial hardening is mandatory.**

---

## 2. Independent Rate-Card & Provenance Substrate Audit (`rate_cards/`) — PASS (`15 / 15`)

Executed independently via `engine/tests/redteam/audit_rate_cards.py` against live artifacts on disk:

| Check | Severity | Verdict | Verified Live Evidence |
|---|---|---|---|
| `harvesters_live_http_code` | CRITICAL | PASS | 8 harvester scripts, live HTTP clients, `0` synthetic range loops or random price generators |
| `harvesters_isolation_and_secrets` | CRITICAL | PASS | `0` forbidden host references, `0` secret/key leaks |
| `sqlite_db_exists` | CRITICAL | PASS | `rate_cards.db` = `753,381,376` bytes (`sha256=5a569d7daa859f08...`) |
| `sqlite_required_tables` | CRITICAL | PASS | All 5 tables present: `cloud_skus`, `egress_benchmarks`, `focus_schema`, `harvest_provenance`, `statutory_rules` |
| `cloud_skus_minimum_50k_unique` | CRITICAL | PASS | **`192,015` unique SKUs** (`368,029` rows, `1.92x` term ratio): `aws=154,498`, `azure=37,509`, `cloudflare=8` |
| `cloud_skus_price_integrity` | CRITICAL | PASS | **`143,646` paid unique SKUs**, `76,814` distinct prices, `0` negatives, `0` NULLs, `0` unclassified zeros (`paid=286,908`, `zero_included=80,288`, `free_tier=833`) |
| `cloud_skus_anti_synthetic_scan` | CRITICAL | PASS | `0` synthetic/mock hits across 2,000 stratified random SKU rows |
| `cloud_skus_real_id_format` | HIGH | PASS | AWS SKU IDs `100.0%` (`500/500`); Azure SKU IDs `100.0%` (`500/500`) |
| `cloud_skus_aws_m5_large_price_sanity` | HIGH | PASS | `78` AWS `us-east-1` `m5.large` rows in `$0.04-$0.50` range (min `$0.0410/hr`) |
| `egress_benchmarks_populated` | HIGH | PASS | `103` rows including Cloudflare R2 `$0.00/GB` baseline |
| `focus_schema_canonical_columns` | HIGH | PASS | `69` FOCUS columns (`BilledCost`, `EffectiveCost`, `ChargeCategory`, `ResourceId` verified) |
| `statutory_rules_cfr_and_usps` | HIGH | PASS | `16` statutory rule rows (`49 CFR Part 378` & `USPS DMM 604.9.5.5` verified) |
| `harvest_provenance_live_http_integrity` | CRITICAL | PASS | `45` HTTP 200 rows across all 8 official domains (`pricing.us-east-1.amazonaws.com`, `prices.azure.com`, `focus.finops.org`, `raw.githubusercontent.com`, `www.cloudflare.com`, `developers.cloudflare.com`, `pe.usps.com`, `www.ecfr.gov`) |
| `provenance_json_valid` | CRITICAL | PASS | `provenance.json` parsed (`23,575` chars), `0` forbidden hosts |
| `browser_rate_card_bundle_integrity` | CRITICAL | PASS | `1,440,272` bytes raw, **`230,576` bytes gzipped** (`8.8%` of `2.5 MB` cap), all 18 canonical keys verified |

**Verdict on `@recon-archaeologist`**: **SIGNED OFF.** No rebuild required on rate cards.

---

## 3. Gen 1 Engine Hostile Findings & Mandatory Gen 2 Rebuild Order

Every defect below was reproduced deterministically by `engine/tests/redteam/test_redteam_*.py` (56 independent red-team tests).

### RT-01 [CRITICAL] — V1 Cloud Tag Normalization & Protection Gaps (AWS Backup, Legal Hold, DR Failover)
- **Failing Tests**: `test_rt_cloud_01_ha_dr_warm_standby_ec2_nat_eip_suppressed`, `test_rt_cloud_02_immutable_backup_aws_backup_legal_hold_ebs_suppressed` (3 FPs in 2,468-row gate)
- **Location**: `engine/python/recover_anymoney/vectors/v1_cloud.py:32-55, 504, 556` & `engine/shared_rules/rules.json:80-99`
- **Observed Gen 1 Failure**:
  - Flagged `vol-0b1b2c3d4e5f00002` tagged `{"aws:backup:source-resource": "arn:..."}` as `CLOUD_UNATTACHED_EBS` (`$40/mo`) — recommending deletion of an active AWS Backup restore volume!
  - Flagged `vol-0b1b2c3d4e5f00003` tagged `{"legal-hold": "true", "retention": "7yr-audit"}` as `CLOUD_UNATTACHED_EBS` (`$80/mo`) — recommending deletion of a forensic legal-hold disk (spoliation risk!) because Gen 1 only checked `legal_hold` (underscore), not `legal-hold` (hyphen)!
  - Flagged `eipalloc-0a1b2c3d4e5f00003` tagged `{"role": "failover", "purpose": "disaster-recovery"}` as `CLOUD_IDLE_NAT_EIP` (`$3.72/mo`) because line 556 restricted `allowed_keys={"ha", "dr"}` and missed standard enterprise failover/DR tag keys!
- **Required Gen 2 Fix**:
  1. Normalize tag keys and values by replacing `-` and spaces with `_` before matching (`legal-hold` == `legal_hold`, `disaster-recovery` == `disaster_recovery`).
  2. Protect any EBS/disk with AWS Backup keys (`aws:backup:*`, `backup`, `snapshot`, `worm`, `retention`, `compliance`, `legal_hold`, `litigation_hold`).
  3. Protect any EC2/NAT/EIP whose tag keys OR values indicate HA/DR/failover/standby (`ha`, `dr`, `standby`, `failover`, `disaster_recovery`, `warm_standby`, `active_passive`, `backup_immutable`) without overly narrow `allowed_keys` filtering.

### RT-02 [CRITICAL] — V1 Cloud RI-Locked Legacy Instance False Migration Flag
- **Failing Test**: `test_rt_cloud_04_already_covered_sp_and_ri_no_sp_or_legacy_flag`
- **Location**: `engine/python/recover_anymoney/vectors/v1_cloud.py:698`
- **Observed Gen 1 Failure**:
  - `i-0d1b2c3d4e5f00099` (`m5.4xlarge`, `$320/mo`, `pricing_term="Reserved"` 3-yr Standard RI) was falsely flagged by `CLOUD_LEGACY_GEN_COMPUTE` (`$25.60/mo`). Line 698 only skips `"Spot"`, ignoring `"Reserved"` and `"CommittedUse"`. Migrating an instance-family-locked Standard RI strands the RI commitment and causes **double billing**.
- **Required Gen 2 Fix**: Skip `Reserved`, `CommittedUse`, and `Spot` in Rule 5 (`CLOUD_LEGACY_GEN_COMPUTE`).

### RT-03 [CRITICAL] — V1 Cloud EDP Enterprise Discount Double-Discount Bug on Fallback Path
- **Failing Test**: `test_rt_cloud_05_edp_private_pricing_ondemand_term_no_sp_recommend`
- **Location**: `engine/python/recover_anymoney/vectors/v1_cloud.py:625-644`
- **Observed Gen 1 Failure**:
  - `gcp-vm-edp-001` (`n2-standard-8`, `list_cost_usd=$280.00`, `effective_cost_usd=$182.00` = **35% EDP private discount**, `pricing_term="OnDemand"`, `tags={"edp": "true"}`) triggered `rules_fallback` on line 637: `target_hourly = actual_eff_hourly * 0.72` (`$0.1761/hr` vs `$0.2446/hr`), completely bypassing the EDP guard on line 642 and fabricating `$50.96/mo` (`$611.52/yr`) false Savings Plan recovery!
- **Required Gen 2 Fix**:
  1. Track `list_usd` alongside `ondemand_effective_usd` in `compute_agg`.
  2. When `list_usd > ZERO`, compute the workload's existing private discount `existing_disc_bps = ratio_bps(list_usd - od_effective_usd, list_usd)`. If `existing_disc_bps >= default_sp_disc_bps - edp_tol_bps` (or tags include `edp=true` / `ppa=true` / `private_pricing=true`), suppress `CLOUD_ONDEMAND_SP_RI_GAP`!
  3. On fallback when `od_rate` and `sp_rate` are unavailable in `rate_cards.db`, derive `target_hourly` from `list_hourly * (1 - default_sp_disc)` — NEVER from already-discounted `actual_eff_hourly`!

### RT-04 [HIGH] — V1 Cloud Phantom Legacy-Gen Dollar Claims When Official Rate Delta == `$0.00`
- **Failing Test**: `test_rt_cloud_11_legacy_m5_equal_price_to_m6i_no_phantom_dollars`
- **Location**: `engine/python/recover_anymoney/vectors/v1_cloud.py:717-734`
- **Observed Gen 1 Failure**:
  - `m5.2xlarge` (`$0.384/hr` live AWS `us-east-1` OnDemand) vs `m6i.2xlarge` (`$0.384/hr` live AWS `us-east-1` OnDemand) has a **`$0.00` official hourly rate delta**, yet line 726 fell into `elif legacy_key in legacy_penalties` (`800 bps`) and claimed **`$12.29/mo` (`$147.48/yr`)** phantom objective dollar recovery via `live_sqlite+gen_efficiency_delta`!
- **Required Gen 2 Fix**:
  - Objective accounting workpapers MUST only claim recoverable dollars on `CLOUD_LEGACY_GEN_COMPUTE` when official rate-card lookup mathematically proves `tgt_od.unit_price_usd < curr_od.unit_price_usd` (e.g., `m4->m6i`, `c4->c6i`, `t2->t3`, `r4->r6i`, or AMD `m5->m6a` where list price actually drops!). When both SKUs exist in live rate cards and `tgt_od >= curr_od`, suppress instead of fabricating a speculative efficiency percentage. Also avoid double-counting full OnDemand spend across SP + Legacy on the same instance.

### RT-05 [CRITICAL] — V2 SaaS Implicit Short-Cycle Proration & Billing-Cadence Switch False Positives
- **Failing Tests**: `test_rt_saas_07_implicit_short_cycle_proration_not_silent_hike`, `test_rt_saas_08_monthly_to_annual_cadence_switch_and_tp_no_double_count` (2 FPs totaling **`$7,882.00`** in 2,468-row gate!)
- **Location**: `engine/python/recover_anymoney/vectors/v2_saas.py:261-288`
- **Observed Gen 1 Failure**:
  - **Linear (`CNT-LINEAR-01`)**: 12-day mid-month prorated invoice (`2026-09-19..2026-09-30`, `$5.60/seat`, `prorated=False` as in real Stripe/Ramp CSVs) followed by full 31-day invoice (`$14.00/seat`) was falsely flagged as a **`+150.0% silent renewal hike` (`$42.00/mo`)**!
  - **1Password (`CNT-1PW-01`)**: Monthly invoice (`$20.00/seat` for 30 days) switched to Annual prepayment (`$216.00/seat` for 365 days = **`$18.00/mo`, a 10% DISCOUNT!**) was falsely flagged as a **`+980.0% silent renewal hike` (`$7,840.00` overcharge!!)**!
- **Required Gen 2 Fix**:
  1. Compute exact inclusive period days `days = (billing_period_end - billing_period_start).days + 1` for both `prev` and `curr`.
  2. Automatically suppress implicit short-cycle proration when `prev_days < 25` or `curr_days < 25` (even if `prorated=False`).
  3. Normalize both invoices to **equivalent 30-day (monthly) unit rate** in exact `Decimal`:
     `norm_rate_usd = Decimal(unit_price_cents) * Decimal(30) / Decimal(days)` (or `Decimal(30.4375)` for annual 365/366-day cycles, comparing annualized/daily rates!).
  4. Compare normalized periodic unit rates (`curr_norm > prev_norm` by `>= min_hike_bps`), and compute variance using the normalized expected price for `curr`'s cycle length!

### RT-06 [HIGH] — V3 AP Split / Partial Wire Payments on Single Invoice Falsely Flagged as Exact Duplicate
- **Failing Test**: `test_rt_ap_07_split_partial_payments_not_duplicate`
- **Location**: `engine/python/recover_anymoney/vectors/v3_ap.py:189-215`
- **Observed Gen 1 Failure**:
  - `INV-777` (`Precision CNC Equipment`, `$10,000` invoice settled in two 50%/50% wires of `$5,000` on `2026-08-02` and `2026-08-18` with memos `"Partial payment 1 of 2 (50% deposit...)"` and `"Partial payment 2 of 2 (final 50% balance...)"`) was falsely flagged as `$5,000.00` `AP_EXACT_DUPLICATE`!
- **Required Gen 2 Fix**:
  - Add a split/partial-payment guard inside Rule 1 (`AP_EXACT_DUPLICATE`): if two rows on the same invoice have distinct non-empty memos containing partial/split/tranche/installment/deposit/balance/progress indicators (`partial`, `split`, `tranche`, `installment`, `deposit`, `balance`, `final`, `1 of 2`, `2 of 2`, `part 1`, `part 2`) and distinct payment dates, suppress as legitimate split settlement!

### RT-07 [CRITICAL] — V4 Freight Free-Text Carrier Delay Exceptions Missed (5 False Positives!)
- **Failing Tests**: `test_rt_freight_01_weather_force_majeure_act_of_god_freetext_not_gsr`, `test_rt_freight_02_receiver_closed_bad_address_customs_freetext_not_gsr` (5 FPs totaling **`$388.50`** in 2,468-row gate!)
- **Location**: `engine/python/recover_anymoney/vectors/v4_freight.py:277, 329` & `engine/shared_rules/rules.json:179-196`
- **Observed Gen 1 Failure**:
  - Exact set equality `primary.delay_exception_code.upper() in non_gsr_exceptions` missed ALL 5 real-world free-text carrier exception strings:
    1. `"Severe Weather Delay - Louisville Hub"` (`UPS 1Z999AA10100000001`, `$64.50` FP)
    2. `"Act of God - Regional Flood Closure"` (`FEDEX 794644790101`, `$72.00` FP)
    3. `"Business / Receiver Closed on 1st Attempt"` (`UPS 1Z999AA10100000002`, `$59.00` FP)
    4. `"Incorrect Address - Suite Number Missing"` (`FEDEX 794644790102`, `$48.00` FP)
    5. `"Held in Customs Clearance Inspection"` (`UPS 1Z999AA10100000003`, `$145.00` FP)
  - Worse, line 329 hardcoded `exception=NONE` into the finding's `evidence["formula"]` even when `delay_exception_code` was non-empty!
- **Required Gen 2 Fix**:
  1. Replace exact set check with normalized substring/keyword/regex matching (`weather`, `storm`, `snow`, `flood`, `hurricane`, `tornado`, `wildfire`, `force majeure`, `act of god`, `natural disaster`, `strike`, `civil`, `government`, `receiver closed`, `recipient closed`, `business closed`, `unavailable`, `refused`, `bad address`, `incorrect address`, `invalid address`, `address correction`, `suite missing`, `insufficient address`, `customs`, `clearance`, `brokerage`, `inspection`, `security delay`, `regulatory`, `missed delivery`, `customer request`).
  2. Emit actual `primary.delay_exception_code` in `evidence` (never hardcode `exception=NONE`).

### RT-08 [CRITICAL] — V4 & V5 Statutorily Time-Barred (`> 180 Days`) 49 CFR Part 378 Claims Booked as Active Cash
- **Failing Test**: `test_rt_stat_02_49cfr378_180day_expired_vs_active_window_tracking`
- **Location**: `engine/python/recover_anymoney/vectors/v5_statutory.py:45-105, 163-189` & `engine/python/recover_anymoney/vectors/v4_freight.py:154, 217, 408, 472`
- **Observed Gen 1 Failure**:
  - A 200-day-old LTL freight bill (`LTL-OLD-195`, `is_freight_overcharge=True`, `$150.00` arithmetic overcharge) was suppressed in Rule 3 (`STAT_49CFR378_WINDOW`), **but Rule 1 (`STAT_LINE_ITEM_ARITHMETIC`) still booked `$150.00` active recoverable cash**!
  - In `v4_freight.py`, Rules 2–5 (`FREIGHT_DIM_WEIGHT_ERROR`, `FREIGHT_RESIDENTIAL_MISCLASS`, `FREIGHT_VOID_LABEL_BILLED`, `FREIGHT_DUPLICATE_TRACKING`) compute `cfr_meta["window_status"] == "EXPIRED_>180D"` and **never suppress expired claims** (a 205-day-old UPS surcharge `1Z999OLD180000001` was still booked as `$5.95` active recovery!).
- **Required Gen 2 Fix**:
  - Under `49 U.S.C. § 13710(a)(3)(B)` & `49 CFR Part 378`, motor-carrier billing disputes past 180 days from original bill receipt are statutorily time-barred:
    1. In `v5_statutory.py`, check the 180-day 49 CFR 378 window **before** Rule 1 when `rec.is_freight_overcharge` is `True`; if `remaining < 0`, suppress completely (`$0` active recoverable!).
    2. In `v4_freight.py`, whenever `audit_as_of_date is not None` and `cfr_meta["days_remaining"] < 0` (`EXPIRED_>180D`), suppress the finding from active recoverable dollars (`suppressed_count += 1`).

### RT-09 [CRITICAL — AppSec/Reliability] — Unhandled `decimal.InvalidOperation` Crash on `Infinity` / `sNaN` / `float('nan')`
- **Failing Tests**: `test_rt_math_03_nan_infinity_and_malformed_numbers_must_not_crash_or_propagate` (9 subtests) & `test_rt_e2e_adversarial_csv_parser_resilience_and_nan_inf_safety` (CRASH!)
- **Location**: `engine/python/recover_anymoney/money.py:23-56`
- **Observed Gen 1 Failure**:
  - Feeding `"Infinity"`, `"-Infinity"`, `"+Infinity"`, `"Inf"`, `"-Inf"`, `"sNaN"`, `float("nan")`, `float("inf")`, or `float("-inf")` into `parse_decimal` / `parse_usd_cents` (or via a dirty AP CSV in `AuditEngine.audit_files`) returns non-finite `Decimal` and crashes `decimal_usd_to_cents()` with unhandled `decimal.InvalidOperation`!
- **Required Gen 2 Fix**:
  - In `parse_decimal()`, enforce `if not dec.is_finite(): return default` across ALL branches (`Decimal`, `float`, and `str` inputs) and handle `"inf"`, `"+inf"`, `"-inf"`, `"infinity"`, `"+infinity"`, `"-infinity"`, `"snan"`, `"-nan"` cleanly! In `decimal_usd_to_cents()`, also guard `if not amount_usd.is_finite(): return 0`.

### RT-10 [CRITICAL — AppSec] — OWASP CSV Formula Injection Bypass via `\n`, `\v` (`\x0b`), `\f` (`\x0c`) & Unicode Whitespace
- **Failing Test**: `test_rt_sec_01_csv_formula_injection_all_owasp_vectors`
- **Location**: `engine/python/recover_anymoney/sanitize.py:17, 42-48`
- **Observed Gen 1 Failure**:
  - `_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")` omitted `\n`, `\x0b`, `\x0c`, and `text.lstrip(" ")` only stripped ASCII space `0x20`. Payloads `"\n=cmd|' /C calc'!A0"`, `"\x0b=1+1"`, `"\x0c=1+1"` bypassed `sanitize_csv_cell()` completely unescaped!
- **Required Gen 2 Fix**:
  - Check both: (a) raw `text[0] in ("\t", "\r", "\n", "\x0b", "\x0c")`, AND (b) `stripped = text.lstrip()` (stripping ALL ASCII/Unicode whitespace and control chars `<= 0x20`) starting with `("=", "+", "-", "@")`. Preserve plain negative decimals (`^-\d+(\.\d+)?$`) ONLY when `text` has zero leading control chars. Otherwise neutralize with leading `'`.

### RT-11 [MEDIUM — AppSec] — Incomplete `sanitize.contains_raw_xss()` Self-Check Detector
- **Failing Test**: `test_rt_sec_03_xss_escaping_and_detector_completeness`
- **Location**: `engine/python/recover_anymoney/sanitize.py:121-127`
- **Observed Gen 1 Failure**:
  - `sanitize.contains_raw_xss('"><svg/onload=alert(1)>')` and `sanitize.contains_raw_xss('<iframe src="javascript:alert(1)"></iframe>')` returned `False`! (Note: `sanitize_html_text` and `sanitize_markdown_text` properly HTML-escaped E2E outputs, so no raw XSS leaked in compiled Workpaper packs, but the sanitizer's own detector must be hardened before Gen 3 Web UI!)
- **Required Gen 2 Fix**: Detect `<[^>]+on[a-z]+\s*=`, `<\s*/?\s*(?:script|svg|iframe|object|embed)\b`, and `javascript:` URI schemes inside `contains_raw_xss()`.

---

## 4. Gen 1 Strengths Verified (Preserve in Gen 2 — Zero Regressions Allowed)

The following adversarial scenarios **PASSED** cleanly in Gen 1 and MUST remain 100% passing after the Gen 2 rebuild:
- **Cloud**: Bursty untagged ML GPU / ETL batch `<15%` month (`test_rt_cloud_03`), Spot instances (`06`), Cross-AZ RDS Multi-AZ replication (`07`), negative AWS Credit rows (`08`), cold HDD `st1` & active 420 GB NAT GW (`09`), unattached `gp2` no >100% double-counting (`10`).
- **SaaS**: Parental/medical leave (`saas_01`), legal-hold archived accounts (`saas_02`), multi-workspace `admin@` across prod+staging (`saas_03`), mid-month prorated workspace migration (`saas_04`), service account CI bots (`saas_05`), intentional tier upgrade `Pro -> Enterprise` (`saas_06`).
- **AP**: Recurring monthly retainers without `is_recurring_contract` flag (`ap_01`), milestone installments `INV-500-1`/`2` & `INV-600-1`/`2` (`ap_02`), credit-memo netting on BOTH identical invoice # and distinct `CM-889` doc # (`ap_03`, `ap_04`), same-day distinct branch/PO/BOL (`ap_05`), voided invoice (`ap_06`), all 4 genuine AP TP types (`ap_08`).
- **Freight & Statutory**: Peak holiday Nov–Dec GSR suspension (`freight_03`), custom negotiated DIM divisors `166` & `194` (`freight_04`), already-credited tracking (`freight_05`), home-office LLC & unverified commercial address (`freight_06`), expired 15-day GSR & non-guaranteed USPS Ground Advantage (`freight_07`), fractional 1-cent rounding / discount / undercharge / missing tax-exempt cert (`stat_01`).
- **Workpaper Compiler & Compliance**: Strict AWS resource ID allowlists prevented all Terraform HCL & Bash command injections (`test_rt_e2e_workpaper_csv_injection_xss_terraform_shell_hardening`); `0` Zero-UPL / Zero-Custody / Zero-Contingency violations across all compiled docs & `ARCHITECTURE.md`; `0` secret leaks; `0` references to forbidden off-limits hosts.

---

## 5. Gen 2 Verification & Sign-Off Criteria

`@hostile-redteam` will NOT sign off on Gen 2 -> Gen 3 until `@systems-architect` lands fixes for **RT-01 through RT-11** and re-execution of the full 56-test red-team suite (`engine/tests/redteam/test_redteam_*.py`) + `@systems-architect`'s core suite (`>= 94` combined tests) achieves:
1. **`56 / 56` hostile red-team tests PASS (`0` failures, `0` errors)**
2. **Adversarial Benchmark Precision `>= 98.00%`** (target `100.00%`)
3. **Adversarial False-Positive Rate `< 1.00%`** (target `0.00%`)
4. **Adversarial Recall `>= 95.00%`** (anti-gaming gate — no trivial suppression)
5. **`0` CSV/XSS/Terraform/Shell/NaN-Inf security bugs & `0` Zero-UPL violations**
6. **Rate-Card Substrate `15 / 15` PASS (`>= 50,000` live unique SKUs — currently `192,015`)**

---

## 6. Gen 2 Re-Verification Audit & Formal Gen 2 -> Gen 3 Sign-Off (`v2.0.0-gen2`)

- **Re-Audit Timestamp (UTC)**: `2026-12-04T00:21:47Z`
- **Engine Audited**: `Recover-AnyMoney v2.0.0-gen2` against sealed immutable SQLite DB (`rate_cards.db`, `PRAGMA journal_mode=DELETE`, `sha256=c1ae30edd89aeda8ee7815091c133cc4431af8a3d685003190be96e8e9cd9a11`).

### 6.1 Gen 1 vs. Gen 2 Delta Scorecard

| Gate Metric | Target Bar | Gen 1 Baseline (`v1.0.0-gen1`) | Gen 2 Rebuilt (`v2.0.0-gen2`) | Status |
|---|---|---|---|---|
| **Sealed Live Unique SKUs** | `>= 50,000` | `192,015` (WAL unsealed) | **`181,769`** (`133,430` paid, `353,348` rows, `db_sha256_match=True`) | **PASS** |
| **Rate-Card Audit (`audit_rate_cards.py`)** | `15 / 15` | `15 / 15` | **`15 / 15`** (`196.3 KB` gz bundle, `46` HTTP 200 sources) | **PASS** |
| **Hostile Red-Team Suite (`test_redteam_*.py`)** | `100% PASS` | `33 / 56` (`22` fail + `1` crash) | **`62 / 62 PASS`** (`0` fail, `0` err, `0` `ResourceWarning`s, `24.46s`) | **PASS** |
| **Core Engine Suite (`engine/tests/test_*.py`)** | `100% PASS` | `38 / 38` | **`38 / 38 PASS`** (`-W error::ResourceWarning` clean, `5.91s`) | **PASS** |
| **Combined Total Passing Tests** | `>= 45` | `71 / 94` | **`100 / 100 PASS`** (`62` red-team + `38` core) | **PASS** |
| **Adversarial Precision (2,468 rows)** | **`>= 98.00%`** | `80.00%` (`TP=40, FP=10`) | **`100.00%`** (`TP=40, FP=0, FN=0, TN=2428`) | **PASS (+20.0%)** |
| **Adversarial False-Positive Rate (FPR)** | **`< 1.00%`** | `0.4119%` | **`0.0000%`** (`0 / 2,428` negative & hostile trap rows) | **PASS** |
| **Adversarial Recall (Anti-Gaming)** | `>= 95.00%` | `100.00%` | **`100.00%`** (`40 / 40` genuine subtle TPs caught) | **PASS** |
| **Security & Injection Bugs** | **`0`** | `3` (`RT-09`, `RT-10`, `RT-11`) | **`0`** (CSV `\n`/`\v`/`\f`/BOM, XSS, HCL/Shell, `NaN`/`Inf`) | **PASS** |
| **Zero-UPL / Custody / Isolation** | **`0`** | `0` | **`0`** (`0` UPL, `0` secrets, `0` forbidden off-limits host references) | **PASS** |

### 6.2 Defect Closure Verification (`RT-01` .. `RT-11`)

| Defect ID | Severity | Gen 2 Verification Evidence | Closure |
|---|---|---|---|
| **RT-01** | CRITICAL | `test_rt_cloud_01` & `test_rt_cloud_02` PASS (`aws:backup:*`, `legal-hold`, `role=failover`, `purpose=disaster-recovery` protected) | **CLOSED** |
| **RT-02** | CRITICAL | `test_rt_cloud_04` PASS (`Reserved` / `CommittedUse` / `Spot` excluded from legacy compute migration) | **CLOSED** |
| **RT-03** | CRITICAL | `test_rt_cloud_05` PASS (GCP EDP 35%-discounted fallback & AWS EDP live path both suppressed via `list_cost_usd` & tags) | **CLOSED** |
| **RT-04** | HIGH | `test_rt_cloud_11` PASS (`m5.2xlarge` vs `m6i.2xlarge` `$0.00` delta yields `0` phantom dollars) + unseen `test_rt_gen2_04` PASS (`c4.2xlarge -> c6i.2xlarge` real rate drop still caught!) | **CLOSED** |
| **RT-05** | CRITICAL | `test_rt_saas_07` & `test_rt_saas_08` PASS (`<25d` implicit proration & Monthly->Annual discount suppressed) + unseen `test_rt_gen2_01` PASS (hidden `+20%` hike inside Monthly->Annual switch caught with exact `$480.00` variance!) | **CLOSED** |
| **RT-06** | HIGH | `test_rt_ap_07` PASS (distinct-memo 50/50 split wires suppressed) + unseen `test_rt_gen2_02` PASS (duplicate identical `"Partial payment 1 of 2"` wire still caught!) | **CLOSED** |
| **RT-07** | CRITICAL | `test_rt_freight_01` & `test_rt_freight_02` PASS (all 5 free-text carrier exceptions suppressed) + unseen `test_rt_gen2_03` PASS (`Blizzard / Ice Storm`, `Refused by Recipient` suppressed!) | **CLOSED** |
| **RT-08** | CRITICAL | `test_rt_stat_02` PASS (expired `>180d` V4 & V5 freight claims suppressed) + unseen `test_rt_gen2_03` PASS (exact Day-180 active vs Day-181 expired boundary verified!) | **CLOSED** |
| **RT-09** | CRITICAL | `test_rt_math_03` (9/9 subtests) & `test_rt_e2e_adversarial_csv_parser_resilience_and_nan_inf_safety` PASS (`Infinity`/`-Inf`/`sNaN`/`float('nan')` safely neutralized) | **CLOSED** |
| **RT-10** | CRITICAL | `test_rt_sec_01` & unseen `test_rt_gen2_05` PASS (`\n`, `\x0b`, `\x0c`, `\ufeff` BOM, `\u00a0` NBSP formula triggers neutralized) | **CLOSED** |
| **RT-11** | MEDIUM | `test_rt_sec_03` & unseen `test_rt_gen2_05` PASS (`<svg/onload>`, `<iframe javascript:>`, `<object>`, `<details ontoggle>`, `data:text/html`, `vbscript:` all caught) | **CLOSED** |

### 6.3 Unseen Gen 2.5 Generalization Audit (`test_redteam_gen2_generalization.py`)
To ensure Gen 2 solved root causes rather than overfitting the initial 56 tests, `@hostile-redteam` authored **6 brand-new unseen generalization probes** (`test_rt_gen2_01..06`). **All 6 passed on the first execution (`6 / 6 PASS`), proving architectural generalization.**

### 6.4 Formal Sign-Off
**`@hostile-redteam` FORMALLY SIGNS OFF ON GEN 2 -> GEN 3 PROGRESSION.**  
`@systems-architect` is cleared to begin Gen 3 (`web/` Zero-Upload 15-Second Leakage X-Ray Portal over HTTPS + Creem flat-fee workpaper checkout + `mcp_server/` JSON/MCP audit endpoint).

---

## 7. Gen 3 Hostile Security, Zero-Upload Privacy, JS Parity & MCP Server Audit

- **Gen 3 Attack Timestamp (UTC)**: `2026-12-04T00:58:07Z`
- **Test Harness Added**: `engine/tests/redteam/audit_gen3_security.py` (`11` static checks) & `engine/tests/redteam/test_redteam_gen3_web_mcp.py` (`16` dynamic hostile tests -> **`78` total red-team tests**)
- **Gen 3 Initial Verdict**:
  - **`web/` Zero-Upload Portal & CSP & Playwright Proof**: **STRONG PASS** (`11/11` static checks PASS — strict CSP with zero `unsafe-inline`/`unsafe-eval`, zero external CDN/font/analytics assets, zero `innerHTML`/`eval`/inline handlers, zero outbound exfil calls; `web/engine_core.js` passed all RT-01..RT-10 Node.js parity + CSV/XSS/HCL/Shell injection tests; Playwright proof verified `0` outbound customer bytes!)
  - **`mcp_server/` & Batch-Voucher Guard (`v3_ap.py` + `engine_core.js`)**: **HOLD — 5 REAL SECURITY/LOGIC BUGS (`RT-G3-01..RT-G3-05`) MUST BE FIXED BEFORE GEN 3 DEPLOYMENT**

### 7.1 Gen 3 Defects Discovered (`RT-G3-01` .. `RT-G3-05`)

| Defect ID | Severity | File & Line | Observed Failure & Required Fix |
|---|---|---|---|
| **RT-G3-01** | **CRITICAL** | `mcp_server/security.py:143-154` | **Protected Subtree Overwrite Bypass (`test_rt_gen3_07`)**: `resolve_safe_output_dir` checked `resolved in protected_dirs` (exact set membership only), allowing `compile_workpaper_pack` to write executable `03_cloud_remediation.sh` (`chmod +x`), `02_remediation.tf`, and `.zip` archives into `web/data`, `web/pwn_pack`, `engine/python/recover_anymoney/pwn`, `rate_cards/data/pwn`, `receipts/pwn`, and `mcp_server/pwn`. **Fix**: Reject ANY `resolved` where `resolved == p or resolved.is_relative_to(p)` for every protected root (`engine`, `rate_cards`, `receipts`, `web`, `mcp_server`), plus `resolved == roots[0]`. |
| **RT-G3-02** | **CRITICAL** | `mcp_server/recover_anymoney_mcp.py:282-292` | **Caller-Supplied Secret Override Payment & Redirect Forgery (`test_rt_gen3_08`)**: Untrusted MCP callers passing `webhook_secret="whsec_attacker_forged"` on `action="verify_webhook"` overrode the server's `CREEM_WEBHOOK_SECRET` and forged `{"ok": True, "status": 200, "event_type": "checkout.completed"}` while poisoning `_processed_event_ids`. Same `api_key` override allowed redirect forgery on `action="verify_redirect"`. **Fix**: NEVER accept `webhook_secret` or `api_key` from untrusted MCP/HTTP tool arguments; verify strictly against server-side configured secrets only. |
| **RT-G3-03** | **HIGH** | `engine/python/recover_anymoney/vectors/v3_ap.py` & `web/engine_core.js` | **Batch-Voucher Guard Fallthrough into `AP_FUZZY_INVOICE_DUPLICATE` (`test_rt_gen3_03`)**: Multi-line heterogeneous batch voucher (`PEOPLES GAS PV38253800429` from `#19`) was suppressed in Rule 1 (`AP_EXACT_DUPLICATE`) without adding its record IDs to `claimed_dup_ids` (or guarding Rule 2), so both Python AND JS fell through into Rule 2 (`AP_FUZZY_INVOICE_DUPLICATE`) and STILL emitted 2 false positives (`PV38253800429 / PV38253800429` for `$210.16` and `$103.82`). **Fix**: Mark suppressed batch-voucher record IDs in `claimed_dup_ids` (and guard Rules 2 & 3) in BOTH `v3_ap.py` and `web/engine_core.js`. |
| **RT-G3-04** | **HIGH** | `mcp_server/creem_adapter.py:168-220` | **Unvalidated `success_url` (`test_rt_gen3_10`)**: `create_checkout` accepted `javascript:alert(1)`, `http://evil.invalid/steal`, and `file:///etc/passwd` without validation. **Fix**: Strictly require `https://` scheme + valid hostname (reject `javascript:`, `data:`, `file:`, `http://`, control chars) whenever `success_url` is provided. |
| **RT-G3-05** | **MEDIUM** | `mcp_server/security.py:78-88` | **Symlink Check False-Blocks macOS `/var -> /private/var` Allowed Roots (`test_rt_gen3_14`)**: `_reject_escaping_symlinks` walked top-level OS symlinks (`/var`, `/tmp`) above `roots[0]`, falsely rejecting legitimate files inside `--allowed-root` temp directories on macOS. **Fix**: Validate symlinks strictly within the subpath *below* the matched allowed root (while still blocking any symlink inside the root resolving outside `roots`). |

### 7.2 Gen 3 Re-Verification & Formal Gen 3 -> Gen 4 Sign-Off

- **Gen 3 Re-Audit Timestamp (UTC)**: `2026-12-04T01:08:15Z`
- **All 5 Gen 3 Defects Verified CLOSED**:
  - **RT-G3-01 (`mcp_server/security.py`)**: `test_rt_gen3_07` PASS — all protected subtrees (`web/data`, `web/pwn_pack`, `engine/...`, `rate_cards/...`, `receipts/...`, `mcp_server/...`) blocked via `resolved == p or resolved.is_relative_to(p)`.
  - **RT-G3-02 (`mcp_server/recover_anymoney_mcp.py`)**: `test_rt_gen3_08` PASS — untrusted caller-supplied `webhook_secret` and `api_key` overrides removed; payment & redirect forgery strictly rejected with HTTP 401 and zero `_processed_event_ids` poisoning.
  - **RT-G3-03 (`v3_ap.py` & `web/engine_core.js`)**: `test_rt_gen3_03` PASS — heterogeneous multi-line batch vouchers (`PEOPLES GAS PV38253800429`) suppressed cleanly across Rules 1–3 in BOTH Python and JS while genuine duplicate `INV-REAL-DUP` (`$4,500.00`) remains accurately caught.
  - **RT-G3-04 (`mcp_server/creem_adapter.py`)**: `test_rt_gen3_10` PASS — `javascript:`, `http://`, and `file://` rejected on `success_url`; strict `https://` + valid hostname enforced.
  - **RT-G3-05 (`mcp_server/security.py`)**: `test_rt_gen3_14` PASS — macOS `/var -> /private/var` temp allowed roots work seamlessly while symlink escapes inside allowed roots stay blocked (`test_rt_gen3_06` PASS).
- **Independent Verification Totals (`-W error::ResourceWarning` — 0 warnings)**:
  - **Hostile Red-Team Suite (`engine/tests/redteam/test_redteam_*.py`)**: **`78 / 78 PASS`** (`11.33s`)
  - **Core Engine Suite (`engine/tests/test_*.py`)**: **`38 / 38 PASS`** (`3.75s`)
  - **MCP Server Suite (`mcp_server/test_mcp_server.py`)**: **`6 / 6 PASS`** (`4.48s`)
  - **Combined Total**: **`122 / 122 PASS`** (`0` failures, `0` errors, `0` resource warnings)
  - **Gen 3 Static AppSec & Zero-Upload Audit (`audit_gen3_security.py`)**: **`11 / 11 PASS`** (strict CSP, 0 CDN/external assets, 0 inline scripts/handlers, 0 DOM-XSS sinks, 0 outbound exfil calls, `hmac.compare_digest` + path confinement + localhost-only binding, 0 Zero-UPL/secret/isolation violations).

**`@hostile-redteam` FORMALLY SIGNS OFF ON GEN 3 PUBLIC HTTPS DEPLOYMENT & GEN 4 EXTERNAL RECEIPT EXECUTION.**



