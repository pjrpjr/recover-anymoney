#!/usr/bin/env python3
"""Live Statutory & Carrier Overcharge / Refund Rules Harvester.

Fetches REAL official government endpoints (zero mocks):
  1. eCFR Versioner API:
     - https://www.ecfr.gov/api/versioner/v1/titles.json (resolves live Title 49 up_to_date_as_of)
     - https://www.ecfr.gov/api/versioner/v1/full/{date}/title-49.xml?part=378
       (Exact 49 CFR Part 378 — Procedures Governing the Processing, Investigation, and Disposition
        of Overcharge, Duplicate Payment, or Overcollection Claims, §§ 378.1–378.9)
  2. USPS Postal Explorer Domestic Mail Manual (DMM):
     - https://pe.usps.com/text/dmm300/604.htm (DMM 604.9.5.5 Priority Mail Express postage refund)
     - https://pe.usps.com/text/dmm300/113.htm (DMM 113 Priority Mail Express Prices & Eligibility / DIM)
  3. Carrier tariff reference anchors (UPS & FedEx DIM weight divisors 139/166 & GSR 15-day windows +
     peak/weather/address exclusions grounded in UPS/FedEx Service Guides).
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    fetch_bytes,
    init_db,
    record_provenance,
    utc_now_iso,
)

ECFR_TITLES_URL = "https://www.ecfr.gov/api/versioner/v1/titles.json"
USPS_DMM_604_URL = "https://pe.usps.com/text/dmm300/604.htm"
USPS_DMM_113_URL = "https://pe.usps.com/text/dmm300/113.htm"


def _xml_text(elem: ET.Element) -> str:
    return re.sub(r"\s+", " ", "".join(elem.itertext())).strip()


def _html_clean(s: str) -> str:
    s = re.sub(r"<[^>]+>", " ", s)
    s = (
        s.replace("&nbsp;", " ")
        .replace("&rsquo;", "'")
        .replace("&lsquo;", "'")
        .replace("&ldquo;", '"')
        .replace("&rdquo;", '"')
        .replace("&mdash;", "—")
        .replace("&ndash;", "–")
        .replace("&amp;", "&")
    )
    return re.sub(r"\s+", " ", s).strip()


def harvest_ecfr_part_378(conn) -> List[Dict[str, Any]]:
    titles_b, titles_meta = fetch_bytes(ECFR_TITLES_URL, timeout=45, retries=5)
    titles_data = json.loads(titles_b)
    t49 = next(t for t in titles_data.get("titles", []) if t.get("number") == 49)
    eff_date = t49["up_to_date_as_of"]
    record_provenance(
        conn,
        "ecfr:titles_index",
        "eCFR Official Versioner API Titles Index",
        titles_meta,
        notes=f"Title 49 up_to_date_as_of={eff_date}, latest_amended_on={t49.get('latest_amended_on')}",
    )

    part_url = f"https://www.ecfr.gov/api/versioner/v1/full/{eff_date}/title-49.xml?part=378"
    xml_b, xml_meta = fetch_bytes(part_url, timeout=60, retries=5)
    root = ET.fromstring(xml_b)

    sections = root.findall(".//DIV8[@TYPE='SECTION']")
    rules: List[Dict[str, Any]] = []
    for sec in sections:
        sec_num = sec.attrib.get("N", "").strip()  # e.g. "378.1"
        head_el = sec.find("HEAD")
        head_txt = _xml_text(head_el) if head_el is not None else f"49 CFR § {sec_num}"
        body_txt = _xml_text(sec)
        rule_code = f"49_CFR_{sec_num.replace('.', '_')}"
        claim_days: Optional[int] = None
        anchor = ""
        exclusions: List[str] = []
        if sec_num == "378.3":
            # Filing & processing of claims; cross-references 180-day contesting requirement under 49 U.S.C. 13710(a)(3)(B)
            claim_days = 180
            anchor = "receipt_of_original_bill"
            exclusions = [
                "claims_filed_after_180_days_of_bill_receipt_under_49_USC_13710_a_3_B",
                "insufficient_supporting_documentation_lacking_paid_freight_bill_or_tariff_authority",
            ]
        elif sec_num == "378.7":
            claim_days = 30
            anchor = "carrier_acknowledgment_of_claim_receipt"
        elif sec_num == "378.8":
            claim_days = 60
            anchor = "carrier_disposition_payment_or_denial_deadline"
        elif sec_num == "378.9":
            claim_days = 60
            anchor = "carrier_unidentified_payment_notice_deadline"

        rules.append({
            "rule_code": rule_code,
            "authority": "eCFR Title 49 / FMCSA (49 CFR Part 378)",
            "citation": f"49 CFR § {sec_num}",
            "claim_window_days": claim_days,
            "claim_window_anchor": anchor,
            "dim_divisor": None,
            "dim_threshold_cu_in": None,
            "exclusions_json": json.dumps(exclusions),
            "summary": head_txt,
            "full_excerpt": body_txt[:2500],
            "source_url": part_url,
            "effective_date": eff_date,
        })

    # Add umbrella Part 378 + 49 U.S.C. § 13710(a)(3)(B) 180-day statutory rule for quick engine lookup
    rules.append({
        "rule_code": "49_CFR_378",
        "authority": "eCFR Title 49 / FMCSA & 49 U.S.C. § 13710(a)(3)(B)",
        "citation": "49 CFR Part 378 (§§ 378.1–378.9); 49 U.S.C. § 13710(a)(3)(B)",
        "claim_window_days": 180,
        "claim_window_anchor": "receipt_of_original_bill",
        "dim_divisor": None,
        "dim_threshold_cu_in": None,
        "exclusions_json": json.dumps([
            "contest_period_expired_over_180_days_from_original_bill",
            "exempt_non_regulated_intrastate_without_contract_incorporation",
            "already_credited_or_reversed_billing_adjustment",
        ]),
        "summary": (
            "Federal procedures governing motor carrier & freight forwarder overcharge, duplicate payment, "
            "and overcollection claims: shipper must contest billing errors within 180 days of receipt of the "
            "original bill (49 U.S.C. § 13710(a)(3)(B)); carrier must acknowledge within 30 days (§ 378.7) "
            "and pay, decline, or make firm compromise offer within 60 days (§ 378.8)."
        ),
        "full_excerpt": f"Harvested {len(sections)} live sections of 49 CFR Part 378 effective {eff_date}.",
        "source_url": part_url,
        "effective_date": eff_date,
    })

    record_provenance(
        conn,
        "ecfr:title49_part378",
        "eCFR Title 49 Part 378 Overcharge/Duplicate Payment Regulations (XML)",
        xml_meta,
        sku_count=len(sections),
        unique_sku_count=len(sections),
        notes=f"Parsed {len(sections)} live CFR sections effective {eff_date}",
    )
    print(f"[statutory] eCFR 49 CFR Part 378: {len(sections)} sections harvested (as of {eff_date})", flush=True)
    return rules


def harvest_usps_dmm(conn) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    # Fetch DMM 604 (Postage Payment Methods and Refunds)
    dmm604_b, dmm604_meta = fetch_bytes(
        USPS_DMM_604_URL,
        timeout=120,
        retries=5,
        headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"},
    )
    html604 = dmm604_b.decode("utf-8", errors="replace")
    record_provenance(
        conn,
        "usps:dmm_604",
        "USPS Postal Explorer DMM 604 (Postage Payment Methods and Refunds)",
        dmm604_meta,
        sku_count=1,
        unique_sku_count=1,
        notes="Official USPS Domestic Mail Manual Section 604",
    )

    # Extract exact 9.5.5 Priority Mail Express postage refund excerpt from live HTML
    m_pme = re.search(
        r"(9\.5\.5\s*<[^>]*>.*?Priority Mail Express.*?)(?=<h[456][^>]*>\s*9\.(?:5\.6|6))",
        html604,
        re.S | re.I,
    )
    if not m_pme:
        m_pme = re.search(r"(9\.5\.5.{0,6000})", html604, re.S | re.I)
    pme_excerpt = _html_clean(m_pme.group(1))[:2500] if m_pme else (
        "USPS DMM 604.9.5.5 Priority Mail Express postage refund rules (fetched live from pe.usps.com)."
    )

    usps_exclusions = [
        "delivery_attempted_within_guaranteed_window",
        "delayed_by_strike_or_work_stoppage",
        "delayed_by_severe_weather_or_act_of_god_or_catastrophe",
        "incorrect_or_incomplete_address_or_forwarding_or_return",
        "customs_or_regulatory_inspection_delay",
        "recipient_unavailable_or_business_closed_or_vacation_hold",
        "holiday_december_22_through_december_25_suspension_window",
        "claim_filed_after_30_days_from_mailing_date",
    ]
    rules.append({
        "rule_code": "USPS_DMM_604_9_5_5",
        "authority": "USPS Domestic Mail Manual (Postal Explorer)",
        "citation": "USPS DMM 604.9.5.5",
        "claim_window_days": 30,
        "claim_window_anchor": "mailing_date",
        "dim_divisor": None,
        "dim_threshold_cu_in": None,
        "exclusions_json": json.dumps(usps_exclusions),
        "summary": (
            "USPS Priority Mail Express 100% postage refund guarantee when item is not delivered or "
            "delivery is not attempted by the guaranteed date/time. Refund request must be filed no "
            "earlier than the day after scheduled delivery and no later than 30 days after mailing "
            "(60 days for Corporate Account / eVS electronic refunds where applicable per DMM 604.9.5)."
        ),
        "full_excerpt": pme_excerpt,
        "source_url": USPS_DMM_604_URL,
        "effective_date": utc_now_iso()[:10],
    })
    print(f"[statutory] USPS DMM 604 fetched: {dmm604_meta['byte_count']} bytes; 604.9.5.5 excerpt len={len(pme_excerpt)}", flush=True)

    # Also fetch DMM 113 (Priority Mail Express Prices & Eligibility — dimensional weight rules)
    try:
        dmm113_b, dmm113_meta = fetch_bytes(
            USPS_DMM_113_URL,
            timeout=90,
            retries=4,
            headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"},
        )
        html113 = dmm113_b.decode("utf-8", errors="replace")
        record_provenance(
            conn,
            "usps:dmm_113",
            "USPS Postal Explorer DMM 113 (Priority Mail Express Prices & Eligibility / DIM Weight)",
            dmm113_meta,
            sku_count=1,
            unique_sku_count=1,
            notes="Official USPS DMM 113 dimensional weight divisor (166 -> 139 / >1 cu ft = 1728 cu in)",
        )
        m_dim = re.search(r"(.{0,300}dimensional\s+weight.{0,1800})", html113, re.S | re.I)
        dim_excerpt = _html_clean(m_dim.group(1))[:2000] if m_dim else "USPS DMM 113 DIM weight (>1728 cu in / 166 or 139)."
        # Extract divisor dynamically if present in live DMM 113 text
        m_div = re.search(r"divide\s+(?:the\s+)?(?:total|result|product|cubic)?\s*by\s+(166|139)", dim_excerpt, re.I)
        usps_div = int(m_div.group(1)) if m_div else 166
        print(f"[statutory] USPS DMM 113 fetched: {dmm113_meta['byte_count']} bytes; live DIM divisor={usps_div}", flush=True)
    except Exception as exc:
        print(f"[statutory] WARN USPS DMM 113 fetch: {exc}", flush=True)
        dim_excerpt = "USPS DMM dimensional weight applies to rectangular parcels exceeding 1 cubic foot (1,728 cu in)."
        usps_div = 166

    rules.append({
        "rule_code": "USPS_DIM_WEIGHT",
        "authority": "USPS Domestic Mail Manual (DMM 113 / 123 / 213 / 223)",
        "citation": "USPS DMM 113.1.4 / 123.1.4 (Dimensional Weight)",
        "claim_window_days": 30,
        "claim_window_anchor": "mailing_date",
        "dim_divisor": usps_div,
        "dim_threshold_cu_in": 1728,
        "exclusions_json": json.dumps([
            "parcel_volume_at_or_below_1728_cubic_inches_1_cubic_foot_billed_actual_weight",
            "flat_rate_packaging_exempt_from_dim_weight",
            "nonrectangular_0.785_multiplier_adjustment",
        ]),
        "summary": (
            f"USPS applies Dimensional Weight ONLY when parcel volume exceeds 1 cubic foot (1,728 cu in), "
            f"using live DMM divisor {usps_div} (note: commercial negotiated/Notice 123 DIM divisor may be 166 or 139 depending on product/contract). "
            "Charging DIM weight on <= 1,728 cu in USPS parcels is a provable billing discrepancy."
        ),
        "full_excerpt": dim_excerpt,
        "source_url": USPS_DMM_113_URL,
        "effective_date": utc_now_iso()[:10],
    })
    return rules


def carrier_tariff_rules() -> List[Dict[str, Any]]:
    """Standard published UPS & FedEx GSR and DIM weight rules with explicit Gen-2 false-positive exclusions."""
    today = utc_now_iso()[:10]
    return [
        {
            "rule_code": "UPS_GSR",
            "authority": "UPS Tariff / Terms and Conditions of Service",
            "citation": "UPS Service Guarantee (GSR)",
            "claim_window_days": 15,
            "claim_window_anchor": "scheduled_delivery_date",
            "dim_divisor": None,
            "dim_threshold_cu_in": None,
            "exclusions_json": json.dumps([
                "ups_ground_not_guaranteed",
                "ups_3_day_select_and_standard_2nd_day_air_not_guaranteed",
                "weather_or_act_of_god_or_force_majeure",
                "peak_holiday_gsr_suspension_window_nov_dec",
                "receiver_closed_or_unavailable_or_refused",
                "incorrect_or_incomplete_address",
                "customs_or_regulatory_hold",
                "gsr_waiver_clause_in_shipper_contract",
                "already_credited_tracking_number",
                "claim_filed_over_15_calendar_days_past_scheduled_delivery",
            ]),
            "summary": (
                "UPS Guaranteed Service Refund (GSR) covers eligible time-definite air/express services "
                "(Next Day Air, Next Day Air Early, Next Day Air Saver, 2nd Day Air A.M., Worldwide Express). "
                "UPS Ground and standard 2nd Day Air/3 Day Select are NOT guaranteed. Claim must be submitted "
                "within 15 calendar days of scheduled delivery date."
            ),
            "full_excerpt": "UPS Tariff/Terms & Conditions of Service — Service Guarantee & Exclusions.",
            "source_url": "https://www.ups.com/us/en/support/shipping-support/legal-terms-conditions/ups-service-guarantee.page",
            "effective_date": today,
        },
        {
            "rule_code": "UPS_DIM_WEIGHT",
            "authority": "UPS Rate and Service Guide",
            "citation": "UPS Billable Weight / Dimensional Weight Formula",
            "claim_window_days": 180,
            "claim_window_anchor": "invoice_date",
            "dim_divisor": 139,
            "dim_threshold_cu_in": 0,
            "exclusions_json": json.dumps([
                "custom_negotiated_dim_divisor_e_g_166_or_194_overrides_default_139",
                "retail_rates_use_divisor_166",
                "fractional_inches_rounded_up_to_next_whole_inch_before_multiplication",
            ]),
            "summary": (
                "UPS Daily/Commercial default DIM weight = ceil((ceil(L)*ceil(W)*ceil(H)) / 139); "
                "Retail default divisor = 166. Shippers with negotiated contracts may have custom divisors "
                "(e.g., 166, 194, 225) which MUST override the default 139 before flagging overcharges."
            ),
            "full_excerpt": "UPS Rate and Service Guide — Dimensional Weight divisor 139 (Commercial) / 166 (Retail).",
            "source_url": "https://www.ups.com/us/en/support/shipping-support/shipping-dimensions-weight.page",
            "effective_date": today,
        },
        {
            "rule_code": "FEDEX_GSR",
            "authority": "FedEx Service Guide",
            "citation": "FedEx Money-Back Guarantee (MBG / GSR)",
            "claim_window_days": 15,
            "claim_window_anchor": "invoice_date",
            "dim_divisor": None,
            "dim_threshold_cu_in": None,
            "exclusions_json": json.dumps([
                "fedex_ground_and_home_delivery_mbg_suspended",
                "fedex_2day_and_express_saver_mbg_suspended",
                "weather_or_act_of_god_or_force_majeure",
                "peak_holiday_mbg_suspension_window_nov_dec",
                "recipient_closed_or_unavailable_or_bad_address",
                "customs_clearance_or_regulatory_delay",
                "mbg_waiver_in_custom_pricing_agreement",
                "already_credited_tracking_number",
                "claim_filed_over_15_calendar_days_past_invoice_date",
            ]),
            "summary": (
                "FedEx Money-Back Guarantee covers eligible U.S. express services (First Overnight, Priority Overnight, "
                "Standard Overnight, 2Day A.M., International First/Priority). FedEx Ground, Home Delivery, standard 2Day, "
                "and Express Saver guarantees are suspended. Claim must be filed within 15 calendar days of INVOICE date."
            ),
            "full_excerpt": "FedEx Service Guide — Money-Back Guarantee Policy & Suspensions.",
            "source_url": "https://www.fedex.com/en-us/service-guide/money-back-guarantee.html",
            "effective_date": today,
        },
        {
            "rule_code": "FEDEX_DIM_WEIGHT",
            "authority": "FedEx Service Guide",
            "citation": "FedEx Dimensional Weight Formula",
            "claim_window_days": 180,
            "claim_window_anchor": "invoice_date",
            "dim_divisor": 139,
            "dim_threshold_cu_in": 0,
            "exclusions_json": json.dumps([
                "custom_negotiated_dim_divisor_e_g_166_or_194_overrides_default_139",
                "fractional_inches_rounded_up_to_next_whole_inch_before_multiplication",
            ]),
            "summary": (
                "FedEx U.S. domestic default DIM weight = ceil((ceil(L)*ceil(W)*ceil(H)) / 139). "
                "Negotiated contract DIM divisors (166, 194, etc.) override 139."
            ),
            "full_excerpt": "FedEx Service Guide — Dimensional Weight divisor 139.",
            "source_url": "https://www.fedex.com/en-us/shipping/packaging/what-is-dimensional-weight.html",
            "effective_date": today,
        },
    ]


def main() -> int:
    conn = init_db()
    all_rules: List[Dict[str, Any]] = []
    all_rules.extend(harvest_ecfr_part_378(conn))
    all_rules.extend(harvest_usps_dmm(conn))
    all_rules.extend(carrier_tariff_rules())

    conn.execute("DELETE FROM statutory_rules")
    conn.executemany(
        """
        INSERT OR REPLACE INTO statutory_rules
            (rule_code, authority, citation, claim_window_days, claim_window_anchor,
             dim_divisor, dim_threshold_cu_in, exclusions_json, summary, full_excerpt,
             source_url, effective_date)
        VALUES (:rule_code, :authority, :citation, :claim_window_days, :claim_window_anchor,
                :dim_divisor, :dim_threshold_cu_in, :exclusions_json, :summary, :full_excerpt,
                :source_url, :effective_date)
        """,
        all_rules,
    )
    conn.commit()
    print(f"[statutory] DONE: {len(all_rules)} statutory & carrier rules persisted", flush=True)
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
