"""Streaming multi-format parsers & schema auto-detector for all 5 vectors.

Supported CSV / JSON formats:
  - AWS Cost & Usage Report (CUR)
  - FinOps FOCUS v1.0 / v1.1
  - Microsoft Azure Cost Management Export
  - GCP Cloud Billing Export
  - SaaS Seat & IdP Roster Export (Okta / HRIS / Ramp / Brex)
  - SaaS Renewal Invoice Export
  - AP Vendor Ledger Export (QuickBooks / NetSuite / Ramp / Brex)
  - PO / MSA Contract Rate Table
  - Parcel & Freight Invoice CSV (UPS / FedEx / USPS)
  - Statutory & Line-Item Invoice CSV
"""

from __future__ import annotations

import csv
from datetime import date, datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .money import ZERO, parse_decimal_safe as parse_decimal, parse_usd_cents_safe as parse_usd_cents
from .schemas import (
    ApTransactionRecord,
    CloudUsageRecord,
    InvoiceLineRecord,
    ParcelShipmentRecord,
    PoContractRate,
    SaasInvoiceRecord,
    SaasSeatRecord,
)


def parse_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    s = str(val).strip().lower()
    if s in {"1", "true", "yes", "y", "t"}:
        return True
    if s in {"0", "false", "no", "n", "f", ""}:
        return False
    return default


def parse_datetime_flexible(val: Any) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    text = str(val).strip()
    if not text or text.lower() in {"none", "null", "n/a", "-"}:
        return None
    iso = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y",
    ):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_date_flexible(val: Any) -> Optional[date]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    dt = parse_datetime_flexible(val)
    return dt.date() if dt else None


def parse_tags_field(raw: Any, extra_row: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Parse JSON tags, k=v;k2=v2 strings, and AWS CUR `resourceTags/user:*` columns."""
    tags: Dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k is not None and v is not None:
                tags[str(k).strip().lower()] = str(v).strip().lower()
    elif isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        tags[str(k).strip().lower()] = str(v).strip().lower()
            except json.JSONDecodeError:
                pass
        else:
            for part in re.split(r"[;,|]", text):
                part = part.strip()
                if not part:
                    continue
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip().lower()
                elif ":" in part:
                    k, v = part.split(":", 1)
                    tags[k.strip().lower()] = v.strip().lower()
                else:
                    tags[part.lower()] = "true"
    if extra_row:
        for col, val in extra_row.items():
            if not val:
                continue
            low = col.lower()
            if low.startswith("resourcetags/user:") or low.startswith("tag:"):
                tkey = col.split(":", 1)[1].strip().lower()
                tags[tkey] = str(val).strip().lower()
    return tags


def detect_csv_dataset_kind(headers: Iterable[str]) -> str:
    """Auto-detect dataset format from CSV header columns."""
    raw_set = {h.strip() for h in headers if h}
    low_set = {h.lower() for h in raw_set}

    # AWS CUR
    if any(h.startswith("lineitem/") for h in low_set) or (
        "lineitem/usagetype" in low_set or "lineitem/unblendedcost" in low_set
    ):
        return "aws_cur"
    # FinOps FOCUS v1.0+
    if {"providername", "billedcost", "servicename"}.issubset(low_set) or (
        "effectivecost" in low_set and "chargecategory" in low_set
    ):
        return "focus"
    # Azure Cost Export
    if {"metercategory", "metername"}.issubset(low_set) and (
        "costinbillingcurrency" in low_set or "cost" in low_set
    ):
        return "azure_cost"
    # GCP Billing Export
    if (
        {"service.description", "sku.id", "cost"}.issubset(low_set)
        or {"service_description", "sku_id", "cost"}.issubset(low_set)
    ):
        return "gcp_billing"
    # PO Contract Rates
    if "contract_unit_price" in low_set or "contract_unit_price_cents" in low_set:
        return "po_contracts"
    # Parcel / Freight Invoices
    if "tracking_number" in low_set and ("carrier" in low_set or "service_level" in low_set):
        return "parcel_freight"
    # SaaS Seat Roster
    if "user_email" in low_set and ("last_active_date" in low_set or "employment_status" in low_set):
        return "saas_seats"
    # SaaS Renewal Invoices
    if "contract_id" in low_set and "plan_tier" in low_set and "seat_count" in low_set:
        return "saas_invoices"
    # Statutory / Line-item Invoices
    if ("billed_line_total" in low_set or "billed_line_total_cents" in low_set) and (
        "unit_price" in low_set or "unit_price_usd" in low_set
    ):
        return "statutory_lines"
    # AP Vendor Ledger
    if "invoice_number" in low_set and (
        "payment_channel" in low_set or "vendor_name" in low_set
    ) and ("amount" in low_set or "amount_cents" in low_set):
        return "ap_ledger"

    return "unknown"


def _ci_row(row: Dict[str, str]) -> Dict[str, str]:
    return {k.strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k is not None}


def _infer_storage_type(usage_type: str, operation: str, explicit: str = "") -> str:
    if explicit:
        return explicit.lower()
    comb = f"{usage_type} {operation}".lower()
    for st in ("gp2", "gp3", "io1", "io2", "st1", "sc1", "standard_lrs", "premium_lrs", "standardssd_lrs"):
        if st in comb:
            return st
    return ""


def _infer_instance_type(usage_type: str, explicit: str = "") -> str:
    if explicit:
        return explicit
    m = re.search(r"BoxUsage:([a-z0-9]+\.[a-z0-9]+)", usage_type, re.IGNORECASE)
    if m:
        return m.group(1)
    m2 = re.search(r"(Standard_[A-Za-z0-9_]+)", usage_type)
    if m2:
        return m2.group(1)
    return ""


def _normalize_pricing_term(raw: str, line_item_type: str = "") -> str:
    comb = f"{raw} {line_item_type}".lower()
    if "spot" in comb:
        return "Spot"
    if "savingsplan" in comb or "savings plan" in comb or "savings_plan" in comb:
        return "SavingsPlan"
    if "reserved" in comb or "reservation" in comb or "discountedusage" in comb:
        return "Reserved"
    if "committed" in comb or "cud" in comb:
        return "CommittedUse"
    if "edp" in comb or "enterprise" in comb or "custom" in comb:
        return "EDP"
    return "OnDemand"


def parse_cloud_csv(path: Path, kind: str) -> Tuple[List[CloudUsageRecord], int]:
    """Parse AWS CUR, FinOps FOCUS, Azure Cost Export, or GCP Billing Export CSV."""
    records: List[CloudUsageRecord] = []
    row_count = 0
    fname = path.name

    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            if kind == "aws_cur":
                line_type = r.get("lineitem/lineitemtype", "Usage")
                charge_cat = (
                    "Credit"
                    if "credit" in line_type.lower()
                    else "Refund"
                    if "refund" in line_type.lower()
                    else "Tax"
                    if "tax" in line_type.lower()
                    else "Usage"
                )
                usage_type = r.get("lineitem/usagetype", "")
                operation = r.get("lineitem/operation", "")
                p_term = _normalize_pricing_term(r.get("pricing/term", ""), line_type)
                inst_type = _infer_instance_type(usage_type, r.get("product/instancetype", ""))
                st_type = _infer_storage_type(usage_type, operation, r.get("product/volumeapiname", ""))
                billed = parse_decimal(r.get("lineitem/unblendedcost", "0"))
                eff_raw = r.get("savingsplan/savingsplaneffectivecost") or r.get("reservation/effectivecost") or r.get("lineitem/netunblendedcost")
                eff = parse_decimal(eff_raw) if eff_raw else billed
                list_raw = r.get("pricing/publicondemandcost")
                list_cost = parse_decimal(list_raw) if list_raw else None
                qty = parse_decimal(r.get("lineitem/usageamount", "0"))
                unit = r.get("pricing/unit", "") or r.get("lineitem/usageunit", "")
                tags = parse_tags_field(r.get("tags", ""), extra_row=raw_row)
                attach_state = r.get("attachment_state", "") or tags.get("attachment_state", "unknown")
                if not attach_state or attach_state == "unknown":
                    if "idleaddress" in usage_type.lower():
                        attach_state = "unassociated"
                bp_raw = r.get("bytes_processed_gb") or r.get("nat_bytes_processed_gb")
                bp = parse_decimal(bp_raw) if bp_raw else None
                udays = int(r["unattached_days"]) if r.get("unattached_days", "").isdigit() else None
                iops = int(r["provisioned_iops"]) if r.get("provisioned_iops", "").isdigit() else None
                rec = CloudUsageRecord(
                    record_id=f"{fname}:{idx}",
                    provider="aws",
                    source_format="aws_cur",
                    account_id=r.get("lineitem/usageaccountid", "aws-default"),
                    resource_id=r.get("lineitem/resourceid", "") or f"row-{idx}",
                    resource_name=r.get("resource_name", "") or r.get("lineitem/resourceid", ""),
                    service_code=r.get("lineitem/productcode", "") or r.get("product/productname", ""),
                    usage_type=usage_type,
                    operation=operation,
                    sku_id=r.get("product/sku", ""),
                    region=r.get("product/region", "") or r.get("product/regioncode", "us-east-1"),
                    instance_type=inst_type,
                    storage_type=st_type,
                    pricing_term=p_term,
                    charge_category=charge_cat,
                    usage_quantity=qty,
                    usage_unit=unit,
                    billed_cost_usd=billed,
                    effective_cost_usd=eff,
                    list_cost_usd=list_cost,
                    period_start=parse_datetime_flexible(r.get("lineitem/usagestartdate")),
                    period_end=parse_datetime_flexible(r.get("lineitem/usageenddate")),
                    attachment_state=attach_state.lower(),
                    unattached_days=udays,
                    bytes_processed_gb=bp,
                    provisioned_iops=iops,
                    tags=tags,
                    source_file=fname,
                    source_row_number=idx,
                )
                records.append(rec)

            elif kind == "focus":
                provider_raw = (r.get("providername", "aws") or "aws").lower()
                provider = (
                    "aws"
                    if "amazon" in provider_raw or "aws" in provider_raw
                    else "azure"
                    if "azure" in provider_raw or "microsoft" in provider_raw
                    else "gcp"
                    if "google" in provider_raw or "gcp" in provider_raw
                    else provider_raw
                )
                usage_type = r.get("skumeter", "") or r.get("x_usagetype", "") or r.get("resourcetype", "")
                svc = r.get("servicename", "")
                p_term = _normalize_pricing_term(
                    r.get("pricingcategory", ""),
                    r.get("commitmentdiscountstatus", "") + " " + r.get("commitmentdiscounttype", ""),
                )
                tags = parse_tags_field(r.get("tags", ""), extra_row=raw_row)
                attach_state = r.get("x_attachmentstate", "") or r.get("attachment_state", "") or tags.get("attachment_state", "unknown")
                bp_raw = r.get("x_bytesprocessedgb") or r.get("bytes_processed_gb")
                bp = parse_decimal(bp_raw) if bp_raw else None
                udays = int(r["x_unattacheddays"]) if r.get("x_unattacheddays", "").isdigit() else None
                rec = CloudUsageRecord(
                    record_id=f"{fname}:{idx}",
                    provider=provider,
                    source_format="focus",
                    account_id=r.get("subaccountid", "") or r.get("billingaccountid", "focus-default"),
                    resource_id=r.get("resourceid", "") or f"row-{idx}",
                    resource_name=r.get("resourcename", "") or r.get("resourceid", ""),
                    service_code=svc,
                    usage_type=usage_type,
                    operation=r.get("resourcetype", ""),
                    sku_id=r.get("skuid", ""),
                    region=r.get("regionid", "") or r.get("regionname", "us-east-1"),
                    instance_type=_infer_instance_type(usage_type, r.get("x_instancetype", "")),
                    storage_type=_infer_storage_type(usage_type, svc, r.get("x_storagetype", "")),
                    pricing_term=p_term,
                    charge_category=r.get("chargecategory", "Usage") or "Usage",
                    usage_quantity=parse_decimal(r.get("consumedquantity") or r.get("usagequantity", "0")),
                    usage_unit=r.get("consumedunit") or r.get("usageunit", ""),
                    billed_cost_usd=parse_decimal(r.get("billedcost", "0")),
                    effective_cost_usd=parse_decimal(r.get("effectivecost")) if r.get("effectivecost") else None,
                    list_cost_usd=parse_decimal(r.get("listcost")) if r.get("listcost") else None,
                    period_start=parse_datetime_flexible(r.get("chargeperiodstart")),
                    period_end=parse_datetime_flexible(r.get("chargeperiodend")),
                    attachment_state=attach_state.lower(),
                    unattached_days=udays,
                    bytes_processed_gb=bp,
                    tags=tags,
                    source_file=fname,
                    source_row_number=idx,
                )
                records.append(rec)

            elif kind == "azure_cost":
                meter_cat = r.get("metercategory", "")
                meter_sub = r.get("metersubcategory", "")
                meter_name = r.get("metername", "")
                usage_type = f"{meter_cat}:{meter_sub}:{meter_name}"
                p_term = _normalize_pricing_term(
                    r.get("pricingmodel", ""), r.get("benefitname", "") + " " + r.get("chargetype", "")
                )
                tags = parse_tags_field(r.get("tags", ""), extra_row=raw_row)
                attach_state = r.get("attachment_state", "") or tags.get("attachment_state", "unknown")
                dt = parse_datetime_flexible(r.get("date") or r.get("billingperiodstartdate"))
                dt_end = parse_datetime_flexible(r.get("billingperiodenddate")) or dt
                billed = parse_decimal(r.get("costinbillingcurrency") or r.get("cost", "0"))
                rec = CloudUsageRecord(
                    record_id=f"{fname}:{idx}",
                    provider="azure",
                    source_format="azure_cost",
                    account_id=r.get("subscriptionid", "") or r.get("subscriptionname", "azure-default"),
                    resource_id=r.get("resourceid", "") or f"row-{idx}",
                    resource_name=r.get("resourcename", "") or r.get("resourceid", ""),
                    service_code=meter_cat,
                    usage_type=usage_type,
                    operation=meter_sub,
                    sku_id=r.get("meterid", ""),
                    region=(r.get("resourcelocation", "") or "eastus").lower().replace(" ", ""),
                    instance_type=_infer_instance_type(f"{meter_sub} {meter_name}", r.get("armskuname", "")),
                    storage_type=_infer_storage_type(usage_type, meter_name, r.get("storage_type", "")),
                    pricing_term=p_term,
                    charge_category=r.get("chargetype", "Usage") or "Usage",
                    usage_quantity=parse_decimal(r.get("quantity", "0")),
                    usage_unit=r.get("unitofmeasure", ""),
                    billed_cost_usd=billed,
                    effective_cost_usd=billed,
                    list_cost_usd=None,
                    period_start=dt,
                    period_end=dt_end,
                    attachment_state=attach_state.lower(),
                    unattached_days=int(r["unattached_days"]) if r.get("unattached_days", "").isdigit() else None,
                    tags=tags,
                    source_file=fname,
                    source_row_number=idx,
                )
                records.append(rec)

            elif kind == "gcp_billing":
                svc = r.get("service.description") or r.get("service_description", "")
                sku_desc = r.get("sku.description") or r.get("sku_description", "")
                tags = parse_tags_field(r.get("labels", "") or r.get("tags", ""), extra_row=raw_row)
                billed = parse_decimal(r.get("cost", "0"))
                credits = parse_decimal(r.get("credits", "0"))
                p_term = _normalize_pricing_term(r.get("pricing_term", ""), sku_desc)
                rec = CloudUsageRecord(
                    record_id=f"{fname}:{idx}",
                    provider="gcp",
                    source_format="gcp_billing",
                    account_id=r.get("project.id") or r.get("project_id", "gcp-default"),
                    resource_id=r.get("resource.name") or r.get("resource_name", "") or f"row-{idx}",
                    resource_name=r.get("resource.name") or r.get("resource_name", ""),
                    service_code=svc,
                    usage_type=sku_desc,
                    operation=sku_desc,
                    sku_id=r.get("sku.id") or r.get("sku_id", ""),
                    region=r.get("location.region") or r.get("region", "us-central1"),
                    instance_type=r.get("machine_type", ""),
                    storage_type=_infer_storage_type(sku_desc, svc),
                    pricing_term=p_term,
                    charge_category="Usage",
                    usage_quantity=parse_decimal(r.get("usage.amount") or r.get("usage_amount", "0")),
                    usage_unit=r.get("usage.unit") or r.get("usage_unit", ""),
                    billed_cost_usd=billed,
                    effective_cost_usd=billed + credits,
                    list_cost_usd=None,
                    period_start=parse_datetime_flexible(r.get("usage_start_time")),
                    period_end=parse_datetime_flexible(r.get("usage_end_time")),
                    attachment_state=(r.get("attachment_state", "") or tags.get("attachment_state", "unknown")).lower(),
                    tags=tags,
                    source_file=fname,
                    source_row_number=idx,
                )
                records.append(rec)

    return records, row_count


def parse_saas_seats_csv(path: Path, default_as_of: Optional[date] = None) -> Tuple[List[SaasSeatRecord], int]:
    records: List[SaasSeatRecord] = []
    row_count = 0
    fname = path.name
    fallback_date = default_as_of or date.today()

    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            if r.get("monthly_cost_cents"):
                cost_cents = int(r["monthly_cost_cents"])
            else:
                cost_cents = parse_usd_cents(r.get("monthly_cost") or r.get("monthly_cost_usd", "0"))
            as_of = parse_date_flexible(r.get("audit_as_of_date") or r.get("billing_date")) or fallback_date
            records.append(
                SaasSeatRecord(
                    record_id=f"{fname}:{idx}",
                    vendor=r.get("vendor", ""),
                    workspace_id=r.get("workspace_id", "default"),
                    user_email=r.get("user_email", ""),
                    employee_id=r.get("employee_id", ""),
                    employment_status=(r.get("employment_status", "active") or "active").lower(),
                    termination_date=parse_date_flexible(r.get("termination_date")),
                    last_active_date=parse_date_flexible(r.get("last_active_date")),
                    audit_as_of_date=as_of,
                    seat_tier=r.get("seat_tier", "standard"),
                    monthly_cost_cents=cost_cents,
                    prorated=parse_bool(r.get("prorated"), False),
                    legal_hold=parse_bool(r.get("legal_hold"), False),
                    role=(r.get("role", "user") or "user").lower(),
                    workspace_env=(r.get("workspace_env", "prod") or "prod").lower(),
                    billing_period=r.get("billing_period", as_of.strftime("%Y-%m")),
                    source_file=fname,
                    source_row_number=idx,
                )
            )
    return records, row_count


def parse_saas_invoices_csv(path: Path) -> Tuple[List[SaasInvoiceRecord], int]:
    records: List[SaasInvoiceRecord] = []
    row_count = 0
    fname = path.name
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            unit_cents = (
                int(r["unit_price_cents"])
                if r.get("unit_price_cents")
                else parse_usd_cents(r.get("unit_price") or r.get("unit_price_usd", "0"))
            )
            total_cents = (
                int(r["total_cents"])
                if r.get("total_cents")
                else parse_usd_cents(r.get("total") or r.get("total_usd", "0"))
            )
            p_start = parse_date_flexible(r.get("billing_period_start")) or date(2026, 1, 1)
            p_end = parse_date_flexible(r.get("billing_period_end")) or p_start
            records.append(
                SaasInvoiceRecord(
                    record_id=f"{fname}:{idx}",
                    vendor=r.get("vendor", ""),
                    contract_id=r.get("contract_id", ""),
                    billing_period_start=p_start,
                    billing_period_end=p_end,
                    plan_tier=r.get("plan_tier", "standard"),
                    seat_count=int(parse_decimal(r.get("seat_count", "0"))),
                    unit_price_cents=unit_cents,
                    total_cents=total_cents,
                    is_renewal=parse_bool(r.get("is_renewal"), False),
                    prorated=parse_bool(r.get("prorated"), False),
                    source_file=fname,
                    source_row_number=idx,
                )
            )
    return records, row_count


def parse_ap_ledger_csv(path: Path) -> Tuple[List[ApTransactionRecord], int]:
    records: List[ApTransactionRecord] = []
    row_count = 0
    fname = path.name
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            amt_cents = (
                int(r["amount_cents"])
                if r.get("amount_cents")
                else parse_usd_cents(r.get("amount") or r.get("amount_usd", "0"))
            )
            up_cents: Optional[int] = None
            if r.get("unit_price_cents"):
                up_cents = int(r["unit_price_cents"])
            elif r.get("unit_price") or r.get("unit_price_usd"):
                up_cents = parse_usd_cents(r.get("unit_price") or r.get("unit_price_usd"))
            inv_dt = parse_date_flexible(r.get("invoice_date")) or date(2026, 1, 1)
            records.append(
                ApTransactionRecord(
                    record_id=f"{fname}:{idx}",
                    vendor_id=r.get("vendor_id", "") or r.get("vendor_name", "").lower(),
                    vendor_name=r.get("vendor_name", ""),
                    invoice_number=r.get("invoice_number", ""),
                    invoice_date=inv_dt,
                    payment_date=parse_date_flexible(r.get("payment_date")),
                    due_date=parse_date_flexible(r.get("due_date")),
                    amount_cents=amt_cents,
                    currency=(r.get("currency", "USD") or "USD").upper(),
                    payment_channel=(r.get("payment_channel", "ACH") or "ACH").upper(),
                    po_number=r.get("po_number", ""),
                    bol_number=r.get("bol_number", ""),
                    branch_or_location=r.get("branch_or_location", "") or r.get("branch", ""),
                    item_sku=r.get("item_sku", ""),
                    quantity=parse_decimal(r.get("quantity", "1"), default=Decimal("1")),
                    unit_price_cents=up_cents,
                    memo=r.get("memo", ""),
                    is_recurring_contract=parse_bool(r.get("is_recurring_contract"), False),
                    status=(r.get("status", "paid") or "paid").lower(),
                    source_file=fname,
                    source_row_number=idx,
                )
            )
    return records, row_count


def parse_po_contracts_csv(path: Path) -> Tuple[List[PoContractRate], int]:
    records: List[PoContractRate] = []
    row_count = 0
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for raw_row in reader:
            row_count += 1
            r = _ci_row(raw_row)
            cup = (
                int(r["contract_unit_price_cents"])
                if r.get("contract_unit_price_cents")
                else parse_usd_cents(r.get("contract_unit_price") or r.get("contract_unit_price_usd", "0"))
            )
            records.append(
                PoContractRate(
                    vendor_id=r.get("vendor_id", "") or r.get("vendor_name", "").lower(),
                    vendor_name=r.get("vendor_name", ""),
                    po_number=r.get("po_number", ""),
                    item_sku=r.get("item_sku", ""),
                    contract_unit_price_cents=cup,
                    effective_start=parse_date_flexible(r.get("effective_start")),
                    effective_end=parse_date_flexible(r.get("effective_end")),
                )
            )
    return records, row_count


def parse_parcel_freight_csv(path: Path) -> Tuple[List[ParcelShipmentRecord], int]:
    records: List[ParcelShipmentRecord] = []
    row_count = 0
    fname = path.name
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            billed_cents = (
                int(r["billed_cents"])
                if r.get("billed_cents")
                else parse_usd_cents(r.get("billed_amount") or r.get("billed_usd", "0"))
            )
            exp_base = (
                int(r["expected_base_rate_cents"])
                if r.get("expected_base_rate_cents")
                else parse_usd_cents(r["expected_base_rate"])
                if r.get("expected_base_rate")
                else None
            )
            rate_lb = (
                int(r["rate_per_lb_cents"])
                if r.get("rate_per_lb_cents")
                else parse_usd_cents(r["rate_per_lb"])
                if r.get("rate_per_lb")
                else None
            )
            div = int(r["contract_dim_divisor"]) if r.get("contract_dim_divisor", "").isdigit() else None
            inv_date = parse_date_flexible(r.get("invoice_date")) or date(2026, 1, 1)
            records.append(
                ParcelShipmentRecord(
                    record_id=f"{fname}:{idx}",
                    carrier=(r.get("carrier", "UPS") or "UPS").upper(),
                    invoice_number=r.get("invoice_number", ""),
                    invoice_date=inv_date,
                    tracking_number=r.get("tracking_number", "").strip(),
                    service_level=r.get("service_level", ""),
                    ship_date=parse_date_flexible(r.get("ship_date")),
                    guaranteed_delivery_date=parse_datetime_flexible(r.get("guaranteed_delivery_date")),
                    actual_delivery_date=parse_datetime_flexible(r.get("actual_delivery_date")),
                    delay_exception_code=(r.get("delay_exception_code", "NONE") or "NONE").upper(),
                    manifest_status=(r.get("manifest_status", "delivered") or "delivered").lower(),
                    first_scan_date=parse_date_flexible(r.get("first_scan_date")),
                    actual_weight_lb=parse_decimal(r.get("actual_weight_lb", "0")),
                    billed_weight_lb=parse_decimal(r.get("billed_weight_lb", "0")),
                    length_in=parse_decimal(r.get("length_in", "0")),
                    width_in=parse_decimal(r.get("width_in", "0")),
                    height_in=parse_decimal(r.get("height_in", "0")),
                    contract_dim_divisor=div,
                    charge_type=(r.get("charge_type", "FREIGHT") or "FREIGHT").upper(),
                    billed_cents=billed_cents,
                    expected_base_rate_cents=exp_base,
                    rate_per_lb_cents=rate_lb,
                    destination_address_type=(r.get("destination_address_type", "unknown") or "unknown").lower(),
                    commercial_verified=parse_bool(r.get("commercial_verified"), False),
                    audit_as_of_date=parse_date_flexible(r.get("audit_as_of_date")),
                    source_file=fname,
                    source_row_number=idx,
                )
            )
    return records, row_count


def parse_statutory_lines_csv(path: Path) -> Tuple[List[InvoiceLineRecord], int]:
    records: List[InvoiceLineRecord] = []
    row_count = 0
    fname = path.name
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=2):
            row_count += 1
            r = _ci_row(raw_row)
            disc_cents = (
                int(r["discount_cents"])
                if r.get("discount_cents")
                else parse_usd_cents(r.get("discount", "0"))
            )
            tax_cents = (
                int(r["tax_cents"])
                if r.get("tax_cents")
                else parse_usd_cents(r.get("tax") or r.get("tax_usd", "0"))
            )
            billed_cents = (
                int(r["billed_line_total_cents"])
                if r.get("billed_line_total_cents")
                else parse_usd_cents(r.get("billed_line_total") or r.get("billed_line_total_usd", "0"))
            )
            tax_bps = int(r["tax_rate_bps"]) if r.get("tax_rate_bps", "").isdigit() else 0
            line_num = int(r["line_number"]) if r.get("line_number", "").isdigit() else idx - 1
            inv_date = parse_date_flexible(r.get("invoice_date")) or date(2026, 1, 1)
            records.append(
                InvoiceLineRecord(
                    record_id=f"{fname}:{idx}",
                    vendor_name=r.get("vendor_name", ""),
                    invoice_number=r.get("invoice_number", ""),
                    invoice_date=inv_date,
                    line_number=line_num,
                    description=r.get("description", ""),
                    quantity=parse_decimal(r.get("quantity", "0")),
                    unit_price_usd=parse_decimal(r.get("unit_price_usd") or r.get("unit_price", "0")),
                    discount_cents=disc_cents,
                    tax_rate_bps=tax_bps,
                    tax_cents=tax_cents,
                    billed_line_total_cents=billed_cents,
                    tax_exempt_entity=parse_bool(r.get("tax_exempt_entity"), False),
                    tax_exempt_cert_id=r.get("tax_exempt_cert_id", ""),
                    is_freight_overcharge=parse_bool(r.get("is_freight_overcharge"), False),
                    carrier_name=r.get("carrier_name", "") or r.get("vendor_name", ""),
                    tracking_or_pro_number=r.get("tracking_or_pro_number", "") or r.get("invoice_number", ""),
                    carrier_invoice_date=parse_date_flexible(r.get("carrier_invoice_date")) or inv_date,
                    audit_as_of_date=parse_date_flexible(r.get("audit_as_of_date")),
                    source_file=fname,
                    source_row_number=idx,
                )
            )
    return records, row_count
