"""Canonical data schemas for all 5 Recover-AnyMoney recovery vectors."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional


@dataclass
class CloudUsageRecord:
    record_id: str
    provider: str  # aws | azure | gcp | cloudflare
    source_format: str  # aws_cur | focus | azure_cost | gcp_billing
    account_id: str
    resource_id: str
    resource_name: str
    service_code: str
    usage_type: str
    operation: str
    sku_id: str
    region: str
    instance_type: str
    storage_type: str
    pricing_term: str  # OnDemand | Reserved | SavingsPlan | Spot | CommittedUse | EDP
    charge_category: str  # Usage | Purchase | Credit | Refund | Tax | Adjustment
    usage_quantity: Decimal
    usage_unit: str
    billed_cost_usd: Decimal
    effective_cost_usd: Optional[Decimal]
    list_cost_usd: Optional[Decimal]
    period_start: Optional[datetime]
    period_end: Optional[datetime]
    attachment_state: str = "unknown"  # attached | unattached | available | associated | unassociated | unknown
    unattached_days: Optional[int] = None
    bytes_processed_gb: Optional[Decimal] = None
    provisioned_iops: Optional[int] = None
    tags: Dict[str, str] = field(default_factory=dict)
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class SaasSeatRecord:
    record_id: str
    vendor: str
    workspace_id: str
    user_email: str
    employee_id: str
    employment_status: str  # active | terminated | offboarded | on_leave | contractor
    termination_date: Optional[date]
    last_active_date: Optional[date]
    audit_as_of_date: date
    seat_tier: str
    monthly_cost_cents: int
    prorated: bool = False
    legal_hold: bool = False
    role: str = "user"  # user | admin | service_account
    workspace_env: str = "prod"  # prod | staging | sandbox | dev
    billing_period: str = ""
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class SaasInvoiceRecord:
    record_id: str
    vendor: str
    contract_id: str
    billing_period_start: date
    billing_period_end: date
    plan_tier: str
    seat_count: int
    unit_price_cents: int
    total_cents: int
    is_renewal: bool = False
    prorated: bool = False
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class ApTransactionRecord:
    record_id: str
    vendor_id: str
    vendor_name: str
    invoice_number: str
    invoice_date: date
    payment_date: Optional[date]
    due_date: Optional[date]
    amount_cents: int
    currency: str = "USD"
    payment_channel: str = "ACH"  # ACH | WIRE | CHECK | CARD | CREDIT_MEMO
    po_number: str = ""
    bol_number: str = ""
    branch_or_location: str = ""
    item_sku: str = ""
    quantity: Decimal = Decimal("1")
    unit_price_cents: Optional[int] = None
    memo: str = ""
    is_recurring_contract: bool = False
    status: str = "paid"  # paid | void | reversed | credit_memo
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class PoContractRate:
    vendor_id: str
    vendor_name: str
    po_number: str
    item_sku: str
    contract_unit_price_cents: int
    effective_start: Optional[date] = None
    effective_end: Optional[date] = None


@dataclass
class ParcelShipmentRecord:
    record_id: str
    carrier: str  # UPS | FEDEX | USPS | FREIGHT_LTL
    invoice_number: str
    invoice_date: date
    tracking_number: str
    service_level: str
    ship_date: Optional[date]
    guaranteed_delivery_date: Optional[datetime]
    actual_delivery_date: Optional[datetime]
    delay_exception_code: str = "NONE"
    manifest_status: str = "delivered"  # delivered | in_transit | manifested_not_shipped | voided
    first_scan_date: Optional[date] = None
    actual_weight_lb: Decimal = Decimal("0")
    billed_weight_lb: Decimal = Decimal("0")
    length_in: Decimal = Decimal("0")
    width_in: Decimal = Decimal("0")
    height_in: Decimal = Decimal("0")
    contract_dim_divisor: Optional[int] = None
    charge_type: str = "FREIGHT"  # FREIGHT | RESIDENTIAL_SURCHARGE | DIM_ADJUSTMENT | FUEL | CREDIT | REFUND
    billed_cents: int = 0
    expected_base_rate_cents: Optional[int] = None
    rate_per_lb_cents: Optional[int] = None
    destination_address_type: str = "unknown"  # commercial | commercial_dock | residential | home_office | unknown
    commercial_verified: bool = False
    audit_as_of_date: Optional[date] = None
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class InvoiceLineRecord:
    record_id: str
    vendor_name: str
    invoice_number: str
    invoice_date: date
    line_number: int
    description: str
    quantity: Decimal
    unit_price_usd: Decimal
    discount_cents: int = 0
    tax_rate_bps: int = 0
    tax_cents: int = 0
    billed_line_total_cents: int = 0
    tax_exempt_entity: bool = False
    tax_exempt_cert_id: str = ""
    is_freight_overcharge: bool = False
    carrier_name: str = ""
    tracking_or_pro_number: str = ""
    carrier_invoice_date: Optional[date] = None
    audit_as_of_date: Optional[date] = None
    source_file: str = ""
    source_row_number: int = 0


@dataclass
class RecoveryFinding:
    finding_id: str
    vector: str  # V1_CLOUD | V2_SAAS | V3_AP | V4_FREIGHT | V5_STATUTORY
    rule_code: str
    severity: str  # HIGH | MEDIUM | LOW
    confidence_bps: int  # 0..10000
    title: str
    provider_or_vendor: str
    account_or_entity: str
    resource_or_reference_id: str
    period_start: str
    period_end: str
    billed_cents: int
    expected_cents: int
    recoverable_cents: int
    annualized_recoverable_cents: int
    recovery_horizon: str  # ONE_TIME_REFUND | RECURRING_MONTHLY | STATUTORY_CLAIM
    source_rows: List[int] = field(default_factory=list)
    source_file: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation_action: Dict[str, Any] = field(default_factory=dict)
    suppressed: bool = False
    suppression_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    engine_version: str
    generated_at_utc: str
    compliance_attestation: str
    rate_card_provenance: Dict[str, Any]
    input_files: List[Dict[str, Any]]
    total_rows_processed: int
    elapsed_ms: int
    total_recoverable_cents: int
    total_annualized_recoverable_cents: int
    vector_totals_cents: Dict[str, int]
    rule_counts: Dict[str, int]
    findings: List[RecoveryFinding]
    suppressed_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine_version": self.engine_version,
            "generated_at_utc": self.generated_at_utc,
            "compliance_attestation": self.compliance_attestation,
            "rate_card_provenance": self.rate_card_provenance,
            "input_files": self.input_files,
            "total_rows_processed": self.total_rows_processed,
            "elapsed_ms": self.elapsed_ms,
            "total_recoverable_cents": self.total_recoverable_cents,
            "total_annualized_recoverable_cents": self.total_annualized_recoverable_cents,
            "vector_totals_cents": self.vector_totals_cents,
            "rule_counts": self.rule_counts,
            "suppressed_count": self.suppressed_count,
            "findings": [f.to_dict() for f in self.findings],
        }
