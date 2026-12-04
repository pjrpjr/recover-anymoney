"""Creem (creem.io) Merchant-of-Record Checkout & Webhook Adapter (API v1).

Aligned verbatim to verified live Creem docs (`RECON_REPORT.md` §6):
  - Exact flat-fee tiers in integer cents:
      startup_495     -> $495.00 (49500 cents, billing_type="onetime")
      midmarket_995   -> $995.00 (99500 cents, billing_type="onetime")
      enterprise_1495 -> $1,495.00 (149500 cents, billing_type="onetime")
      watchdog_299    -> $299.00/mo (29900 cents, billing_type="recurring", billing_period="every-month")
  - Raw-body HMAC-SHA256 `creem-signature` verification (`hmac.compare_digest`) + event ID idempotency.
  - Redirect SHA-256 signature verification (`|salt={apiKey}`, omitting null/empty params).
  - Supports zero-signup Agent Sandbox (`POST https://test-api.creem.io/v1/sandboxes`) for Gen 3 E2E
    verification — strictly tagged `sandbox_only: true`, `$0` USD, `0` external receipts (R22 Art. 25).
  - ZERO hardcoded API keys or secrets; reads `CREEM_API_KEY` & `CREEM_WEBHOOK_SECRET` from env only.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
from typing import Any, Dict, Optional, Set
from urllib import parse as urlparse

from .security import SecurityError, validate_tier

CREEM_PROD_BASE = "https://api.creem.io/v1"
CREEM_TEST_BASE = "https://test-api.creem.io/v1"
CREEM_USER_AGENT = "Recover-AnyMoney/3.0 (+https://github.com/recover-anymoney)"

TIER_CATALOG: Dict[str, Dict[str, Any]] = {
    "startup_495": {
        "name": "Recover-AnyMoney Startup Cloud + SaaS Workpaper Pack",
        "price_cents": 49500,
        "currency": "USD",
        "billing_type": "onetime",
        "env_product_id": "CREEM_PRODUCT_STARTUP_495",
    },
    "midmarket_995": {
        "name": "Recover-AnyMoney Mid-Market 5-Vector Dossier",
        "price_cents": 99500,
        "currency": "USD",
        "billing_type": "onetime",
        "env_product_id": "CREEM_PRODUCT_MIDMARKET_995",
    },
    "enterprise_1495": {
        "name": "Recover-AnyMoney Enterprise Full-Year Audit & Terraform Pack",
        "price_cents": 149500,
        "currency": "USD",
        "billing_type": "onetime",
        "env_product_id": "CREEM_PRODUCT_ENTERPRISE_1495",
    },
    "watchdog_299": {
        "name": "Recover-AnyMoney Continuous Monthly Leakage Watchdog",
        "price_cents": 29900,
        "currency": "USD",
        "billing_type": "recurring",
        "billing_period": "every-month",
        "env_product_id": "CREEM_PRODUCT_WATCHDOG_299",
    },
}

_AUDIT_HASH_RE = re.compile(r"^[a-zA-Z0-9_-]{6,64}$")
_SAFE_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def validate_https_success_url(url: str) -> str:
    """RT-G3-04: Strictly require https:// with a valid public hostname and zero control chars."""
    if not isinstance(url, str) or not url.strip():
        raise SecurityError("success_url must be a non-empty https:// URL")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise SecurityError("success_url must not contain whitespace or control characters")
    parsed = urlparse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SecurityError(f"success_url must use https:// scheme, got {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host or not _SAFE_HOSTNAME_RE.fullmatch(host):
        raise SecurityError(f"success_url has invalid hostname: {host!r}")
    return url


def verify_webhook_signature(raw_body: bytes, signature_header: str, webhook_secret: str) -> bool:
    """Verify Creem `creem-signature` HMAC-SHA256 hex digest over raw HTTP request body bytes."""
    if not raw_body or not signature_header or not webhook_secret:
        return False
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected.lower(), signature_header.strip().lower())


def compute_redirect_signature(params: Dict[str, Optional[str]], api_key: str) -> str:
    """Compute Creem success redirect SHA-256 signature (omitting null/empty params)."""
    ordered_keys = ("checkout_id", "order_id", "customer_id", "subscription_id", "product_id")
    parts = [f"{k}={params[k]}" for k in ordered_keys if params.get(k)]
    parts.append(f"salt={api_key}")
    payload = "|".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_redirect_signature(params: Dict[str, Optional[str]], provided_signature: str, api_key: str) -> bool:
    """Verify Creem success redirect signature in constant time."""
    if not provided_signature or not api_key:
        return False
    expected = compute_redirect_signature(params, api_key)
    return hmac.compare_digest(expected.lower(), provided_signature.strip().lower())


class CreemAdapter:
    """Zero-custody flat-fee Creem MoR checkout & webhook processor."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        webhook_secret: Optional[str] = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("CREEM_API_KEY", "").strip()
        self._webhook_secret = (
            webhook_secret if webhook_secret is not None else os.environ.get("CREEM_WEBHOOK_SECRET", "").strip()
        )
        self._processed_event_ids: Set[str] = set()

    @property
    def mode(self) -> str:
        if not self._api_key:
            return "unconfigured_preview"
        if self._api_key.startswith("creem_test_"):
            return "sandbox_test"
        return "live_production"

    @property
    def base_url(self) -> str:
        return CREEM_TEST_BASE if self.mode != "live_production" else CREEM_PROD_BASE

    def _http_json(
        self,
        method: str,
        url: str,
        payload: Optional[Dict[str, Any]] = None,
        api_key: Optional[str] = None,
        timeout: int = 15,
    ) -> Dict[str, Any]:
        parsed = urlparse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise SecurityError("Creem API requests must use HTTPS")
        headers = {
            "User-Agent": CREEM_USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Host": parsed.hostname,
        }
        key = api_key if api_key is not None else self._api_key
        if key:
            headers["x-api-key"] = key
        data = json.dumps(payload).encode("utf-8") if payload is not None else b""
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")

        # Resolve IPv4 address first to prevent macOS dual-stack IPv6 stalls on Cloudflare edge
        port = parsed.port or 443
        ipv4_infos = socket.getaddrinfo(parsed.hostname, port, socket.AF_INET, socket.SOCK_STREAM)
        target_ip = ipv4_infos[0][4][0] if ipv4_infos else parsed.hostname
        ctx = ssl.create_default_context()
        raw_sock = socket.create_connection((target_ip, port), timeout=timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname)

        conn = http.client.HTTPSConnection(parsed.hostname, port=port, timeout=timeout, context=ctx)
        conn.sock = tls_sock
        try:
            conn.request(method, path, body=data if method != "GET" else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise RuntimeError(f"Creem API HTTP {resp.status}: {raw[:300]}")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def create_checkout(
        self,
        tier: str,
        audit_sha256: str = "preview-session",
        success_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a Creem checkout session (transmitting ONLY tier + opaque audit_sha256, 0 customer rows)."""
        clean_tier = validate_tier(tier)
        if not _AUDIT_HASH_RE.fullmatch(str(audit_sha256 or "")):
            raise SecurityError("Invalid audit_sha256 format")
        clean_success_url = validate_https_success_url(success_url) if success_url is not None else None
        spec = TIER_CATALOG[clean_tier]

        if not self._api_key:
            return {
                "ok": True,
                "mode": "unconfigured_preview",
                "sandbox_only": True,
                "counts_toward_external_usd": False,
                "tier": clean_tier,
                "price_cents": spec["price_cents"],
                "currency": spec["currency"],
                "billing_type": spec["billing_type"],
                "audit_sha256": audit_sha256,
                "checkout_url": None,
                "message": (
                    f"CREEM_API_KEY not configured in environment. Ready for Creem {spec['billing_type']} "
                    f"checkout (${spec['price_cents']/100:.2f} USD) once Founder claims store & custom domain."
                ),
            }

        product_id = os.environ.get(spec["env_product_id"], "").strip()
        if not product_id:
            return {
                "ok": False,
                "mode": self.mode,
                "sandbox_only": self.mode != "live_production",
                "counts_toward_external_usd": False,
                "tier": clean_tier,
                "message": f"Environment variable {spec['env_product_id']} is not set.",
            }

        body: Dict[str, Any] = {
            "product_id": product_id,
            "request_id": f"ram_{clean_tier}_{audit_sha256[:16]}",
            "metadata": {
                "tier": clean_tier,
                "audit_sha256": audit_sha256,
                "zero_custody": "true",
            },
        }
        if clean_success_url:
            body["success_url"] = clean_success_url

        resp = self._http_json("POST", f"{self.base_url}/checkouts", payload=body)
        return {
            "ok": True,
            "mode": self.mode,
            "sandbox_only": self.mode != "live_production",
            "counts_toward_external_usd": self.mode == "live_production",
            "tier": clean_tier,
            "price_cents": spec["price_cents"],
            "checkout_id": resp.get("id"),
            "checkout_url": resp.get("checkout_url"),
        }

    def process_webhook(
        self,
        raw_body: bytes,
        signature_header: str,
        webhook_secret_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify HMAC-SHA256 `creem-signature` on raw body and deduplicate by event ID."""
        secret = webhook_secret_override if webhook_secret_override is not None else self._webhook_secret
        if not secret:
            return {"ok": False, "status": 503, "error": "CREEM_WEBHOOK_SECRET not configured"}
        if not verify_webhook_signature(raw_body, signature_header, secret):
            return {"ok": False, "status": 401, "error": "Invalid creem-signature HMAC-SHA256"}

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"ok": False, "status": 400, "error": "Malformed JSON webhook body"}

        event_id = str(event.get("id", "")).strip()
        event_type = str(event.get("eventType") or event.get("type") or "").strip()
        if not event_id or not event_type:
            return {"ok": False, "status": 400, "error": "Missing event id or eventType"}

        if event_id in self._processed_event_ids:
            return {
                "ok": True,
                "status": 200,
                "idempotent_duplicate": True,
                "event_id": event_id,
                "event_type": event_type,
            }

        self._processed_event_ids.add(event_id)
        obj = event.get("object") or {}
        mode_tag = "sandbox_test" if str(obj.get("mode", "")).lower() == "test" else self.mode
        return {
            "ok": True,
            "status": 200,
            "idempotent_duplicate": False,
            "event_id": event_id,
            "event_type": event_type,
            "mode": mode_tag,
            "sandbox_only": mode_tag != "live_production",
            "counts_toward_external_usd": mode_tag == "live_production" and event_type == "checkout.completed",
            "order_id": obj.get("order", {}).get("id") if isinstance(obj.get("order"), dict) else obj.get("id"),
        }

    def run_sandbox_e2e_probe(self, tier: str = "midmarket_995") -> Dict[str, Any]:
        """Run a real live Creem Agent Sandbox E2E probe (zero secrets printed/stored; $0 USD / 0 receipts)."""
        clean_tier = validate_tier(tier)
        spec = TIER_CATALOG[clean_tier]

        # 1. Bootstrap ephemeral sandbox store (never logs or returns raw apiKey)
        sb = self._http_json("POST", f"{CREEM_TEST_BASE}/sandboxes", payload={}, api_key="")
        ephemeral_key = str(sb.get("apiKey") or "")
        store_id = str(sb.get("storeId") or "")
        if not ephemeral_key.startswith("creem_test_"):
            raise RuntimeError("Creem sandbox did not return expected creem_test_ key")

        # 2. Create real product in sandbox
        prod_payload: Dict[str, Any] = {
            "name": spec["name"],
            "description": "Deterministic flat-fee billing reconciliation workpaper pack (Zero-UPL / Zero-Custody)",
            "price": spec["price_cents"],
            "currency": spec["currency"],
            "billing_type": spec["billing_type"],
            "tax_mode": "exclusive",
            "tax_category": "saas",
        }
        if spec.get("billing_period"):
            prod_payload["billing_period"] = spec["billing_period"]

        prod = self._http_json("POST", f"{CREEM_TEST_BASE}/products", payload=prod_payload, api_key=ephemeral_key)
        product_id = str(prod.get("id") or "")

        # 3. Create real checkout session in sandbox (0 customer billing rows transmitted)
        chk = self._http_json(
            "POST",
            f"{CREEM_TEST_BASE}/checkouts",
            payload={
                "product_id": product_id,
                "request_id": f"ram_sb_probe_{clean_tier}",
                "metadata": {"tier": clean_tier, "zero_custody": "true"},
            },
            api_key=ephemeral_key,
        )

        # Return redacted verification proof (NEVER include ephemeral_key or claimToken!)
        return {
            "ok": True,
            "mode": "sandbox_test",
            "sandbox_only": True,
            "counts_toward_external_usd": False,
            "external_usd_cents": 0,
            "external_receipts_count": 0,
            "store_id": store_id,
            "tier": clean_tier,
            "price_cents": spec["price_cents"],
            "product_id": product_id,
            "checkout_id": chk.get("id"),
            "checkout_url": chk.get("checkout_url"),
            "api_key_redacted": True,
        }
