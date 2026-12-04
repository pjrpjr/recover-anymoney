"""Output sanitization & injection defense utilities (Gen 2 Hardened).

Covers:
1. Complete OWASP CSV Formula Injection neutralization (including \\n, \\r, \\t, \\v, \\f, Unicode whitespace & control prefixes).
2. HTML / XSS escaping & comprehensive raw XSS detection (<script>, <svg/onload>, <iframe>, javascript:, on*=).
3. Strict provider resource ID allowlists for Terraform HCL & Shell scripts.
4. Zero-UPL / Zero-Custody compliance phrase scanner.
"""

from __future__ import annotations

import html
import re
from typing import Any, Iterable, List

# Characters that trigger formula evaluation in Excel, Google Sheets, LibreOffice Calc
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")
_CSV_CONTROL_PREFIXES = ("\t", "\r", "\n", "\x0b", "\x0c")
_LEADING_WS_CTRL_RE = re.compile(r"^[\s\x00-\x20\ufeff]+")
_PLAIN_NEG_NUMBER_RE = re.compile(r"^-\d+(\.\d+)?$")

# Strict provider resource identifier allowlists
_AWS_VOLUME_RE = re.compile(r"^vol-[0-9a-f]{8,17}$")
_AWS_NAT_RE = re.compile(r"^nat-[0-9a-f]{8,17}$")
_AWS_EIP_RE = re.compile(r"^eipalloc-[0-9a-f]{8,17}$")
_AWS_INSTANCE_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")
_SAFE_TF_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$")
_AZURE_RESOURCE_RE = re.compile(
    r"^/subscriptions/[0-9a-fA-F-]+/resourceGroups/[a-zA-Z0-9._()-]+/providers/[a-zA-Z0-9._/-]+$"
)

# Comprehensive raw XSS patterns (RT-11 hardened)
_XSS_TAG_RE = re.compile(r"(?i)<\s*/?\s*(?:script|svg|iframe|object|embed|math|link|meta|style|base)\b")
_XSS_EVENT_TAG_RE = re.compile(r"(?i)<\s*[a-zA-Z][^>]*[\s/]+on[a-z]+\s*=")
_XSS_SCHEME_RE = re.compile(r"(?i)\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize all OWASP CSV formula injection payloads while preserving plain numeric literals."""
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    text = str(value).replace("\x00", "")
    if not text:
        return ""

    # Preserve exact plain negative decimal literal (e.g. "-12.34") ONLY when zero leading control/ws chars exist
    if _PLAIN_NEG_NUMBER_RE.fullmatch(text):
        return text

    # Neutralize ANY leading control character (\t, \r, \n, \x0b, \x0c, or < 0x20)
    if text[0] in _CSV_CONTROL_PREFIXES or ord(text[0]) < 0x20:
        return "'" + text

    # Strip all leading ASCII & Unicode whitespace/control chars (including NBSP \u00a0, BOM \ufeff)
    stripped = _LEADING_WS_CTRL_RE.sub("", text)
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text

    return text


def sanitize_csv_row(row: Iterable[Any]) -> List[str]:
    """Sanitize all cells in a CSV row."""
    return [sanitize_csv_cell(cell) for cell in row]


def sanitize_html_text(value: Any) -> str:
    """Escape HTML special characters to neutralize XSS payloads."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    return html.escape(text, quote=True)


def sanitize_markdown_text(value: Any) -> str:
    """Sanitize untrusted text before embedding in Markdown templates."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "").replace("\r", " ").replace("\n", " ")
    escaped = html.escape(text, quote=True)
    return escaped.replace("|", "\\|")


def is_safe_aws_volume_id(value: str) -> bool:
    return bool(_AWS_VOLUME_RE.fullmatch(value.strip()))


def is_safe_aws_nat_id(value: str) -> bool:
    return bool(_AWS_NAT_RE.fullmatch(value.strip()))


def is_safe_aws_eip_alloc_id(value: str) -> bool:
    return bool(_AWS_EIP_RE.fullmatch(value.strip()))


def is_safe_aws_instance_id(value: str) -> bool:
    return bool(_AWS_INSTANCE_RE.fullmatch(value.strip()))


def is_safe_aws_region(value: str) -> bool:
    return bool(_AWS_REGION_RE.fullmatch(value.strip()))


def is_safe_azure_resource_id(value: str) -> bool:
    return bool(_AZURE_RESOURCE_RE.fullmatch(value.strip()))


def to_safe_tf_identifier(raw: str, prefix: str = "res") -> str:
    """Convert an arbitrary string into a safe Terraform resource label."""
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", raw.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    candidate = f"{prefix}_{cleaned}" if cleaned else f"{prefix}_item"
    candidate = candidate[:60]
    if not _SAFE_TF_IDENT_RE.fullmatch(candidate):
        return f"{prefix}_safe"
    return candidate


def check_zero_upl_compliance(text: str, forbidden_phrases: Iterable[str]) -> List[str]:
    """Return any forbidden UPL / custody / contingency phrases found in generated output."""
    lowered = text.lower()
    violations: List[str] = []
    for phrase in forbidden_phrases:
        p = phrase.lower().strip()
        if p and p in lowered:
            violations.append(phrase)
    return violations


def contains_raw_xss(text: str) -> bool:
    """Detect unescaped script/svg/iframe tags, inline event handlers, or javascript: URIs."""
    if not text:
        return False
    return bool(
        _XSS_TAG_RE.search(text)
        or _XSS_EVENT_TAG_RE.search(text)
        or _XSS_SCHEME_RE.search(text)
    )
