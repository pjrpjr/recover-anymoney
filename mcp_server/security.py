"""Strict AppSec Path Confinement, Input Validation & Payload Guards for MCP/HTTP APIs.

Defends against:
  - Directory traversal (`../`, `..\\`, URL-encoded traversal, absolute escape)
  - Symlink escape pointing outside allowed workspace roots
  - Reading sensitive files (`.env`, `.git`, `WISH_STATE.json`, `.ssh`, private keys)
  - Oversized payloads / DoS files
  - Injection payloads in SKU, region, provider, and tier parameters
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Iterable, List

MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB max JSON request body
MAX_CSV_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB max single CSV file

ALLOWED_INPUT_EXTENSIONS = {".csv", ".txt"}
DENIED_PATH_PARTS = {
    ".git",
    ".ssh",
    ".env",
    "__pycache__",
    ".aws",
    ".config",
}
DENIED_FILENAMES = {
    "wish_state.json",
    "redteam_report.md",
    "receipts_ledger.md",
    "war_order.md",
    ".env",
    ".env.local",
    "id_rsa",
    "id_ed25519",
    "passwd",
    "shadow",
}

_SAFE_PROVIDER_RE = re.compile(r"^(?:aws|azure|gcp|cloudflare|ups|fedex|usps)$")
_SAFE_REGION_RE = re.compile(r"^[a-z0-9-]{2,32}$")
_SAFE_SKU_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_RULE_CODE_RE = re.compile(r"^[A-Z0-9_]{2,48}$")
_SAFE_TIER_RE = re.compile(r"^(?:startup_495|midmarket_995|enterprise_1495|watchdog_299)$")


class SecurityError(ValueError):
    """Raised when an input violates path confinement or security validation."""


def _default_allowed_roots() -> List[Path]:
    exp_root = Path(__file__).resolve().parents[1]
    return [exp_root.resolve()]


def _check_not_denied(path: Path) -> None:
    for part in path.parts:
        low = part.lower()
        if low in DENIED_PATH_PARTS or low.startswith(".env"):
            raise SecurityError(f"Access to restricted path segment denied: {part!r}")
    if path.name.lower() in DENIED_FILENAMES:
        raise SecurityError(f"Access to restricted filename denied: {path.name!r}")


def _check_within_roots(resolved: Path, roots: List[Path]) -> None:
    for root in roots:
        try:
            if resolved.is_relative_to(root):
                return
        except AttributeError:
            if str(resolved).startswith(str(root) + "/") or resolved == root:
                return
    raise SecurityError("Path escapes allowed workspace roots")


def _reject_escaping_symlinks(raw_candidate: Path, roots: List[Path], raw_roots: List[Path]) -> None:
    """RT-G3-05: Walk only components BELOW the matched allowed root so OS symlinks like /var -> /private/var never false-block."""
    # Match candidate against either resolved root or unresolved raw root prefix
    matched_base: Path | None = None
    rel_parts: tuple[str, ...] = ()
    for r_raw, r_res in zip(raw_roots, roots):
        for prefix in (r_res, r_raw):
            try:
                rel = raw_candidate.relative_to(prefix)
                matched_base = prefix
                rel_parts = rel.parts
                break
            except ValueError:
                continue
        if matched_base is not None:
            break

    if matched_base is None:
        # Candidate isn't lexically under any root; final resolve + _check_within_roots will reject escapes
        if raw_candidate.is_symlink():
            _check_within_roots(raw_candidate.resolve(strict=False), roots)
        return

    cur = matched_base
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            target = cur.resolve(strict=False)
            _check_within_roots(target, roots)


def resolve_safe_input_path(
    user_path: str,
    allowed_roots: Iterable[Path] | None = None,
) -> Path:
    """Resolve and strictly validate a readable CSV billing input file inside allowed_roots."""
    if not isinstance(user_path, str) or not user_path.strip():
        raise SecurityError("Input path must be a non-empty string")
    if "\x00" in user_path:
        raise SecurityError("NUL byte in path is forbidden")
    if user_path.strip().startswith("~"):
        raise SecurityError("Home-directory expansion (~) is forbidden")

    raw_roots = [Path(r) for r in (allowed_roots or _default_allowed_roots())]
    roots = [r.resolve() for r in raw_roots]
    raw = Path(user_path)
    candidate = raw if raw.is_absolute() else (roots[0] / raw)

    _reject_escaping_symlinks(candidate, roots, raw_roots)
    resolved = candidate.resolve(strict=False)
    _check_within_roots(resolved, roots)
    _check_not_denied(resolved)

    if not resolved.is_file():
        raise SecurityError(f"Input file does not exist: {user_path!r}")
    if resolved.suffix.lower() not in ALLOWED_INPUT_EXTENSIONS:
        raise SecurityError(f"Unsupported input extension: {resolved.suffix!r} (allowed: .csv, .txt)")
    size = resolved.stat().st_size
    if size > MAX_CSV_FILE_BYTES:
        raise SecurityError(f"Input file exceeds {MAX_CSV_FILE_BYTES} byte limit ({size} bytes)")
    return resolved


def resolve_safe_output_dir(
    user_dir: str,
    allowed_roots: Iterable[Path] | None = None,
) -> Path:
    """Resolve and strictly validate a writable workpaper output directory inside allowed_roots."""
    if not isinstance(user_dir, str) or not user_dir.strip():
        raise SecurityError("Output directory must be a non-empty string")
    if "\x00" in user_dir:
        raise SecurityError("NUL byte in path is forbidden")
    if user_dir.strip().startswith("~"):
        raise SecurityError("Home-directory expansion (~) is forbidden")

    raw_roots = [Path(r) for r in (allowed_roots or _default_allowed_roots())]
    roots = [r.resolve() for r in raw_roots]
    raw = Path(user_dir)
    candidate = raw if raw.is_absolute() else (roots[0] / raw)

    _reject_escaping_symlinks(candidate, roots, raw_roots)
    resolved = candidate.resolve(strict=False)
    _check_within_roots(resolved, roots)
    _check_not_denied(resolved)

    # RT-G3-01: Reject exact allowed root AND any path inside protected code/data subtrees
    if resolved in roots:
        raise SecurityError("Output directory must be a dedicated subdirectory, not a workspace root")

    exp_root = _default_allowed_roots()[0]
    protected_subtrees: List[Path] = []
    for base in {exp_root, *roots}:
        for sub in ("engine", "rate_cards", "receipts", "web", "mcp_server"):
            protected_subtrees.append((base / sub).resolve())

    for p in protected_subtrees:
        if resolved == p or resolved.is_relative_to(p):
            raise SecurityError(f"Output directory inside protected subtree denied: {p.name}")
    return resolved


def validate_provider(provider: str) -> str:
    p = str(provider or "").strip().lower()
    if not _SAFE_PROVIDER_RE.fullmatch(p):
        raise SecurityError(f"Invalid provider: {provider!r}")
    return p


def validate_region(region: str) -> str:
    r = str(region or "us-east-1").strip().lower()
    if not _SAFE_REGION_RE.fullmatch(r):
        raise SecurityError(f"Invalid region: {region!r}")
    return r


def validate_sku_token(token: str) -> str:
    t = str(token or "").strip()
    if not _SAFE_SKU_TOKEN_RE.fullmatch(t):
        raise SecurityError(f"Invalid SKU / instance token: {token!r}")
    return t


def validate_rule_code(code: str) -> str:
    c = str(code or "").strip().upper()
    if not _SAFE_RULE_CODE_RE.fullmatch(c):
        raise SecurityError(f"Invalid statutory rule code: {code!r}")
    return c


def validate_tier(tier: str) -> str:
    t = str(tier or "").strip().lower()
    if not _SAFE_TIER_RE.fullmatch(t):
        raise SecurityError(f"Invalid pricing tier: {tier!r}")
    return t
