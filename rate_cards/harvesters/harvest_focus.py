#!/usr/bin/env python3
"""Live FinOps FOCUS v1.0+ canonical schema & official CC-BY-4.0 sample dataset harvester.

Sources:
  1. https://focus.finops.org/ (official FOCUS portal provenance)
  2. https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec (CC-BY-4.0 official spec)
     Fetched via raw.githubusercontent.com (columns.mdpp + every column definition markdown)
  3. https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS-Sample-Data (CC-BY-4.0)
     Downloads official FOCUS 1.0 sample billing CSVs into rate_cards/data/focus_samples/
"""

from __future__ import annotations

import hashlib
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DATA_DIR,
    fetch_bytes,
    fetch_to_file,
    init_db,
    record_provenance,
    utc_now_iso,
)

FOCUS_SITE_URL = "https://focus.finops.org/"
SPEC_RAW_BASE = "https://raw.githubusercontent.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec/main/specification/datasets/cost_and_usage/columns"
SAMPLE_RAW_BASE = "https://raw.githubusercontent.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS-Sample-Data/main/FOCUS-1.0"
SAMPLE_LICENSE_URL = "https://raw.githubusercontent.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS-Sample-Data/main/license.md"

SAMPLES_DIR = DATA_DIR / "focus_samples"


def _strip_md(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"[`*_]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_focus_column_md(md_text: str, filename: str, source_url: str) -> Optional[Dict]:
    """Parse a FOCUS column markdown file into structured focus_schema metadata."""
    # Column ID section
    m_id = re.search(r"##\s+Column ID\s*\n+\s*([A-Za-z0-9_]+)", md_text)
    if not m_id:
        return None
    col_name = m_id.group(1).strip()

    # Description section
    m_desc = re.search(r"##\s+Description\s*\n+(.+?)(?=\n##|\Z)", md_text, re.S)
    description = _strip_md(m_desc.group(1)) if m_desc else ""
    if not description:
        # fallback to first paragraph after title
        m_p = re.search(r"^#\s+[^\n]+\n+([^\n]+)", md_text, re.M)
        description = _strip_md(m_p.group(1)) if m_p else col_name

    # Content Constraints table
    constraints: Dict[str, str] = {}
    for line in md_text.splitlines():
        if line.strip().startswith("|") and "|" in line[1:]:
            parts = [p.strip() for p in line.strip().strip("|").split("|")]
            if len(parts) >= 2 and not parts[0].startswith(":--") and parts[0].lower() != "constraint":
                constraints[parts[0].lower()] = _strip_md(parts[1])

    col_type = constraints.get("column type", "Dimension")
    feature_level = constraints.get("feature level", "Conditional").lower()
    allows_nulls = constraints.get("allows nulls", "True").lower()
    data_type = constraints.get("data type", "String")

    nullable = 0 if allows_nulls in ("false", "no", "0") else 1
    required = 1 if feature_level in ("mandatory", "required") else 0

    m_ver = re.search(r"##\s+Version Introduced\s*\n+\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", md_text)
    introduced = m_ver.group(1).strip() if m_ver else "1.0"
    # Tag canonical spec version alongside version introduced
    focus_version = f"1.0+ (intro {introduced})"

    return {
        "column_name": col_name,
        "focus_version": focus_version,
        "data_type": data_type,
        "nullable": nullable,
        "required": required,
        "category": f"{col_type} ({constraints.get('feature level', 'Conditional')})",
        "description": description[:600],
        "source_url": source_url,
    }


def main() -> int:
    conn = init_db()
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Fetch official FOCUS portal page for live provenance
    try:
        _site_b, site_meta = fetch_bytes(FOCUS_SITE_URL, timeout=45, retries=4)
        record_provenance(
            conn,
            "focus:portal",
            "FinOps FOCUS Official Portal (focus.finops.org)",
            site_meta,
            notes="Official FinOps Foundation FOCUS landing portal",
        )
        print(f"[focus] portal OK {site_meta['byte_count']} bytes", flush=True)
    except Exception as exc:
        print(f"[focus] WARN portal fetch: {exc}", flush=True)

    # 2. Fetch columns.mdpp manifest from FOCUS_Spec
    manifest_url = f"{SPEC_RAW_BASE}/columns.mdpp"
    manifest_bytes, manifest_meta = fetch_bytes(manifest_url, timeout=45, retries=5)
    manifest_text = manifest_bytes.decode("utf-8", errors="replace")
    col_files = re.findall(r'!INCLUDE\s+"([^"]+\.md)"', manifest_text)
    record_provenance(
        conn,
        "focus:spec_columns_manifest",
        "FinOps FOCUS Spec Cost & Usage Columns Manifest",
        manifest_meta,
        sku_count=len(col_files),
        unique_sku_count=len(col_files),
        notes=f"{len(col_files)} FOCUS Cost and Usage column spec files listed",
    )
    print(f"[focus] manifest lists {len(col_files)} column spec files", flush=True)

    # 3. Fetch every column markdown file in parallel (bounded concurrency for stability)
    chain = hashlib.sha256()
    total_bytes = 0
    parsed_cols: List[Dict] = []

    def _fetch_one(fname: str) -> Tuple[str, bytes, Dict]:
        u = f"{SPEC_RAW_BASE}/{fname}"
        b, m = fetch_bytes(u, timeout=45, retries=5)
        return fname, b, m

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_fetch_one, fn): fn for fn in col_files}
        results = {}
        for fut in as_completed(futs):
            fn = futs[fut]
            try:
                fname, body, meta = fut.result()
                results[fname] = (body, meta)
            except Exception as exc:
                print(f"[focus] WARN failed {fn}: {exc}", flush=True)

    for fname in sorted(results.keys()):
        body, meta = results[fname]
        total_bytes += meta["byte_count"]
        chain.update(meta["sha256"].encode())
        rec = parse_focus_column_md(body.decode("utf-8", errors="replace"), fname, meta["url"])
        if rec:
            parsed_cols.append(rec)

    conn.execute("DELETE FROM focus_schema")
    conn.executemany(
        """
        INSERT OR REPLACE INTO focus_schema
            (column_name, focus_version, data_type, nullable, required, category, description, source_url)
        VALUES (:column_name, :focus_version, :data_type, :nullable, :required, :category, :description, :source_url)
        """,
        parsed_cols,
    )
    conn.commit()
    record_provenance(
        conn,
        "focus:spec_columns_all",
        "FinOps FOCUS Spec Cost & Usage Column Definitions (CC-BY-4.0)",
        {
            "url": SPEC_RAW_BASE,
            "http_status": 200,
            "fetched_at_utc": utc_now_iso(),
            "byte_count": total_bytes,
            "sha256": chain.hexdigest(),
        },
        sku_count=len(parsed_cols),
        unique_sku_count=len(parsed_cols),
        notes=f"Parsed {len(parsed_cols)} canonical FOCUS columns from {len(results)} markdown files",
    )
    print(f"[focus] inserted {len(parsed_cols)} canonical FOCUS columns into focus_schema", flush=True)

    # 4. Download CC-BY-4.0 official FOCUS 1.0 sample dataset & license
    lic_meta = fetch_to_file(SAMPLE_LICENSE_URL, SAMPLES_DIR / "LICENSE_CC_BY_4.0.md", timeout=45)
    record_provenance(
        conn,
        "focus:sample_license",
        "FOCUS Sample Data License (CC-BY-4.0)",
        lic_meta,
        notes="Creative Commons Attribution 4.0 International License",
    )
    for sample_name in ["focus_sample.csv", "focus_sample_10000.csv"]:
        s_url = f"{SAMPLE_RAW_BASE}/{sample_name}"
        s_dest = SAMPLES_DIR / sample_name
        s_meta = fetch_to_file(s_url, s_dest, timeout=180)
        line_count = sum(1 for _ in s_dest.open("rb")) - 1
        record_provenance(
            conn,
            f"focus:sample:{sample_name}",
            f"Official FinOps FOCUS 1.0 Sample Dataset ({sample_name}, CC-BY-4.0)",
            s_meta,
            sku_count=max(line_count, 0),
            unique_sku_count=max(line_count, 0),
            notes=f"{line_count} official FOCUS 1.0 billing rows; saved to {s_dest.name}",
        )
        print(f"[focus] downloaded {sample_name}: {line_count} rows, {s_meta['byte_count']} bytes", flush=True)

    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
