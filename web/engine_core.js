/* Recover-AnyMoney v2.0.0-gen2 — Pure Client-Side Deterministic 5-Vector Engine
 * Zero external dependencies. Runs identically in Browser Web Workers & Node.js.
 * Implements exact integer-cents / BigInt scaled decimal math (zero IEEE-754 drift),
 * full RT-01..RT-11 Gen 2 red-team hardening, OWASP CSV formula neutralization,
 * strict Terraform/Bash ID allowlists, and Zero-UPL / Zero-Custody workpaper generation.
 */
(function (root) {
  "use strict";

  const ENGINE_VERSION = "2.0.0-gen2-browser";
  const MICRO_SCALE = 1000000n; // 1e6 sub-dollar precision ($1.00 = 1_000_000n)
  const CENT_DIV = 10000n;      // 1 cent = 10_000n micro-dollars

  const NON_FINITE_TOKENS = new Set([
    "nan", "+nan", "-nan", "snan", "+snan", "-snan",
    "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity",
    "none", "null", "n/a", "-", ""
  ]);

  // ---------------------------------------------------------------------------
  // 1. Exact Scaled-Integer / Integer-Cents Financial Math (Zero Float Drift)
  // ---------------------------------------------------------------------------

  function parseScaledBigInt(raw, scaleDigits = 6) {
    if (raw === null || raw === undefined) return 0n;
    if (typeof raw === "bigint") return raw;
    if (typeof raw === "number") {
      if (!Number.isFinite(raw)) return 0n;
      raw = String(raw);
    }
    let text = String(raw).trim();
    if (!text || NON_FINITE_TOKENS.has(text.toLowerCase())) return 0n;
    let neg = false;
    if (text.startsWith("(") && text.endsWith(")")) {
      neg = true;
      text = text.slice(1, -1).trim();
    }
    text = text.replace(/[,$\s]/g, "");
    if (!text || NON_FINITE_TOKENS.has(text.toLowerCase())) return 0n;
    if (text.startsWith("-")) {
      neg = !neg;
      text = text.slice(1);
    } else if (text.startsWith("+")) {
      text = text.slice(1);
    }
    // Handle scientific notation safely (e.g. 1.5e-4)
    if (/[eE]/.test(text)) {
      const n = Number(text);
      if (!Number.isFinite(n)) return 0n;
      text = n.toFixed(scaleDigits + 2);
    }
    if (!/^\d*(\.\d*)?$/.test(text) || text === "" || text === ".") return 0n;
    const parts = text.split(".");
    const intPart = parts[0] || "0";
    let fracPart = parts[1] || "";
    let carry = 0n;
    if (fracPart.length > scaleDigits) {
      const roundDigit = Number(fracPart[scaleDigits] || "0");
      fracPart = fracPart.slice(0, scaleDigits);
      if (roundDigit >= 5) carry = 1n;
    } else {
      fracPart = fracPart.padEnd(scaleDigits, "0");
    }
    const mult = 10n ** BigInt(scaleDigits);
    let val = BigInt(intPart) * mult + BigInt(fracPart || "0") + carry;
    return neg ? -val : val;
  }

  function microToCents(micro) {
    if (micro === 0n) return 0;
    const neg = micro < 0n;
    const abs = neg ? -micro : micro;
    const half = CENT_DIV / 2n;
    const cents = (abs + half) / CENT_DIV;
    const num = Number(cents);
    return neg ? -num : num;
  }

  function parseUsdCents(raw) {
    return microToCents(parseScaledBigInt(raw, 6));
  }

  function multiplyScaledToCents(qtyMicro, unitPriceMicro) {
    // qtyMicro (1e6) * unitPriceMicro (1e6) = 1e12 dollars; 1 cent = 1e10
    const prod = qtyMicro * unitPriceMicro;
    const neg = prod < 0n;
    const abs = neg ? -prod : prod;
    const div = 10000000000n; // 1e10
    const cents = (abs + div / 2n) / div;
    return neg ? -Number(cents) : Number(cents);
  }

  function applyBpsCents(cents, bps) {
    const prod = BigInt(cents) * BigInt(bps);
    const neg = prod < 0n;
    const abs = neg ? -prod : prod;
    const out = Number((abs + 5000n) / 10000n);
    return neg ? -out : out;
  }

  function ratioBpsBig(num, den) {
    if (den === 0n) return 0;
    const prod = num * 10000n;
    const neg = (prod < 0n) !== (den < 0n);
    const absP = prod < 0n ? -prod : prod;
    const absD = den < 0n ? -den : den;
    const out = Number((absP + absD / 2n) / absD);
    return neg ? -out : out;
  }

  function ceilDivBig(num, den) {
    if (den <= 0n || num <= 0n) return 0;
    return Number((num + den - 1n) / den);
  }

  function formatUsd(cents) {
    const n = Math.trunc(Number(cents) || 0);
    const sign = n < 0 ? "-" : "";
    const abs = Math.abs(n);
    const dollars = Math.floor(abs / 100);
    const rem = abs % 100;
    return `${sign}$${dollars.toLocaleString("en-US")}.${String(rem).padStart(2, "0")}`;
  }

  function centsToDecimalStr(cents) {
    const n = Math.trunc(Number(cents) || 0);
    const sign = n < 0 ? "-" : "";
    const abs = Math.abs(n);
    return `${sign}${Math.floor(abs / 100)}.${String(abs % 100).padStart(2, "0")}`;
  }

  // ---------------------------------------------------------------------------
  // 2. Sanitization & Strict Allowlists (RT-10, RT-11, Terraform/Bash Safe)
  // ---------------------------------------------------------------------------

  const CSV_FORMULA_PREFIXES = new Set(["=", "+", "-", "@"]);
  const CSV_CTRL_PREFIXES = new Set(["\t", "\r", "\n", "\x0b", "\x0c"]);
  const PLAIN_NEG_NUM_RE = /^-\d+(\.\d+)?$/;
  const AWS_VOL_RE = /^vol-[0-9a-f]{8,17}$/;
  const AWS_NAT_RE = /^nat-[0-9a-f]{8,17}$/;
  const AWS_EIP_RE = /^eipalloc-[0-9a-f]{8,17}$/;
  const AWS_INST_RE = /^i-[0-9a-f]{8,17}$/;
  const AWS_REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d+$/;
  const AZURE_RES_RE = /^\/subscriptions\/[0-9a-fA-F-]+\/resourceGroups\/[a-zA-Z0-9._()-]+\/providers\/[a-zA-Z0-9._/-]+$/;

  function sanitizeCsvCell(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "number" && Number.isFinite(value)) return String(value);
    const text = String(value).replace(/\x00/g, "");
    if (!text) return "";
    if (PLAIN_NEG_NUM_RE.test(text)) return text;
    if (CSV_CTRL_PREFIXES.has(text[0]) || text.charCodeAt(0) < 0x20) {
      return "'" + text;
    }
    const stripped = text.replace(/^[\s\x00-\x20\ufeff]+/, "");
    if (stripped && CSV_FORMULA_PREFIXES.has(stripped[0])) {
      return "'" + text;
    }
    return text;
  }

  function csvEscape(cell) {
    const safe = sanitizeCsvCell(cell);
    if (/[",\r\n]/.test(safe)) {
      return '"' + safe.replace(/"/g, '""') + '"';
    }
    return safe;
  }

  function sanitizeMarkdownText(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/\x00/g, "")
      .replace(/[\r\n]+/g, " ")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#x27;")
      .replace(/\|/g, "\\|");
  }

  function toSafeTfIdent(raw, prefix) {
    const cleaned = String(raw || "").trim().replace(/[^a-zA-Z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_|_$/g, "");
    const cand = (cleaned ? `${prefix}_${cleaned}` : `${prefix}_item`).slice(0, 60);
    return /^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(cand) ? cand : `${prefix}_safe`;
  }

  // ---------------------------------------------------------------------------
  // 3. Fast RFC-4180 CSV Parser & Auto-Detector
  // ---------------------------------------------------------------------------

  function parseCsvText(text) {
    if (!text) return { headers: [], rows: [] };
    // Strip UTF-8 BOM
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    const len = text.length;
    const rows = [];
    let row = [];
    let field = "";
    let inQuotes = false;

    for (let i = 0; i < len; i++) {
      const ch = text[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < len && text[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === ",") {
          row.push(field);
          field = "";
        } else if (ch === "\r") {
          row.push(field);
          field = "";
          if (row.length > 1 || row[0] !== "") rows.push(row);
          row = [];
          if (i + 1 < len && text[i + 1] === "\n") i++;
        } else if (ch === "\n") {
          row.push(field);
          field = "";
          if (row.length > 1 || row[0] !== "") rows.push(row);
          row = [];
        } else {
          field += ch;
        }
      }
    }
    row.push(field);
    if (row.length > 1 || row[0] !== "") rows.push(row);
    if (rows.length === 0) return { headers: [], rows: [] };
    const headers = rows[0].map((h) => h.trim());
    return { headers, rows: rows.slice(1) };
  }

  function detectDatasetKind(headers) {
    const low = new Set(headers.map((h) => h.trim().toLowerCase()));
    if ([...low].some((h) => h.startsWith("lineitem/")) || low.has("lineitem/usagetype")) return "aws_cur";
    if ((low.has("providername") && low.has("billedcost") && low.has("servicename")) || (low.has("effectivecost") && low.has("chargecategory"))) return "focus";
    if (low.has("metercategory") && low.has("metername") && (low.has("costinbillingcurrency") || low.has("cost"))) return "azure_cost";
    if ((low.has("service.description") && low.has("sku.id") && low.has("cost")) || (low.has("service_description") && low.has("sku_id") && low.has("cost"))) return "gcp_billing";
    if (low.has("contract_unit_price") || low.has("contract_unit_price_cents")) return "po_contracts";
    if (low.has("tracking_number") && (low.has("carrier") || low.has("service_level"))) return "parcel_freight";
    if (low.has("user_email") && (low.has("last_active_date") || low.has("employment_status"))) return "saas_seats";
    if (low.has("contract_id") && low.has("plan_tier") && low.has("seat_count")) return "saas_invoices";
    if ((low.has("billed_line_total") || low.has("billed_line_total_cents")) && (low.has("unit_price") || low.has("unit_price_usd"))) return "statutory_lines";
    if (low.has("invoice_number") && (low.has("payment_channel") || low.has("vendor_name")) && (low.has("amount") || low.has("amount_cents"))) return "ap_ledger";
    return "unknown";
  }

  function parseBool(v, def = false) {
    if (typeof v === "boolean") return v;
    if (v === null || v === undefined) return def;
    const s = String(v).trim().toLowerCase();
    if (["1", "true", "yes", "y", "t"].includes(s)) return true;
    if (["0", "false", "no", "n", "f", ""].includes(s)) return false;
    return def;
  }

  function parseDateMs(raw) {
    if (!raw) return null;
    const s = String(raw).trim();
    if (!s || ["none", "null", "n/a", "-"].includes(s.toLowerCase())) return null;
    // Normalize YYYY-MM-DD to UTC midnight
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
      const t = Date.parse(s + "T00:00:00Z");
      return Number.isFinite(t) ? t : null;
    }
    const iso = s.includes("T") ? s : s.replace(" ", "T");
    const withTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso) ? iso : iso + "Z";
    const t = Date.parse(withTz);
    return Number.isFinite(t) ? t : null;
  }

  function fmtDateUtc(ms) {
    if (ms === null || ms === undefined || !Number.isFinite(ms)) return "";
    return new Date(ms).toISOString().slice(0, 10);
  }

  function daysBetween(startMs, endMs) {
    return Math.round((endMs - startMs) / 86400000);
  }

  function normToken(s) {
    return String(s || "").trim().toLowerCase().replace(/[-\s]+/g, "_");
  }

  function parseTags(raw, headers, rowArr) {
    const tags = {};
    if (raw && String(raw).trim()) {
      const txt = String(raw).trim();
      if (txt.startsWith("{")) {
        try {
          const obj = JSON.parse(txt);
          if (obj && typeof obj === "object") {
            for (const [k, v] of Object.entries(obj)) {
              if (v !== null && v !== undefined) tags[String(k).trim().toLowerCase()] = String(v).trim().toLowerCase();
            }
          }
        } catch (_) {}
      } else {
        for (const part of txt.split(/[;,|]/)) {
          const p = part.trim();
          if (!p) continue;
          const eq = p.indexOf("=");
          const col = p.indexOf(":");
          if (eq > 0) tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim().toLowerCase();
          else if (col > 0) tags[p.slice(0, col).trim().toLowerCase()] = p.slice(col + 1).trim().toLowerCase();
          else tags[p.toLowerCase()] = "true";
        }
      }
    }
    if (headers && rowArr) {
      for (let i = 0; i < headers.length; i++) {
        const hl = headers[i].toLowerCase();
        if ((hl.startsWith("resourcetags/user:") || hl.startsWith("tag:")) && rowArr[i]) {
          const idx = headers[i].indexOf(":");
          tags[headers[i].slice(idx + 1).trim().toLowerCase()] = String(rowArr[i]).trim().toLowerCase();
        }
      }
    }
    return tags;
  }

  // ---------------------------------------------------------------------------
  // 4. Live Browser Rate-Card Lookup (backed by browser_rate_card.json)
  // ---------------------------------------------------------------------------

  function lookupComputeRates(bundle, provider, instType, region) {
    if (!bundle || !instType) return { od: null, sp: null, odSku: "", spSku: "" };
    const prov = provider.toLowerCase();
    const reg = (region || "us-east-1").toLowerCase();
    if (prov === "aws") {
      const odEntry = bundle.aws_ec2_ondemand?.[reg]?.[instType] || bundle.aws_ec2_ondemand?.["us-east-1"]?.[instType];
      const spEntry = bundle.aws_ec2_reserved_1yr?.[reg]?.[instType] || bundle.aws_ec2_reserved_1yr?.["us-east-1"]?.[instType];
      const odVal = odEntry?.linux_shared_hr ?? null;
      const spVal = spEntry?.savings_plan_1yr_hr ?? spEntry?.no_upfront_hr ?? spEntry?.all_upfront_eff_hr ?? null;
      return {
        od: odVal ? parseScaledBigInt(odVal, 6) : null,
        sp: spVal ? parseScaledBigInt(spVal, 6) : null,
        odSku: odEntry?.sku_id || "",
        spSku: spEntry?.sku_id || "",
      };
    }
    if (prov === "azure") {
      const entry = bundle.azure_vm_rates?.[reg]?.[instType] || bundle.azure_vm_rates?.["westus2"]?.[instType];
      const odVal = entry?.ondemand_hr ?? null;
      const spVal = entry?.savings_plan_1yr_hr ?? entry?.reserved_1yr_eff_hr ?? null;
      return {
        od: odVal ? parseScaledBigInt(odVal, 6) : null,
        sp: spVal ? parseScaledBigInt(spVal, 6) : null,
        odSku: entry?.sku_id || "",
        spSku: entry?.sku_id || "",
      };
    }
    return { od: null, sp: null, odSku: "", spSku: "" };
  }

  function lookupEbsRate(bundle, storageType, region, rules) {
    const reg = (region || "us-east-1").toLowerCase();
    const st = storageType.toLowerCase();
    const entry = bundle?.aws_ebs_gb_month?.[reg]?.[st] || bundle?.aws_ebs_gb_month?.["us-east-1"]?.[st];
    if (entry?.price_per_gb_mo) {
      return { rateMicro: parseScaledBigInt(entry.price_per_gb_mo, 6), sku: entry.sku_id || "", source: "browser_rate_card_json" };
    }
    const fb = rules?.vector1_cloud?.fallback_rates_usd?.[`aws_ebs_${st}_gb_month`] || (st === "gp3" ? "0.08" : "0.10");
    return { rateMicro: parseScaledBigInt(fb, 6), sku: `fallback:ebs:${st}`, source: "rules_fallback" };
  }

  function lookupEgressRate(bundle, provider, region, rules) {
    const prov = provider.toLowerCase();
    const reg = (region || "us-east-1").toLowerCase();
    const r2Micro = parseScaledBigInt(bundle?.cloudflare_r2?.egress_per_gb ?? "0.00", 6);
    const sec = prov === "aws" ? bundle?.aws_egress_per_gb : bundle?.azure_egress_per_gb;
    const tier0 = sec?.[reg]?.internet_tiers?.[0]?.price_per_gb;
    if (tier0) {
      return { cloudMicro: parseScaledBigInt(tier0, 6), r2Micro, source: "browser_rate_card_json" };
    }
    const fb = rules?.vector1_cloud?.fallback_rates_usd?.[`${prov}_internet_egress_gb`] || "0.09";
    return { cloudMicro: parseScaledBigInt(fb, 6), r2Micro, source: "rules_fallback" };
  }

  // ---------------------------------------------------------------------------
  // 5. Vector 1 — Cloud Infrastructure Waste & Rate Discrepancies (Gen 2)
  // ---------------------------------------------------------------------------

  function hasCloudExclusionTag(tags, resName, rulesV1, context) {
    const normMap = {};
    const rawKeys = [];
    for (const [k, v] of Object.entries(tags || {})) {
      rawKeys.push(k.trim().toLowerCase());
      normMap[normToken(k)] = normToken(v);
    }
    for (const rk of rawKeys) {
      if (rk.startsWith("aws:backup:") || rk.includes("aws:backup")) return `aws_backup:${rk}`;
    }
    for (const pk of ["legal_hold", "litigation_hold", "worm", "immutable_backup", "aws_backup_source_resource"]) {
      const val = normMap[pk];
      if (val && !["false", "0", "no", ""].includes(val)) return `tag:${pk}=${val}`;
    }
    if (context === "disk" || context === "all") {
      for (const [k, v] of Object.entries(normMap)) {
        if (["backup", "retention", "compliance", "snapshot"].includes(k) && !["false", "0", "no", "none", ""].includes(v)) {
          return `tag:${k}=${v}`;
        }
      }
    }
    for (const pair of rulesV1?.exclusion_tag_pairs || []) {
      const nk = normToken(pair[0]);
      const nv = normToken(pair[1]);
      if (context === "network" && nk === "workload") continue;
      if (normMap[nk] === nv) return `tag:${nk}=${nv}`;
    }
    const haDrVals = new Set(["standby", "warm_standby", "cold_standby", "hot_standby", "failover", "disaster_recovery", "active_passive", "immutable", "backup_immutable"]);
    for (const [k, v] of Object.entries(normMap)) {
      if (haDrVals.has(v) || ["disaster_recovery", "warm_standby", "failover", "legal_hold", "litigation_hold", "immutable"].some((t) => v.includes(t))) {
        return `tag_val:${k}=${v}`;
      }
      if (["ha", "dr", "disaster_recovery", "failover"].includes(k) && !["false", "0", "no", "none", ""].includes(v)) {
        return `tag_key:${k}=${v}`;
      }
    }
    const combined = Object.entries(normMap).map(([k, v]) => `${k}:${v}`).join(" ") + " " + rawKeys.join(" ") + " " + normToken(resName);
    for (const kw of rulesV1?.exclusion_tag_keywords || []) {
      const nkw = normToken(kw);
      if (nkw && combined.includes(nkw)) return `keyword:${nkw}`;
    }
    return null;
  }

  function hasEdpTag(tags, rulesV1) {
    const keys = new Set((rulesV1?.edp_tag_keys || ["edp", "ppa", "private_pricing", "enterprise_discount", "custom_pricing"]).map(normToken));
    for (const [k, v] of Object.entries(tags || {})) {
      const nk = normToken(k);
      const nv = normToken(v);
      if (keys.has(nk) && !["false", "0", "no", ""].includes(nv)) return true;
      if (["edp", "ppa", "private_pricing", "enterprise_discount"].includes(nv)) return true;
    }
    return false;
  }

  function isInternetEgress(rec) {
    const ut = `${rec.usage_type} ${rec.operation} ${rec.service_code}`.toLowerCase();
    const excluded = ["regional-bytes", "interaz", "cross-az", "multi-az", "in-bytes", "datatransfer-in", "replication", "privatelink", "vpcendpoint", "peering"];
    if (excluded.some((t) => ut.includes(t))) return false;
    if (ut.includes("rds") && (ut.includes("regional") || ut.includes("replica") || ut.includes("az"))) return false;
    return ["datatransfer-out-bytes", "aws-out-bytes", "cloudfront-out-bytes", "internet egress", "data transfer out", "bandwidth", "network internet egress"].some((t) => ut.includes(t));
  }

  function evaluateCloud(records, bundle, rules) {
    const rulesV1 = rules.vector1_cloud || {};
    const findings = [];
    let suppressed = 0;
    let seq = 1;

    let minStart = null, maxEnd = null;
    for (const r of records) {
      if (r.period_start !== null && (minStart === null || r.period_start < minStart)) minStart = r.period_start;
      if (r.period_end !== null && (maxEnd === null || r.period_end > maxEnd)) maxEnd = r.period_end;
    }
    let spanHoursMicro = 720n * MICRO_SCALE;
    if (minStart !== null && maxEnd !== null && maxEnd > minStart) {
      const hrs = Math.round(((maxEnd - minStart) / 3600000) * 100);
      if (hrs >= 2400) spanHoursMicro = BigInt(hrs) * 10000n;
    }

    const diskAgg = new Map();
    const natAgg = new Map();
    const eipAgg = new Map();
    const computeAgg = new Map();
    const egressAgg = new Map();

    for (const rec of records) {
      if (["credit", "refund", "tax"].includes(rec.charge_category.toLowerCase())) continue;
      const comb = `${rec.service_code} ${rec.usage_type} ${rec.operation} ${rec.storage_type}`.toLowerCase();
      const isNat = comb.includes("natgateway") || comb.includes("nat-gateway") || comb.includes("nat gateway");
      if (rec.billed_micro <= 0n && !isNat) continue;

      const isDisk = comb.includes("ebs:volumeusage") || comb.includes("managed disk") || comb.includes("manageddisks") || comb.includes("createvolume") || ["gp2", "gp3", "io1", "io2", "st1", "sc1", "standard_lrs", "premium_lrs"].includes(rec.storage_type.toLowerCase());
      if (isDisk) {
        const key = `${rec.provider}|${rec.account_id}|${rec.resource_id}`;
        let b = diskAgg.get(key);
        if (!b) {
          b = { ...rec, qty_micro: 0n, billed_micro: 0n, tags: {}, rows: [] };
          diskAgg.set(key, b);
        }
        b.qty_micro += rec.qty_micro;
        b.billed_micro += rec.billed_micro;
        Object.assign(b.tags, rec.tags);
        if (b.rows.length < 25) b.rows.push(rec.row_num);
        if (rec.storage_type && !b.storage_type) b.storage_type = rec.storage_type;
        if (["unattached", "available", "orphaned"].includes(rec.attachment_state)) b.attachment_state = rec.attachment_state;
        else if (rec.attachment_state === "attached") b.attachment_state = "attached";
        if (rec.unattached_days !== null) b.unattached_days = Math.max(b.unattached_days || 0, rec.unattached_days);
        continue;
      }

      if (isNat) {
        const key = `${rec.provider}|${rec.account_id}|${rec.resource_id}`;
        let b = natAgg.get(key);
        if (!b) {
          b = { ...rec, hours_micro: 0n, bytes_micro: 0n, has_bytes: false, billed_micro: 0n, tags: {}, rows: [] };
          natAgg.set(key, b);
        }
        if (rec.usage_type.toLowerCase().includes("bytes")) {
          b.bytes_micro += rec.qty_micro;
          b.has_bytes = true;
        } else {
          b.hours_micro += rec.qty_micro;
        }
        if (rec.bytes_processed_micro !== null) {
          b.bytes_micro += rec.bytes_processed_micro;
          b.has_bytes = true;
        }
        b.billed_micro += rec.billed_micro;
        Object.assign(b.tags, rec.tags);
        if (b.rows.length < 25) b.rows.push(rec.row_num);
        continue;
      }

      const isEip = comb.includes("elasticip") || comb.includes("idleaddress") || comb.includes("publicip");
      if (isEip) {
        const key = `${rec.provider}|${rec.account_id}|${rec.resource_id}`;
        let b = eipAgg.get(key);
        if (!b) {
          b = { ...rec, hours_micro: 0n, billed_micro: 0n, is_idle_ut: false, tags: {}, rows: [] };
          eipAgg.set(key, b);
        }
        b.hours_micro += rec.qty_micro;
        b.billed_micro += rec.billed_micro;
        if (rec.attachment_state === "unassociated") b.attachment_state = "unassociated";
        if (rec.usage_type.toLowerCase().includes("idleaddress")) b.is_idle_ut = true;
        Object.assign(b.tags, rec.tags);
        if (b.rows.length < 25) b.rows.push(rec.row_num);
        continue;
      }

      if (isInternetEgress(rec)) {
        const key = `${rec.provider}|${rec.account_id}|${rec.region || "us-east-1"}`;
        let b = egressAgg.get(key);
        if (!b) {
          b = { ...rec, gb_micro: 0n, billed_micro: 0n, rows: [] };
          egressAgg.set(key, b);
        }
        b.gb_micro += rec.qty_micro;
        b.billed_micro += rec.billed_micro;
        if (b.rows.length < 25) b.rows.push(rec.row_num);
        continue;
      }

      if (rec.instance_type && !comb.includes("ebs:") && !comb.includes("datatransfer") && !comb.includes("snapshot")) {
        const key = `${rec.provider}|${rec.account_id}|${rec.resource_id}|${rec.instance_type}|${rec.region || "us-east-1"}`;
        let b = computeAgg.get(key);
        if (!b) {
          b = {
            ...rec,
            terms: new Set(),
            hours_micro: 0n,
            od_hours_micro: 0n,
            od_billed_micro: 0n,
            od_eff_micro: 0n,
            od_list_micro: 0n,
            total_eff_micro: 0n,
            tags: {},
            rows: []
          };
          computeAgg.set(key, b);
        }
        const eff = rec.effective_micro !== null ? rec.effective_micro : rec.billed_micro;
        b.terms.add(rec.pricing_term);
        b.hours_micro += rec.qty_micro;
        b.total_eff_micro += eff;
        if (rec.pricing_term === "OnDemand") {
          b.od_hours_micro += rec.qty_micro;
          b.od_billed_micro += rec.billed_micro;
          b.od_eff_micro += eff;
          if (rec.list_micro !== null && rec.list_micro > 0n) b.od_list_micro += rec.list_micro;
        }
        Object.assign(b.tags, rec.tags);
        if (b.rows.length < 25) b.rows.push(rec.row_num);
      }
    }

    // Rules 1 & 2: Unattached EBS & gp2 -> gp3
    const minUnattachedDays = rulesV1.unattached_ebs_min_days || 14;
    for (const b of diskAgg.values()) {
      const billedCents = microToCents(b.billed_micro);
      if (billedCents <= 0) continue;
      const isUnattached = ["unattached", "available", "orphaned"].includes(b.attachment_state) || (b.unattached_days !== null && b.unattached_days >= minUnattachedDays);
      if (isUnattached) {
        if (hasCloudExclusionTag(b.tags, b.resource_name, rulesV1, "disk")) {
          suppressed++;
          continue;
        }
        findings.push({
          finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
          vector: "V1_CLOUD",
          rule_code: "CLOUD_UNATTACHED_EBS",
          severity: billedCents >= 5000 ? "HIGH" : "MEDIUM",
          confidence_bps: 9800,
          title: `Orphaned unattached storage volume ${b.resource_id} (${b.storage_type || "disk"})`,
          provider_or_vendor: b.provider.toUpperCase(),
          account_or_entity: b.account_id,
          resource_or_reference_id: b.resource_id,
          period_start: fmtDateUtc(b.period_start),
          period_end: fmtDateUtc(b.period_end),
          billed_cents: billedCents,
          expected_cents: 0,
          recoverable_cents: billedCents,
          annualized_recoverable_cents: billedCents * 12,
          recovery_horizon: "RECURRING_MONTHLY",
          source_rows: b.rows,
          source_file: b.source_file,
          evidence: { formula: `Unattached volume billed ${formatUsd(billedCents)}/mo -> $0.00 after safety snapshot & deletion`, region: b.region },
          remediation_action: { kind: "TERRAFORM_CLI", action_type: "snapshot_and_delete_volume", summary: `Create safety snapshot of ${b.resource_id} in ${b.region} then delete orphaned volume.`, params: { provider: b.provider, volume_id: b.resource_id, region: b.region } }
        });
        continue;
      }
      if (b.provider === "aws" && b.storage_type.toLowerCase() === "gp2") {
        const gp2 = lookupEbsRate(bundle, "gp2", b.region, rules);
        const gp3 = lookupEbsRate(bundle, "gp3", b.region, rules);
        if (gp3.rateMicro < gp2.rateMicro) {
          const expectedCents = b.qty_micro > 0n
            ? multiplyScaledToCents(b.qty_micro, gp3.rateMicro)
            : microToCents((b.billed_micro * gp3.rateMicro) / gp2.rateMicro);
          const savings = billedCents - expectedCents;
          if (savings >= 100) {
            findings.push({
              finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
              vector: "V1_CLOUD",
              rule_code: "CLOUD_GP2_TO_GP3",
              severity: savings >= 10000 ? "HIGH" : "MEDIUM",
              confidence_bps: 9900,
              title: `AWS EBS gp2 to gp3 online storage upgrade on ${b.resource_id}`,
              provider_or_vendor: "AWS",
              account_or_entity: b.account_id,
              resource_or_reference_id: b.resource_id,
              period_start: fmtDateUtc(b.period_start),
              period_end: fmtDateUtc(b.period_end),
              billed_cents: billedCents,
              expected_cents: expectedCents,
              recoverable_cents: savings,
              annualized_recoverable_cents: savings * 12,
              recovery_horizon: "RECURRING_MONTHLY",
              source_rows: b.rows,
              source_file: b.source_file,
              evidence: { formula: `AWS EBS gp2 vs gp3 (${gp3.source}, SKU ${gp3.sku}) => saves ${formatUsd(savings)}/mo`, rate_card_source: gp3.source, rate_card_sku: gp3.sku, region: b.region },
              remediation_action: { kind: "TERRAFORM_CLI", action_type: "modify_ebs_gp2_to_gp3", summary: `Modify EBS volume ${b.resource_id} online from gp2 to gp3 (zero downtime).`, params: { provider: "aws", volume_id: b.resource_id, region: b.region, size_gb: Number(b.qty_micro / MICRO_SCALE) || 1 } }
            });
          }
        }
      }
    }

    // Rule 3a: Idle NAT Gateways
    const minNatHoursMicro = parseScaledBigInt(rulesV1.idle_nat_min_hours || 168, 6);
    const maxNatGbMicro = parseScaledBigInt(rulesV1.idle_nat_max_gb_processed || "0.01", 6);
    for (const b of natAgg.values()) {
      const billedCents = microToCents(b.billed_micro);
      if (billedCents <= 0) continue;
      if (b.hours_micro >= minNatHoursMicro && b.has_bytes && b.bytes_micro <= maxNatGbMicro) {
        if (hasCloudExclusionTag(b.tags, b.resource_name, rulesV1, "network")) {
          suppressed++;
          continue;
        }
        findings.push({
          finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
          vector: "V1_CLOUD",
          rule_code: "CLOUD_IDLE_NAT_EIP",
          severity: billedCents >= 3000 ? "HIGH" : "MEDIUM",
          confidence_bps: 9700,
          title: `Idle NAT Gateway ${b.resource_id} (zero traffic processed)`,
          provider_or_vendor: b.provider.toUpperCase(),
          account_or_entity: b.account_id,
          resource_or_reference_id: b.resource_id,
          period_start: fmtDateUtc(b.period_start),
          period_end: fmtDateUtc(b.period_end),
          billed_cents: billedCents,
          expected_cents: 0,
          recoverable_cents: billedCents,
          annualized_recoverable_cents: billedCents * 12,
          recovery_horizon: "RECURRING_MONTHLY",
          source_rows: b.rows,
          source_file: b.source_file,
          evidence: { formula: `NAT Gateway billed ${formatUsd(billedCents)} with <= 0.01 GB traffic`, region: b.region },
          remediation_action: { kind: "TERRAFORM_CLI", action_type: "delete_idle_nat_gateway", summary: `Verify route tables and delete idle NAT Gateway ${b.resource_id} in ${b.region}.`, params: { provider: b.provider, nat_gateway_id: b.resource_id, region: b.region } }
        });
      }
    }

    // Rule 3b: Unassociated EIPs
    for (const b of eipAgg.values()) {
      const billedCents = microToCents(b.billed_micro);
      if (billedCents <= 0) continue;
      if (b.is_idle_ut || b.attachment_state === "unassociated") {
        if (hasCloudExclusionTag(b.tags, b.resource_name, rulesV1, "network")) {
          suppressed++;
          continue;
        }
        findings.push({
          finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
          vector: "V1_CLOUD",
          rule_code: "CLOUD_IDLE_NAT_EIP",
          severity: billedCents >= 1000 ? "MEDIUM" : "LOW",
          confidence_bps: 9900,
          title: `Unassociated Elastic IP ${b.resource_id} incurring idle address charges`,
          provider_or_vendor: b.provider.toUpperCase(),
          account_or_entity: b.account_id,
          resource_or_reference_id: b.resource_id,
          period_start: fmtDateUtc(b.period_start),
          period_end: fmtDateUtc(b.period_end),
          billed_cents: billedCents,
          expected_cents: 0,
          recoverable_cents: billedCents,
          annualized_recoverable_cents: billedCents * 12,
          recovery_horizon: "RECURRING_MONTHLY",
          source_rows: b.rows,
          source_file: b.source_file,
          evidence: { formula: `Unassociated Elastic IP billed ${formatUsd(billedCents)}/mo`, region: b.region },
          remediation_action: { kind: "TERRAFORM_CLI", action_type: "release_unassociated_eip", summary: `Release unassociated Elastic IP ${b.resource_id} in ${b.region}.`, params: { provider: b.provider, allocation_id: b.resource_id, region: b.region } }
        });
      }
    }

    // Rules 4 & 5: Steady-State OnDemand SP/RI Gap & Legacy-Gen Compute
    const minRatioBps = Math.round(Number(rulesV1.steady_state_sp_min_hours_ratio || "0.70") * 10000);
    const minAbsHoursMicro = parseScaledBigInt(rulesV1.steady_state_sp_min_hours_absolute || "336", 6);
    const edpTolBps = rulesV1.edp_discount_tolerance_bps || 300;
    const defaultSpDiscBps = rulesV1.default_1yr_sp_discount_bps || 2800;
    const legacyMap = rulesV1.legacy_gen_upgrade_map || {};
    const legacyMinBps = rulesV1.legacy_min_savings_bps || 500;

    for (const b of computeAgg.values()) {
      if (hasCloudExclusionTag(b.tags, b.resource_name, rulesV1, "compute")) {
        suppressed++;
        continue;
      }
      let spExpectedPostCents = null;
      const odEffCents = microToCents(b.od_eff_micro);
      const hasDiscTerm = ["Spot", "Reserved", "SavingsPlan", "CommittedUse", "EDP"].some((t) => b.terms.has(t));

      if (b.od_hours_micro >= minAbsHoursMicro && odEffCents >= 5000 && !hasDiscTerm) {
        if (hasEdpTag(b.tags, rulesV1)) {
          suppressed++;
        } else {
          const listBase = b.od_list_micro > 0n ? b.od_list_micro : b.od_billed_micro;
          const existingDiscBps = listBase > b.od_eff_micro && listBase > 0n ? ratioBpsBig(listBase - b.od_eff_micro, listBase) : 0;
          if (existingDiscBps >= defaultSpDiscBps - edpTolBps) {
            suppressed++;
          } else {
            const utilBps = ratioBpsBig(b.od_hours_micro, spanHoursMicro);
            if (utilBps >= minRatioBps) {
              const rates = lookupComputeRates(bundle, b.provider, b.instance_type, b.region);
              const actualEffHr = (b.od_eff_micro * MICRO_SCALE) / b.od_hours_micro;
              let targetHr = 0n;
              let rateSource = "rules_fallback";
              let rateSku = `fallback:${b.instance_type}`;
              if (rates.sp !== null) {
                targetHr = rates.sp;
                rateSource = "browser_rate_card_json";
                rateSku = rates.spSku;
              } else if (rates.od !== null) {
                targetHr = (rates.od * BigInt(10000 - defaultSpDiscBps)) / 10000n;
                rateSource = "browser_rate_card_json+1yr_sp_factor";
                rateSku = rates.odSku;
              } else {
                const baseHr = listBase > 0n ? (listBase * MICRO_SCALE) / b.od_hours_micro : actualEffHr;
                targetHr = (baseHr * BigInt(10000 - defaultSpDiscBps)) / 10000n;
              }
              const edpThresh = (targetHr * BigInt(10000 + edpTolBps)) / 10000n;
              if (actualEffHr > edpThresh) {
                const expectedCents = multiplyScaledToCents(b.od_hours_micro, targetHr);
                const savings = odEffCents - expectedCents;
                if (savings >= 2500) {
                  spExpectedPostCents = expectedCents;
                  findings.push({
                    finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
                    vector: "V1_CLOUD",
                    rule_code: "CLOUD_ONDEMAND_SP_RI_GAP",
                    severity: savings >= 25000 ? "HIGH" : "MEDIUM",
                    confidence_bps: 9500,
                    title: `Steady-state OnDemand ${b.instance_type} (${b.resource_id}) eligible for 1-Yr Savings Plan / RI`,
                    provider_or_vendor: b.provider.toUpperCase(),
                    account_or_entity: b.account_id,
                    resource_or_reference_id: b.resource_id,
                    period_start: fmtDateUtc(b.period_start),
                    period_end: fmtDateUtc(b.period_end),
                    billed_cents: odEffCents,
                    expected_cents: expectedCents,
                    recoverable_cents: savings,
                    annualized_recoverable_cents: savings * 12,
                    recovery_horizon: "RECURRING_MONTHLY",
                    source_rows: b.rows,
                    source_file: b.source_file,
                    evidence: { formula: `Steady-state OnDemand (util ${(utilBps / 100).toFixed(1)}%) vs 1-Yr SP/RI (${rateSource}, SKU ${rateSku})`, rate_card_source: rateSource, rate_card_sku: rateSku, region: b.region },
                    remediation_action: { kind: "TERRAFORM_CLI", action_type: "purchase_1yr_savings_plan_analysis", summary: `Evaluate 1-Year No-Upfront Compute Savings Plan for ${b.instance_type}.`, params: { provider: b.provider, instance_type: b.instance_type, region: b.region } }
                  });
                }
              } else {
                suppressed++;
              }
            }
          }
        }
      }

      // Rule 5: Legacy-Gen Compute (RT-02: skip Spot, Reserved, CommittedUse; RT-04: proven live rate drop only)
      if (b.terms.has("Spot") || b.terms.has("Reserved") || b.terms.has("CommittedUse")) {
        suppressed++;
        continue;
      }
      const totalEffCents = spExpectedPostCents !== null ? spExpectedPostCents : microToCents(b.total_eff_micro);
      if (totalEffCents < 5000 || b.hours_micro < 100n * MICRO_SCALE) continue;

      let targetInst = null;
      let legacyKey = null;
      if (b.provider === "aws") {
        const m = b.instance_type.toLowerCase().match(/^([a-z0-9]+)\.([a-z0-9]+)$/);
        if (m && legacyMap[m[1]]) {
          legacyKey = m[1];
          targetInst = `${legacyMap[m[1]]}.${m[2]}`;
        }
      } else if (b.provider === "azure" && b.instance_type.toLowerCase().startsWith("standard_")) {
        const suf = b.instance_type.toLowerCase().slice(9);
        if (legacyMap[suf]) {
          legacyKey = suf;
          targetInst = `Standard_${legacyMap[suf]}`;
        }
      }
      if (targetInst && legacyKey) {
        const currRates = lookupComputeRates(bundle, b.provider, b.instance_type, b.region);
        const tgtRates = lookupComputeRates(bundle, b.provider, targetInst, b.region);
        let savingsBps = 0;
        let rateSource = "browser_rate_card_json";
        if (currRates.od !== null && tgtRates.od !== null) {
          if (tgtRates.od < currRates.od) {
            savingsBps = ratioBpsBig(currRates.od - tgtRates.od, currRates.od);
          } else {
            // RT-04: Equal or higher official list price -> zero phantom savings!
            suppressed++;
            continue;
          }
        }
        if (savingsBps >= legacyMinBps) {
          const savCents = applyBpsCents(totalEffCents, savingsBps);
          if (savCents >= 1000) {
            findings.push({
              finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
              vector: "V1_CLOUD",
              rule_code: "CLOUD_LEGACY_GEN_COMPUTE",
              severity: "MEDIUM",
              confidence_bps: 9400,
              title: `Legacy-gen compute ${b.instance_type} -> ${targetInst} on ${b.resource_id}`,
              provider_or_vendor: b.provider.toUpperCase(),
              account_or_entity: b.account_id,
              resource_or_reference_id: b.resource_id,
              period_start: fmtDateUtc(b.period_start),
              period_end: fmtDateUtc(b.period_end),
              billed_cents: totalEffCents,
              expected_cents: totalEffCents - savCents,
              recoverable_cents: savCents,
              annualized_recoverable_cents: savCents * 12,
              recovery_horizon: "RECURRING_MONTHLY",
              source_rows: b.rows,
              source_file: b.source_file,
              evidence: { formula: `Proven live rate drop ${b.instance_type} -> ${targetInst}: ${(savingsBps / 100).toFixed(2)}% = ${formatUsd(savCents)}/mo`, rate_card_source: rateSource, rate_card_sku: tgtRates.odSku, region: b.region },
              remediation_action: { kind: "TERRAFORM_CLI", action_type: "upgrade_legacy_instance", summary: `Upgrade ${b.resource_id} from ${b.instance_type} to ${targetInst}.`, params: { provider: b.provider, instance_id: b.resource_id, target_type: targetInst, region: b.region } }
            });
          }
        }
      }
    }

    // Rule 6: Public Internet Egress vs Cloudflare R2
    const minEgressGbMicro = parseScaledBigInt(rulesV1.egress_min_gb || "1000", 6);
    const minEgressCents = rulesV1.egress_min_cost_cents || 9000;
    for (const b of egressAgg.values()) {
      const billedCents = microToCents(b.billed_micro);
      if (b.gb_micro >= minEgressGbMicro && billedCents >= minEgressCents) {
        const eg = lookupEgressRate(bundle, b.provider, b.region, rules);
        const expectedR2 = multiplyScaledToCents(b.gb_micro, eg.r2Micro);
        const sav = billedCents - expectedR2;
        if (sav > 0) {
          findings.push({
            finding_id: `RAM-V1-${String(seq++).padStart(5, "0")}`,
            vector: "V1_CLOUD",
            rule_code: "CLOUD_EGRESS_VS_R2",
            severity: sav >= 50000 ? "HIGH" : "MEDIUM",
            confidence_bps: 9400,
            title: `Public internet egress tax (${Number(b.gb_micro / MICRO_SCALE).toLocaleString("en-US")} GB in ${b.region}) vs Cloudflare R2 $0/GB`,
            provider_or_vendor: b.provider.toUpperCase(),
            account_or_entity: b.account_id,
            resource_or_reference_id: `egress:${b.provider}:${b.region}`,
            period_start: fmtDateUtc(b.period_start),
            period_end: fmtDateUtc(b.period_end),
            billed_cents: billedCents,
            expected_cents: expectedR2,
            recoverable_cents: sav,
            annualized_recoverable_cents: sav * 12,
            recovery_horizon: "RECURRING_MONTHLY",
            source_rows: b.rows,
            source_file: b.source_file,
            evidence: { formula: `Public internet egress billed ${formatUsd(billedCents)} vs Cloudflare R2 $0.00/GB (${eg.source})`, rate_card_source: eg.source, region: b.region },
            remediation_action: { kind: "TERRAFORM_CLI", action_type: "offload_egress_cloudflare_r2", summary: `Offload public internet egress to Cloudflare R2 ($0.00/GB egress).`, params: { provider: b.provider, region: b.region } }
          });
        }
      }
    }

    return { findings, suppressed };
  }

  // ---------------------------------------------------------------------------
  // 6. Vector 2 — SaaS Seat Creep & Silent Renewal Hikes (Gen 2)
  // ---------------------------------------------------------------------------

  function evaluateSaas(seats, invoices, rules) {
    const rv2 = rules.vector2_saas || {};
    const zombieDays = rv2.zombie_inactive_days || 60;
    const graceDays = rv2.offboarding_grace_days || 7;
    const minHikeBps = rv2.silent_hike_min_bps || 500;
    const exclStatuses = new Set((rv2.excluded_employment_statuses || []).map((s) => s.toLowerCase()));
    const exclRoles = new Set((rv2.excluded_zombie_roles || []).map((s) => s.toLowerCase()));
    const adminPrefixes = (rv2.admin_email_prefixes || []).map((s) => s.toLowerCase());

    const findings = [];
    let suppressed = 0;
    let seq = 1;
    const claimed = new Set();

    // Rule 1: Post-offboarding
    for (const r of seats) {
      if (r.monthly_cost_cents <= 0 || r.prorated) continue;
      if (["terminated", "offboarded", "separated", "inactive_employee"].includes(r.employment_status)) {
        if (r.legal_hold) { suppressed++; continue; }
        const days = r.termination_ms !== null ? daysBetween(r.termination_ms, r.as_of_ms) : graceDays + 1;
        if (days <= graceDays) { suppressed++; continue; }
        claimed.add(r.record_id);
        findings.push({
          finding_id: `RAM-V2-${String(seq++).padStart(5, "0")}`,
          vector: "V2_SAAS",
          rule_code: "SAAS_POST_OFFBOARDING_SEAT",
          severity: "HIGH",
          confidence_bps: 9900,
          title: `Post-offboarding billed ${r.vendor} seat for ${r.user_email}`,
          provider_or_vendor: r.vendor,
          account_or_entity: r.workspace_id,
          resource_or_reference_id: `${r.vendor}:${r.workspace_id}:${r.user_email}`,
          period_start: r.billing_period,
          period_end: fmtDateUtc(r.as_of_ms),
          billed_cents: r.monthly_cost_cents,
          expected_cents: 0,
          recoverable_cents: r.monthly_cost_cents,
          annualized_recoverable_cents: r.monthly_cost_cents * 12,
          recovery_horizon: "RECURRING_MONTHLY",
          source_rows: [r.row_num],
          source_file: r.source_file,
          evidence: { formula: `Terminated ${days}d prior; seat still billed ${formatUsd(r.monthly_cost_cents)}/mo` },
          remediation_action: { kind: "SAAS_DEPROVISION", summary: `Deprovision ${r.user_email} from ${r.vendor} and request post-offboarding credit memo.` }
        });
      }
    }

    // Rule 2: Zombie seats
    for (const r of seats) {
      if (claimed.has(r.record_id) || r.monthly_cost_cents <= 0 || r.prorated) continue;
      if (r.legal_hold || exclStatuses.has(r.employment_status) || exclRoles.has(r.role)) { suppressed++; continue; }
      const days = r.last_active_ms !== null ? daysBetween(r.last_active_ms, r.as_of_ms) : zombieDays + 1;
      if (days >= zombieDays) {
        claimed.add(r.record_id);
        findings.push({
          finding_id: `RAM-V2-${String(seq++).padStart(5, "0")}`,
          vector: "V2_SAAS",
          rule_code: "SAAS_ZOMBIE_SEAT",
          severity: r.monthly_cost_cents >= 10000 ? "HIGH" : "MEDIUM",
          confidence_bps: 9600,
          title: `Zombie inactive ${r.vendor} seat (${days}d inactive) for ${r.user_email}`,
          provider_or_vendor: r.vendor,
          account_or_entity: r.workspace_id,
          resource_or_reference_id: `${r.vendor}:${r.workspace_id}:${r.user_email}`,
          period_start: r.billing_period,
          period_end: fmtDateUtc(r.as_of_ms),
          billed_cents: r.monthly_cost_cents,
          expected_cents: 0,
          recoverable_cents: r.monthly_cost_cents,
          annualized_recoverable_cents: r.monthly_cost_cents * 12,
          recovery_horizon: "RECURRING_MONTHLY",
          source_rows: [r.row_num],
          source_file: r.source_file,
          evidence: { formula: `Inactive ${days} days (>= ${zombieDays}d threshold); billed ${formatUsd(r.monthly_cost_cents)}/mo` },
          remediation_action: { kind: "SAAS_DEPROVISION", summary: `Reclaim inactive ${r.vendor} seat for ${r.user_email}.` }
        });
      }
    }

    // Rule 3: Duplicate cross-workspace seats
    const dupMap = new Map();
    for (const r of seats) {
      if (claimed.has(r.record_id) || r.monthly_cost_cents <= 0 || r.prorated || r.legal_hold) continue;
      const ukey = (r.user_email || r.employee_id).trim().toLowerCase();
      if (!ukey) continue;
      const k = `${r.vendor.trim().toLowerCase()}|${ukey}|${r.billing_period}`;
      if (!dupMap.has(k)) dupMap.set(k, []);
      dupMap.get(k).push(r);
    }
    for (const grp of dupMap.values()) {
      if (grp.length < 2) continue;
      const envs = new Set(grp.map((g) => g.workspace_env));
      const isAdmin = grp.some((g) => g.role === "admin" || adminPrefixes.some((p) => g.user_email.toLowerCase().startsWith(p)));
      if (isAdmin && envs.size >= 2 && ["staging", "sandbox", "dev", "qa", "test"].some((e) => envs.has(e))) {
        suppressed++;
        continue;
      }
      grp.sort((a, b) => b.monthly_cost_cents - a.monthly_cost_cents || a.row_num - b.row_num);
      const primary = grp[0];
      const dupCents = grp.slice(1).reduce((s, d) => s + d.monthly_cost_cents, 0);
      const totCents = grp.reduce((s, d) => s + d.monthly_cost_cents, 0);
      findings.push({
        finding_id: `RAM-V2-${String(seq++).padStart(5, "0")}`,
        vector: "V2_SAAS",
        rule_code: "SAAS_DUPLICATE_SEAT",
        severity: dupCents >= 5000 ? "HIGH" : "MEDIUM",
        confidence_bps: 9700,
        title: `Duplicate ${primary.vendor} seats (${grp.length}x) for ${primary.user_email}`,
        provider_or_vendor: primary.vendor,
        account_or_entity: grp.map((g) => g.workspace_id).join(","),
        resource_or_reference_id: `${primary.vendor}:${primary.user_email}`,
        period_start: primary.billing_period,
        period_end: fmtDateUtc(primary.as_of_ms),
        billed_cents: totCents,
        expected_cents: primary.monthly_cost_cents,
        recoverable_cents: dupCents,
        annualized_recoverable_cents: dupCents * 12,
        recovery_horizon: "RECURRING_MONTHLY",
        source_rows: grp.map((g) => g.row_num),
        source_file: primary.source_file,
        evidence: { formula: `User billed across ${grp.length} workspaces: ${formatUsd(totCents)} - 1 retained ${formatUsd(primary.monthly_cost_cents)} = ${formatUsd(dupCents)}/mo` },
        remediation_action: { kind: "SAAS_DEPROVISION", summary: `Consolidate ${primary.user_email} to single ${primary.vendor} workspace.` }
      });
    }

    // Rule 4: Silent Renewal Hike (RT-05: <25d implicit proration + canonical cycle-month normalization)
    function cycleMonths(days) {
      if (days >= 27 && days <= 32) return 1;
      if (days >= 88 && days <= 93) return 3;
      if (days >= 178 && days <= 186) return 6;
      if (days >= 360 && days <= 367) return 12;
      return days / 30.4375;
    }
    const invMap = new Map();
    for (const inv of invoices) {
      if (inv.prorated || inv.unit_price_cents <= 0 || inv.seat_count <= 0) continue;
      const k = `${inv.vendor.trim().toLowerCase()}|${inv.contract_id.trim().toLowerCase()}`;
      if (!invMap.has(k)) invMap.set(k, []);
      invMap.get(k).push(inv);
    }
    for (const grp of invMap.values()) {
      if (grp.length < 2) continue;
      grp.sort((a, b) => a.start_ms - b.start_ms || a.row_num - b.row_num);
      for (let i = 1; i < grp.length; i++) {
        const prev = grp[i - 1], curr = grp[i];
        if (prev.plan_tier.toLowerCase() !== curr.plan_tier.toLowerCase()) { suppressed++; continue; }
        const prevDays = daysBetween(prev.start_ms, prev.end_ms) + 1;
        const currDays = daysBetween(curr.start_ms, curr.end_ms) + 1;
        if (prevDays < 25 || currDays < 25) { suppressed++; continue; }
        const prevMo = cycleMonths(prevDays);
        const currMo = cycleMonths(currDays);
        const prevMonthlyCents = prev.unit_price_cents / prevMo;
        const currMonthlyCents = curr.unit_price_cents / currMo;
        if (currMonthlyCents <= prevMonthlyCents) { suppressed++; continue; }
        const hikeBps = Math.round(((currMonthlyCents - prevMonthlyCents) * 10000) / prevMonthlyCents);
        if (hikeBps < minHikeBps) continue;
        const expectedUnit = Math.round(prevMonthlyCents * currMo);
        const deltaUnit = curr.unit_price_cents - expectedUnit;
        if (deltaUnit <= 0) continue;
        const overcharge = deltaUnit * curr.seat_count;
        const cyclesPerYr = Math.max(1, Math.round(12 / currMo));
        findings.push({
          finding_id: `RAM-V2-${String(seq++).padStart(5, "0")}`,
          vector: "V2_SAAS",
          rule_code: "SAAS_SILENT_RENEWAL_HIKE",
          severity: overcharge >= 25000 ? "HIGH" : "MEDIUM",
          confidence_bps: 9500,
          title: `Silent ${(hikeBps / 100).toFixed(1)}% unit-price renewal hike on ${curr.vendor} (${curr.plan_tier}, ${curr.contract_id})`,
          provider_or_vendor: curr.vendor,
          account_or_entity: curr.contract_id,
          resource_or_reference_id: `${curr.vendor}:${curr.contract_id}:${fmtDateUtc(curr.start_ms)}`,
          period_start: fmtDateUtc(curr.start_ms),
          period_end: fmtDateUtc(curr.end_ms),
          billed_cents: curr.unit_price_cents * curr.seat_count,
          expected_cents: expectedUnit * curr.seat_count,
          recoverable_cents: overcharge,
          annualized_recoverable_cents: overcharge * cyclesPerYr,
          recovery_horizon: cyclesPerYr > 1 ? "RECURRING_MONTHLY" : "ONE_TIME_REFUND",
          source_rows: [prev.row_num, curr.row_num],
          source_file: curr.source_file,
          evidence: { formula: `Same tier '${curr.plan_tier}' (cadence-normalized): +${(hikeBps / 100).toFixed(2)}% across ${curr.seat_count} seats = ${formatUsd(overcharge)}` },
          remediation_action: { kind: "VENDOR_CREDIT_MEMO", summary: `Request renewal rate reconciliation credit memo from ${curr.vendor} for ${curr.contract_id}.` }
        });
      }
    }
    return { findings, suppressed };
  }

  // ---------------------------------------------------------------------------
  // 7. Vector 3 — AP Duplicate Vendor Invoices & PO Overcharges (Gen 2)
  // ---------------------------------------------------------------------------

  function normApVendor(t) {
    return String(t.vendor_id || t.vendor_name || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  }

  function fuzzyInvoiceRoot(inv) {
    let s = String(inv || "").trim();
    if (!s) return "";
    let msSuffix = "";
    const m = s.match(/[-/](\d{1,2})$/);
    if (m) {
      msSuffix = `-m${Number(m[1])}`;
      s = s.slice(0, m.index);
    }
    s = s.replace(/^(?:inv(?:oice)?|bill|doc|ref|no)[#:\-\s_]*/i, "");
    s = s.replace(/(?:[\-\s_]*(?:dup(?:licate)?|copy|rev(?:ised)?|resend|reissue|r\d*|\(\d+\))|(?<=\d)[a-z])$/i, "");
    let alnum = s.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
    if (/^\d+$/.test(alnum)) alnum = alnum.replace(/^0+/, "") || "0";
    return alnum + msSuffix;
  }

  function evaluateAp(txs, poContracts, rules) {
    const rv3 = rules.vector3_ap || {};
    const fuzzyWin = rv3.fuzzy_duplicate_window_days || 21;
    const dcWin = rv3.dual_channel_window_days || 14;
    const retMin = rv3.recurring_retainer_min_days || 25;
    const retMax = rv3.recurring_retainer_max_days || 35;
    const recKws = (rv3.recurring_memo_keywords || []).map((k) => k.toLowerCase());
    const msKws = (rv3.milestone_keywords || []).map((k) => k.toLowerCase());
    const splitKws = (rv3.split_payment_keywords || ["partial", "split", "tranche", "installment", "deposit", "balance", "final", "progress", "1 of ", "2 of ", "part 1", "part 2", "50%"]).map((k) => k.toLowerCase());

    let suppressed = 0;
    const positives = [];
    const credits = [];
    for (const tx of txs) {
      if (["void", "voided", "reversed", "cancelled", "canceled"].includes(tx.status)) { suppressed++; continue; }
      if (tx.amount_cents < 0 || tx.status === "credit_memo" || tx.payment_channel === "CREDIT_MEMO") credits.push(tx);
      else if (tx.amount_cents > 0) positives.push(tx);
    }

    // O(1) credit memo netting
    const posIdx = new Map();
    for (const p of positives) {
      const k = `${normApVendor(p)}|${p.amount_cents}`;
      if (!posIdx.has(k)) posIdx.set(k, []);
      posIdx.get(k).push(p);
    }
    const cancelled = new Set();
    for (const cr of credits) {
      const cands = posIdx.get(`${normApVendor(cr)}|${Math.abs(cr.amount_cents)}`) || [];
      const crInv = cr.invoice_number.trim().toUpperCase();
      const crRoot = fuzzyInvoiceRoot(cr.invoice_number);
      let matched = false;
      for (const p of cands) {
        if (cancelled.has(p.record_id)) continue;
        const pInv = p.invoice_number.trim().toUpperCase();
        if ((crInv && pInv === crInv) || (crRoot && fuzzyInvoiceRoot(p.invoice_number) === crRoot) || (pInv && cr.memo.toUpperCase().includes(pInv))) {
          cancelled.add(p.record_id);
          suppressed++;
          matched = true;
          break;
        }
      }
      if (!matched) {
        for (const p of cands) {
          if (cancelled.has(p.record_id)) continue;
          if (Math.abs(daysBetween(p.invoice_ms, cr.invoice_ms)) <= 30) {
            cancelled.add(p.record_id);
            suppressed++;
            break;
          }
        }
      }
    }

    const active = positives.filter((p) => !cancelled.has(p.record_id));
    const claimed = new Set();
    const findings = [];
    let seq = 1;

    function isDistinctBranch(a, b) {
      if (a.po_number && b.po_number && a.po_number.toUpperCase() !== b.po_number.toUpperCase()) return true;
      if (a.bol_number && b.bol_number && a.bol_number.toUpperCase() !== b.bol_number.toUpperCase()) return true;
      if (a.branch && b.branch && a.branch.toLowerCase() !== b.branch.toLowerCase()) return true;
      return false;
    }
    function isSplitPartial(a, b) {
      const ma = a.memo.trim().toLowerCase(), mb = b.memo.trim().toLowerCase();
      if (!ma || !mb || ma === mb) return false;
      const ah = splitKws.some((k) => ma.includes(k));
      const bh = splitKws.some((k) => mb.includes(k));
      if (!ah && !bh) return false;
      return (a.payment_ms || a.invoice_ms) !== (b.payment_ms || b.invoice_ms) || (ah && bh);
    }
    function isRecurringOrMilestone(a, b) {
      const gap = Math.abs(daysBetween(a.invoice_ms, b.invoice_ms));
      if ((a.is_recurring_contract || b.is_recurring_contract) && gap >= retMin) return true;
      if (gap >= retMin && gap <= retMax && a.invoice_number.toUpperCase() !== b.invoice_number.toUpperCase()) return true;
      const ma = a.memo.toLowerCase(), mb = b.memo.toLowerCase();
      if (gap >= 20 && recKws.some((k) => ma.includes(k) || mb.includes(k))) return true;
      if (msKws.some((k) => ma.includes(k) || mb.includes(k)) && ma !== mb && a.invoice_number.toUpperCase() !== b.invoice_number.toUpperCase()) return true;
      return false;
    }

    // RT-G3-03: Multi-line heterogeneous batch voucher guard (exclude across Rules 1, 2, AND 3 via claimed)
    const voucherAmtsByDate = new Map();
    for (const tx of active) {
      const inv = tx.invoice_number.trim().toUpperCase();
      if (!inv) continue;
      const vk = `${normApVendor(tx)}|${inv}|${tx.payment_ms || tx.invoice_ms}`;
      if (!voucherAmtsByDate.has(vk)) voucherAmtsByDate.set(vk, new Set());
      voucherAmtsByDate.get(vk).add(tx.amount_cents);
    }
    for (const tx of active) {
      const inv = tx.invoice_number.trim().toUpperCase();
      if (!inv) continue;
      const vk = `${normApVendor(tx)}|${inv}|${tx.payment_ms || tx.invoice_ms}`;
      if ((voucherAmtsByDate.get(vk)?.size || 0) >= 2) {
        claimed.add(tx.record_id);
        suppressed++;
      }
    }

    // Rule 1: Exact duplicate
    const exactMap = new Map();
    for (const tx of active) {
      if (claimed.has(tx.record_id)) continue;
      const inv = tx.invoice_number.trim().toUpperCase();
      if (!inv) continue;
      const k = `${normApVendor(tx)}|${inv}|${tx.amount_cents}`;
      if (!exactMap.has(k)) exactMap.set(k, []);
      exactMap.get(k).push(tx);
    }
    for (const grp of exactMap.values()) {
      if (grp.length < 2) continue;
      grp.sort((a, b) => a.invoice_ms - b.invoice_ms || a.row_num - b.row_num);
      const anchor = grp[0];
      const dups = [];
      for (const c of grp.slice(1)) {
        if (isDistinctBranch(anchor, c) || isSplitPartial(anchor, c)) { suppressed++; continue; }
        dups.push(c);
      }
      if (!dups.length) continue;
      const all = [anchor, ...dups];
      all.forEach((x) => claimed.add(x.record_id));
      const channels = new Set(all.map((x) => x.payment_channel));
      const isDc = channels.size >= 2 && channels.has("CARD");
      const recCents = anchor.amount_cents * dups.length;
      findings.push({
        finding_id: `RAM-V3-${String(seq++).padStart(5, "0")}`,
        vector: "V3_AP",
        rule_code: isDc ? "AP_DUAL_CHANNEL_DOUBLE_PAY" : "AP_EXACT_DUPLICATE",
        severity: "HIGH",
        confidence_bps: 9900,
        title: isDc ? `Dual-channel double payment (${[...channels].sort().join(" + ")}) on ${anchor.vendor_name} ${anchor.invoice_number}` : `Exact duplicate AP invoice ${anchor.invoice_number} (${anchor.vendor_name})`,
        provider_or_vendor: anchor.vendor_name,
        account_or_entity: anchor.vendor_id,
        resource_or_reference_id: anchor.invoice_number,
        period_start: fmtDateUtc(Math.min(...all.map((x) => x.invoice_ms))),
        period_end: fmtDateUtc(Math.max(...all.map((x) => x.invoice_ms))),
        billed_cents: anchor.amount_cents * all.length,
        expected_cents: anchor.amount_cents,
        recoverable_cents: recCents,
        annualized_recoverable_cents: recCents,
        recovery_horizon: "ONE_TIME_REFUND",
        source_rows: all.map((x) => x.row_num),
        source_file: anchor.source_file,
        evidence: { formula: `Invoice ${anchor.invoice_number} paid ${all.length}x at ${formatUsd(anchor.amount_cents)} => ${formatUsd(recCents)} duplicate` },
        remediation_action: { kind: "VENDOR_CREDIT_MEMO", summary: `Request factual refund/credit memo of ${formatUsd(recCents)} from ${anchor.vendor_name}.` }
      });
    }

    // Rule 2: Fuzzy invoice duplicate
    const fuzzyMap = new Map();
    for (const tx of active) {
      if (claimed.has(tx.record_id)) continue;
      const root = fuzzyInvoiceRoot(tx.invoice_number);
      if (!root) continue;
      const k = `${normApVendor(tx)}|${root}|${tx.amount_cents}`;
      if (!fuzzyMap.has(k)) fuzzyMap.set(k, []);
      fuzzyMap.get(k).push(tx);
    }
    for (const grp of fuzzyMap.values()) {
      if (grp.length < 2) continue;
      grp.sort((a, b) => a.invoice_ms - b.invoice_ms || a.row_num - b.row_num);
      const anchor = grp[0];
      const dups = [];
      for (const c of grp.slice(1)) {
        if (isDistinctBranch(anchor, c) || isSplitPartial(anchor, c) || isRecurringOrMilestone(anchor, c)) { suppressed++; continue; }
        if (Math.abs(daysBetween(anchor.invoice_ms, c.invoice_ms)) > fuzzyWin) { suppressed++; continue; }
        dups.push(c);
      }
      if (!dups.length) continue;
      const all = [anchor, ...dups];
      all.forEach((x) => claimed.add(x.record_id));
      const recCents = anchor.amount_cents * dups.length;
      findings.push({
        finding_id: `RAM-V3-${String(seq++).padStart(5, "0")}`,
        vector: "V3_AP",
        rule_code: "AP_FUZZY_INVOICE_DUPLICATE",
        severity: "HIGH",
        confidence_bps: 9600,
        title: `Normalized/fuzzy duplicate AP invoices (${all.map((x) => x.invoice_number).join(", ")}) for ${anchor.vendor_name}`,
        provider_or_vendor: anchor.vendor_name,
        account_or_entity: anchor.vendor_id,
        resource_or_reference_id: `${anchor.invoice_number} / ${dups[0].invoice_number}`,
        period_start: fmtDateUtc(Math.min(...all.map((x) => x.invoice_ms))),
        period_end: fmtDateUtc(Math.max(...all.map((x) => x.invoice_ms))),
        billed_cents: anchor.amount_cents * all.length,
        expected_cents: anchor.amount_cents,
        recoverable_cents: recCents,
        annualized_recoverable_cents: recCents,
        recovery_horizon: "ONE_TIME_REFUND",
        source_rows: all.map((x) => x.row_num),
        source_file: anchor.source_file,
        evidence: { formula: `Normalized invoice root paid ${all.length}x for ${formatUsd(anchor.amount_cents)} each => ${formatUsd(recCents)} duplicate` },
        remediation_action: { kind: "VENDOR_CREDIT_MEMO", summary: `Verify invoice variants with ${anchor.vendor_name} and request ${formatUsd(recCents)} credit memo.` }
      });
    }

    // Rule 3: Dual-channel CARD + ACH/WIRE/CHECK
    const dcMap = new Map();
    for (const tx of active) {
      if (claimed.has(tx.record_id)) continue;
      const k = `${normApVendor(tx)}|${tx.amount_cents}`;
      if (!dcMap.has(k)) dcMap.set(k, []);
      dcMap.get(k).push(tx);
    }
    for (const grp of dcMap.values()) {
      if (grp.length < 2) continue;
      grp.sort((a, b) => (a.payment_ms || a.invoice_ms) - (b.payment_ms || b.invoice_ms) || a.row_num - b.row_num);
      const used = new Set();
      for (let i = 0; i < grp.length; i++) {
        const f = grp[i];
        if (used.has(f.record_id)) continue;
        for (let j = i + 1; j < grp.length; j++) {
          const s = grp[j];
          if (used.has(s.record_id) || f.payment_channel === s.payment_channel) continue;
          const pair = new Set([f.payment_channel, s.payment_channel]);
          if (!(pair.has("CARD") && (pair.has("ACH") || pair.has("WIRE") || pair.has("CHECK")))) continue;
          if (isDistinctBranch(f, s) || isSplitPartial(f, s) || isRecurringOrMilestone(f, s)) { suppressed++; continue; }
          const d1 = f.payment_ms || f.invoice_ms, d2 = s.payment_ms || s.invoice_ms;
          if (Math.abs(daysBetween(d1, d2)) > dcWin) continue;
          used.add(f.record_id); used.add(s.record_id);
          claimed.add(f.record_id); claimed.add(s.record_id);
          findings.push({
            finding_id: `RAM-V3-${String(seq++).padStart(5, "0")}`,
            vector: "V3_AP",
            rule_code: "AP_DUAL_CHANNEL_DOUBLE_PAY",
            severity: "HIGH",
            confidence_bps: 9500,
            title: `Dual-channel double payment (${f.payment_channel} + ${s.payment_channel}) to ${f.vendor_name}`,
            provider_or_vendor: f.vendor_name,
            account_or_entity: f.vendor_id,
            resource_or_reference_id: `${f.invoice_number} / ${s.invoice_number}`,
            period_start: fmtDateUtc(Math.min(d1, d2)),
            period_end: fmtDateUtc(Math.max(d1, d2)),
            billed_cents: f.amount_cents * 2,
            expected_cents: f.amount_cents,
            recoverable_cents: f.amount_cents,
            annualized_recoverable_cents: f.amount_cents,
            recovery_horizon: "ONE_TIME_REFUND",
            source_rows: [f.row_num, s.row_num],
            source_file: f.source_file,
            evidence: { formula: `Identical ${formatUsd(f.amount_cents)} paid via ${f.payment_channel} and ${s.payment_channel} within ${Math.abs(daysBetween(d1, d2))}d` },
            remediation_action: { kind: "VENDOR_CREDIT_MEMO", summary: `Confirm dual-channel payment with ${f.vendor_name} and request ${formatUsd(f.amount_cents)} refund.` }
          });
          break;
        }
      }
    }

    // Rule 4: PO Contract Unit-Price Overcharges
    if (poContracts.length > 0) {
      const exactPo = new Map();
      const vendorSkuPo = new Map();
      for (const c of poContracts) {
        const vk = String(c.vendor_id || c.vendor_name).trim().toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
        const sk = c.item_sku.trim().toUpperCase();
        if (c.po_number) exactPo.set(`${vk}|${c.po_number.trim().toUpperCase()}|${sk}`, c);
        const k2 = `${vk}|${sk}`;
        if (!vendorSkuPo.has(k2)) vendorSkuPo.set(k2, []);
        vendorSkuPo.get(k2).push(c);
      }
      for (const tx of active) {
        if (tx.unit_price_cents === null || !tx.item_sku || tx.qty_micro <= 0n) continue;
        const vk = normApVendor(tx);
        const sk = tx.item_sku.trim().toUpperCase();
        let ctr = tx.po_number ? exactPo.get(`${vk}|${tx.po_number.trim().toUpperCase()}|${sk}`) : null;
        if (!ctr) {
          for (const cand of vendorSkuPo.get(`${vk}|${sk}`) || []) {
            if (cand.start_ms !== null && tx.invoice_ms < cand.start_ms) continue;
            if (cand.end_ms !== null && tx.invoice_ms > cand.end_ms) continue;
            ctr = cand; break;
          }
        }
        if (ctr && tx.unit_price_cents > ctr.contract_unit_price_cents) {
          const deltaMicro = BigInt(tx.unit_price_cents - ctr.contract_unit_price_cents) * CENT_DIV;
          const overcharge = multiplyScaledToCents(tx.qty_micro, deltaMicro);
          const expected = multiplyScaledToCents(tx.qty_micro, BigInt(ctr.contract_unit_price_cents) * CENT_DIV);
          const billed = multiplyScaledToCents(tx.qty_micro, BigInt(tx.unit_price_cents) * CENT_DIV);
          if (overcharge > 0) {
            findings.push({
              finding_id: `RAM-V3-${String(seq++).padStart(5, "0")}`,
              vector: "V3_AP",
              rule_code: "AP_PO_CONTRACT_OVERCHARGE",
              severity: overcharge >= 10000 ? "HIGH" : "MEDIUM",
              confidence_bps: 9900,
              title: `PO contract unit-price overcharge on ${tx.vendor_name} ${tx.invoice_number} (${tx.item_sku})`,
              provider_or_vendor: tx.vendor_name,
              account_or_entity: ctr.po_number || tx.vendor_id,
              resource_or_reference_id: `${tx.invoice_number}:${tx.item_sku}`,
              period_start: fmtDateUtc(tx.invoice_ms),
              period_end: fmtDateUtc(tx.invoice_ms),
              billed_cents: billed,
              expected_cents: expected,
              recoverable_cents: overcharge,
              annualized_recoverable_cents: overcharge,
              recovery_horizon: "ONE_TIME_REFUND",
              source_rows: [tx.row_num],
              source_file: tx.source_file,
              evidence: { formula: `SKU ${tx.item_sku}: billed ${formatUsd(tx.unit_price_cents)} vs PO ${ctr.po_number} rate ${formatUsd(ctr.contract_unit_price_cents)} => ${formatUsd(overcharge)} overcharge` },
              remediation_action: { kind: "VENDOR_CREDIT_MEMO", summary: `Request PO rate adjustment credit memo of ${formatUsd(overcharge)} from ${tx.vendor_name}.` }
            });
          }
        }
      }
    }

    return { findings, suppressed };
  }

  // ---------------------------------------------------------------------------
  // 8. Vector 4 — Parcel & Freight Overcharges (Gen 2: RT-07 & RT-08 Hardened)
  // ---------------------------------------------------------------------------

  function evaluateFreight(records, bundle, rules) {
    const rv4 = rules.vector4_freight || {};
    const rv5 = rules.vector5_statutory || {};
    const defDivs = rv4.default_dim_divisors || { UPS: 139, FEDEX: 139, USPS: 166 };
    const gsrWins = rv4.gsr_claim_window_days || { UPS: 15, FEDEX: 15, USPS: 30 };
    const gsrSvcs = (rv4.gsr_eligible_services || []).map((s) => s.toLowerCase());
    const nonGsrKws = (rv4.non_gsr_exception_keywords || []).map((k) => k.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim());
    const peakWins = rv4.peak_gsr_suspension_windows || [];
    const cfrDays = rv5.cfr_378_window_days || 180;

    function isNonGsrException(raw) {
      const norm = String(raw || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
      if (!norm || ["none", "na", "n a", "null", "0", "ok", "carrier delay", "late", "service failure"].includes(norm)) return false;
      return nonGsrKws.some((k) => k && norm.includes(k));
    }
    function isPeak(carrier, shipMs) {
      if (shipMs === null) return false;
      const mmdd = fmtDateUtc(shipMs).slice(5);
      return peakWins.some((w) => w.carrier.toUpperCase() === carrier && mmdd >= w.start_mmdd && mmdd <= w.end_mmdd);
    }
    function cfrMeta(invMs, asOfMs) {
      const elapsed = Math.max(daysBetween(invMs, asOfMs), 0);
      const remaining = cfrDays - elapsed;
      const deadlineMs = invMs + cfrDays * 86400000;
      const status = remaining < 0 ? "EXPIRED_>180D" : remaining <= 14 ? "CRITICAL_<=14D" : remaining <= 30 ? "URGENT_<=30D" : "OPEN";
      return {
        citation: "49 CFR Part 378 (and 49 U.S.C. § 13710(a)(3)(B))",
        window_days: cfrDays,
        days_elapsed: elapsed,
        days_remaining: remaining,
        statutory_deadline_date: fmtDateUtc(deadlineMs),
        window_status: status
      };
    }

    const byTrack = new Map();
    for (const r of records) {
      const k = `${r.carrier}|${r.tracking_number}`;
      if (!byTrack.has(k)) byTrack.set(k, []);
      byTrack.get(k).push(r);
    }

    const findings = [];
    let suppressed = 0;
    let seq = 1;

    for (const grp of byTrack.values()) {
      const carrier = grp[0].carrier;
      const tracking = grp[0].tracking_number;
      if (!tracking) continue;
      let availCred = grp.filter((r) => r.billed_cents < 0 || ["CREDIT", "REFUND"].includes(r.charge_type)).reduce((s, r) => s + Math.abs(r.billed_cents), 0);
      const posRows = grp.filter((r) => r.billed_cents > 0 && !["CREDIT", "REFUND"].includes(r.charge_type));
      if (!posRows.length) continue;
      if (posRows.reduce((s, r) => s + r.billed_cents, 0) - availCred <= 0) { suppressed++; continue; }

      const freightRows = posRows.filter((r) => r.charge_type === "FREIGHT");

      // Rule 5: Duplicate tracking
      if (freightRows.length >= 2) {
        freightRows.sort((a, b) => a.invoice_ms - b.invoice_ms || a.row_num - b.row_num);
        const anchor = freightRows[0];
        const dupGross = freightRows.slice(1).reduce((s, r) => s + r.billed_cents, 0);
        const dupNet = Math.max(0, dupGross - availCred);
        if (dupNet > 0) {
          const asOf = anchor.as_of_ms ?? Math.max(...freightRows.map((r) => r.invoice_ms));
          const meta = cfrMeta(anchor.invoice_ms, asOf);
          if (anchor.as_of_ms !== null && meta.days_remaining < 0) { suppressed++; }
          else {
            availCred = Math.max(0, availCred - dupGross);
            findings.push({
              finding_id: `RAM-V4-${String(seq++).padStart(5, "0")}`,
              vector: "V4_FREIGHT",
              rule_code: "FREIGHT_DUPLICATE_TRACKING",
              severity: "HIGH",
              confidence_bps: 9900,
              title: `Duplicate ${carrier} freight billing (${freightRows.length}x) on tracking ${tracking}`,
              provider_or_vendor: carrier,
              account_or_entity: anchor.invoice_number,
              resource_or_reference_id: tracking,
              period_start: fmtDateUtc(anchor.invoice_ms),
              period_end: fmtDateUtc(Math.max(...freightRows.map((r) => r.invoice_ms))),
              billed_cents: freightRows.reduce((s, r) => s + r.billed_cents, 0),
              expected_cents: anchor.billed_cents,
              recoverable_cents: dupNet,
              annualized_recoverable_cents: dupNet,
              recovery_horizon: "STATUTORY_CLAIM",
              source_rows: freightRows.map((r) => r.row_num),
              source_file: anchor.source_file,
              evidence: { formula: `Tracking ${tracking} billed ${freightRows.length}x for primary freight => ${formatUsd(dupNet)} duplicate refund`, statutory_citation: meta.citation, cfr_378_window: meta },
              remediation_action: { kind: "CARRIER_CLAIM", summary: `Submit duplicate-payment claim to ${carrier} for ${tracking} under 49 CFR Part 378.` }
            });
          }
        } else { suppressed++; }
      }

      // Rule 4: Voided / manifested-not-shipped
      const voidRows = posRows.filter((r) => ["voided", "manifested_not_shipped"].includes(r.manifest_status) && r.first_scan_ms === null && r.actual_delivery_ms === null);
      if (voidRows.length) {
        const anchor = voidRows[0];
        const voidGross = voidRows.reduce((s, r) => s + r.billed_cents, 0);
        const voidNet = Math.max(0, voidGross - availCred);
        if (voidNet > 0) {
          const asOf = anchor.as_of_ms ?? anchor.invoice_ms;
          const meta = cfrMeta(anchor.invoice_ms, asOf);
          if (anchor.as_of_ms !== null && meta.days_remaining < 0) { suppressed++; continue; }
          findings.push({
            finding_id: `RAM-V4-${String(seq++).padStart(5, "0")}`,
            vector: "V4_FREIGHT",
            rule_code: "FREIGHT_VOID_LABEL_BILLED",
            severity: "HIGH",
            confidence_bps: 9900,
            title: `Voided / manifested-not-shipped ${carrier} label still billed (${tracking})`,
            provider_or_vendor: carrier,
            account_or_entity: anchor.invoice_number,
            resource_or_reference_id: tracking,
            period_start: fmtDateUtc(anchor.ship_ms ?? anchor.invoice_ms),
            period_end: fmtDateUtc(anchor.invoice_ms),
            billed_cents: voidGross,
            expected_cents: 0,
            recoverable_cents: voidNet,
            annualized_recoverable_cents: voidNet,
            recovery_horizon: "STATUTORY_CLAIM",
            source_rows: voidRows.map((r) => r.row_num),
            source_file: anchor.source_file,
            evidence: { formula: `Status '${anchor.manifest_status}' with zero origin scan => ${formatUsd(voidNet)} void refund`, statutory_citation: meta.citation, cfr_378_window: meta },
            remediation_action: { kind: "CARRIER_CLAIM", summary: `Request voided label refund of ${formatUsd(voidNet)} from ${carrier} for ${tracking}.` }
          });
          continue;
        }
        suppressed++;
        continue;
      }

      // Rule 1: Late GSR
      let gsrClaimed = false;
      if (freightRows.length) {
        const p = freightRows[0];
        if (p.guaranteed_delivery_ms !== null && p.actual_delivery_ms !== null && p.actual_delivery_ms > p.guaranteed_delivery_ms && gsrSvcs.some((s) => p.service_level.toLowerCase().includes(s))) {
          if (isNonGsrException(p.delay_exception_code) || isPeak(carrier, p.ship_ms ?? p.invoice_ms)) {
            suppressed++;
          } else {
            const win = gsrWins[carrier] || 15;
            const asOf = p.as_of_ms ?? p.invoice_ms;
            const meta = cfrMeta(p.invoice_ms, asOf);
            const daysLate = daysBetween(p.actual_delivery_ms, asOf);
            if ((p.as_of_ms !== null && daysLate > win) || (p.as_of_ms !== null && meta.days_remaining < 0)) {
              suppressed++;
            } else {
              const net = Math.max(0, p.billed_cents - availCred);
              if (net > 0) {
                gsrClaimed = true;
                const mins = Math.floor((p.actual_delivery_ms - p.guaranteed_delivery_ms) / 60000);
                const cite = carrier === "USPS" ? "USPS Domestic Mail Manual (DMM) 604.9.5.5" : `${carrier} Service Guarantee (GSR) — ${win}-day filing window`;
                findings.push({
                  finding_id: `RAM-V4-${String(seq++).padStart(5, "0")}`,
                  vector: "V4_FREIGHT",
                  rule_code: "FREIGHT_LATE_GSR",
                  severity: "HIGH",
                  confidence_bps: 9800,
                  title: `Late-delivery GSR refund (${mins} min late) on ${carrier} ${p.service_level} (${tracking})`,
                  provider_or_vendor: carrier,
                  account_or_entity: p.invoice_number,
                  resource_or_reference_id: tracking,
                  period_start: fmtDateUtc(p.ship_ms ?? p.invoice_ms),
                  period_end: fmtDateUtc(p.actual_delivery_ms),
                  billed_cents: p.billed_cents,
                  expected_cents: 0,
                  recoverable_cents: net,
                  annualized_recoverable_cents: net,
                  recovery_horizon: "STATUTORY_CLAIM",
                  source_rows: [p.row_num],
                  source_file: p.source_file,
                  evidence: { formula: `Late by ${mins} min (exception=${p.delay_exception_code || "NONE"}) => 100% GSR refund ${formatUsd(net)}`, statutory_citation: cite, cfr_378_window: meta },
                  remediation_action: { kind: "CARRIER_CLAIM", summary: `File GSR refund request with ${carrier} for ${tracking} (${formatUsd(net)}).` }
                });
              }
            }
          }
        }
      }

      // Rule 2: DIM Weight Error
      if (!gsrClaimed) {
        for (const r of posRows) {
          if (!["FREIGHT", "DIM_ADJUSTMENT"].includes(r.charge_type)) continue;
          if (r.l_micro <= 0n || r.w_micro <= 0n || r.h_micro <= 0n || r.billed_wt_micro <= 0n) continue;
          const div = r.contract_dim_divisor > 0 ? r.contract_dim_divisor : (defDivs[carrier] || 139);
          // cubic_in scaled by 1e18 -> divide by 1e12 to get micro-cu-in
          const cuInMicro = (r.l_micro * r.w_micro * r.h_micro) / (MICRO_SCALE * MICRO_SCALE);
          let expDim = 0;
          if (!(carrier === "USPS" && cuInMicro <= 1728n * MICRO_SCALE)) {
            expDim = ceilDivBig(cuInMicro, BigInt(div) * MICRO_SCALE);
          }
          const actCeil = r.actual_wt_micro > 0n ? ceilDivBig(r.actual_wt_micro, MICRO_SCALE) : 1;
          const expBill = Math.max(actCeil, expDim);
          if (r.billed_wt_micro > BigInt(expBill) * MICRO_SCALE) {
            let over = 0, expCents = 0;
            if (r.expected_base_rate_cents !== null) {
              expCents = r.expected_base_rate_cents;
              over = Math.max(0, r.billed_cents - expCents);
            } else if (r.rate_per_lb_cents !== null && r.rate_per_lb_cents > 0) {
              const excessMicro = r.billed_wt_micro - BigInt(expBill) * MICRO_SCALE;
              over = Math.min(r.billed_cents, multiplyScaledToCents(excessMicro, BigInt(r.rate_per_lb_cents) * CENT_DIV));
              expCents = r.billed_cents - over;
            } else {
              expCents = Number((BigInt(r.billed_cents) * BigInt(expBill) * MICRO_SCALE + r.billed_wt_micro / 2n) / r.billed_wt_micro);
              over = Math.max(0, r.billed_cents - expCents);
            }
            const net = Math.max(0, over - availCred);
            if (net > 0) {
              const asOf = r.as_of_ms ?? r.invoice_ms;
              const meta = cfrMeta(r.invoice_ms, asOf);
              if (r.as_of_ms !== null && meta.days_remaining < 0) { suppressed++; break; }
              findings.push({
                finding_id: `RAM-V4-${String(seq++).padStart(5, "0")}`,
                vector: "V4_FREIGHT",
                rule_code: "FREIGHT_DIM_WEIGHT_ERROR",
                severity: net >= 5000 ? "HIGH" : "MEDIUM",
                confidence_bps: 9800,
                title: `DIM weight arithmetic overcharge on ${carrier} ${tracking} (expected ${expBill} lb)`,
                provider_or_vendor: carrier,
                account_or_entity: r.invoice_number,
                resource_or_reference_id: tracking,
                period_start: fmtDateUtc(r.ship_ms ?? r.invoice_ms),
                period_end: fmtDateUtc(r.invoice_ms),
                billed_cents: r.billed_cents,
                expected_cents: expCents,
                recoverable_cents: net,
                annualized_recoverable_cents: net,
                recovery_horizon: "STATUTORY_CLAIM",
                source_rows: [r.row_num],
                source_file: r.source_file,
                evidence: { formula: `DIM divisor ${div} => expected billable ${expBill} lb => ${formatUsd(net)} overcharge`, statutory_citation: meta.citation, cfr_378_window: meta },
                remediation_action: { kind: "CARRIER_CLAIM", summary: `Submit DIM weight adjustment claim to ${carrier} for ${tracking} under 49 CFR Part 378.` }
              });
            }
            break;
          }
        }
      }

      // Rule 3: Residential surcharge on verified commercial address
      for (const r of posRows) {
        if (r.charge_type !== "RESIDENTIAL_SURCHARGE") continue;
        if (["commercial", "commercial_dock"].includes(r.dest_type) && r.commercial_verified) {
          const net = Math.max(0, r.billed_cents - availCred);
          if (net > 0) {
            const asOf = r.as_of_ms ?? r.invoice_ms;
            const meta = cfrMeta(r.invoice_ms, asOf);
            if (r.as_of_ms !== null && meta.days_remaining < 0) { suppressed++; continue; }
            findings.push({
              finding_id: `RAM-V4-${String(seq++).padStart(5, "0")}`,
              vector: "V4_FREIGHT",
              rule_code: "FREIGHT_RESIDENTIAL_MISCLASS",
              severity: "MEDIUM",
              confidence_bps: 9700,
              title: `Residential delivery surcharge misapplied to verified commercial address (${carrier} ${tracking})`,
              provider_or_vendor: carrier,
              account_or_entity: r.invoice_number,
              resource_or_reference_id: tracking,
              period_start: fmtDateUtc(r.ship_ms ?? r.invoice_ms),
              period_end: fmtDateUtc(r.invoice_ms),
              billed_cents: r.billed_cents,
              expected_cents: 0,
              recoverable_cents: net,
              annualized_recoverable_cents: net,
              recovery_horizon: "STATUTORY_CLAIM",
              source_rows: [r.row_num],
              source_file: r.source_file,
              evidence: { formula: `Verified commercial address billed residential surcharge ${formatUsd(net)}`, statutory_citation: meta.citation, cfr_378_window: meta },
              remediation_action: { kind: "CARRIER_CLAIM", summary: `Dispute residential surcharge on verified commercial delivery ${tracking} with ${carrier}.` }
            });
          }
        } else {
          suppressed++;
        }
      }
    }

    return { findings, suppressed };
  }

  // ---------------------------------------------------------------------------
  // 9. Vector 5 — Statutory & Arithmetic Discrepancies (Gen 2: RT-08 Hardened)
  // ---------------------------------------------------------------------------

  function evaluateStatutory(lines, rules) {
    const rv5 = rules.vector5_statutory || {};
    const intTol = rv5.integer_qty_tolerance_cents ?? 0;
    const fracTol = rv5.fractional_qty_tolerance_cents ?? 1;
    const winDays = rv5.cfr_378_window_days || 180;
    const critDays = rv5.cfr_378_critical_days_remaining || 14;
    const urgDays = rv5.cfr_378_urgent_days_remaining || 30;
    const cfrCite = "49 CFR Part 378 (and 49 U.S.C. § 13710(a)(3)(B))";

    const findings = [];
    let suppressed = 0;
    let seq = 1;

    for (const r of lines) {
      if (r.is_freight_overcharge) {
        const bMs = r.carrier_invoice_ms ?? r.invoice_ms;
        const aMs = r.as_of_ms ?? Date.now();
        if (winDays - Math.max(daysBetween(bMs, aMs), 0) < 0) {
          suppressed++;
          continue;
        }
      }
      const expSub = multiplyScaledToCents(r.qty_micro, r.unit_price_micro);
      const expTot = expSub - r.discount_cents + r.tax_cents;
      const diff = r.billed_line_total_cents - expTot;
      const isIntQty = (r.qty_micro % MICRO_SCALE) === 0n;
      const tol = isIntQty ? intTol : fracTol;
      let arithFlagged = false;

      if (diff > tol) {
        arithFlagged = true;
        findings.push({
          finding_id: `RAM-V5-${String(seq++).padStart(5, "0")}`,
          vector: "V5_STATUTORY",
          rule_code: "STAT_LINE_ITEM_ARITHMETIC",
          severity: diff >= 10000 ? "HIGH" : "MEDIUM",
          confidence_bps: 10000,
          title: `Line-item arithmetic overcharge on ${r.vendor_name} ${r.invoice_number} L${r.line_number}`,
          provider_or_vendor: r.vendor_name,
          account_or_entity: r.invoice_number,
          resource_or_reference_id: `${r.invoice_number}:L${r.line_number}`,
          period_start: fmtDateUtc(r.invoice_ms),
          period_end: fmtDateUtc(r.invoice_ms),
          billed_cents: r.billed_line_total_cents,
          expected_cents: expTot,
          recoverable_cents: diff,
          annualized_recoverable_cents: diff,
          recovery_horizon: "ONE_TIME_REFUND",
          source_rows: [r.row_num],
          source_file: r.source_file,
          evidence: { formula: `Expected ${formatUsd(expTot)} vs billed ${formatUsd(r.billed_line_total_cents)} => ${formatUsd(diff)} overcharge` },
          remediation_action: { kind: "INVOICE_ADJUSTMENT", summary: `Request arithmetic correction credit memo of ${formatUsd(diff)} from ${r.vendor_name}.` }
        });
      }

      if (r.tax_exempt_entity && r.tax_cents > 0) {
        if (r.tax_exempt_cert_id.trim()) {
          findings.push({
            finding_id: `RAM-V5-${String(seq++).padStart(5, "0")}`,
            vector: "V5_STATUTORY",
            rule_code: "STAT_TAX_EXEMPT_MISCHARGE",
            severity: r.tax_cents >= 10000 ? "HIGH" : "MEDIUM",
            confidence_bps: 9900,
            title: `Tax charged on tax-exempt invoice ${r.invoice_number} (${r.vendor_name}, cert ${r.tax_exempt_cert_id})`,
            provider_or_vendor: r.vendor_name,
            account_or_entity: r.tax_exempt_cert_id,
            resource_or_reference_id: `${r.invoice_number}:L${r.line_number}:TAX`,
            period_start: fmtDateUtc(r.invoice_ms),
            period_end: fmtDateUtc(r.invoice_ms),
            billed_cents: r.tax_cents,
            expected_cents: 0,
            recoverable_cents: r.tax_cents,
            annualized_recoverable_cents: r.tax_cents,
            recovery_horizon: "ONE_TIME_REFUND",
            source_rows: [r.row_num],
            source_file: r.source_file,
            evidence: { formula: `Active exemption cert '${r.tax_exempt_cert_id}'; tax billed ${formatUsd(r.tax_cents)} vs $0.00` },
            remediation_action: { kind: "INVOICE_ADJUSTMENT", summary: `Provide cert ${r.tax_exempt_cert_id} to ${r.vendor_name} for ${formatUsd(r.tax_cents)} tax credit memo.` }
          });
        } else {
          suppressed++;
        }
      }

      if (r.is_freight_overcharge) {
        const bMs = r.carrier_invoice_ms ?? r.invoice_ms;
        const aMs = r.as_of_ms ?? Date.now();
        const elapsed = Math.max(daysBetween(bMs, aMs), 0);
        const remaining = winDays - elapsed;
        const deadlineMs = bMs + winDays * 86400000;
        const wStatus = remaining <= critDays ? "CRITICAL_<=14D" : remaining <= urgDays ? "URGENT_<=30D" : "OPEN";
        let claimCents = arithFlagged ? 0 : Math.max(0, r.billed_line_total_cents - expTot);
        if (!arithFlagged && claimCents === 0 && r.billed_line_total_cents > 0) claimCents = r.billed_line_total_cents;
        findings.push({
          finding_id: `RAM-V5-${String(seq++).padStart(5, "0")}`,
          vector: "V5_STATUTORY",
          rule_code: "STAT_49CFR378_WINDOW",
          severity: remaining <= urgDays ? "HIGH" : "MEDIUM",
          confidence_bps: 9900,
          title: `49 CFR Part 378 freight overcharge window (${wStatus}: ${remaining}d left) — ${r.carrier_name}`,
          provider_or_vendor: r.carrier_name || r.vendor_name,
          account_or_entity: r.invoice_number,
          resource_or_reference_id: r.tracking_or_pro || r.invoice_number,
          period_start: fmtDateUtc(bMs),
          period_end: fmtDateUtc(deadlineMs),
          billed_cents: r.billed_line_total_cents,
          expected_cents: Math.max(0, r.billed_line_total_cents - claimCents),
          recoverable_cents: claimCents,
          annualized_recoverable_cents: claimCents,
          recovery_horizon: "STATUTORY_CLAIM",
          source_rows: [r.row_num],
          source_file: r.source_file,
          evidence: {
            formula: `180-day federal contestation deadline ${fmtDateUtc(deadlineMs)} (${remaining}d remaining)`,
            statutory_citation: cfrCite,
            cfr_378_window: { citation: cfrCite, window_days: winDays, days_elapsed: elapsed, days_remaining: remaining, statutory_deadline_date: fmtDateUtc(deadlineMs), window_status: wStatus }
          },
          remediation_action: { kind: "CARRIER_CLAIM", summary: `File freight overcharge claim with ${r.carrier_name || r.vendor_name} before ${fmtDateUtc(deadlineMs)} under 49 CFR Part 378.` }
        });
      }
    }
    return { findings, suppressed };
  }

  // ---------------------------------------------------------------------------
  // 10. File-Level Ingestion & Multi-Vector Audit Orchestrator
  // ---------------------------------------------------------------------------

  function inferStorage(ut, op, exp) {
    if (exp) return exp.toLowerCase();
    const c = `${ut} ${op}`.toLowerCase();
    for (const s of ["gp2", "gp3", "io1", "io2", "st1", "sc1", "standard_lrs", "premium_lrs"]) {
      if (c.includes(s)) return s;
    }
    return "";
  }
  function inferInst(ut, exp) {
    if (exp) return exp;
    const m = String(ut || "").match(/BoxUsage:([a-z0-9]+\.[a-z0-9]+)/i);
    if (m) return m[1];
    const m2 = String(ut || "").match(/(Standard_[A-Za-z0-9_]+)/);
    return m2 ? m2[1] : "";
  }
  function normTerm(raw, extra) {
    const c = `${raw || ""} ${extra || ""}`.toLowerCase();
    if (c.includes("spot")) return "Spot";
    if (c.includes("savingsplan") || c.includes("savings plan") || c.includes("savings_plan")) return "SavingsPlan";
    if (c.includes("reserved") || c.includes("reservation") || c.includes("discountedusage")) return "Reserved";
    if (c.includes("committed") || c.includes("cud")) return "CommittedUse";
    if (c.includes("edp") || c.includes("enterprise") || c.includes("custom")) return "EDP";
    return "OnDemand";
  }

  function auditFilesInMemory(fileInputs, bundle, rules) {
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const cloudRecs = [], saasSeats = [], saasInvs = [], apTxs = [], poContracts = [], parcelRecs = [], statLines = [];
    const inputFiles = [];
    let totalRows = 0;

    for (const f of fileInputs) {
      const parsed = parseCsvText(f.text || "");
      const headers = parsed.headers;
      const rows = parsed.rows;
      const kind = detectDatasetKind(headers);
      const colIdx = {};
      headers.forEach((h, i) => { colIdx[h.toLowerCase()] = i; });
      const g = (r, ...names) => {
        for (const n of names) {
          const i = colIdx[n];
          if (i !== undefined && r[i] !== undefined && r[i] !== "") return r[i].trim();
        }
        return "";
      };

      totalRows += rows.length;
      inputFiles.push({ file: f.name, detected_format: kind, rows: rows.length, bytes: f.bytes || (f.text ? f.text.length : 0) });

      for (let ri = 0; ri < rows.length; ri++) {
        const r = rows[ri];
        const rowNum = ri + 2;
        if (kind === "aws_cur") {
          const lt = g(r, "lineitem/lineitemtype") || "Usage";
          const ut = g(r, "lineitem/usagetype");
          const op = g(r, "lineitem/operation");
          const tags = parseTags(g(r, "tags"), headers, r);
          const billed = parseScaledBigInt(g(r, "lineitem/unblendedcost"), 6);
          const effRaw = g(r, "savingsplan/savingsplaneffectivecost", "reservation/effectivecost", "lineitem/netunblendedcost");
          const listRaw = g(r, "pricing/publicondemandcost");
          let aState = (g(r, "attachment_state") || tags.attachment_state || "unknown").toLowerCase();
          if (aState === "unknown" && ut.toLowerCase().includes("idleaddress")) aState = "unassociated";
          const bpRaw = g(r, "bytes_processed_gb", "nat_bytes_processed_gb");
          const udRaw = g(r, "unattached_days");
          cloudRecs.push({
            provider: "aws", account_id: g(r, "lineitem/usageaccountid") || "aws-default",
            resource_id: g(r, "lineitem/resourceid") || `row-${rowNum}`,
            resource_name: g(r, "resource_name", "lineitem/resourceid"),
            service_code: g(r, "lineitem/productcode", "product/productname"),
            usage_type: ut, operation: op,
            region: (g(r, "product/region", "product/regioncode") || "us-east-1").toLowerCase(),
            instance_type: inferInst(ut, g(r, "product/instancetype")),
            storage_type: inferStorage(ut, op, g(r, "product/volumeapiname")),
            pricing_term: normTerm(g(r, "pricing/term"), lt),
            charge_category: lt.toLowerCase().includes("credit") ? "Credit" : lt.toLowerCase().includes("refund") ? "Refund" : lt.toLowerCase().includes("tax") ? "Tax" : "Usage",
            qty_micro: parseScaledBigInt(g(r, "lineitem/usageamount"), 6),
            billed_micro: billed,
            effective_micro: effRaw ? parseScaledBigInt(effRaw, 6) : billed,
            list_micro: listRaw ? parseScaledBigInt(listRaw, 6) : null,
            period_start: parseDateMs(g(r, "lineitem/usagestartdate")),
            period_end: parseDateMs(g(r, "lineitem/usageenddate")),
            attachment_state: aState,
            unattached_days: /^\d+$/.test(udRaw) ? Number(udRaw) : null,
            bytes_processed_micro: bpRaw ? parseScaledBigInt(bpRaw, 6) : null,
            tags, source_file: f.name, row_num: rowNum
          });
        } else if (kind === "focus") {
          const pRaw = (g(r, "providername") || "aws").toLowerCase();
          const prov = pRaw.includes("amazon") || pRaw.includes("aws") ? "aws" : pRaw.includes("azure") || pRaw.includes("microsoft") ? "azure" : pRaw.includes("google") || pRaw.includes("gcp") ? "gcp" : pRaw;
          const ut = g(r, "skumeter", "x_usagetype", "resourcetype");
          const svc = g(r, "servicename");
          const tags = parseTags(g(r, "tags"), headers, r);
          const billed = parseScaledBigInt(g(r, "billedcost"), 6);
          const effRaw = g(r, "effectivecost");
          const listRaw = g(r, "listcost");
          const bpRaw = g(r, "x_bytesprocessedgb", "bytes_processed_gb");
          const udRaw = g(r, "x_unattacheddays");
          cloudRecs.push({
            provider: prov, account_id: g(r, "subaccountid", "billingaccountid") || "focus-default",
            resource_id: g(r, "resourceid") || `row-${rowNum}`,
            resource_name: g(r, "resourcename", "resourceid"),
            service_code: svc, usage_type: ut, operation: g(r, "resourcetype"),
            region: (g(r, "regionid", "regionname") || "us-east-1").toLowerCase(),
            instance_type: inferInst(ut, g(r, "x_instancetype")),
            storage_type: inferStorage(ut, svc, g(r, "x_storagetype")),
            pricing_term: normTerm(g(r, "pricingcategory"), g(r, "commitmentdiscountstatus") + " " + g(r, "commitmentdiscounttype")),
            charge_category: g(r, "chargecategory") || "Usage",
            qty_micro: parseScaledBigInt(g(r, "consumedquantity", "usagequantity"), 6),
            billed_micro: billed,
            effective_micro: effRaw ? parseScaledBigInt(effRaw, 6) : billed,
            list_micro: listRaw ? parseScaledBigInt(listRaw, 6) : null,
            period_start: parseDateMs(g(r, "chargeperiodstart")),
            period_end: parseDateMs(g(r, "chargeperiodend")),
            attachment_state: (g(r, "x_attachmentstate", "attachment_state") || tags.attachment_state || "unknown").toLowerCase(),
            unattached_days: /^\d+$/.test(udRaw) ? Number(udRaw) : null,
            bytes_processed_micro: bpRaw ? parseScaledBigInt(bpRaw, 6) : null,
            tags, source_file: f.name, row_num: rowNum
          });
        } else if (kind === "azure_cost") {
          const mc = g(r, "metercategory"), msub = g(r, "metersubcategory"), mn = g(r, "metername");
          const ut = `${mc}:${msub}:${mn}`;
          const tags = parseTags(g(r, "tags"), headers, r);
          const billed = parseScaledBigInt(g(r, "costinbillingcurrency", "cost"), 6);
          const udRaw = g(r, "unattached_days");
          cloudRecs.push({
            provider: "azure", account_id: g(r, "subscriptionid", "subscriptionname") || "azure-default",
            resource_id: g(r, "resourceid") || `row-${rowNum}`,
            resource_name: g(r, "resourcename", "resourceid"),
            service_code: mc, usage_type: ut, operation: msub,
            region: (g(r, "resourcelocation") || "eastus").toLowerCase().replace(/\s+/g, ""),
            instance_type: inferInst(`${msub} ${mn}`, g(r, "armskuname")),
            storage_type: inferStorage(ut, mn, g(r, "storage_type")),
            pricing_term: normTerm(g(r, "pricingmodel"), g(r, "benefitname") + " " + g(r, "chargetype")),
            charge_category: g(r, "chargetype") || "Usage",
            qty_micro: parseScaledBigInt(g(r, "quantity"), 6),
            billed_micro: billed, effective_micro: billed, list_micro: null,
            period_start: parseDateMs(g(r, "billingperiodstartdate", "date")),
            period_end: parseDateMs(g(r, "billingperiodenddate", "date")),
            attachment_state: (g(r, "attachment_state") || tags.attachment_state || "unknown").toLowerCase(),
            unattached_days: /^\d+$/.test(udRaw) ? Number(udRaw) : null,
            bytes_processed_micro: null, tags, source_file: f.name, row_num: rowNum
          });
        } else if (kind === "gcp_billing") {
          const svc = g(r, "service.description", "service_description");
          const desc = g(r, "sku.description", "sku_description");
          const tags = parseTags(g(r, "labels", "tags"), headers, r);
          const billed = parseScaledBigInt(g(r, "cost"), 6);
          const cred = parseScaledBigInt(g(r, "credits"), 6);
          cloudRecs.push({
            provider: "gcp", account_id: g(r, "project.id", "project_id") || "gcp-default",
            resource_id: g(r, "resource.name", "resource_name") || `row-${rowNum}`,
            resource_name: g(r, "resource.name", "resource_name"),
            service_code: svc, usage_type: desc, operation: desc,
            region: (g(r, "location.region", "region") || "us-central1").toLowerCase(),
            instance_type: g(r, "machine_type"),
            storage_type: inferStorage(desc, svc, ""),
            pricing_term: normTerm(g(r, "pricing_term"), desc),
            charge_category: "Usage",
            qty_micro: parseScaledBigInt(g(r, "usage.amount", "usage_amount"), 6),
            billed_micro: billed, effective_micro: billed + cred, list_micro: null,
            period_start: parseDateMs(g(r, "usage_start_time")),
            period_end: parseDateMs(g(r, "usage_end_time")),
            attachment_state: (g(r, "attachment_state") || tags.attachment_state || "unknown").toLowerCase(),
            unattached_days: null, bytes_processed_micro: null, tags, source_file: f.name, row_num: rowNum
          });
        } else if (kind === "saas_seats") {
          const mcRaw = g(r, "monthly_cost_cents");
          const asOf = parseDateMs(g(r, "audit_as_of_date", "billing_date")) ?? Date.now();
          saasSeats.push({
            record_id: `${f.name}:${rowNum}`, vendor: g(r, "vendor"),
            workspace_id: g(r, "workspace_id") || "default",
            workspace_env: (g(r, "workspace_env") || "prod").toLowerCase(),
            user_email: g(r, "user_email"), employee_id: g(r, "employee_id"),
            employment_status: (g(r, "employment_status") || "active").toLowerCase(),
            termination_ms: parseDateMs(g(r, "termination_date")),
            last_active_ms: parseDateMs(g(r, "last_active_date")),
            as_of_ms: asOf, seat_tier: g(r, "seat_tier") || "standard",
            monthly_cost_cents: /^-?\d+$/.test(mcRaw) ? Number(mcRaw) : parseUsdCents(g(r, "monthly_cost", "monthly_cost_usd")),
            prorated: parseBool(g(r, "prorated")), legal_hold: parseBool(g(r, "legal_hold")),
            role: (g(r, "role") || "user").toLowerCase(),
            billing_period: g(r, "billing_period") || fmtDateUtc(asOf).slice(0, 7),
            source_file: f.name, row_num: rowNum
          });
        } else if (kind === "saas_invoices") {
          const upRaw = g(r, "unit_price_cents");
          saasInvs.push({
            vendor: g(r, "vendor"), contract_id: g(r, "contract_id"),
            start_ms: parseDateMs(g(r, "billing_period_start")) ?? Date.parse("2026-01-01T00:00:00Z"),
            end_ms: parseDateMs(g(r, "billing_period_end")) ?? Date.parse("2026-01-31T00:00:00Z"),
            plan_tier: g(r, "plan_tier") || "standard",
            seat_count: Math.trunc(Number(g(r, "seat_count")) || 0),
            unit_price_cents: /^-?\d+$/.test(upRaw) ? Number(upRaw) : parseUsdCents(g(r, "unit_price", "unit_price_usd")),
            prorated: parseBool(g(r, "prorated")), source_file: f.name, row_num: rowNum
          });
        } else if (kind === "ap_ledger") {
          const aRaw = g(r, "amount_cents");
          const upRaw = g(r, "unit_price_cents");
          const upStr = g(r, "unit_price", "unit_price_usd");
          apTxs.push({
            record_id: `${f.name}:${rowNum}`,
            vendor_id: g(r, "vendor_id") || g(r, "vendor_name").toLowerCase(),
            vendor_name: g(r, "vendor_name"),
            invoice_number: g(r, "invoice_number"),
            invoice_ms: parseDateMs(g(r, "invoice_date")) ?? Date.parse("2026-01-01T00:00:00Z"),
            payment_ms: parseDateMs(g(r, "payment_date")),
            amount_cents: /^-?\d+$/.test(aRaw) ? Number(aRaw) : parseUsdCents(g(r, "amount", "amount_usd")),
            payment_channel: (g(r, "payment_channel") || "ACH").toUpperCase(),
            po_number: g(r, "po_number"), bol_number: g(r, "bol_number"),
            branch: g(r, "branch_or_location", "branch"),
            item_sku: g(r, "item_sku"),
            qty_micro: parseScaledBigInt(g(r, "quantity") || "1", 6),
            unit_price_cents: /^-?\d+$/.test(upRaw) ? Number(upRaw) : upStr ? parseUsdCents(upStr) : null,
            memo: g(r, "memo"),
            is_recurring_contract: parseBool(g(r, "is_recurring_contract")),
            status: (g(r, "status") || "paid").toLowerCase(),
            source_file: f.name, row_num: rowNum
          });
        } else if (kind === "po_contracts") {
          const cupRaw = g(r, "contract_unit_price_cents");
          poContracts.push({
            vendor_id: g(r, "vendor_id") || g(r, "vendor_name").toLowerCase(),
            vendor_name: g(r, "vendor_name"), po_number: g(r, "po_number"),
            item_sku: g(r, "item_sku"),
            contract_unit_price_cents: /^-?\d+$/.test(cupRaw) ? Number(cupRaw) : parseUsdCents(g(r, "contract_unit_price", "contract_unit_price_usd")),
            start_ms: parseDateMs(g(r, "effective_start")), end_ms: parseDateMs(g(r, "effective_end"))
          });
        } else if (kind === "parcel_freight") {
          const bRaw = g(r, "billed_cents");
          const expRaw = g(r, "expected_base_rate_cents");
          const expStr = g(r, "expected_base_rate");
          const rlbRaw = g(r, "rate_per_lb_cents");
          const rlbStr = g(r, "rate_per_lb");
          const divRaw = g(r, "contract_dim_divisor");
          parcelRecs.push({
            carrier: (g(r, "carrier") || "UPS").toUpperCase(),
            invoice_number: g(r, "invoice_number"),
            invoice_ms: parseDateMs(g(r, "invoice_date")) ?? Date.parse("2026-01-01T00:00:00Z"),
            tracking_number: g(r, "tracking_number").toUpperCase(),
            service_level: g(r, "service_level"),
            ship_ms: parseDateMs(g(r, "ship_date")),
            guaranteed_delivery_ms: parseDateMs(g(r, "guaranteed_delivery_date")),
            actual_delivery_ms: parseDateMs(g(r, "actual_delivery_date")),
            delay_exception_code: g(r, "delay_exception_code") || "NONE",
            manifest_status: (g(r, "manifest_status") || "delivered").toLowerCase(),
            first_scan_ms: parseDateMs(g(r, "first_scan_date")),
            actual_wt_micro: parseScaledBigInt(g(r, "actual_weight_lb"), 6),
            billed_wt_micro: parseScaledBigInt(g(r, "billed_weight_lb"), 6),
            l_micro: parseScaledBigInt(g(r, "length_in"), 6),
            w_micro: parseScaledBigInt(g(r, "width_in"), 6),
            h_micro: parseScaledBigInt(g(r, "height_in"), 6),
            contract_dim_divisor: /^\d+$/.test(divRaw) ? Number(divRaw) : 0,
            charge_type: (g(r, "charge_type") || "FREIGHT").toUpperCase(),
            billed_cents: /^-?\d+$/.test(bRaw) ? Number(bRaw) : parseUsdCents(g(r, "billed_amount", "billed_usd")),
            expected_base_rate_cents: /^-?\d+$/.test(expRaw) ? Number(expRaw) : expStr ? parseUsdCents(expStr) : null,
            rate_per_lb_cents: /^-?\d+$/.test(rlbRaw) ? Number(rlbRaw) : rlbStr ? parseUsdCents(rlbStr) : null,
            dest_type: (g(r, "destination_address_type") || "unknown").toLowerCase(),
            commercial_verified: parseBool(g(r, "commercial_verified")),
            as_of_ms: parseDateMs(g(r, "audit_as_of_date")),
            source_file: f.name, row_num: rowNum
          });
        } else if (kind === "statutory_lines") {
          const dRaw = g(r, "discount_cents"), tRaw = g(r, "tax_cents"), bRaw = g(r, "billed_line_total_cents");
          statLines.push({
            vendor_name: g(r, "vendor_name"), invoice_number: g(r, "invoice_number"),
            invoice_ms: parseDateMs(g(r, "invoice_date")) ?? Date.parse("2026-01-01T00:00:00Z"),
            line_number: Number(g(r, "line_number")) || rowNum - 1,
            qty_micro: parseScaledBigInt(g(r, "quantity"), 6),
            unit_price_micro: parseScaledBigInt(g(r, "unit_price_usd", "unit_price"), 6),
            discount_cents: /^-?\d+$/.test(dRaw) ? Number(dRaw) : parseUsdCents(g(r, "discount")),
            tax_cents: /^-?\d+$/.test(tRaw) ? Number(tRaw) : parseUsdCents(g(r, "tax", "tax_usd")),
            billed_line_total_cents: /^-?\d+$/.test(bRaw) ? Number(bRaw) : parseUsdCents(g(r, "billed_line_total", "billed_line_total_usd")),
            tax_exempt_entity: parseBool(g(r, "tax_exempt_entity")),
            tax_exempt_cert_id: g(r, "tax_exempt_cert_id"),
            is_freight_overcharge: parseBool(g(r, "is_freight_overcharge")),
            carrier_name: g(r, "carrier_name", "vendor_name"),
            tracking_or_pro: g(r, "tracking_or_pro_number", "invoice_number"),
            carrier_invoice_ms: parseDateMs(g(r, "carrier_invoice_date")),
            as_of_ms: parseDateMs(g(r, "audit_as_of_date")),
            source_file: f.name, row_num: rowNum
          });
        }
      }
    }

    const allFindings = [];
    let suppressed = 0;
    if (cloudRecs.length) { const r = evaluateCloud(cloudRecs, bundle, rules); allFindings.push(...r.findings); suppressed += r.suppressed; }
    if (saasSeats.length || saasInvs.length) { const r = evaluateSaas(saasSeats, saasInvs, rules); allFindings.push(...r.findings); suppressed += r.suppressed; }
    if (apTxs.length) { const r = evaluateAp(apTxs, poContracts, rules); allFindings.push(...r.findings); suppressed += r.suppressed; }
    if (parcelRecs.length) { const r = evaluateFreight(parcelRecs, bundle, rules); allFindings.push(...r.findings); suppressed += r.suppressed; }
    if (statLines.length) { const r = evaluateStatutory(statLines, rules); allFindings.push(...r.findings); suppressed += r.suppressed; }

    const vectorTotals = { V1_CLOUD: 0, V2_SAAS: 0, V3_AP: 0, V4_FREIGHT: 0, V5_STATUTORY: 0 };
    const ruleCounts = {};
    let totalRec = 0, totalAnn = 0;
    for (const f of allFindings) {
      vectorTotals[f.vector] = (vectorTotals[f.vector] || 0) + f.recoverable_cents;
      ruleCounts[f.rule_code] = (ruleCounts[f.rule_code] || 0) + 1;
      totalRec += f.recoverable_cents;
      totalAnn += f.annualized_recoverable_cents;
    }

    const elapsedMs = Math.max(1, Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0));
    return {
      engine_version: ENGINE_VERSION,
      generated_at_utc: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      compliance_attestation: rules?.compliance?.attestation_header || "",
      rate_card_provenance: bundle?.provenance || {},
      input_files: inputFiles,
      total_rows_processed: totalRows,
      elapsed_ms: elapsedMs,
      total_recoverable_cents: totalRec,
      total_annualized_recoverable_cents: totalAnn,
      vector_totals_cents: vectorTotals,
      rule_counts: ruleCounts,
      suppressed_count: suppressed,
      findings: allFindings
    };
  }

  // ---------------------------------------------------------------------------
  // 11. Browser-Local Workpaper Pack Compilers (OWASP / Allowlist / Zero-UPL)
  // ---------------------------------------------------------------------------

  function compileDisputeCsv(findings) {
    const hdr = ["finding_id", "vector", "rule_code", "severity", "confidence_pct", "provider_or_vendor", "account_or_entity", "resource_or_reference_id", "period_start", "period_end", "billed_usd", "expected_usd", "recoverable_usd", "annualized_recoverable_usd", "recovery_horizon", "source_file", "source_rows", "formula_evidence", "statutory_citation", "remediation_summary"];
    const lines = [hdr.join(",")];
    for (const f of findings) {
      const row = [
        f.finding_id, f.vector, f.rule_code, f.severity, (f.confidence_bps / 100).toFixed(2),
        f.provider_or_vendor, f.account_or_entity, f.resource_or_reference_id, f.period_start, f.period_end,
        centsToDecimalStr(f.billed_cents), centsToDecimalStr(f.expected_cents),
        centsToDecimalStr(f.recoverable_cents), centsToDecimalStr(f.annualized_recoverable_cents),
        f.recovery_horizon, f.source_file, (f.source_rows || []).join(";"),
        f.evidence?.formula || "", f.evidence?.statutory_citation || "", f.remediation_action?.summary || ""
      ];
      lines.push(row.map(csvEscape).join(","));
    }
    return lines.join("\n") + "\n";
  }

  function compileTerraformHcl(findings) {
    const lines = [
      "# Recover-AnyMoney — Generated Cloud Waste Remediation Terraform (HCL)",
      "# SAFETY NOTICE: Review `terraform plan` carefully before applying.",
      "# All resource IDs are validated against strict provider ID regex allowlists.",
      "",
      'terraform {',
      '  required_version = ">= 1.5.0"',
      '}',
      ""
    ];
    let hasR2 = false;
    for (const f of findings.filter((x) => x.vector === "V1_CLOUD")) {
      const a = f.remediation_action || {};
      const p = a.params || {};
      if (a.action_type === "modify_ebs_gp2_to_gp3") {
        const vol = String(p.volume_id || "").trim();
        const reg = String(p.region || "us-east-1").trim();
        if (AWS_VOL_RE.test(vol) && AWS_REGION_RE.test(reg)) {
          const label = toSafeTfIdent(vol, "ebs_gp3");
          lines.push(
            `# Finding ${f.finding_id}: saves ${formatUsd(f.recoverable_cents)}/mo in ${reg}`,
            `resource "aws_ebs_volume" "${label}" {`,
            `  # import_id       = "${vol}"`,
            `  type              = "gp3"`,
            `  iops              = 3000`,
            `  throughput        = 125`,
            `  size              = ${Math.max(1, Number(p.size_gb) || 1)}`,
            `  availability_zone = "${reg}a"`,
            `  lifecycle {`,
            `    prevent_destroy = true`,
            `    ignore_changes  = [availability_zone]`,
            `  }`,
            `}`,
            ""
          );
        } else {
          lines.push(`# QUARANTINED ${f.finding_id}: invalid_aws_volume_or_region`);
        }
      } else if (a.action_type === "offload_egress_cloudflare_r2") {
        hasR2 = true;
      }
    }
    if (hasR2) {
      lines.push(
        'variable "cloudflare_account_id" {',
        '  type    = string',
        '  default = ""',
        '}',
        'resource "cloudflare_r2_bucket" "egress_offload_assets" {',
        '  account_id = var.cloudflare_account_id',
        '  name       = "recover-anymoney-zero-egress-assets"',
        '  location   = "ENAM"',
        '}',
        ""
      );
    }
    return lines.join("\n");
  }

  function compileCloudCliScript(findings) {
    const lines = [
      "#!/usr/bin/env bash",
      "# Recover-AnyMoney — Safe Cloud Waste Remediation CLI Script",
      "# DRY_RUN=1 by default. Pass --execute explicitly to run live commands.",
      "set -euo pipefail",
      "DRY_RUN=1",
      'if [[ "${1:-}" == "--execute" ]]; then DRY_RUN=0; fi',
      'run_cmd() { if [[ "$DRY_RUN" -eq 1 ]]; then echo "[DRY-RUN] $*"; else echo "[EXECUTE] $*"; "$@"; fi; }',
      ""
    ];
    for (const f of findings.filter((x) => x.vector === "V1_CLOUD")) {
      const a = f.remediation_action || {};
      const p = a.params || {};
      const reg = String(p.region || "us-east-1").trim();
      if (a.action_type === "snapshot_and_delete_volume" && p.provider === "aws") {
        const vol = String(p.volume_id || "").trim();
        if (AWS_VOL_RE.test(vol) && AWS_REGION_RE.test(reg)) {
          lines.push(
            `# [${f.finding_id}] Unattached EBS ${vol} (${reg}) — saves ${formatUsd(f.recoverable_cents)}/mo`,
            `run_cmd aws ec2 create-snapshot --region ${reg} --volume-id ${vol} --description "Pre-deletion safety snapshot (${f.finding_id})"`,
            `run_cmd aws ec2 delete-volume --region ${reg} --volume-id ${vol}`,
            ""
          );
        } else {
          lines.push(`# [${f.finding_id}] QUARANTINED unsafe AWS volume_id/region`);
        }
      } else if (a.action_type === "snapshot_and_delete_volume" && p.provider === "azure") {
        const rid = String(p.volume_id || "").trim();
        if (AZURE_RES_RE.test(rid)) {
          lines.push(
            `run_cmd az snapshot create --name "snap-${f.finding_id.toLowerCase()}" --source "${rid}"`,
            `run_cmd az disk delete --ids "${rid}" --yes`,
            ""
          );
        }
      } else if (a.action_type === "modify_ebs_gp2_to_gp3" && p.provider === "aws") {
        const vol = String(p.volume_id || "").trim();
        if (AWS_VOL_RE.test(vol) && AWS_REGION_RE.test(reg)) {
          lines.push(`run_cmd aws ec2 modify-volume --region ${reg} --volume-id ${vol} --volume-type gp3`, "");
        }
      } else if (a.action_type === "delete_idle_nat_gateway" && p.provider === "aws") {
        const nat = String(p.nat_gateway_id || "").trim();
        if (AWS_NAT_RE.test(nat) && AWS_REGION_RE.test(reg)) {
          lines.push(
            `run_cmd aws ec2 describe-route-tables --region ${reg} --filters Name=route.nat-gateway-id,Values=${nat}`,
            `run_cmd aws ec2 delete-nat-gateway --region ${reg} --nat-gateway-id ${nat}`,
            ""
          );
        }
      } else if (a.action_type === "release_unassociated_eip" && p.provider === "aws") {
        const eid = String(p.allocation_id || "").trim();
        if (AWS_EIP_RE.test(eid) && AWS_REGION_RE.test(reg)) {
          lines.push(`run_cmd aws ec2 release-address --region ${reg} --allocation-id ${eid}`, "");
        }
      } else if (a.action_type === "offload_egress_cloudflare_r2") {
        lines.push('run_cmd npx wrangler r2 bucket create recover-anymoney-zero-egress-assets', "");
      } else if (a.action_type === "upgrade_legacy_instance" && p.provider === "aws") {
        const iid = String(p.instance_id || "").trim();
        if (AWS_INST_RE.test(iid) && AWS_REGION_RE.test(reg)) {
          lines.push(`run_cmd aws ec2 describe-instances --region ${reg} --instance-ids ${iid}`, "");
        }
      }
    }
    return lines.join("\n");
  }

  function compileCarrierClaimCsv(findings) {
    const hdr = ["finding_id", "carrier", "rule_code", "invoice_number", "tracking_or_pro", "billed_usd", "expected_usd", "claim_usd", "statutory_citation", "cfr_378_deadline", "window_status", "factual_basis"];
    const lines = [hdr.join(",")];
    for (const f of findings.filter((x) => x.vector === "V4_FREIGHT" || x.rule_code === "STAT_49CFR378_WINDOW")) {
      const w = f.evidence?.cfr_378_window || {};
      lines.push([
        f.finding_id, f.provider_or_vendor, f.rule_code, f.account_or_entity, f.resource_or_reference_id,
        centsToDecimalStr(f.billed_cents), centsToDecimalStr(f.expected_cents), centsToDecimalStr(f.recoverable_cents),
        f.evidence?.statutory_citation || w.citation || "", w.statutory_deadline_date || "", w.window_status || "",
        f.evidence?.formula || ""
      ].map(csvEscape).join(","));
    }
    return lines.join("\n") + "\n";
  }

  function compileVendorCreditMemos(report) {
    const items = report.findings.filter((x) => ["V2_SAAS", "V3_AP"].includes(x.vector) || ["STAT_LINE_ITEM_ARITHMETIC", "STAT_TAX_EXEMPT_MISCHARGE"].includes(x.rule_code));
    const lines = [
      "# Factual Vendor Credit-Memo & Billing Reconciliation Templates",
      "",
      `> ${sanitizeMarkdownText(report.compliance_attestation)}`,
      ""
    ];
    const byVendor = new Map();
    for (const it of items) {
      if (!byVendor.has(it.provider_or_vendor)) byVendor.set(it.provider_or_vendor, []);
      byVendor.get(it.provider_or_vendor).push(it);
    }
    for (const [vendor, list] of byVendor.entries()) {
      const tot = list.reduce((s, i) => s + i.recoverable_cents, 0);
      const sv = sanitizeMarkdownText(vendor);
      lines.push(`## Vendor: ${sv} — Requested Reconciliation Total: ${formatUsd(tot)}`, "", `Hello ${sv} Billing Team,`, "", "During routine accounts payable reconciliation, we identified these objective billing variances:", "");
      for (const i of list) {
        lines.push(`- **${i.finding_id} (\`${i.rule_code}\`) — \`${sanitizeMarkdownText(i.resource_or_reference_id)}\`**: Billed ${formatUsd(i.billed_cents)} vs expected ${formatUsd(i.expected_cents)} (variance: **${formatUsd(i.recoverable_cents)}**). ${sanitizeMarkdownText(i.evidence?.formula || "")}`);
      }
      lines.push("", `Please review and issue a credit memo or refund totaling **${formatUsd(tot)}** directly to our account on file.`, "", "Thank you,", "[Accounts Payable / Finance Operations]", "", "---", "");
    }
    return lines.join("\n");
  }

  const api = {
    ENGINE_VERSION,
    parseScaledBigInt,
    parseUsdCents,
    formatUsd,
    centsToDecimalStr,
    sanitizeCsvCell,
    sanitizeMarkdownText,
    parseCsvText,
    detectDatasetKind,
    auditFilesInMemory,
    compileDisputeCsv,
    compileTerraformHcl,
    compileCloudCliScript,
    compileCarrierClaimCsv,
    compileVendorCreditMemos
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.RecoverAnyMoneyEngine = api;
  }
})(typeof self !== "undefined" ? self : globalThis);
