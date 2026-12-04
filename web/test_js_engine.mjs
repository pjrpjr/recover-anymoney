// Automated Node.js parity & Gen 2 hardening verification for web/engine_core.js
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const eng = require("./engine_core.js");

const webDir = path.dirname(new URL(import.meta.url).pathname);
const bundle = JSON.parse(fs.readFileSync(path.join(webDir, "data/browser_rate_card.json"), "utf8"));
const rules = JSON.parse(fs.readFileSync(path.join(webDir, "data/rules.json"), "utf8"));

// 1. Exact scaled-integer math (zero IEEE-754 drift + NaN/Infinity safety RT-09)
assert.equal(eng.parseUsdCents("0.10") + eng.parseUsdCents("0.20"), 30);
assert.equal(eng.parseUsdCents("Infinity"), 0);
assert.equal(eng.parseUsdCents("-Inf"), 0);
assert.equal(eng.parseUsdCents("sNaN"), 0);
assert.equal(eng.parseUsdCents("($1,234.56)"), -123456);
assert.equal(eng.formatUsd(123456), "$1,234.56");

// 2. OWASP CSV formula injection neutralization (RT-10)
for (const payload of ["=cmd|' /C calc'!A0", "+1+1", "@SUM(A1)", "\n=1+1", "\x0b=1+1", "\x0c=1+1", "\u00a0=1+1", "\ufeff=1+1"]) {
  const safe = eng.sanitizeCsvCell(payload);
  assert.ok(safe.startsWith("'"), `Payload not neutralized: ${JSON.stringify(payload)} -> ${JSON.stringify(safe)}`);
}
assert.equal(eng.sanitizeCsvCell("-42.50"), "-42.50");

// 3. Multi-vector sample audit (RT-01..RT-08 guards verified!)
const sampleFiles = [
  "sample_aws_cur_waste.csv",
  "sample_saas_seats.csv",
  "sample_ap_ledger.csv",
  "sample_parcel_freight.csv"
].map((name) => {
  const text = fs.readFileSync(path.join(webDir, "samples", name), "utf8");
  return { name, bytes: text.length, text };
});

const rep = eng.auditFilesInMemory(sampleFiles, bundle, rules);
assert.equal(rep.findings.length, 21, `Expected exact 21 true findings across 4 samples (0 FPs), got ${rep.findings.length}: ${JSON.stringify(rep.rule_counts)}`);
assert.equal(rep.vector_totals_cents.V1_CLOUD > 0, true);
assert.equal(rep.vector_totals_cents.V2_SAAS, 41000); // 2x$150 offboard + 2x$45 zombie + 1x$20 dup = $410
assert.equal(rep.vector_totals_cents.V3_AP, 820000);  // $3450 exact + $2800 fuzzy + $1950 card+ach = $8200 (0 split/retainer/reversal FPs!)
assert.equal(rep.vector_totals_cents.V4_FREIGHT, 18775); // $74.50 + $36.80 + $22.00 + $6.15 + $21.90 + $26.40 = $187.75 (0 weather/home_office/expired FPs!)

// 4. Official CC BY 4.0 FinOps Foundation FOCUS 1.0 sample (zero false positives)
const focusText = fs.readFileSync(path.join(webDir, "samples/focus_sample.csv"), "utf8");
const focusRep = eng.auditFilesInMemory([{ name: "focus_sample.csv", bytes: focusText.length, text: focusText }], bundle, rules);
assert.equal(focusRep.input_files[0].detected_format, "focus");
assert.equal(focusRep.findings.length, 0);

// 5. Workpaper generation & Terraform/CLI allowlist check
const tf = eng.compileTerraformHcl(rep.findings);
const sh = eng.compileCloudCliScript(rep.findings);
assert.ok(tf.includes('resource "aws_ebs_volume"'));
assert.ok(sh.includes("DRY_RUN=1"));
assert.ok(sh.indexOf("create-snapshot") < sh.indexOf("delete-volume"));

console.log(JSON.stringify({
  js_engine_parity_tests: "PASS",
  sample_findings: rep.findings.length,
  sample_recoverable_usd: eng.formatUsd(rep.total_recoverable_cents),
  elapsed_ms: rep.elapsed_ms,
  focus_rows: focusRep.total_rows_processed,
  focus_fps: focusRep.findings.length
}, null, 2));
