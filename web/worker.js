/* Recover-AnyMoney Browser Web Worker — 100% Client-Side, Zero Network Upload.
 * Performs zero outbound network calls during audits.
 * Rate card & shared rules are passed in memory from main thread once at bootstrap.
 */
"use strict";

importScripts("./engine_core.js");

let cachedBundle = null;
let cachedRules = null;

self.onmessage = function (ev) {
  const msg = ev.data || {};
  try {
    if (msg.type === "INIT") {
      cachedBundle = msg.bundle || {};
      cachedRules = msg.rules || {};
      self.postMessage({
        type: "READY",
        version: self.RecoverAnyMoneyEngine.ENGINE_VERSION,
        uniqueSkus: cachedBundle?.provenance?.total_unique_skus || 0
      });
      return;
    }

    if (msg.type === "AUDIT") {
      const files = Array.isArray(msg.files) ? msg.files : [];
      const report = self.RecoverAnyMoneyEngine.auditFilesInMemory(files, cachedBundle || {}, cachedRules || {});
      const workpapers = {
        disputeCsv: self.RecoverAnyMoneyEngine.compileDisputeCsv(report.findings),
        terraformHcl: self.RecoverAnyMoneyEngine.compileTerraformHcl(report.findings),
        cloudCliSh: self.RecoverAnyMoneyEngine.compileCloudCliScript(report.findings),
        carrierCsv: self.RecoverAnyMoneyEngine.compileCarrierClaimCsv(report.findings),
        vendorMemosMd: self.RecoverAnyMoneyEngine.compileVendorCreditMemos(report),
        attestationTxt:
          "RECOVER-ANYMONEY — ZERO-UPL / ZERO-CUSTODY COMPLIANCE ATTESTATION\n" +
          "==================================================================\n\n" +
          (report.compliance_attestation || "") +
          "\n\n- Fund Custody: $0.00 (100% of credits/refunds flow directly to account holder)\n" +
          "- Fee Structure: Transparent flat-fee workpaper license (zero revenue-share)\n" +
          `- Generated UTC: ${report.generated_at_utc}\n` +
          `- Engine Version: ${report.engine_version}\n`
      };
      self.postMessage({ type: "AUDIT_RESULT", requestId: msg.requestId, report, workpapers });
    }
  } catch (err) {
    self.postMessage({
      type: "ERROR",
      requestId: msg.requestId,
      message: err && err.message ? String(err.message) : "Worker audit error"
    });
  }
};
