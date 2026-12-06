import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { reconcileRedFlagOffsets } from "../huntingOrchestrator";
import { runOfflineHeuristicScan } from "../../offline/offlineScanner";

describe("Offline-First Edge Heuristic Scanner (offlineScanner)", () => {
  it("flags Digital Arrest coercion with trilingual EN/TA/HI explanations and exact phrase offsets", async () => {
    const sample =
      "URGENT: Mumbai Cyber Police Digital Arrest warrant issued! Your Aadhaar 482910472819 is linked to drugs in parcel. Stay on Skype video call.";
    const res = await runOfflineHeuristicScan(sample);

    assert.equal(res.source, "OFFLINE_EDGE_HEURISTICS");
    assert.ok(res.redactionCount >= 1);
    assert.equal(res.sanitizedText.includes("482910472819"), false);
    assert.ok(res.riskScore >= 65);
    assert.ok(
      res.riskLevel === "HIGH_RISK_SCAM" ||
        res.riskLevel === "CRITICAL_EMERGENCY",
    );
    assert.ok(res.highlights.length >= 1);
    assert.ok(res.explanation_en.length > 10);
    assert.ok(res.explanation_ta.length > 10);
    assert.ok(res.explanation_hi.length > 10);

    for (const h of res.highlights) {
      assert.equal(res.sanitizedText.slice(h.start, h.end), h.phrase);
    }
  });

  it("flags UPI collect traps, malicious TLDs, and .apk lures offline", async () => {
    const upiRes = await runOfflineHeuristicScan(
      "Scan to receive refund via upi://collect?pa=fraud@ybl&am=500",
    );
    assert.ok(upiRes.riskScore >= 65);
    assert.equal(upiRes.scamCategory, "UPI Collect / Refund Trap");

    const apkRes = await runOfflineHeuristicScan(
      "Download RTO_eChallan.apk immediately and enable unknown sources!",
    );
    assert.ok(apkRes.riskScore >= 65);
    assert.equal(apkRes.scamCategory, "Malicious Side-Loaded APK Malware");

    const tldRes = await runOfflineHeuristicScan(
      "Update KYC at https://sbi-kyc-verify.top/login within 2 hours",
    );
    assert.ok(tldRes.riskScore >= 65);
  });

  it("returns SAFE for clean benign messages", async () => {
    const cleanRes = await runOfflineHeuristicScan(
      "Hi Amma, I reached Chennai safely and will call you after dinner.",
    );
    assert.equal(cleanRes.riskLevel, "SAFE");
    assert.equal(cleanRes.riskScore, 0);
    assert.equal(cleanRes.highlights.length, 0);
  });
});

describe("Inline Red-Flag Offset Reconciliation", () => {
  it("maps verbatim phrases cleanly to exact 0-based non-overlapping character spans", () => {
    const text =
      "Your SBI account will be blocked within 2 hours! Click https://sbi-verify.top now.";
    const flags = reconcileRedFlagOffsets(text, [
      {
        phrase: "account will be blocked within 2 hours",
        tactic: "Artificial Urgency",
        severity: "HIGH",
        reasonEn: "Urgency threat",
        reasonTa: "அவசர மிரட்டல்",
        reasonHi: "जल्दबाजी की धमकी",
      },
      {
        phrase: "https://sbi-verify.top",
        tactic: "Lookalike Domain",
        severity: "CRITICAL",
        reasonEn: "Suspicious .top phishing domain",
        reasonTa: "போலி இணையதளம்",
        reasonHi: "नकली वेबसाइट",
      },
    ]);

    assert.equal(flags.length, 2);
    for (const f of flags) {
      assert.equal(text.slice(f.start, f.end), f.phrase);
    }
  });
});
