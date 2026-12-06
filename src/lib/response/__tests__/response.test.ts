import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildBilingualGuardianMessages } from "@/app/api/guardian/alert/route";
import { maskSensitivePII } from "@/lib/privacy/piiMasker";
import {
  buildTriagePacket,
  generateTriagePacketPdfBytes,
} from "@/lib/response/triagePacket";

describe("Emergency Triage Portal Router & PDF Export (triagePacket)", () => {
  const rawScamSms =
    "URGENT SBI KYC: Call +91 98765 43210, pay ₹1999 to refundhelp@okicici or visit https://sb1-kyc.top/verify and install rto_challan.apk immediately!";
  const masked = maskSensitivePII(rawScamSms);

  const sampleScan = {
    scanId: "scan-test-001",
    maskedPayload: masked.sanitizedText,
    scamCategory: "Fake KYC & Malicious APK Fraud",
    riskLevel: "CRITICAL_EMERGENCY" as const,
    riskScore: 96,
    forensics: {
      url: {
        ok: true as const,
        data: {
          inputUrl: "https://bit.ly/sbi-kyc-fake",
          finalUrl: "https://sb1-kyc.top/verify",
          isShortenedInput: true,
          redirectHops: [],
          safeBrowsing: { checked: true, flagged: true, matches: [] },
          typosquatting: {
            isOfficialTrustedDomain: false,
            matchedOfficialDomain: null,
            closestDomain: "sbi.co.in",
            levenshteinDistance: 1,
            isLookalikeSuspect: true,
            brandKeywordImpersonation: "sbi.co.in",
            reason: "Lookalike",
          },
          tlsCertificate: {
            checked: false,
            authorized: false,
            authorizationError: null,
            subjectCn: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            isExpired: false,
            isSelfSigned: false,
            fingerprint256: null,
          },
          safePeek: {
            inspected: false,
            contentType: null,
            pageTitle: null,
            forms: [],
            externalScriptDomains: [],
            saifInjectionDetected: false,
            saifBlockedPatterns: [],
            saifSeverity: "clear" as const,
            truncated: false,
          },
          riskSignals: [],
        },
      },
      qr: {
        ok: true as const,
        data: {
          rawPayload: "upi://collect?pa=refundhelp@okicici&am=1999&cu=INR",
          payloadCategory: "UPI_COLLECT" as const,
          fields: {
            scheme: "collect" as const,
            pa: "refundhelp@okicici",
            pn: "SBI KYC Help",
            am: "1999",
            amountInr: 1999,
            cu: "INR",
            mc: null,
            mode: null,
            orgid: null,
            tn: null,
            tr: null,
            tid: null,
            mam: null,
            sign: null,
            recur: null,
          },
          vpaHandle: "okicici",
          isLikelyPersonalP2PVpa: true,
          hasVerifiedMerchantCode: false,
          isCollectTrap: true,
          isMandateTrap: false,
          hasRefundOrLureKeywords: true,
          matchedLureKeywords: ["kyc"],
          riskLevel: "HIGH_RISK_SCAM" as const,
          riskScore: 95,
          warnings: [],
          recommendedGuidance: "Do not pay.",
        },
      },
      apk: {
        ok: true as const,
        data: {
          archiveName: "rto_challan.apk",
          nestedApkName: null,
          manifestFormat: "AXML_BINARY" as const,
          packageName: "com.rto.echallan.kyc",
          versionName: "1.0",
          versionCode: "1",
          minSdkVersion: "24",
          targetSdkVersion: "34",
          applicationFlags: {
            debuggable: false,
            usesCleartextTraffic: true,
            allowBackup: false,
          },
          permissions: ["android.permission.READ_SMS"],
          dangerousPermissions: ["android.permission.READ_SMS"],
          exportedReceivers: [],
          exportedServices: [],
          exportedActivities: [],
          hasDexBytecode: true,
          embeddedApks: [],
          threatBreakdown: [],
          riskLevel: "HIGH_RISK_SCAM" as const,
          riskScore: 90,
        },
      },
      mediaMetadata: null,
    },
  };

  it("generates a DoT Sanchar Saathi Chakshu packet with 30-day window and valid PDF when no loss occurred", () => {
    const incidentIso = "2026-12-06T09:00:00.000Z";
    const packet = buildTriagePacket(
      {
        sharedOtpOrPin: false,
        installedApkOrRemoteApp: false,
        moneyDebitedOrMandateApproved: false,
      },
      sampleScan,
      {
        localRestoreMap: masked.localRestoreMap,
        incidentTimestampIso: incidentIso,
      },
    );

    assert.equal(packet.route, "CHAKSHU");
    assert.equal(packet.portalUrl, "https://sancharsaathi.gov.in/sfc");
    assert.equal(packet.helplineNumber, null);
    assert.equal(packet.rbiOmbudsmanGuidance, null);
    assert.ok(packet.entities.scammerPhones.includes("+91 98765 43210"));
    assert.ok(packet.entities.scammerUpiIds.includes("refundhelp@okicici"));
    assert.ok(packet.entities.maliciousUrls.includes("https://sb1-kyc.top/verify"));
    assert.ok(packet.reportingWindowNote.includes("30 days"));
    assert.equal(
      packet.entities.chakshuDeadlineIso,
      "2027-01-05T09:00:00.000Z",
    );

    const pdfBytes = generateTriagePacketPdfBytes(packet);
    const pdfText = new TextDecoder("latin1").decode(pdfBytes);
    assert.ok(pdfText.startsWith("%PDF-1.4"));
    assert.ok(pdfText.trimEnd().endsWith("%%EOF"));
    assert.ok(pdfText.includes("sancharsaathi.gov.in/sfc"));
    assert.ok(pdfText.includes("+91 98765 43210"));
  });

  it("generates a Golden-Hour 1930 Cybercrime & RBI Ombudsman freeze packet and valid PDF when compromised", () => {
    const packet = buildTriagePacket(
      {
        sharedOtpOrPin: true,
        installedApkOrRemoteApp: true,
        moneyDebitedOrMandateApproved: true,
      },
      sampleScan,
      { localRestoreMap: masked.localRestoreMap },
    );

    assert.equal(packet.route, "CYBERCRIME_1930");
    assert.equal(packet.helplineNumber, "1930");
    assert.equal(packet.portalUrl, "https://cybercrime.gov.in");
    assert.ok(packet.rbiOmbudsmanGuidance && packet.rbiOmbudsmanGuidance.length >= 3);
    assert.ok(packet.entities.scammerUpiIds.includes("refundhelp@okicici"));
    assert.ok(packet.entities.scammerPhones.includes("+91 98765 43210"));
    assert.ok(packet.entities.apkPackages.includes("com.rto.echallan.kyc"));
    assert.ok(
      packet.plainTextReport.includes("1930") &&
        packet.plainTextReport.includes("cms.rbi.org.in"),
    );

    const pdfBytes = generateTriagePacketPdfBytes(packet);
    const pdfText = new TextDecoder("latin1").decode(pdfBytes);
    assert.ok(pdfText.startsWith("%PDF-1.4"));
    assert.ok(pdfText.trimEnd().endsWith("%%EOF"));
    assert.ok(pdfText.includes("cybercrime.gov.in"));
    assert.ok(pdfText.includes("refundhelp@okicici"));
    assert.ok(pdfText.includes("com.rto.echallan.kyc"));
  });
});

describe("Family Guardian Bilingual Warning Generator", () => {
  it("builds English and Tamil WhatsApp/SMS alerts for critical scans", () => {
    const msgs = buildBilingualGuardianMessages({
      scamCategory: "Digital Arrest / Authority Extortion",
      riskLevel: "CRITICAL_EMERGENCY",
      riskScore: 98,
    });

    assert.ok(msgs.en.includes("CRITICAL_EMERGENCY"));
    assert.ok(msgs.en.includes("98/100"));
    assert.ok(msgs.ta.includes("குடும்ப பாதுகாவலர் எச்சரிக்கை"));
    assert.ok(msgs.ta.includes("1930"));
  });
});
