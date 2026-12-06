import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  detectLiveCallCoercion,
  downsampleTo16kInt16Pcm,
  isLiveAudioCaptureSupported,
  LiveCallCopilotSession,
  type LiveSessionState,
} from "../../ai/liveAudioSession";
import { createSupabaseAdminClient } from "../../supabase/server";
import {
  classifyWatchUrlInspection,
  runRetroactiveWatchRecheck,
} from "../retroactiveWatchService";

describe("Live Call & Voice Note Audio Shield (liveAudioSession)", () => {
  it("detects UPI PIN, remote screen-share, Digital Arrest, and TRAI coercion scripts", () => {
    const screenAlert = detectLiveCallCoercion(
      "Sir please download AnyDesk and share your screen immediately.",
    );
    assert.ok(screenAlert);
    assert.equal(screenAlert.category, "REMOTE_SCREEN_SHARE");
    assert.equal(screenAlert.severity, "CRITICAL");
    assert.equal(
      screenAlert.titleEn,
      "🚨 Caller demanding UPI PIN or remote screen-share — Hang Up Immediately",
    );

    const upiAlert = detectLiveCallCoercion(
      "Enter your UPI PIN to receive the cashback refund.",
    );
    assert.ok(upiAlert);
    assert.equal(upiAlert.category, "UPI_PIN_OR_OTP_DEMAND");

    const arrestAlert = detectLiveCallCoercion(
      "Mumbai Cyber Police has placed you under Digital Arrest for drugs in parcel.",
    );
    assert.ok(arrestAlert);
    assert.equal(arrestAlert.category, "DIGITAL_ARREST_EXTORTION");

    const traiAlert = detectLiveCallCoercion(
      "TRAI notice: your SIM will be blocked in 2 hours.",
    );
    assert.ok(traiAlert);
    assert.equal(traiAlert.category, "TRAI_KYC_THREAT");

    assert.equal(
      detectLiveCallCoercion("Hi, calling to confirm your dinner reservation."),
      null,
    );
  });

  it("downsamples 48kHz Float32 audio accurately to 16kHz Int16 PCM", () => {
    const input = new Float32Array(4800);
    for (let i = 0; i < input.length; i++) {
      input[i] = Math.sin((2 * Math.PI * 440 * i) / 48000) * 0.5;
    }
    const pcm = downsampleTo16kInt16Pcm(input, 48000);
    assert.equal(pcm.length, 1600);
    assert.ok(pcm.every((v) => v >= -32768 && v <= 32767));
  });

  it("reports unsupported audio capture cleanly when browser mic APIs are absent", async () => {
    assert.equal(isLiveAudioCaptureSupported(), false);
    const states: LiveSessionState[] = [];
    const session = new LiveCallCopilotSession({
      onStateChange: (s) => states.push(s),
    });
    await session.start();
    assert.equal(session.getState(), "unsupported");
    assert.ok(states.includes("unsupported"));
  });
});

describe("48-Hour Autonomous Retroactive Watch (retroactiveWatchService)", () => {
  it("escalates mutated phishing inspections to HIGH_RISK_SCAM", () => {
    const safeEval = classifyWatchUrlInspection({
      ok: true,
      data: {
        inputUrl: "https://sbi.co.in",
        finalUrl: "https://sbi.co.in/",
        isShortenedInput: false,
        redirectHops: [],
        safeBrowsing: { checked: true, flagged: false, matches: [] },
        typosquatting: {
          isOfficialTrustedDomain: true,
          matchedOfficialDomain: "sbi.co.in",
          closestDomain: "sbi.co.in",
          levenshteinDistance: 0,
          isLookalikeSuspect: false,
          brandKeywordImpersonation: null,
          reason: "Official domain",
        },
        tlsCertificate: {
          checked: true,
          authorized: true,
          authorizationError: null,
          subjectCn: "sbi.co.in",
          issuer: "DigiCert",
          validFrom: null,
          validTo: null,
          daysRemaining: 120,
          isExpired: false,
          isSelfSigned: false,
          fingerprint256: null,
        },
        safePeek: {
          inspected: true,
          contentType: "text/html",
          pageTitle: "State Bank of India",
          forms: [],
          externalScriptDomains: [],
          saifInjectionDetected: false,
          saifBlockedPatterns: [],
          saifSeverity: "clear",
          truncated: false,
        },
        riskSignals: [],
      },
    });
    assert.equal(safeEval.verdict, "SAFE");

    const flippedEval = classifyWatchUrlInspection({
      ok: true,
      data: {
        inputUrl: "https://promo-example.test/claim",
        finalUrl: "https://sb1-kyc-update.top/login",
        isShortenedInput: false,
        redirectHops: [],
        safeBrowsing: {
          checked: true,
          flagged: true,
          matches: [
            {
              url: "https://sb1-kyc-update.top/login",
              threatTypes: ["SOCIAL_ENGINEERING"],
            },
          ],
        },
        typosquatting: {
          isOfficialTrustedDomain: false,
          matchedOfficialDomain: null,
          closestDomain: "sbi.co.in",
          levenshteinDistance: 1,
          isLookalikeSuspect: true,
          brandKeywordImpersonation: "sbi.co.in",
          reason: "Lookalike SBI phishing domain",
        },
        tlsCertificate: {
          checked: true,
          authorized: true,
          authorizationError: null,
          subjectCn: "sb1-kyc-update.top",
          issuer: "Let's Encrypt",
          validFrom: null,
          validTo: null,
          daysRemaining: 89,
          isExpired: false,
          isSelfSigned: false,
          fingerprint256: null,
        },
        safePeek: {
          inspected: true,
          contentType: "text/html",
          pageTitle: "SBI KYC Verification",
          forms: [
            {
              actionUrl: "https://sb1-kyc-update.top/steal",
              method: "POST",
              hasPasswordField: true,
              hasOtpOrPinField: true,
              hasFinancialField: true,
              submitsToExternalDomain: false,
            },
          ],
          externalScriptDomains: [],
          saifInjectionDetected: false,
          saifBlockedPatterns: [],
          saifSeverity: "clear",
          truncated: false,
        },
        riskSignals: ["Google Safe Browsing v5 match: SOCIAL_ENGINEERING"],
      },
    });
    assert.equal(flippedEval.verdict, "HIGH_RISK_SCAM");
  });

  it("updates Supabase retroactive_watches to HIGH_RISK_SCAM and dispatches FCM alert on simulated verdict flip", async () => {
    const supabase = createSupabaseAdminClient();
    const testUserId = `test-watch-user-${Date.now()}`;
    const testFcmToken = "test_fcm_token_watch_flip_demo_12345";
    let createdScanId: string | null = null;

    try {
      const scanInsert = await supabase
        .from("scans")
        .insert({
          user_id: testUserId,
          input_type: "url",
          masked_payload: "https://example-borderline-link.test/offer",
          risk_level: "SAFE",
          risk_score: 12,
          scam_category: "Benign Link",
          agent_trace_json: { fcmToken: testFcmToken },
          red_flags_json: [],
          explanation_en: "Initially clean",
          explanation_ta: "தொடக்கத்தில் பாதுகாப்பானது",
          synthid_status: "NOT_APPLICABLE",
          latency_ms: 150,
        })
        .select("id")
        .single();

      assert.equal(scanInsert.error, null);
      createdScanId = scanInsert.data!.id;

      const watchExpiresAt = new Date(
        Date.now() + 48 * 3_600_000,
      ).toISOString();
      const watchInsert = await supabase
        .from("retroactive_watches")
        .insert({
          scan_id: createdScanId,
          user_id: testUserId,
          target_url: "https://example-borderline-link.test/offer",
          initial_verdict: "SAFE",
          current_verdict: "SAFE",
          watch_expires_at: watchExpiresAt,
          last_checked_at: new Date().toISOString(),
          alert_sent: false,
        })
        .select("id")
        .single();

      assert.equal(watchInsert.error, null);
      const watchId = watchInsert.data!.id;

      let capturedFcmTokens: string[] = [];
      let capturedTitle = "";

      const summary = await runRetroactiveWatchRecheck({
        watchId,
        inspectUrlFn: async (targetUrl) => ({
          ok: true,
          data: {
            inputUrl: targetUrl,
            finalUrl: "https://sbi-kyc-trap.top/otp",
            isShortenedInput: false,
            redirectHops: [],
            safeBrowsing: {
              checked: true,
              flagged: true,
              matches: [
                {
                  url: "https://sbi-kyc-trap.top/otp",
                  threatTypes: ["SOCIAL_ENGINEERING"],
                },
              ],
            },
            typosquatting: {
              isOfficialTrustedDomain: false,
              matchedOfficialDomain: null,
              closestDomain: "sbi.co.in",
              levenshteinDistance: 3,
              isLookalikeSuspect: true,
              brandKeywordImpersonation: "sbi.co.in",
              reason: "Mutated redirect to SBI phishing domain",
            },
            tlsCertificate: {
              checked: true,
              authorized: true,
              authorizationError: null,
              subjectCn: "sbi-kyc-trap.top",
              issuer: "ZeroSSL",
              validFrom: null,
              validTo: null,
              daysRemaining: 80,
              isExpired: false,
              isSelfSigned: false,
              fingerprint256: null,
            },
            safePeek: {
              inspected: true,
              contentType: "text/html",
              pageTitle: "SBI KYC Urgent",
              forms: [],
              externalScriptDomains: [],
              saifInjectionDetected: false,
              saifBlockedPatterns: [],
              saifSeverity: "clear",
              truncated: false,
            },
            riskSignals: ["Google Safe Browsing v5 threat match: SOCIAL_ENGINEERING"],
          },
        }),
        sendFcmFn: async (payload) => {
          capturedFcmTokens = payload.tokens;
          capturedTitle = payload.title;
          return {
            dispatched: true,
            configured: true,
            sentCount: payload.tokens.length,
            failedCount: 0,
            messageIds: ["projects/ushar--ai/messages/sim-123"],
            errors: [],
            preparedPayloads: [],
          };
        },
      });

      assert.equal(summary.checkedCount, 1);
      assert.equal(summary.flippedCount, 1);
      assert.equal(summary.alertsDispatchedCount, 1);
      assert.equal(summary.items[0].newVerdict, "HIGH_RISK_SCAM");
      assert.equal(summary.items[0].flippedToHighRisk, true);
      assert.equal(summary.items[0].alertSent, true);
      assert.deepEqual(capturedFcmTokens, [testFcmToken]);
      assert.ok(capturedTitle.includes("Retroactive Phishing Alert"));

      // Confirm Postgres row actually updated
      const updatedRow = await supabase
        .from("retroactive_watches")
        .select("current_verdict, alert_sent")
        .eq("id", watchId)
        .single();
      assert.equal(updatedRow.data?.current_verdict, "HIGH_RISK_SCAM");
      assert.equal(updatedRow.data?.alert_sent, true);
    } finally {
      if (createdScanId) {
        await supabase.from("scans").delete().eq("id", createdScanId);
      }
    }
  });
});
