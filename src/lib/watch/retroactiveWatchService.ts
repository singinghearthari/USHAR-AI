import {
  sendFcmAlert,
  type FcmAlertPayload,
  type FcmSendResult,
} from "@/lib/firebase/fcmAdmin";
import {
  inspectUrl,
  type UrlInspectionResult,
} from "@/lib/forensics/urlInspector";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

if (typeof window !== "undefined") {
  throw new Error(
    "retroactiveWatchService must only be executed in a server runtime.",
  );
}

export type WatchVerdict = "SAFE" | "SUSPICIOUS" | "HIGH_RISK_SCAM";

export interface WatchRecheckItemResult {
  watchId: string;
  scanId: string;
  userId: string;
  targetUrl: string;
  initialVerdict: string;
  previousVerdict: string;
  newVerdict: WatchVerdict;
  flippedToHighRisk: boolean;
  reasons: string[];
  alertSent: boolean;
  fcmDispatch: FcmSendResult | null;
}

export interface WatchRecheckSummary {
  checkedCount: number;
  flippedCount: number;
  alertsDispatchedCount: number;
  items: WatchRecheckItemResult[];
  checkedAt: string;
}

export interface WatchRecheckOptions {
  watchId?: string;
  limit?: number;
  inspectUrlFn?: (url: string) => Promise<UrlInspectionResult>;
  sendFcmFn?: (payload: FcmAlertPayload) => Promise<FcmSendResult>;
}

/**
 * Evaluates a fresh Phase 3 URL inspection report into a retroactive watch verdict.
 */
export function classifyWatchUrlInspection(res: UrlInspectionResult): {
  verdict: WatchVerdict;
  reasons: string[];
} {
  if (!res.ok) {
    return {
      verdict: "SUSPICIOUS",
      reasons: [`URL recheck error (${res.error.code}): ${res.error.message}`],
    };
  }

  const d = res.data;
  const reasons = [...d.riskSignals];

  const hasCredentialFormOnUnofficial =
    !d.typosquatting.isOfficialTrustedDomain &&
    d.safePeek.forms.some(
      (f) => f.hasPasswordField || f.hasOtpOrPinField || f.hasFinancialField,
    );

  if (
    d.safeBrowsing.flagged ||
    d.typosquatting.isLookalikeSuspect ||
    d.safePeek.saifSeverity === "red" ||
    hasCredentialFormOnUnofficial
  ) {
    return {
      verdict: "HIGH_RISK_SCAM",
      reasons:
        reasons.length > 0
          ? reasons
          : ["Previously clean URL mutated into phishing/malicious destination."],
    };
  }

  if (
    d.safePeek.saifBlockedPatterns.some(
      (p) => p.startsWith("hidden_css_") || p.startsWith("zero_width"),
    ) ||
    d.tlsCertificate.isExpired ||
    d.tlsCertificate.isSelfSigned ||
    (d.tlsCertificate.checked && !d.tlsCertificate.authorized) ||
    !d.finalUrl.startsWith("https://")
  ) {
    return {
      verdict: "SUSPICIOUS",
      reasons,
    };
  }

  return {
    verdict: "SAFE",
    reasons,
  };
}

/**
 * Re-evaluates active 48-hour retroactive watches in Supabase `retroactive_watches`
 * using Safe Browsing v5, redirect expansion, and SAIF-sanitized Safe Peek checks.
 * Automatically escalates mutated phishing URLs to HIGH_RISK_SCAM and dispatches FCM alerts.
 */
export async function runRetroactiveWatchRecheck(
  options: WatchRecheckOptions = {},
): Promise<WatchRecheckSummary> {
  const supabase = createSupabaseAdminClient();
  const inspectFn = options.inspectUrlFn ?? inspectUrl;
  const fcmFn = options.sendFcmFn ?? sendFcmAlert;
  const nowIso = new Date().toISOString();
  const limit = Math.min(50, Math.max(1, options.limit ?? 20));

  let query = supabase
    .from("retroactive_watches")
    .select("*")
    .eq("alert_sent", false)
    .gt("watch_expires_at", nowIso)
    .limit(limit);

  if (options.watchId) {
    query = supabase
      .from("retroactive_watches")
      .select("*")
      .eq("id", options.watchId)
      .limit(1);
  }

  const { data: watches, error: fetchError } = await query;
  if (fetchError) {
    throw new Error(
      `Failed to query Supabase retroactive_watches: ${fetchError.message}`,
    );
  }

  const items: WatchRecheckItemResult[] = [];
  let flippedCount = 0;
  let alertsDispatchedCount = 0;

  for (const watch of watches ?? []) {
    const inspection = await inspectFn(watch.target_url);
    const evaluated = classifyWatchUrlInspection(inspection);

    const flippedToHighRisk =
      (watch.initial_verdict === "SAFE" ||
        watch.initial_verdict === "SUSPICIOUS" ||
        watch.current_verdict === "SAFE" ||
        watch.current_verdict === "SUSPICIOUS") &&
      evaluated.verdict === "HIGH_RISK_SCAM";

    let fcmDispatch: FcmSendResult | null = null;
    let alertSent = watch.alert_sent;

    if (flippedToHighRisk) {
      flippedCount += 1;

      const [guardiansRes, scanRes] = await Promise.all([
        supabase
          .from("family_guardians")
          .select("fcm_token")
          .eq("user_id", watch.user_id),
        supabase
          .from("scans")
          .select("agent_trace_json")
          .eq("id", watch.scan_id)
          .maybeSingle(),
      ]);

      const tokens: string[] = [];
      for (const g of guardiansRes.data ?? []) {
        if (g.fcm_token) tokens.push(g.fcm_token);
      }

      const traceObj = scanRes.data?.agent_trace_json as
        | { fcmToken?: unknown }
        | null
        | undefined;
      if (traceObj && typeof traceObj.fcmToken === "string" && traceObj.fcmToken) {
        tokens.push(traceObj.fcmToken);
      }

      fcmDispatch = await fcmFn({
        tokens,
        title: "🚨 USHAR AI Retroactive Phishing Alert",
        body: `A previously ${watch.initial_verdict} link (${watch.target_url}) mutated into HIGH_RISK_SCAM. Do not open or enter credentials.`,
        data: {
          title: "🚨 USHAR AI Retroactive Phishing Alert",
          body: `Link flipped from ${watch.initial_verdict} to HIGH_RISK_SCAM: ${watch.target_url}`,
          scanId: watch.scan_id,
          watchId: watch.id,
          riskLevel: "HIGH_RISK_SCAM",
          severity: "CRITICAL",
          tag: `ushar-watch-${watch.id}`,
          url: "/",
        },
      });

      if (fcmDispatch.dispatched) {
        alertSent = true;
        alertsDispatchedCount += 1;
      }
    }

    await supabase
      .from("retroactive_watches")
      .update({
        current_verdict: evaluated.verdict,
        last_checked_at: nowIso,
        alert_sent: alertSent,
      })
      .eq("id", watch.id);

    items.push({
      watchId: watch.id,
      scanId: watch.scan_id,
      userId: watch.user_id,
      targetUrl: watch.target_url,
      initialVerdict: watch.initial_verdict,
      previousVerdict: watch.current_verdict,
      newVerdict: evaluated.verdict,
      flippedToHighRisk,
      reasons: evaluated.reasons,
      alertSent,
      fcmDispatch,
    });
  }

  return {
    checkedCount: items.length,
    flippedCount,
    alertsDispatchedCount,
    items,
    checkedAt: nowIso,
  };
}
