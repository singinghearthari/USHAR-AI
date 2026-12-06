import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { sendFcmAlert } from "@/lib/firebase/fcmAdmin";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

const guardianAlertSchema = z.object({
  userId: z.string().trim().min(1).max(128).default("anonymous"),
  riskLevel: z.enum([
    "SAFE",
    "SUSPICIOUS",
    "HIGH_RISK_SCAM",
    "CRITICAL_EMERGENCY",
  ]),
  riskScore: z.number().min(0).max(100),
  scamCategory: z.string().trim().min(1).max(160),
  scanId: z.string().max(128).nullable().optional(),
  summaryEn: z.string().max(600).optional(),
  summaryTa: z.string().max(600).optional(),
  fcmTokenOverride: z.string().max(512).nullable().optional(),
});

function normalizeDigitsForWhatsApp(contact: string): string | null {
  if (contact.includes("@")) return null;
  const digits = contact.replace(/\D/g, "");
  if (digits.length === 10 && /^[6-9]/.test(digits)) {
    return `91${digits}`;
  }
  if (digits.length >= 11 && digits.length <= 15) {
    return digits;
  }
  return null;
}

export function buildBilingualGuardianMessages(params: {
  scamCategory: string;
  riskLevel: string;
  riskScore: number;
  summaryEn?: string;
  summaryTa?: string;
}) {
  const en = [
    `🚨 USHAR AI Family Guardian Alert (${params.riskLevel} • ${params.riskScore}/100)`,
    `Threat detected: ${params.scamCategory}.`,
    params.summaryEn
      ? `Details: ${params.summaryEn}`
      : "Please check in with me immediately before any UPI transfer, OTP sharing, or APK download. If compromised, call 1930.",
  ].join("\n");

  const ta = [
    `🚨 USHAR AI குடும்ப பாதுகாவலர் எச்சரிக்கை (${params.riskLevel} • ${params.riskScore}/100)`,
    `கண்டறியப்பட்ட மோசடி: ${params.scamCategory}.`,
    params.summaryTa
      ? `விவரம்: ${params.summaryTa}`
      : "பணம் அனுப்பவோ, OTP பகிரவோ, APK நிறுவவோ முன் உடனே என்னைத் தொடர்பு கொள்ளவும். அவசரத்திற்கு 1930-க்கு அழைக்கவும்.",
  ].join("\n");

  return {
    en,
    ta,
    combinedEnTa: `${en}\n\n---\n\n${ta}`,
  };
}

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: { code: "INVALID_JSON", message: "Invalid JSON body." } },
      { status: 400 },
    );
  }

  const parsed = guardianAlertSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid guardian alert payload.",
        },
      },
      { status: 400 },
    );
  }

  const input = parsed.data;
  const shouldTrigger =
    input.riskLevel === "HIGH_RISK_SCAM" ||
    input.riskLevel === "CRITICAL_EMERGENCY" ||
    input.riskScore >= 80;

  const messages = buildBilingualGuardianMessages({
    scamCategory: input.scamCategory,
    riskLevel: input.riskLevel,
    riskScore: input.riskScore,
    summaryEn: input.summaryEn,
    summaryTa: input.summaryTa,
  });

  if (!shouldTrigger) {
    return NextResponse.json({
      ok: true,
      triggered: false,
      reason: "Threat score below guardian escalation threshold.",
      messages,
      guardians: [],
      fcmDispatch: null,
    });
  }

  try {
    const supabase = createSupabaseAdminClient();
    const { data: guardians, error } = await supabase
      .from("family_guardians")
      .select("id, guardian_name, guardian_contact, fcm_token, alert_threshold")
      .eq("user_id", input.userId);

    if (error) {
      return NextResponse.json(
        { ok: false, error: { code: "DB_ERROR", message: error.message } },
        { status: 500 },
      );
    }

    const eligibleGuardians = (guardians ?? []).filter(
      (g) =>
        input.riskScore >= g.alert_threshold ||
        input.riskLevel === "CRITICAL_EMERGENCY",
    );

    const fcmTokens = eligibleGuardians
      .map((g) => g.fcm_token)
      .filter((t): t is string => Boolean(t));
    if (input.fcmTokenOverride) {
      fcmTokens.push(input.fcmTokenOverride);
    }

    const fcmDispatch = await sendFcmAlert({
      tokens: fcmTokens,
      title: `🚨 USHAR AI Guardian Alert: ${input.scamCategory}`,
      body: `High-risk scam detected (${input.riskScore}/100). Check in immediately and block OTP/UPI transfers.`,
      data: {
        title: `🚨 USHAR AI Guardian Alert: ${input.scamCategory}`,
        body: messages.en,
        scanId: input.scanId ?? "",
        riskLevel: input.riskLevel,
        severity: "CRITICAL",
        tag: `ushar-guardian-${input.scanId || Date.now()}`,
        url: "/",
      },
    });

    const shareTargets = eligibleGuardians.map((g) => {
      const waDigits = normalizeDigitsForWhatsApp(g.guardian_contact);
      const encodedEnTa = encodeURIComponent(messages.combinedEnTa);
      return {
        id: g.id,
        guardianName: g.guardian_name,
        guardianContact: g.guardian_contact,
        whatsappUrl: waDigits
          ? `https://wa.me/${waDigits}?text=${encodedEnTa}`
          : `https://api.whatsapp.com/send?text=${encodedEnTa}`,
        smsUrl: !g.guardian_contact.includes("@")
          ? `sms:${g.guardian_contact}?body=${encodeURIComponent(messages.en)}`
          : null,
      };
    });

    const genericWhatsappUrl = `https://api.whatsapp.com/send?text=${encodeURIComponent(messages.combinedEnTa)}`;
    const genericSmsUrl = `sms:?body=${encodeURIComponent(messages.en)}`;

    return NextResponse.json({
      ok: true,
      triggered: true,
      guardiansMatched: eligibleGuardians.length,
      shareTargets,
      genericWhatsappUrl,
      genericSmsUrl,
      messages,
      fcmDispatch,
    });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "GUARDIAN_ALERT_FAILED",
          message:
            err instanceof Error
              ? err.message
              : "Failed to execute guardian alert loop.",
        },
      },
      { status: 500 },
    );
  }
}
