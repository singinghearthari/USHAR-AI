import { NextResponse } from "next/server";
import { validateAllEnv } from "@/lib/env";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const env = validateAllEnv();
    const supabase = createSupabaseAdminClient();

    const { error: dbError } = await supabase
      .from("community_threats")
      .select("id", { count: "exact", head: true });

    return NextResponse.json({
      status: "ok",
      service: "USHAR AI",
      phase: 1,
      guardrails: {
        clientPiiMasking: env.ENABLE_CLIENT_PII_MASKING,
        saifPromptGuard: env.ENABLE_SAIF_PROMPT_GUARD,
        retroactiveWatchHours: env.RETROACTIVE_WATCH_HOURS,
      },
      models: {
        primary: env.GEMINI_PRIMARY_MODEL,
        live: env.GEMINI_LIVE_MODEL,
        tts: env.GEMINI_TTS_MODEL,
        ttsApiVersion: env.GEMINI_TTS_API_VERSION,
      },
      supabase: {
        configured: true,
        schemaReady: !dbError,
        schemaNote: dbError ? dbError.message : "Core tables accessible",
      },
      firebase: {
        projectId: env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
        fcmConfigured: Boolean(env.NEXT_PUBLIC_FIREBASE_VAPID_KEY),
      },
    });
  } catch (err) {
    return NextResponse.json(
      {
        status: "error",
        message:
          err instanceof Error
            ? err.message
            : "Environment validation failed.",
      },
      { status: 500 },
    );
  }
}
