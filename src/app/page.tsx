import { UsharCommandCenter } from "@/components/UsharCommandCenter";
import type { CommunityThreatItem } from "@/components/CommunityThreatFeed";
import { validateAllEnv } from "@/lib/env";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const env = validateAllEnv();

  let initialThreats: CommunityThreatItem[] = [];
  try {
    const supabase = createSupabaseAdminClient();
    const { data } = await supabase
      .from("community_threats")
      .select(
        "id, category, sanitized_pattern, indicator_type, risk_level, report_count, updated_at",
      )
      .order("updated_at", { ascending: false })
      .limit(12);
    if (Array.isArray(data)) {
      initialThreats = data;
    }
  } catch {
    initialThreats = [];
  }

  return (
    <UsharCommandCenter
      guardrails={{
        clientPiiMasking: env.ENABLE_CLIENT_PII_MASKING,
        saifPromptGuard: env.ENABLE_SAIF_PROMPT_GUARD,
        retroactiveWatchHours: env.RETROACTIVE_WATCH_HOURS,
      }}
      models={{
        primary: env.GEMINI_PRIMARY_MODEL,
        live: env.GEMINI_LIVE_MODEL,
        tts: env.GEMINI_TTS_MODEL,
        ttsApiVersion: env.GEMINI_TTS_API_VERSION,
      }}
      firebaseProjectId={env.NEXT_PUBLIC_FIREBASE_PROJECT_ID}
      initialThreats={initialThreats}
    />
  );
}
