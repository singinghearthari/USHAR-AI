import { NextRequest, NextResponse } from "next/server";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const rawLimit = req.nextUrl.searchParams.get("limit");
  const limit = Math.min(
    30,
    Math.max(1, rawLimit ? Number.parseInt(rawLimit, 10) || 12 : 12),
  );

  try {
    const supabase = createSupabaseAdminClient();
    const { data, error } = await supabase
      .from("community_threats")
      .select(
        "id, category, sanitized_pattern, indicator_type, risk_level, report_count, updated_at",
      )
      .order("updated_at", { ascending: false })
      .limit(limit);

    if (error) {
      return NextResponse.json(
        { ok: false, error: { code: "DB_ERROR", message: error.message } },
        { status: 500 },
      );
    }

    return NextResponse.json(
      { ok: true, threats: data ?? [] },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "THREAT_FEED_FAILED",
          message:
            err instanceof Error
              ? err.message
              : "Failed to load community threat feed.",
        },
      },
      { status: 500 },
    );
  }
}
