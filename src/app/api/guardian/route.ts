import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { createSupabaseAdminClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

const createGuardianSchema = z.object({
  userId: z.string().trim().min(1, "userId is required").max(128),
  guardianName: z.string().trim().min(1, "Guardian name is required").max(120),
  guardianContact: z
    .string()
    .trim()
    .min(3, "Guardian phone or email is required")
    .max(120),
  fcmToken: z.string().trim().max(512).nullable().optional(),
  alertThreshold: z.number().int().min(0).max(100).default(80),
});

export async function GET(req: NextRequest) {
  const userId = req.nextUrl.searchParams.get("userId")?.trim();
  if (!userId) {
    return NextResponse.json(
      {
        ok: false,
        error: { code: "MISSING_USER_ID", message: "userId query param is required." },
      },
      { status: 400 },
    );
  }

  try {
    const supabase = createSupabaseAdminClient();
    const { data, error } = await supabase
      .from("family_guardians")
      .select("id, user_id, guardian_name, guardian_contact, fcm_token, alert_threshold")
      .eq("user_id", userId);

    if (error) {
      return NextResponse.json(
        { ok: false, error: { code: "DB_ERROR", message: error.message } },
        { status: 500 },
      );
    }

    return NextResponse.json({ ok: true, guardians: data ?? [] });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "GUARDIAN_FETCH_FAILED",
          message: err instanceof Error ? err.message : "Failed to load guardians.",
        },
      },
      { status: 500 },
    );
  }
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

  const parsed = createGuardianSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid guardian registration.",
        },
      },
      { status: 400 },
    );
  }

  try {
    const supabase = createSupabaseAdminClient();
    const { data, error } = await supabase
      .from("family_guardians")
      .insert({
        user_id: parsed.data.userId,
        guardian_name: parsed.data.guardianName,
        guardian_contact: parsed.data.guardianContact,
        fcm_token: parsed.data.fcmToken ?? null,
        alert_threshold: parsed.data.alertThreshold,
      })
      .select("id, user_id, guardian_name, guardian_contact, fcm_token, alert_threshold")
      .single();

    if (error) {
      return NextResponse.json(
        { ok: false, error: { code: "DB_INSERT_FAILED", message: error.message } },
        { status: 500 },
      );
    }

    return NextResponse.json({ ok: true, guardian: data }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "GUARDIAN_CREATE_FAILED",
          message:
            err instanceof Error ? err.message : "Failed to register guardian.",
        },
      },
      { status: 500 },
    );
  }
}

export async function DELETE(req: NextRequest) {
  const id = req.nextUrl.searchParams.get("id")?.trim();
  const userId = req.nextUrl.searchParams.get("userId")?.trim();
  if (!id || !userId) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "MISSING_PARAMS",
          message: "Both `id` and `userId` query params are required.",
        },
      },
      { status: 400 },
    );
  }

  try {
    const supabase = createSupabaseAdminClient();
    const { error } = await supabase
      .from("family_guardians")
      .delete()
      .eq("id", id)
      .eq("user_id", userId);

    if (error) {
      return NextResponse.json(
        { ok: false, error: { code: "DB_DELETE_FAILED", message: error.message } },
        { status: 500 },
      );
    }

    return NextResponse.json({ ok: true, deletedId: id });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "GUARDIAN_DELETE_FAILED",
          message:
            err instanceof Error ? err.message : "Failed to delete guardian.",
        },
      },
      { status: 500 },
    );
  }
}
