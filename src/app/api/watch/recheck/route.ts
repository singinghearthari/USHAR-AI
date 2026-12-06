import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { runRetroactiveWatchRecheck } from "@/lib/watch/retroactiveWatchService";

export const dynamic = "force-dynamic";

const recheckBodySchema = z.object({
  watchId: z.string().uuid().optional(),
  limit: z.number().int().min(1).max(50).optional(),
});

export async function POST(req: NextRequest) {
  let body: unknown = {};
  try {
    const text = await req.text();
    if (text.trim()) {
      body = JSON.parse(text);
    }
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "INVALID_JSON",
          message: "Request body must be valid JSON or empty.",
        },
      },
      { status: 400 },
    );
  }

  const parsed = recheckBodySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid watch recheck options.",
        },
      },
      { status: 400 },
    );
  }

  try {
    const summary = await runRetroactiveWatchRecheck(parsed.data);
    return NextResponse.json({ ok: true, ...summary }, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "WATCH_RECHECK_FAILED",
          message:
            err instanceof Error ? err.message : "Retroactive recheck failed.",
        },
      },
      { status: 500 },
    );
  }
}

export async function GET(req: NextRequest) {
  const watchId = req.nextUrl.searchParams.get("watchId") ?? undefined;
  const rawLimit = req.nextUrl.searchParams.get("limit");
  const limit = rawLimit ? Number.parseInt(rawLimit, 10) : undefined;

  const parsed = recheckBodySchema.safeParse({
    watchId,
    limit: Number.isFinite(limit) ? limit : undefined,
  });

  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid watch query params.",
        },
      },
      { status: 400 },
    );
  }

  try {
    const summary = await runRetroactiveWatchRecheck(parsed.data);
    return NextResponse.json({ ok: true, ...summary }, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "WATCH_RECHECK_FAILED",
          message:
            err instanceof Error ? err.message : "Retroactive recheck failed.",
        },
      },
      { status: 500 },
    );
  }
}
