import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { inspectUrl } from "@/lib/forensics/urlInspector";

export const dynamic = "force-dynamic";

const requestSchema = z.object({
  url: z.string().trim().min(1, "URL is required"),
});

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "INVALID_JSON",
          message: "Request body must be valid JSON containing `{ url }`.",
        },
      },
      { status: 400 },
    );
  }

  const parsed = requestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message: parsed.error.issues[0]?.message ?? "Invalid URL payload.",
        },
      },
      { status: 400 },
    );
  }

  const result = await inspectUrl(parsed.data.url);
  if (!result.ok) {
    const status =
      result.error.code === "SSRF_BLOCKED"
        ? 403
        : result.error.code === "INVALID_URL" ||
            result.error.code === "UNSUPPORTED_SCHEME"
          ? 400
          : 422;
    return NextResponse.json(result, { status });
  }

  return NextResponse.json(result, { status: 200 });
}
