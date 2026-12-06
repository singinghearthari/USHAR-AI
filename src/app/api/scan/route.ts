import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  orchestrateThreatHunt,
  type AgentStreamEvent,
} from "@/lib/ai/huntingOrchestrator";

export const dynamic = "force-dynamic";

const scanRequestSchema = z
  .object({
    inputType: z
      .enum(["text", "url", "image", "qr", "audio", "apk", "pdf"])
      .default("text"),
    text: z.string().max(32_000).optional(),
    url: z.string().max(4096).optional(),
    mediaBase64: z.string().optional(),
    mediaMimeType: z.string().max(128).optional(),
    apkBase64: z.string().optional(),
    apkFileName: z.string().max(255).optional(),
    qrImageBase64: z.string().optional(),
    qrPayload: z.string().max(4096).optional(),
    userId: z.string().max(128).optional(),
    fcmToken: z.string().max(512).optional(),
    clientRedactionCount: z.number().int().min(0).optional(),
    clientSaifBlockedPatterns: z.array(z.string()).optional(),
    stream: z.boolean().optional(),
  })
  .refine(
    (v) =>
      Boolean(
        v.text?.trim() ||
          v.url?.trim() ||
          v.mediaBase64?.trim() ||
          v.apkBase64?.trim() ||
          v.qrImageBase64?.trim() ||
          v.qrPayload?.trim(),
      ),
    {
      message:
        "Provide at least one payload field (`text`, `url`, `qrPayload`, `qrImageBase64`, `apkBase64`, or `mediaBase64`).",
    },
  );

export async function POST(req: NextRequest) {
  let rawBody: unknown;
  try {
    rawBody = await req.json();
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "INVALID_JSON",
          message: "Request body must be valid JSON.",
        },
      },
      { status: 400 },
    );
  }

  const parsed = scanRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid scan request payload.",
        },
      },
      { status: 400 },
    );
  }

  const acceptHeader = req.headers.get("accept") ?? "";
  const shouldStream =
    parsed.data.stream === true ||
    (parsed.data.stream !== false &&
      acceptHeader.includes("text/event-stream"));

  if (!shouldStream) {
    try {
      const result = await orchestrateThreatHunt(parsed.data);
      return NextResponse.json({ ok: true, ...result }, { status: 200 });
    } catch (err) {
      return NextResponse.json(
        {
          ok: false,
          error: {
            code: "SCAN_PIPELINE_FAILED",
            message:
              err instanceof Error ? err.message : "Scan pipeline failed.",
          },
        },
        { status: 500 },
      );
    }
  }

  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const sendEvent = (event: AgentStreamEvent) => {
        const line = `data: ${JSON.stringify(event)}\n\n`;
        controller.enqueue(encoder.encode(line));
      };

      try {
        await orchestrateThreatHunt(parsed.data, sendEvent);
      } catch (err) {
        sendEvent({
          type: "error",
          code: "SCAN_PIPELINE_FAILED",
          message:
            err instanceof Error ? err.message : "Streaming scan pipeline failed.",
        });
      } finally {
        controller.close();
      }
    },
  });

  return new NextResponse(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
