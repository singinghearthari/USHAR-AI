import { GoogleGenAI } from "@google/genai";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getServerEnv } from "@/lib/env";
import { maskSensitivePII } from "@/lib/privacy/piiMasker";
import { sanitizeUntrustedInput } from "@/lib/security/saifSanitizer";

export const dynamic = "force-dynamic";

const ttsRequestSchema = z.object({
  text: z.string().trim().min(1, "Text is required for TTS synthesis").max(2500),
  language: z.enum(["en", "ta", "hi"]).default("en"),
  format: z.enum(["json", "binary"]).default("json"),
});

const LANGUAGE_CONFIG: Record<
  "en" | "ta" | "hi",
  { languageCode: string; voiceName: string }
> = {
  en: { languageCode: "en-IN", voiceName: "Kore" },
  ta: { languageCode: "ta-IN", voiceName: "Kore" },
  hi: { languageCode: "hi-IN", voiceName: "Kore" },
};

/**
 * Wraps raw linear PCM (audio/L16 or audio/pcm) inside a standard 44-byte WAV container
 * when Gemini returns headerless PCM bytes instead of audio/wav.
 */
function ensureWavAudio(
  rawBytes: Uint8Array,
  rawMimeType: string,
): { bytes: Uint8Array; mimeType: string } {
  const lower = rawMimeType.toLowerCase();
  if (lower.includes("audio/wav") || lower.includes("audio/x-wav")) {
    return { bytes: rawBytes, mimeType: "audio/wav" };
  }
  if (!lower.includes("pcm") && !lower.includes("audio/l16")) {
    return { bytes: rawBytes, mimeType: rawMimeType };
  }

  const rateMatch = rawMimeType.match(/rate=(\d+)/i);
  const sampleRate = rateMatch ? Number.parseInt(rateMatch[1], 10) : 24000;
  const numChannels = 1;
  const bitsPerSample = 16;
  const byteRate = (sampleRate * numChannels * bitsPerSample) / 8;
  const blockAlign = (numChannels * bitsPerSample) / 8;

  const header = Buffer.alloc(44);
  header.write("RIFF", 0);
  header.writeUInt32LE(36 + rawBytes.length, 4);
  header.write("WAVE", 8);
  header.write("fmt ", 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(numChannels, 22);
  header.writeUInt32LE(sampleRate, 24);
  header.writeUInt32LE(byteRate, 28);
  header.writeUInt16LE(blockAlign, 32);
  header.writeUInt16LE(bitsPerSample, 34);
  header.write("data", 36);
  header.writeUInt32LE(rawBytes.length, 40);

  return {
    bytes: new Uint8Array(Buffer.concat([header, Buffer.from(rawBytes)])),
    mimeType: "audio/wav",
  };
}

export async function POST(req: NextRequest) {
  const startedAt = performance.now();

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

  const parsed = ttsRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Invalid TTS request payload.",
        },
      },
      { status: 400 },
    );
  }

  const env = getServerEnv();
  const piiSafe = maskSensitivePII(parsed.data.text, {
    enabled: env.ENABLE_CLIENT_PII_MASKING,
  });
  const saifSafe = sanitizeUntrustedInput(piiSafe.sanitizedText, {
    enabled: env.ENABLE_SAIF_PROMPT_GUARD,
    stripHtmlTags: true,
  });

  const cleanText = saifSafe.cleanContent || parsed.data.text;
  const langCfg = LANGUAGE_CONFIG[parsed.data.language];

  const ai = new GoogleGenAI({
    apiKey: env.GEMINI_API_KEY,
    apiVersion: env.GEMINI_TTS_API_VERSION,
  });

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model: env.GEMINI_TTS_MODEL,
        contents: cleanText,
        config: {
          responseModalities: ["AUDIO"],
          speechConfig: {
            languageCode: langCfg.languageCode,
            voiceConfig: {
              prebuiltVoiceConfig: {
                voiceName: langCfg.voiceName,
              },
            },
          },
        },
      });

      const parts = response.candidates?.[0]?.content?.parts ?? [];
      const audioPart = parts.find((p) => Boolean(p.inlineData?.data));

      if (!audioPart?.inlineData?.data) {
        throw new Error("Gemini TTS response did not include audio inlineData.");
      }

      const rawBytes = Buffer.from(audioPart.inlineData.data, "base64");
      const rawMime = audioPart.inlineData.mimeType || "audio/wav";
      const normalizedAudio = ensureWavAudio(rawBytes, rawMime);
      const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));

      if (parsed.data.format === "binary") {
        return new NextResponse(Buffer.from(normalizedAudio.bytes), {
          status: 200,
          headers: {
            "Content-Type": normalizedAudio.mimeType,
            "Content-Length": String(normalizedAudio.bytes.length),
            "X-USHAR-TTS-Latency-Ms": String(latencyMs),
            "Cache-Control": "no-store",
          },
        });
      }

      return NextResponse.json({
        ok: true,
        audioBase64: Buffer.from(normalizedAudio.bytes).toString("base64"),
        mimeType: normalizedAudio.mimeType,
        language: parsed.data.language,
        languageCode: langCfg.languageCode,
        model: env.GEMINI_TTS_MODEL,
        apiVersion: env.GEMINI_TTS_API_VERSION,
        latencyMs,
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Gemini TTS synthesis failed.";
      const isTransient =
        message.includes("503") ||
        message.includes("429") ||
        message.includes("UNAVAILABLE");

      if (attempt === 1 && isTransient) {
        await new Promise((r) => setTimeout(r, 300));
        continue;
      }

      return NextResponse.json(
        {
          ok: false,
          fallbackToWebSpeech: true,
          error: {
            code: "TTS_GENERATION_FAILED",
            message,
          },
        },
        { status: 502 },
      );
    }
  }

  return NextResponse.json(
    {
      ok: false,
      fallbackToWebSpeech: true,
      error: {
        code: "TTS_GENERATION_FAILED",
        message: "TTS synthesis exhausted retries.",
      },
    },
    { status: 502 },
  );
}
