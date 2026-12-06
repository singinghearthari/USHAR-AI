import { GoogleGenAI, Modality } from "@google/genai";
import { NextResponse } from "next/server";
import { getServerEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

const LIVE_COPILOT_SYSTEM_INSTRUCTION = [
  "You are USHAR AI Live Call Co-Pilot protecting an everyday citizen in India on a suspicious phone call.",
  "Listen continuously to the caller's spoken audio.",
  "Immediately warn the user concisely in calm, urgent plain English (or Tamil/Hindi if spoken in Tamil/Hindi) if the caller demands:",
  "1) UPI PIN, OTP, CVV, bank details, or scanning a QR code to receive money;",
  "2) Installing AnyDesk, TeamViewer, QuickSupport, RustDesk, or sharing their screen;",
  "3) Fake 'Digital Arrest', CBI/ED/Mumbai Police/TRAI SIM disconnection, or customs parcel extortion.",
  "Keep spoken alerts ultra-brief (under 15 words) when danger is detected, or stay mostly silent while monitoring normal benign speech.",
].join(" ");

/**
 * Mints a single-use short-lived ephemeral Live API auth token on the server
 * so the browser can connect to GEMINI_LIVE_MODEL over WebSocket without ever
 * receiving GEMINI_API_KEY.
 */
export async function POST() {
  const env = getServerEnv();

  try {
    const ai = new GoogleGenAI({
      apiKey: env.GEMINI_API_KEY,
      apiVersion: "v1alpha",
    });

    const expireTime = new Date(Date.now() + 15 * 60_000).toISOString();
    const newSessionExpireTime = new Date(Date.now() + 2 * 60_000).toISOString();

    const tokenRes = await ai.authTokens.create({
      config: {
        uses: 1,
        expireTime,
        newSessionExpireTime,
        liveConnectConstraints: {
          model: env.GEMINI_LIVE_MODEL,
          config: {
            responseModalities: [Modality.AUDIO],
            inputAudioTranscription: {},
            outputAudioTranscription: {},
            systemInstruction: LIVE_COPILOT_SYSTEM_INSTRUCTION,
          },
        },
      },
    });

    if (!tokenRes.name) {
      throw new Error("Ephemeral auth token response did not include token name.");
    }

    return NextResponse.json({
      ok: true,
      token: tokenRes.name,
      model: env.GEMINI_LIVE_MODEL,
      apiVersion: "v1alpha",
      expiresAt: expireTime,
      systemInstruction: LIVE_COPILOT_SYSTEM_INSTRUCTION,
    });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: {
          code: "LIVE_TOKEN_CREATION_FAILED",
          message:
            err instanceof Error
              ? err.message
              : "Unable to mint Gemini Live ephemeral session token.",
        },
      },
      { status: 502 },
    );
  }
}
