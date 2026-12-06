import { NextResponse } from "next/server";
import { getFirebasePublicConfig } from "@/lib/env";

export const dynamic = "force-dynamic";

/**
 * Exposes strictly non-secret NEXT_PUBLIC_FIREBASE_* client config
 * so the static service worker (/firebase-messaging-sw.js) can self-bootstrap
 * without hardcoding keys in public/ assets.
 */
export async function GET() {
  const cfg = getFirebasePublicConfig();
  return NextResponse.json(
    {
      apiKey: cfg.apiKey,
      authDomain: cfg.authDomain,
      projectId: cfg.projectId,
      storageBucket: cfg.storageBucket,
      messagingSenderId: cfg.messagingSenderId,
      appId: cfg.appId,
      measurementId: cfg.measurementId,
    },
    {
      headers: {
        "Cache-Control": "no-store",
      },
    },
  );
}
