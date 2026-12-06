import { importPKCS8, SignJWT } from "jose";
import { getPublicEnv } from "@/lib/env";

if (typeof window !== "undefined") {
  throw new Error("fcmAdmin must only be executed in a server runtime.");
}

export interface FcmAlertPayload {
  tokens: string[];
  title: string;
  body: string;
  data?: Record<string, string>;
}

export interface FcmSendResult {
  dispatched: boolean;
  configured: boolean;
  sentCount: number;
  failedCount: number;
  messageIds: string[];
  errors: string[];
  reason?: string;
  preparedPayloads: Array<{
    tokenPreview: string;
    notification: { title: string; body: string };
    data: Record<string, string>;
  }>;
}

interface ServiceAccountCredentials {
  clientEmail: string;
  privateKey: string;
  projectId: string;
}

function readServiceAccountFromEnv(
  fallbackProjectId: string,
): ServiceAccountCredentials | null {
  const rawJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON?.trim();
  if (rawJson) {
    try {
      const parsed = JSON.parse(rawJson) as {
        client_email?: string;
        private_key?: string;
        project_id?: string;
      };
      if (parsed.client_email && parsed.private_key) {
        return {
          clientEmail: parsed.client_email,
          privateKey: parsed.private_key.replace(/\\n/g, "\n"),
          projectId: parsed.project_id || fallbackProjectId,
        };
      }
    } catch {
      return null;
    }
  }

  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL?.trim();
  const privateKey = process.env.FIREBASE_PRIVATE_KEY?.trim();
  if (clientEmail && privateKey) {
    return {
      clientEmail,
      privateKey: privateKey.replace(/\\n/g, "\n"),
      projectId: fallbackProjectId,
    };
  }

  return null;
}

async function mintGoogleOAuthAccessToken(
  creds: ServiceAccountCredentials,
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const key = await importPKCS8(creds.privateKey, "RS256");

  const assertion = await new SignJWT({
    scope: "https://www.googleapis.com/auth/firebase.messaging",
  })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(creds.clientEmail)
    .setSubject(creds.clientEmail)
    .setAudience("https://oauth2.googleapis.com/token")
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + 3600)
    .sign(key);

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString(),
    signal: AbortSignal.timeout(5000),
  });

  if (!res.ok) {
    throw new Error(`Google OAuth2 token exchange failed (${res.status})`);
  }

  const json = (await res.json()) as { access_token?: string };
  if (!json.access_token) {
    throw new Error("Google OAuth2 response did not include access_token.");
  }
  return json.access_token;
}

/**
 * Dispatches Firebase Cloud Messaging HTTP v1 push alerts to registered user/guardian tokens.
 * When service-account credentials are not configured in `.env`, cleanly reports prepared payloads
 * without fabricating delivery.
 */
export async function sendFcmAlert(
  input: FcmAlertPayload,
): Promise<FcmSendResult> {
  const publicEnv = getPublicEnv();
  const uniqueTokens = Array.from(
    new Set(input.tokens.map((t) => t.trim()).filter(Boolean)),
  );
  const data = input.data ?? {};

  const preparedPayloads = uniqueTokens.map((t) => ({
    tokenPreview:
      t.length > 16 ? `${t.slice(0, 8)}...${t.slice(-6)}` : "[token]",
    notification: {
      title: input.title,
      body: input.body,
    },
    data,
  }));

  if (uniqueTokens.length === 0) {
    return {
      dispatched: false,
      configured: Boolean(
        readServiceAccountFromEnv(publicEnv.NEXT_PUBLIC_FIREBASE_PROJECT_ID),
      ),
      sentCount: 0,
      failedCount: 0,
      messageIds: [],
      errors: [],
      reason: "No registered FCM device tokens found for user or guardians.",
      preparedPayloads,
    };
  }

  const creds = readServiceAccountFromEnv(
    publicEnv.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
  );
  if (!creds) {
    return {
      dispatched: false,
      configured: false,
      sentCount: 0,
      failedCount: 0,
      messageIds: [],
      errors: [],
      reason:
        "Server FCM v1 service-account credentials (FIREBASE_SERVICE_ACCOUNT_JSON) are not configured in .env; alert payload prepared.",
      preparedPayloads,
    };
  }

  let accessToken: string;
  try {
    accessToken = await mintGoogleOAuthAccessToken(creds);
  } catch (err) {
    return {
      dispatched: false,
      configured: true,
      sentCount: 0,
      failedCount: uniqueTokens.length,
      messageIds: [],
      errors: [err instanceof Error ? err.message : "OAuth2 failure"],
      reason: "Failed to authenticate with Firebase Cloud Messaging HTTP v1.",
      preparedPayloads,
    };
  }

  const endpoint = `https://fcm.googleapis.com/v1/projects/${creds.projectId}/messages:send`;
  const messageIds: string[] = [];
  const errors: string[] = [];

  for (const token of uniqueTokens) {
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          message: {
            token,
            notification: {
              title: input.title,
              body: input.body,
            },
            data,
            webpush: {
              headers: {
                Urgency: "high",
              },
              notification: {
                title: input.title,
                body: input.body,
                requireInteraction: true,
                tag: data.tag || "ushar-retroactive-alert",
              },
            },
          },
        }),
        signal: AbortSignal.timeout(5000),
      });

      const bodyJson = (await res.json()) as {
        name?: string;
        error?: { message?: string };
      };
      if (!res.ok) {
        errors.push(
          bodyJson.error?.message || `FCM HTTP v1 failed with ${res.status}`,
        );
      } else if (bodyJson.name) {
        messageIds.push(bodyJson.name);
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : "FCM request error");
    }
  }

  return {
    dispatched: messageIds.length > 0,
    configured: true,
    sentCount: messageIds.length,
    failedCount: errors.length,
    messageIds,
    errors,
    preparedPayloads,
  };
}
