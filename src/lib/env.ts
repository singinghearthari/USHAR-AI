import { z } from "zod";

const nonPlaceholderString = (name: string) =>
  z
    .string({
      error: `${name} is required in environment configuration`,
    })
    .trim()
    .min(1, `${name} cannot be empty`)
    .refine(
      (val) =>
        !val.startsWith("your_") &&
        !val.includes("your-project") &&
        val !== "G-XXXXXXXXXX",
      {
        message: `${name} appears to still use a placeholder value`,
      },
    );

const httpsUrlString = (name: string) =>
  nonPlaceholderString(name).refine(
    (val) => {
      try {
        const parsed = new URL(val);
        return parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    {
      message: `${name} must be a valid HTTPS URL`,
    },
  );

const booleanFlagString = (name: string) =>
  z
    .enum(["true", "false"], {
      error: `${name} must be explicitly set to "true" or "false"`,
    })
    .transform((val) => val === "true");

const positiveIntegerString = (name: string) =>
  nonPlaceholderString(name)
    .regex(/^\d+$/, `${name} must be a positive integer string`)
    .transform((val) => Number.parseInt(val, 10))
    .refine((num) => Number.isSafeInteger(num) && num > 0, {
      message: `${name} must be an integer greater than 0`,
    });

/**
 * Browser-safe Firebase Spark & Web Push environment schema.
 * Only NEXT_PUBLIC_FIREBASE_* variables are exposed to client bundles.
 */
export const publicEnvSchema = z.object({
  NEXT_PUBLIC_FIREBASE_API_KEY: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_API_KEY",
  ),
  NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN",
  ),
  NEXT_PUBLIC_FIREBASE_PROJECT_ID: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_PROJECT_ID",
  ),
  NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET",
  ),
  NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID",
  ),
  NEXT_PUBLIC_FIREBASE_APP_ID: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_APP_ID",
  ),
  NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID",
  ),
  NEXT_PUBLIC_FIREBASE_VAPID_KEY: nonPlaceholderString(
    "NEXT_PUBLIC_FIREBASE_VAPID_KEY",
  ),
});

/**
 * Strictly server-only environment schema (Gemini, Safe Browsing, Supabase, SAIF flags).
 */
export const serverEnvSchema = z.object({
  GEMINI_API_KEY: nonPlaceholderString("GEMINI_API_KEY"),
  SAFE_BROWSING_API_KEY: nonPlaceholderString("SAFE_BROWSING_API_KEY"),
  SAFE_BROWSING_ENDPOINT: httpsUrlString("SAFE_BROWSING_ENDPOINT"),

  GEMINI_PRIMARY_MODEL: nonPlaceholderString("GEMINI_PRIMARY_MODEL"),
  GEMINI_LIVE_MODEL: nonPlaceholderString("GEMINI_LIVE_MODEL"),
  GEMINI_TTS_MODEL: nonPlaceholderString("GEMINI_TTS_MODEL"),
  GEMINI_TTS_API_VERSION: nonPlaceholderString("GEMINI_TTS_API_VERSION"),

  SUPABASE_URL: httpsUrlString("SUPABASE_URL"),
  SUPABASE_PUBLISHABLE_KEY: nonPlaceholderString("SUPABASE_PUBLISHABLE_KEY"),
  SUPABASE_SECRET_KEY: nonPlaceholderString("SUPABASE_SECRET_KEY"),
  SUPABASE_JWKS_URL: httpsUrlString("SUPABASE_JWKS_URL"),

  ENABLE_CLIENT_PII_MASKING: booleanFlagString("ENABLE_CLIENT_PII_MASKING"),
  ENABLE_SAIF_PROMPT_GUARD: booleanFlagString("ENABLE_SAIF_PROMPT_GUARD"),
  RETROACTIVE_WATCH_HOURS: positiveIntegerString("RETROACTIVE_WATCH_HOURS"),
});

export const fullEnvSchema = publicEnvSchema.merge(serverEnvSchema);

export type PublicEnv = z.infer<typeof publicEnvSchema>;
export type ServerEnv = z.infer<typeof serverEnvSchema>;
export type FullEnv = z.infer<typeof fullEnvSchema>;

export interface FirebasePublicConfig {
  apiKey: string;
  authDomain: string;
  projectId: string;
  storageBucket: string;
  messagingSenderId: string;
  appId: string;
  measurementId: string;
  vapidKey: string;
}

let cachedPublicEnv: PublicEnv | null = null;
let cachedServerEnv: ServerEnv | null = null;

function formatZodIssues(scope: string, error: z.ZodError): string {
  const details = error.issues
    .map((issue) => {
      const path = issue.path.length > 0 ? issue.path.join(".") : "unknown";
      return `  - ${path}: ${issue.message}`;
    })
    .join("\n");
  return `[USHAR AI Env Validation Error] Invalid ${scope} environment configuration:\n${details}`;
}

/**
 * Validates and returns browser-safe Firebase Spark configuration.
 * Uses explicit property lookups so Next.js statically inlines NEXT_PUBLIC_* vars.
 */
export function getPublicEnv(): PublicEnv {
  if (cachedPublicEnv) {
    return cachedPublicEnv;
  }

  const rawPublic = {
    NEXT_PUBLIC_FIREBASE_API_KEY: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
    NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN:
      process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
    NEXT_PUBLIC_FIREBASE_PROJECT_ID:
      process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
    NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET:
      process.env.NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET,
    NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID:
      process.env.NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID,
    NEXT_PUBLIC_FIREBASE_APP_ID: process.env.NEXT_PUBLIC_FIREBASE_APP_ID,
    NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID:
      process.env.NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID,
    NEXT_PUBLIC_FIREBASE_VAPID_KEY: process.env.NEXT_PUBLIC_FIREBASE_VAPID_KEY,
  };

  const parsed = publicEnvSchema.safeParse(rawPublic);
  if (!parsed.success) {
    throw new Error(formatZodIssues("public", parsed.error));
  }

  cachedPublicEnv = parsed.data;
  return cachedPublicEnv;
}

/**
 * Validates and returns server-only environment configuration.
 * Never callable from browser code.
 */
export function getServerEnv(): ServerEnv {
  if (typeof window !== "undefined") {
    throw new Error(
      "SECURITY_VIOLATION: getServerEnv() must never be invoked in a browser context.",
    );
  }

  if (cachedServerEnv) {
    return cachedServerEnv;
  }

  const rawServer = {
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    SAFE_BROWSING_API_KEY: process.env.SAFE_BROWSING_API_KEY,
    SAFE_BROWSING_ENDPOINT: process.env.SAFE_BROWSING_ENDPOINT,

    GEMINI_PRIMARY_MODEL: process.env.GEMINI_PRIMARY_MODEL,
    GEMINI_LIVE_MODEL: process.env.GEMINI_LIVE_MODEL,
    GEMINI_TTS_MODEL: process.env.GEMINI_TTS_MODEL,
    GEMINI_TTS_API_VERSION: process.env.GEMINI_TTS_API_VERSION,

    SUPABASE_URL: process.env.SUPABASE_URL,
    SUPABASE_PUBLISHABLE_KEY: process.env.SUPABASE_PUBLISHABLE_KEY,
    SUPABASE_SECRET_KEY: process.env.SUPABASE_SECRET_KEY,
    SUPABASE_JWKS_URL: process.env.SUPABASE_JWKS_URL,

    ENABLE_CLIENT_PII_MASKING: process.env.ENABLE_CLIENT_PII_MASKING,
    ENABLE_SAIF_PROMPT_GUARD: process.env.ENABLE_SAIF_PROMPT_GUARD,
    RETROACTIVE_WATCH_HOURS: process.env.RETROACTIVE_WATCH_HOURS,
  };

  const parsed = serverEnvSchema.safeParse(rawServer);
  if (!parsed.success) {
    throw new Error(formatZodIssues("server", parsed.error));
  }

  cachedServerEnv = parsed.data;
  return cachedServerEnv;
}

/**
 * Validates both public and server environment variables on the server.
 */
export function validateAllEnv(): FullEnv {
  const pub = getPublicEnv();
  const srv = getServerEnv();
  return { ...pub, ...srv };
}

/**
 * Returns structured Firebase SDK config derived from validated NEXT_PUBLIC_FIREBASE_* keys.
 */
export function getFirebasePublicConfig(): FirebasePublicConfig {
  const env = getPublicEnv();
  return {
    apiKey: env.NEXT_PUBLIC_FIREBASE_API_KEY,
    authDomain: env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
    projectId: env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
    storageBucket: env.NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET,
    messagingSenderId: env.NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID,
    appId: env.NEXT_PUBLIC_FIREBASE_APP_ID,
    measurementId: env.NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID,
    vapidKey: env.NEXT_PUBLIC_FIREBASE_VAPID_KEY,
  };
}
