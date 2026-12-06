import "server-only";

import { createServerClient } from "@supabase/ssr";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import {
  createRemoteJWKSet,
  jwtVerify,
  type JWTPayload,
  type JWTVerifyOptions,
} from "jose";
import { cookies } from "next/headers";
import { getServerEnv } from "@/lib/env";
import type { Database } from "@/lib/supabase/types";

export type TypedSupabaseClient = SupabaseClient<Database>;

export interface VerifiedSupabaseJwt {
  payload: JWTPayload;
  sub: string;
  role: string | null;
  email: string | null;
  expiresAt: number | null;
}

export interface VerifySupabaseJwtOptions {
  /** Expected JWT audience claim; pass `null` to skip audience validation. */
  audience?: string | string[] | null;
  /** Override expected issuer; defaults to `${SUPABASE_URL}/auth/v1`. */
  issuer?: string | null;
}

let cachedJwksUrl: string | null = null;
let cachedJwksResolver: ReturnType<typeof createRemoteJWKSet> | null = null;

function getSupabaseJwksResolver(): ReturnType<typeof createRemoteJWKSet> {
  const { SUPABASE_JWKS_URL } = getServerEnv();
  if (cachedJwksResolver && cachedJwksUrl === SUPABASE_JWKS_URL) {
    return cachedJwksResolver;
  }

  cachedJwksUrl = SUPABASE_JWKS_URL;
  cachedJwksResolver = createRemoteJWKSet(new URL(SUPABASE_JWKS_URL), {
    cacheMaxAge: 600_000,
    cooldownDuration: 30_000,
  });
  return cachedJwksResolver;
}

/**
 * Strips an optional `Bearer ` prefix from an Authorization header or raw token.
 */
export function extractBearerToken(tokenOrHeader: string): string {
  return tokenOrHeader.trim().replace(/^Bearer\s+/i, "").trim();
}

/**
 * Verifies a Supabase Auth JWT signature and claims against SUPABASE_JWKS_URL.
 * Throws if the token is missing, expired, malformed, or fails cryptographic verification.
 */
export async function verifySupabaseJwt(
  tokenOrHeader: string,
  options?: VerifySupabaseJwtOptions,
): Promise<VerifiedSupabaseJwt> {
  const token = extractBearerToken(tokenOrHeader);
  if (!token) {
    throw new Error("Missing JWT token for Supabase JWKS verification.");
  }

  const { SUPABASE_URL } = getServerEnv();
  const defaultIssuer = `${SUPABASE_URL.replace(/\/+$/, "")}/auth/v1`;
  const verifyOptions: JWTVerifyOptions = {};

  if (options?.issuer !== null) {
    verifyOptions.issuer = options?.issuer ?? defaultIssuer;
  }
  if (options?.audience !== null) {
    verifyOptions.audience = options?.audience ?? "authenticated";
  }

  const { payload } = await jwtVerify(
    token,
    getSupabaseJwksResolver(),
    verifyOptions,
  );

  if (!payload.sub || typeof payload.sub !== "string") {
    throw new Error("Verified Supabase JWT is missing a valid `sub` claim.");
  }

  return {
    payload,
    sub: payload.sub,
    role: typeof payload.role === "string" ? payload.role : null,
    email: typeof payload.email === "string" ? payload.email : null,
    expiresAt: typeof payload.exp === "number" ? payload.exp : null,
  };
}

/**
 * Non-throwing wrapper around verifySupabaseJwt for Route Handlers and middleware.
 */
export async function tryVerifySupabaseJwt(
  tokenOrHeader: string | null | undefined,
  options?: VerifySupabaseJwtOptions,
): Promise<
  | { valid: true; data: VerifiedSupabaseJwt }
  | { valid: false; error: string }
> {
  if (!tokenOrHeader || !tokenOrHeader.trim()) {
    return { valid: false, error: "Authorization token is empty." };
  }
  try {
    const data = await verifySupabaseJwt(tokenOrHeader, options);
    return { valid: true, data };
  } catch (err) {
    return {
      valid: false,
      error:
        err instanceof Error
          ? err.message
          : "Supabase JWT verification failed.",
    };
  }
}

/**
 * Creates a privileged server-only Supabase client using SUPABASE_SECRET_KEY.
 * Bypasses RLS — use strictly inside trusted server Route Handlers and cron workers.
 */
export function createSupabaseAdminClient(): TypedSupabaseClient {
  const { SUPABASE_URL, SUPABASE_SECRET_KEY } = getServerEnv();
  return createClient<Database>(SUPABASE_URL, SUPABASE_SECRET_KEY, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}

/**
 * Creates a stateless server-side Supabase client using SUPABASE_PUBLISHABLE_KEY.
 * Respects RLS policies; pass a verified user JWT to scope queries to that user.
 */
export function createSupabasePublishableClient(
  accessToken?: string,
): TypedSupabaseClient {
  const { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } = getServerEnv();
  return createClient<Database>(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
    global: accessToken
      ? {
          headers: {
            Authorization: `Bearer ${extractBearerToken(accessToken)}`,
          },
        }
      : undefined,
  });
}

/**
 * Creates a cookie-aware SSR Supabase client using @supabase/ssr and SUPABASE_PUBLISHABLE_KEY.
 */
export async function createSupabaseSsrClient(): Promise<TypedSupabaseClient> {
  const { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } = getServerEnv();
  const cookieStore = await cookies();

  return createServerClient<Database>(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
    cookies: {
      getAll() {
        return cookieStore.getAll();
      },
      setAll(cookiesToSet) {
        try {
          cookiesToSet.forEach(({ name, value, options }) => {
            cookieStore.set(name, value, options);
          });
        } catch {
          // Safe no-op when invoked from a read-only React Server Component
        }
      },
    },
  });
}

export type { Database } from "@/lib/supabase/types";
