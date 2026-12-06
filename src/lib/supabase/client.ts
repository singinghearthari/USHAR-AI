"use client";

import { createBrowserClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Database } from "@/lib/supabase/types";

export interface SupabaseBrowserConfig {
  url: string;
  publishableKey: string;
  accessToken?: string;
}

/**
 * Creates a browser Supabase client using a server-supplied SUPABASE_URL and
 * SUPABASE_PUBLISHABLE_KEY (never exposes SUPABASE_SECRET_KEY to browser bundles).
 */
export function createSupabaseBrowserClient(
  config: SupabaseBrowserConfig,
): SupabaseClient<Database> {
  if (typeof window === "undefined") {
    throw new Error(
      "createSupabaseBrowserClient must only be executed in a browser environment.",
    );
  }

  if (!config.url || !config.publishableKey) {
    throw new Error(
      "Supabase browser client requires both `url` and `publishableKey`.",
    );
  }

  return createBrowserClient<Database>(config.url, config.publishableKey, {
    global: config.accessToken
      ? {
          headers: {
            Authorization: `Bearer ${config.accessToken}`,
          },
        }
      : undefined,
  });
}
