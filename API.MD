## `.env` Sample

```env
# ==========================================
# USHAR AI — Environment Configuration
# ==========================================

# --- 1. CORE GOOGLE AI & SAFE BROWSING (REQUIRED) ---
GEMINI_API_KEY="your_gemini_api_key"
SAFE_BROWSING_API_KEY="your_safe_browsing_api_key"
SAFE_BROWSING_ENDPOINT="https://safebrowsing.googleapis.com/v5/urls:search"

# --- 2. GEMINI MODEL ROUTING ---
GEMINI_PRIMARY_MODEL="gemini-3.8-flash"
GEMINI_LIVE_MODEL="gemini-3.8-live"
GEMINI_TTS_MODEL="gemini-3.8-flash-lite-tts"
GEMINI_TTS_API_VERSION="v1beta"

# --- 3. FIREBASE SPARK (AUTH, HOSTING & FREE FCM PUSH ALERTS) ---
NEXT_PUBLIC_FIREBASE_API_KEY="your_firebase_api_key"
NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN="your-project.firebaseapp.com"
NEXT_PUBLIC_FIREBASE_PROJECT_ID="your-project-id"
NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET="your-project.firebasestorage.app"
NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID="your_sender_id"
NEXT_PUBLIC_FIREBASE_APP_ID="your_firebase_app_id"
NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID="G-XXXXXXXXXX"
NEXT_PUBLIC_FIREBASE_VAPID_KEY="your_web_push_vapid_key"

# --- 4. SUPABASE FREE TIER (POSTGRES, STORAGE & EDGE FUNCTIONS) ---
SUPABASE_URL="https://your-project.supabase.co"
SUPABASE_PUBLISHABLE_KEY="your_supabase_publishable_key"
SUPABASE_SECRET_KEY="your_supabase_secret_key"
SUPABASE_JWKS_URL="https://your-project.supabase.co/auth/v1/.well-known/jwks.json"

# --- 5. USHAR SAIF & PRIVACY GUARDRAILS ---
ENABLE_CLIENT_PII_MASKING="true"
ENABLE_SAIF_PROMPT_GUARD="true"
RETROACTIVE_WATCH_HOURS="48"
```