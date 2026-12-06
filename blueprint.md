# USHAR AI — Unified Scam Hunting & Autonomous Response
> **Tagline:** *One Step Ahead of Scammers* | **Core Loop:** *Detect. Explain. Contain.*

---

## 1. Executive Summary & Vision
**USHAR AI** (*Unified Scam Hunting & Autonomous Response* — inspired by the Tamil word *Ushar*, meaning alert and vigilant) is a privacy-first, multi-modal cybersecurity defense platform built to protect everyday users—especially across India—from rapidly evolving AI-enabled digital fraud.

Modern scams combine cloned AI voices, forged UPI collect QR codes, malicious side-loaded `.apk` files, and delayed phishing payload swaps. USHAR AI counters these threats before financial loss occurs by pairing **on-device PII redaction**, **Google Safe Browsing v5**, **SynthID synthetic media provenance**, **SAIF-aligned prompt-injection defenses**, and **Gemini 3.8 multi-agent reasoning** with plain-language **English & Tamil** guidance and precision escalation (**Sanchar Saathi Chakshu** vs. **1930 Cybercrime Helpline**).

### The U-S-H-A-R Pillars
* **U — Unified Multi-Modal Hunting:** Inspects SMS/WhatsApp text, URLs, screenshots, UPI QR codes, call audio/voice notes, and Android `.apk` packages from a single dropzone.
* **S — SynthID & Synthetic Media Provenance:** Verifies imperceptible **SynthID** watermarks and C2PA metadata to expose AI-cloned voices, fake celebrity endorsements, and altered KYC/legal documents.
* **H — Human-Centric Privacy & Bilingual Explainability:** Masks sensitive personal data locally before cloud inference, highlights red flags inline, and delivers explanations and audio readouts in **English and Tamil**.
* **A — Autonomous SAIF-Aligned Defense Loop:** Neutralizes adversarial prompt injections and runs a 4-stage **Prepare → Scan & Prioritize → Remediate → Monitor** loop with a **48-hour retroactive URL watch**.
* **R — Rapid Response & Precision Escalation:** Routes attempted scams to **Chakshu**, generates golden-hour **1930 / Bank Freeze** packets for active compromises, and triggers **Family Guardian** alerts for high-risk attacks.

---

## 2. System Architecture & Data Flow

```text
+-----------------------------------------------------------------------------------+
|                        CLIENT LAYER (Next.js / PWA / Mobile)                      |
|  [Omnichannel Dropzone]  [UPI QR Decoder]  [APK Manifest Parser]  [Live Mic]      |
|                                      |                                            |
|                     [1. Client-Side PII "Privacy Shield"]                         |
|            (Masks Aadhaar, PAN, OTPs, Bank A/C locally before upload)             |
+--------------------------------------|--------------------------------------------+
                                       v
+-----------------------------------------------------------------------------------+
|                     EDGE & SAIF SECURITY LAYER (Next.js API)                      |
|  [2. SAIF Prompt-Injection Sanitizer] ---> Strips hidden adversarial instructions |
|  [3. Google Safe Browsing v5 API]     ---> GET /v5/urls:search threat lookup      |
+--------------------------------------|--------------------------------------------+
                                       v
+-----------------------------------------------------------------------------------+
|                   4-AGENT PARALLEL HUNTING ENGINE (Gemini 3.8)                    |
|  +------------------------+  +------------------------+  +---------------------+  |
|  | Agent 1: Domain &      |  | Agent 2: Visual Brand  |  | Agent 3: Psych &    |  |
|  | Infra (WHOIS/SSL/Hops) |  | & SynthID Provenance   |  | Coercion Triggers   |  |
|  +------------------------+  +------------------------+  +---------------------+  |
|                                      |                                            |
|                   [Agent 4: Actionable Defense & Triage Router]                   |
+--------------------------------------|--------------------------------------------+
                                       v
+-----------------------------------------------------------------------------------+
|                  AUTONOMOUS RESPONSE & PERSISTENCE (Supabase + FCM)               |
|  * Bilingual Output (EN / தமிழ்) + Gemini 3.8 Flash-Lite TTS Audio Readout        |
|  * Smart Routing: Chakshu (No Loss) vs. 1930 Cybercrime + RBI Ombudsman (Loss)    |
|  * Family Guardian Push Alert (Firebase Cloud Messaging)                          |
|  * 48-Hour Retroactive Watch Queue (Supabase Postgres + Edge Cron)                |
+-----------------------------------------------------------------------------------+
```

---

## 3. Tech Stack & Model Routing

| Layer | Technology / Service | Role in USHAR AI |
| :--- | :--- | :--- |
| **Frontend** | Next.js (App Router), Tailwind CSS, TypeScript, `jsQR` | Responsive web dashboard, offline edge heuristics, client-side QR & PII parsing |
| **Primary Reasoning** | `gemini-3.8-flash` | Structured JSON 4-agent threat triage, inline red-flag extraction, EN/TA explanations |
| **Live Voice Shield** | `gemini-3.8-live` | Real-time speakerphone audio stream analysis for "Digital Arrest" & coercion calls |
| **Bilingual TTS** | `gemini-3.8-flash-lite-tts` (`v1beta`) | High-throughput natural Tamil & English voice warnings for accessibility |
| **Threat Intel** | Google Safe Browsing API v5 (`urls:search`) | Real-time phishing, malware, and unwanted software URL verification |
| **Database & Cron** | Supabase (PostgreSQL, Storage, Edge Functions) | Scan logs, 48-hour retroactive URL monitor, anonymized community threat feed |
| **Auth & Alerts** | Firebase Spark (Auth, Hosting, FCM Web Push) | User authentication, fast edge hosting, Family Guardian push notifications |

---

## 4. Complete Feature Matrix

### 4.1 Multi-Modal Threat & Privacy-First Scanners
1. **Omnichannel Dropzone:** Accepts raw SMS/WhatsApp text, forwarded emails, URLs, screenshots, payment receipts, and PDFs.
2. **Client-Side PII "Privacy Shield" (Zero-Leak Redaction):** Automatically masks Aadhaar numbers, PAN cards, bank account numbers, OTPs, and personal phone numbers in-browser before any cloud transmission, displaying a live redaction count badge.
3. **Malicious `.apk` & Attachment Static Inspector:** Parses `AndroidManifest.xml` inside uploaded `.apk`/`.zip` files (fake RTO, bank KYC, wedding-invite lures) to flag lethal permission combinations (`READ_SMS` + `RECEIVE_SMS` + `BIND_ACCESSIBILITY_SERVICE`).
4. **UPI QR Code Pre-Flight Inspector:** Decodes QR images prior to payment app scanning to expose hidden "Collect Money" traps, displaying the true payee name and UPI VPA.
5. **Live Call & Voice Note Audio Shield:** Analyzes call recordings, voice notes, and live speakerphone audio (`gemini-3.8-live`) for synthetic voice cloning cues and high-pressure coercion scripts (TRAI, customs, CBI/Digital Arrest).
6. **Sandboxed Link Preview ("Safe Peek"):** Captures an isolated headless preview and full redirect chain of suspicious links without exposing the user's browser or device.

### 4.2 AI Provenance & Synthetic Media Forensics
7. **SynthID Watermark Provenance Badge & Region Localization:** Detects imperceptible **SynthID** watermarks across Google and participating partner platforms (OpenAI, NVIDIA, Kakao, Apple), localizing edited/synthetic image regions or audio/video segments even after cropping or compression.
8. **C2PA Content Credentials & Artifact Cross-Check:** Pairs SynthID verification with cryptographic C2PA metadata validation, explicitly marking watermark absence as *inconclusive* rather than guaranteed authentic.
9. **Context-Mismatch Fraud Alerting:** Combines watermark signals with semantic reasoning to catch deceptive synthetic media (e.g., AI-generated celebrity investment tips or forged government notices).

### 4.3 Multi-Agent Hunting & Bilingual Explainability
10. **4-Agent Parallel Verification Pipeline:**
    * *Domain & Infrastructure Agent:* WHOIS age, typosquatting distance, SSL issuer, redirect hops.
    * *Visual Brand Spoofing Agent:* Layout and logo comparison against legitimate banks and government portals.
    * *Psychological Manipulation Agent:* Urgency, fear, greed, and authority bias scoring.
    * *Actionable Defense Agent:* Step-by-step containment and pre-filled incident packets.
11. **Inline Red-Flag Highlighter:** Highlights exact manipulative phrases, spoofed domains, and dangerous permissions directly within the submitted content.
12. **Bilingual Accessibility & Offline Edge Fallback (English + Tamil):** Provides Tamil/English explanations, TTS voice readouts (`gemini-3.8-flash-lite-tts`), and locally cached heuristic rules for offline/low-connectivity protection.

### 4.4 SAIF & Autonomous AI Threat Defense Architecture
13. **Adversarial Prompt-Injection Sanitizer (SAIF-Aligned):** Strips hidden instructions embedded in scraped web pages or emails designed to manipulate the LLM verdict.
14. **4-Stage Autonomous Defense Loop (`Prepare → Scan → Remediate → Monitor`):**
    * *Prepare:* Tracks active Indian scam signatures (lookalike bank domains, malicious APK hashes, UPI lures).
    * *Scan & Prioritize:* Ranks threats by immediate financial blast radius.
    * *Remediate:* Triggers instant containment, sandbox isolation, and UPI mandate revocation guides.
    * *Monitor (48-Hour Retroactive Watch):* Re-scans borderline URLs for 48 hours and pushes retroactive FCM alerts if a clean link swaps to a phishing payload.

### 4.5 Rapid Response, Recovery & Judge Demo Suite
15. **Smart Portal Routing (Chakshu vs. 1930 Triage):**
    * *Attempted Scam (No Financial Loss):* Auto-formats a structured report for DoT **Sanchar Saathi Chakshu** (`sancharsaathi.gov.in/sfc`, within 30 days) to disconnect fraudster telecom numbers.
    * *Financial Loss / Compromise:* Generates a golden-hour **1930 Cybercrime Helpline / cybercrime.gov.in** freeze packet with extracted scammer numbers, UPI IDs, and URLs, plus **RBI Integrated Ombudsman** steps.
16. **Family Guardian Alert Loop:** Dispatches an instant automated alert to a linked trusted contact when a critical-risk threat (`risk_score >= 80`) is detected.
17. **Safe Reply & Official Lookup Generator:** Generates safe verification scripts and official customer-care channels so users never reply directly to a scammer.
18. **Live Community Threat Feed:** Displays anonymized, real-time trending regional scam patterns.
19. **Interactive "Scam Simulator" & 1-Click Judge Demo Drawer:** Features an AI spot-the-trap mini-game, pre-loaded realistic Indian scam presets for live testing, and a **Live Accuracy & Latency Telemetry Card**.

---

## 5. Repository & Directory Structure

```text
ushar-ai/
├── .env                          # Environment secrets (gitignored)
├── .gitignore
├── package.json
├── next.config.ts
├── supabase/
│   └── schema.sql                # Postgres tables, indexes & RLS policies
└── src/
    ├── app/
    │   ├── layout.tsx            # Global shell + EN/TA language provider
    │   ├── page.tsx              # Unified Scanner, 4-Agent Trace & Results UI
    │   ├── simulator/
    │   │   └── page.tsx          # Interactive "Test Yourself" Scam Arena
    │   └── api/
    │       ├── scan/
    │       │   └── route.ts      # Main SAIF + Safe Browsing + Gemini 3.8 pipeline
    │       ├── tts/
    │       │   └── route.ts      # Tamil/English voice readout via flash-lite-tts
    │       └── watch/
    │           └── route.ts      # 48-hour retroactive URL re-scan worker
    ├── components/
    │   ├── DropzoneScanner.tsx   # Text, URL, Image, QR, Audio & APK input hub
    │   ├── PrivacyBadge.tsx      # Real-time client-side PII redaction indicator
    │   ├── AgentTracePanel.tsx   # Streaming 4-agent verification status cards
    │   ├── TriageActionCard.tsx  # Chakshu vs. 1930 packet & Family Guardian alert
    │   ├── JudgeDemoDrawer.tsx   # 1-click preset traps & telemetry metrics modal
    │   └── CommunityFeed.tsx     # Live anonymized local threat stream
    └── lib/
        ├── firebase.ts           # Firebase Auth & FCM push notification client
        ├── supabase.ts           # Supabase server/browser clients
        └── ushar/
            ├── pii-masker.ts     # Client-side Aadhaar/PAN/OTP/Account redactor
            ├── saif-guard.ts     # Prompt-injection filter & Safe Browsing v5
            ├── qr-inspector.ts   # UPI VPA & Collect-vs-Pay QR decoder
            ├── apk-inspector.ts  # Static AndroidManifest permission scanner
            ├── offline-rules.ts  # Cached local heuristic fallback rules
            └── gemini-hunter.ts  # Structured JSON Gemini 3.8 orchestrator
```

---

## 6. Database Schema (`supabase/schema.sql`)

```sql
-- 1. Scan logs & 48-hour retroactive URL watch queue
create table if not exists public.scan_logs (
  id uuid primary key default gen_random_uuid(),
  user_id text,
  input_type text not null, -- 'text' | 'url' | 'qr' | 'apk' | 'media'
  sanitized_payload text not null,
  extracted_urls text[] default '{}',
  risk_score int not null,
  verdict text not null, -- 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK_SCAM'
  scam_category text,
  portal_route text, -- 'NONE' | 'CHAKSHU' | 'CYBERCRIME_1930'
  watch_until timestamptz,
  retroactive_alert_triggered boolean default false,
  created_at timestamptz default now()
);

-- 2. Anonymized live community threat feed
create table if not exists public.community_threats (
  id uuid primary key default gen_random_uuid(),
  scam_category text not null,
  redacted_pattern text not null,
  risk_score int not null,
  region text default 'Tamil Nadu / India',
  reported_count int default 1,
  last_seen_at timestamptz default now()
);

-- 3. Trusted Family Guardian contacts
create table if not exists public.guardian_contacts (
  id uuid primary key default gen_random_uuid(),
  user_id text not null,
  guardian_name text not null,
  fcm_token text,
  phone_or_email text not null,
  alert_threshold int default 80,
  created_at timestamptz default now()
);

create index if not exists idx_scan_logs_watch
  on public.scan_logs (watch_until)
  where retroactive_alert_triggered = false;
```

---

## 7. API Endpoints Specification

| Endpoint | Method | Purpose | Key Inputs |
| :--- | :--- | :--- | :--- |
| `/api/scan` | `POST` | Runs SAIF sanitizer, Safe Browsing v5, and Gemini 3.8 4-agent analysis; schedules 48h watch | `{ text, inputType, mediaBase64?, mediaMimeType?, apkPermissions?, qrPayload? }` |
| `/api/tts` | `POST` | Synthesizes bilingual Tamil/English warning audio via `gemini-3.8-flash-lite-tts` | `{ text, language: "en" \| "ta" }` |
| `/api/watch` | `POST` | Re-evaluates active URLs in `scan_logs` within `watch_until` window and dispatches FCM alerts | `{ cronSecret }` |

---

## 8. Security, Privacy & SAIF Guardrails
* **Zero-PII Cloud Exposure:** Client-side regex/NER masking runs strictly in browser memory before `fetch('/api/scan')` is invoked (`ENABLE_CLIENT_PII_MASKING="true"`).
* **Prompt-Injection Isolation:** All untrusted text, OCR outputs, and scraped HTML are sanitized for override patterns (`ENABLE_SAIF_PROMPT_GUARD="true"`) and encapsulated inside strict `<UNTRUSTED_DATA>` XML delimiters.
* **Server-Only Secret Discipline:** `GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, and `SUPABASE_SECRET_KEY` are accessed exclusively inside server route handlers and never prefixed with `NEXT_PUBLIC_`.
* **Honest Provenance Guardrail:** Absence of a SynthID watermark or C2PA credential is surfaced as *"No watermark detected — verify source"* rather than falsely certifying an asset as authentic.

---

## 9. Build & Execution Roadmap

* **Phase 1 — Foundation & Guardrails:** Initialize Next.js + Tailwind, configure `.env`, apply `supabase/schema.sql`, and implement `pii-masker.ts` + `saif-guard.ts`.
* **Phase 2 — Multi-Modal Hunters:** Connect `gemini-3.8-flash` structured JSON schema in `/api/scan`, add `jsQR` UPI pre-flight parsing, and build the `.apk` manifest permission inspector.
* **Phase 3 — Bilingual UX & Autonomous Response:** Build the 4-Agent live trace UI, English/Tamil toggle + `/api/tts` voice readout, Chakshu vs. 1930 packet generator, and 48-hour retroactive watch worker.
* **Phase 4 — Live Demo Polish:** Add the 1-Click Judge Demo Drawer with pre-loaded Indian scam presets, Interactive Scam Simulator, and Live Latency/Accuracy Telemetry Card.

---

## 10. Hackathon Judge Demo Flow (90 Seconds)
1. **0:00–0:15 (Privacy & Hook):** Show a sample bank KYC SMS containing an Aadhaar number and OTP; highlight the **Client-Side PII Shield** masking sensitive data locally before scanning.
2. **0:15–0:45 (Multi-Modal Hunting):** Trigger a 1-click preset from the **Judge Demo Drawer** (e.g., *Fake Customs WhatsApp + AI Voice Note* or *UPI Collect QR Trap*) and watch the **4-Agent Pipeline** stream findings in under 2 seconds.
3. **0:45–1:10 (Bilingual & SynthID):** Toggle the explanation to **Tamil (தமிழ்)**, play the `gemini-3.8-flash-lite-tts` voice alert, and show the **SynthID / Context-Mismatch** provenance badge.
4. **1:10–1:30 (Autonomous Containment):** Demonstrate the **Smart Portal Router** auto-generating a **1930 Cybercrime / Chakshu** report, triggering a **Family Guardian** alert, and arming the **48-Hour Retroactive Watch**.