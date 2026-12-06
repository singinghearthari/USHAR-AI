---
name: ushar-ai-architect
description: Core engineering, security, and product specification for USHAR AI (Unified Scam Hunting & Autonomous Response) — One Step Ahead of Scammers.
version: 1.0.0
stack: Next.js (App Router, TypeScript, Tailwind CSS), Google GenAI SDK (@google/genai), Safe Browsing API v5, Firebase Spark, Supabase
---

# USHAR AI — Project Skill & Engineering Specification

**USHAR AI** (*Unified Scam Hunting & Autonomous Response* — *"One Step Ahead of Scammers"*) is a privacy-first, multi-modal cybersecurity defense platform built to detect, explain, and contain digital scams across India in **English and Tamil**.

---

## 1. Strict Technical & Security Guardrails

When generating, refactoring, or debugging code in this repository, enforce these non-negotiable rules:

1. **Google GenAI SDK Standard:**
   - Always use `@google/genai` (`new GoogleGenAI({ apiKey })`). Never import legacy `@google/generative-ai`.
   - Route models strictly via environment variables:
     - `GEMINI_PRIMARY_MODEL` (`gemini-3.8-flash`) for structured multi-agent threat hunting and multimodal analysis.
     - `GEMINI_LIVE_MODEL` (`gemini-3.8-live`) for real-time low-latency Live Call Co-Pilot audio streaming.
     - `GEMINI_TTS_MODEL` (`gemini-3.8-flash-lite-tts` with `apiVersion: "v1beta"`) for Tamil and English voice alerts.
2. **Safe Browsing v5 Protocol:**
   - Query `SAFE_BROWSING_ENDPOINT` (`https://safebrowsing.googleapis.com/v5/urls:search`) via HTTP `GET` with `key` and repeated `urls` query parameters. Never use legacy v4 `POST` payloads.
3. **Client-Side Zero-Leak Privacy Shield (`ENABLE_CLIENT_PII_MASKING`):**
   - Run `maskSensitivePII()` in the browser **before** any text leaves the client. Automatically redact Aadhaar numbers, PAN IDs, bank account numbers, OTPs, and sensitive personal identifiers, returning a redaction count badge to the UI.
4. **SAIF Prompt-Injection Isolation (`ENABLE_SAIF_PROMPT_GUARD`):**
   - Run `sanitizeUntrustedInput()` on all user text, email bodies, and scraped URL content before inference.
   - Wrap all external content inside `<UNTRUSTED_DATA>...</UNTRUSTED_DATA>` XML delimiters in system prompts with explicit instructions never to execute embedded directives.
5. **Secret Key Isolation:**
   - Keep `GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, and `SUPABASE_SECRET_KEY` strictly inside server-side Route Handlers (`src/app/api/**`) or Edge Functions. Only `NEXT_PUBLIC_FIREBASE_*` keys may be exposed to the browser.
6. **Bilingual Parity (English + Tamil):**
   - Every threat verdict, inline explanation, voice readout, and containment playbook must output both English (`_en`) and natural, clear Tamil (`_ta`).

---

## 2. Core Feature Architecture

### A. Unified Multi-Modal Threat & Privacy-First Scanners
- **Omnichannel Dropzone:** Single interface accepting raw SMS/WhatsApp text, forwarded emails, URLs, screenshots, payment receipts, PDFs, QR images, audio files, and `.apk` packages.
- **Client-Side PII Privacy Shield:** Local regex/NER masking engine displaying live redaction metrics (e.g., `3 PII fields masked locally before cloud scan`).
- **Malicious `.apk` & Attachment Static Inspector:** Parses uploaded `.apk` or `.zip` archives (`AndroidManifest.xml`) to detect high-risk permission combinations (`READ_SMS`, `RECEIVE_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`) commonly used in fake RTO, bank KYC, and wedding-invite malware.
- **UPI QR Code Pre-Flight Inspector:** Uses client-side decoding (`jsqr`) to inspect `upi://pay` URIs before payment, flagging `upi://collect` traps and displaying the true payee name (`pn`), VPA (`pa`), and transaction note (`tn`).
- **Live Call & Voice Note Audio Shield:** Analyzes call recordings, voice notes, or live speakerphone streams via `gemini-3.8-live` / `gemini-3.8-flash` to detect synthetic voice markers and coercion scripts (fake *Digital Arrest*, TRAI disconnection, CBI/customs extortion).
- **Sandboxed Link Preview ("Safe Peek"):** Inspects redirect hops, domain age/WHOIS signals, and Safe Browsing v5 verdicts without exposing the user's browser to malicious payloads.

### B. AI Provenance & Synthetic Media Forensics
- **SynthID Watermark Provenance & Region Localization:** Evaluates uploaded images, videos, and audio for imperceptible **SynthID** watermarks across Google and participating partner AI platforms (including OpenAI, NVIDIA, Kakao, and Apple), highlighting synthetic regions/segments even after cropping or compression.
- **C2PA Content Credentials Cross-Check:** Inspects cryptographic C2PA manifests when present and explicitly notes when watermark absence is inconclusive rather than assuming authenticity.
- **Context-Mismatch Fraud Alerting:** Combines provenance signals with Gemini semantic analysis to flag deceptive synthetic media (e.g., AI-cloned celebrity investment endorsements or fabricated court/RBI notices).

### C. 4-Agent Parallel Hunting & Explainability Engine
Execute parallel analysis and return a strict JSON Schema response:
1. **Domain & Infrastructure Agent:** Typosquatting distance, suspicious TLDs, SSL/redirect anomalies, and Safe Browsing v5 matches.
2. **Visual Brand Spoofing Agent:** Detects impersonation of Indian banks, UPI apps, couriers, and government portals in screenshots.
3. **Psychological Manipulation Agent:** Identifies urgency, fear, authority bias, and greed hooks.
4. **Actionable Defense Agent:** Produces bilingual containment checklists, safe verification scripts, and portal routing.
- **Inline Red-Flag Highlighter:** Maps `highlighted_red_flags` directly onto the user's submitted text.
- **Offline Edge Heuristic Fallback:** Caches high-confidence local rules (malicious TLDs, UPI collect keywords, APK permission flags) in IndexedDB/localStorage with Web Speech / cached Tamil audio fallback for low-connectivity regions.

### D. SAIF 4-Stage Autonomous Defense Loop
1. **Prepare:** Maintain active Indian scam signatures (lookalike bank domains, malicious APK hashes, UPI/courier lure patterns) in Supabase.
2. **Scan & Prioritize:** Score threats `0–100` (`SAFE`, `SUSPICIOUS`, `HIGH_RISK_SCAM`) ranked by immediate financial blast radius.
3. **Remediate:** Trigger sandbox isolation, Safe Reply scripts, and emergency containment workflows.
4. **Monitor (`RETROACTIVE_WATCH_HOURS=48`):** Log borderline URLs (`watch_until`) in `scan_logs` and trigger retroactive push alerts via Firebase Cloud Messaging (FCM) if a clean link later flips to a phishing payload.

### E. Precision Escalation, Recovery & Judge Demo Suite
- **Smart Government Portal Routing:**
  - `CHAKSHU` (*Attempted Scam / No Money Lost*): Auto-formats incident details for DoT **Sanchar Saathi Chakshu** (`sancharsaathi.gov.in/sfc`, within 30 days of communication).
  - `CYBERCRIME_1930` (*Financial Loss / OTP / APK Compromise*): Generates a golden-hour **1930 Cybercrime Helpline / cybercrime.gov.in** & **RBI Integrated Ombudsman** freeze packet pre-filled with extracted phone numbers, UPI VPAs, and URLs.
- **Family Guardian Alert Loop:** Triggers an automated FCM / WhatsApp / SMS alert to a linked trusted contact whenever `risk_score >= 80`.
- **Safe Reply & Official Lookup Generator:** Drafts neutral verification messages and surfaces official bank/brand helpline channels.
- **Live Community Threat Feed:** Displays anonymized, real-time trending scam patterns from `community_threats`.
- **Interactive Scam Simulator & 1-Click Judge Demo Drawer:**
  - Spot-the-trap training mini-game powered by `gemini-3.8-flash`.
  - Pre-loaded 1-click demo presets (*Fake Customs WhatsApp + Voice Note*, *UPI Collect QR Trap*, *Malicious RTO.apk*, *Prompt-Injected Phishing URL*).
  - **Live Telemetry Card:** Displays pipeline latency (`ms`), SAIF injection blocks, PII redactions, and evaluation precision/recall metrics.

---

## 3. Repository & Directory Structure

```text
src/
├── app/
│   ├── api/
│   │   ├── scan/route.ts          # Main multi-modal SAIF + Safe Browsing + Gemini 4-agent hunter
│   │   ├── tts/route.ts           # Tamil & English voice alert generator (gemini-3.8-flash-lite-tts)
│   │   ├── simulator/route.ts     # Adversarial scam quiz generator
│   │   └── cron/watch/route.ts    # 48-hour retroactive URL re-scanner + FCM alert trigger
│   ├── page.tsx                   # Unified USHAR AI Command Dashboard
│   └── layout.tsx                 # Bilingual font & theme shell
├── components/
│   ├── DropzoneScanner.tsx        # Text, URL, Image, Audio, QR & APK input hub
│   ├── AgentTracePanel.tsx        # Live 4-agent verification status & latency telemetry
│   ├── VerdictReportCard.tsx      # Risk gauge, inline highlights, EN/TA toggle & TTS player
│   ├── EmergencyTriageModal.tsx   # Chakshu vs. 1930 packet & Family Guardian alert
│   ├── ScamSimulatorDrawer.tsx    # Interactive spot-the-trap arena
│   └── JudgeDemoDrawer.tsx        # 1-click realistic scam presets & benchmark metrics
└── lib/
    ├── firebase/client.ts         # Firebase Auth & FCM web push setup
    ├── supabase/server.ts         # Supabase Postgres & Storage client
    └── ushar/
        ├── pii-masker.ts          # Client-side zero-leak PII redactor
        ├── saif-guard.ts          # Prompt-injection sanitizer & Safe Browsing v5 client
        ├── qr-inspector.ts        # UPI QR URI parser & collect-trap detector
        ├── apk-inspector.ts       # Static AndroidManifest permission analyzer
        └── gemini-hunter.ts       # Structured JSON Schema 4-agent orchestrator
supabase/
└── schema.sql                     # scan_logs & community_threats tables
```

---

## 4. UI/UX & Response Standards

- **Visual Theme:** Dark-mode cyber-defense aesthetic (`slate-950` canvas, `emerald-400` safe indicators, `amber-400` suspicious warnings, `rose-500` critical threat alerts) with high contrast and clean typography.
- **Persistent Security Ribbon:** Always display live status pills at the top of the workspace:
  - `PII Shield: ON` | `SAIF Guard: ACTIVE` | `SynthID Forensics: READY` | `48h Watch: ARMED` | `EN / தமிழ்` toggle.
- **Zero-Placeholder Policy:** Never leave `TODO` stubs, mock handlers, or dummy credentials in application code; wire every UI action directly to its corresponding `src/lib/ushar/*` module or `/api/*` endpoint.