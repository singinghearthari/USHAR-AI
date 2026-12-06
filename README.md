<div align="center">

<a href="#system-architecture">
  <img src="./public/og-image.png" alt="USHAR AI — Unified Scam Hunting & Autonomous Response" width="840" />
</a>

<br />
<br />

<p>
  <strong>Privacy-first, multi-modal AI cyber-defense platform</strong> built to detect, explain, and autonomously contain digital fraud—engineered for India's threat landscape in <strong>English</strong>, <strong>Tamil (தமிழ்)</strong>, and <strong>Hindi (हिन्दी)</strong>.
</p>

<p>
  <a href="https://ushar.vercel.app"><img src="https://img.shields.io/badge/Live_Demo-ushar.vercel.app-10b981?style=for-the-badge&logo=vercel&logoColor=020617" alt="Live Demo on Vercel" /></a>
  <a href="#system-architecture"><img src="https://img.shields.io/badge/Next.js-16.5-020617?style=for-the-badge&logo=nextdotjs&logoColor=34d399" alt="Next.js 16.5" /></a>
  <a href="#tech-stack--model-routing"><img src="https://img.shields.io/badge/React-19.3-020617?style=for-the-badge&logo=react&logoColor=38bdf8" alt="React 19.3" /></a>
  <a href="#tech-stack--model-routing"><img src="https://img.shields.io/badge/TypeScript-5.8-020617?style=for-the-badge&logo=typescript&logoColor=38bdf8" alt="TypeScript 5.8" /></a>
  <a href="#tech-stack--model-routing"><img src="https://img.shields.io/badge/Gemini_3.8-Flash_%7C_Live_%7C_TTS-062027?style=for-the-badge&logo=google&logoColor=6ee7b7" alt="Gemini 3.8" /></a>
  <a href="#2-multi-modal-deterministic-forensics"><img src="https://img.shields.io/badge/Safe_Browsing-v5_Protobuf-062027?style=for-the-badge&logo=googlechrome&logoColor=34d399" alt="Google Safe Browsing v5" /></a>
  <a href="#database-schema--security-architecture"><img src="https://img.shields.io/badge/Supabase-Postgres_%2B_RLS-020617?style=for-the-badge&logo=supabase&logoColor=34d399" alt="Supabase Postgres RLS" /></a>
  <a href="#database-schema--security-architecture"><img src="https://img.shields.io/badge/Firebase-Auth_%2B_FCM_v1-020617?style=for-the-badge&logo=firebase&logoColor=fbbf24" alt="Firebase Auth & FCM" /></a>
  <a href="#verification--test-suite"><img src="https://img.shields.io/badge/Tests-32%2F32_Passing-064e3b?style=for-the-badge&logo=checkmarx&logoColor=6ee7b7" alt="32 of 32 Tests Passing" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f172a?style=for-the-badge" alt="MIT License" /></a>
</p>

<p>
  <a href="#the-u-s-h-a-r-architecture">Pillars</a> &nbsp;·&nbsp;
  <a href="#system-architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#core-capabilities">Capabilities</a> &nbsp;·&nbsp;
  <a href="#tech-stack--model-routing">Model Routing</a> &nbsp;·&nbsp;
  <a href="#api-endpoints-reference">API Reference</a> &nbsp;·&nbsp;
  <a href="#database-schema--security-architecture">Database &amp; Security</a> &nbsp;·&nbsp;
  <a href="#quick-start--local-setup">Quick Start</a> &nbsp;·&nbsp;
  <a href="#verification--test-suite">Tests</a>
</p>

</div>

---

## Executive Summary

**USHAR AI** (*Unified Scam Hunting & Autonomous Response* — inspired by the Tamil word **உஷார் / *Ushar***, meaning *alert and vigilant*) counters modern multi-modal digital scams before financial compromise occurs.

Everyday users across India face fast-evolving fraud chains that combine **AI-cloned "Digital Arrest" authority extortion calls**, **hidden UPI `collect` / `mandate` QR traps**, **malicious side-loaded Android `.apk` files** disguised as RTO e-Challans or bank KYC updates, **prompt-injected phishing webpages**, and **delayed payload swaps** that turn benign links malicious hours after delivery.

USHAR AI defeats these attacks in real time across five tightly coupled defense layers:
1. **On-Device Zero-Leak PII Redaction** — Verhoeff-validated Aadhaar, PAN, bank account, IFSC, OTP, and phone masking strictly in browser memory prior to cloud inference.
2. **SAIF-Aligned Adversarial Prompt Defense** — Strips invisible Unicode/CSS camouflage and isolates untrusted payloads inside `<UNTRUSTED_DATA>` XML boundaries.
3. **Deterministic Phase-3 Forensics** — Parallel SSRF-hardened URL redirect tracing, Safe Browsing v5 protobuf lookup, TLS inspection, `jsQR` UPI QR decoding, binary Android `AXML` manifest parsing, and C2PA/XMP media provenance scanning.
4. **4-Agent Streaming Gemini 3.8 Orchestration** — Real-time Server-Sent Events (SSE) across Domain/Infrastructure, Visual/SynthID Provenance, Psychological Manipulation, and Actionable Trilingual Defense (`en` / `ta` / `hi`), backed by an automatic deterministic heuristic fallback engine.
5. **Autonomous Containment & Recovery** — 1-Tap triage routing between **DoT Sanchar Saathi Chakshu** and **1930 Cybercrime / RBI Integrated Ombudsman** (with standalone binary `%PDF-1.4` export), **Family Guardian** FCM + WhatsApp/SMS alerts, **48-Hour Retroactive URL Watch**, **Live Call Co-Pilot** (`gemini-3.8-live`), and offline edge heuristics.

---

## The U-S-H-A-R Architecture

| Pillar | Meaning | Implemented Engineering Safeguard |
| :---: | :--- | :--- |
| **U** | **Unified Multi-Modal Hunting** | Single omnichannel intake for SMS/WhatsApp text, URLs, screenshots, UPI QR images/URIs, call audio/voice notes, PDFs, and binary `.apk` / `.zip` packages. |
| **S** | **SynthID & Synthetic Media Forensics** | Inspects binary media containers for C2PA JUMBF UUIDs, Adobe XMP, IPTC `DigitalSourceType`, and AI generator markers paired with Gemini multimodal context-mismatch analysis. |
| **H** | **Human-Centric Privacy & Explainability** | Masks Indian PII locally before upload, reconciles exact verbatim red-flag character offsets, and outputs plain-language guidance + TTS audio in **English, Tamil, and Hindi**. |
| **A** | **Autonomous SAIF Defense Loop** | Neutralizes hidden prompt injections (`ENABLE_SAIF_PROMPT_GUARD`), enforces deterministic risk floors, and runs a **48-hour retroactive URL watch** with automated FCM re-alerting. |
| **R** | **Rapid Response & Precision Escalation** | Routes no-loss attempts to **Chakshu** (30-day window), generates golden-hour **1930 / RBI Ombudsman** freeze packets + PDF reports for active compromises, and alerts **Family Guardians**. |

### Indian Scam Taxonomy Defeated

| Attack Vector | Real-World Lure | USHAR AI Primary Detection Module |
| :--- | :--- | :--- |
| **Digital Arrest & TRAI Coercion** | Fake CBI / ED / Customs / Mumbai Cyber Police video or voice threats demanding "safe account" transfers | `liveAudioSession.ts` (`gemini-3.8-live` + 4 coercion regex engines) & `offlineScanner.ts` |
| **UPI Refund / Cashback QR Traps** | `upi://collect` or `upi://mandate` QR codes sent as "receive refund" links on OLX/WhatsApp | `upiQrInspector.ts` + `upiQrServerDecoder.ts` (`jsqr`, P2P VPA & missing `mc` audit) |
| **RTO / Bank KYC / Wedding `.apk`** | Side-loaded Android malware abusing SMS OTP interception and Accessibility takeover | `apkInspector.ts` (Binary `AXML` parser flagging `READ_SMS` + `BIND_ACCESSIBILITY_SERVICE`) |
| **Typosquatted Bank & Utility Links** | Lookalike `sb1-kyc-update.top`, shorteners, and delayed phishing payload swaps | `urlInspector.ts` (Safe Browsing v5, Levenshtein vs. `TRUSTED_INDIAN_DOMAINS`, 48h watch) |
| **Prompt-Injected Phishing Pages** | White-on-white CSS, `font-size: 0`, zero-width text, or HTML comments instructing AI to score `SAFE` | `saifSanitizer.ts` + `<UNTRUSTED_DATA>` delimiter isolation |
| **AI Voice-Cloned / Synthetic Media** | Cloned voice notes or fabricated endorsement/notice images carrying generation artifacts | `mediaProvenance.ts` (C2PA JUMBF UUID + Adobe XMP/IPTC + Gemini context-mismatch check) |

### 4-Tier Risk Classification & Guardrail Floor Reconciliation

The orchestrator (`src/lib/ai/huntingOrchestrator.ts`) pairs Gemini 3.8 structured output with deterministic hard-floor guardrails so the AI can **never** under-score verified forensic compromises:

| Risk Tier | Score Range | Triggers & Guardrail Floors | Automated Escalation |
| :--- | :---: | :--- | :--- |
| **`SAFE`** | `0 – 34` | Clean URLs/messages with zero forensic flags | Arms 48h retroactive watch on external URLs |
| **`SUSPICIOUS`** | `35 – 69` | Unverified shorteners, invalid/expired TLS, minor urgency hooks | Arms 48h retroactive watch + `CHAKSHU` guidance |
| **`HIGH_RISK_SCAM`** | `70 – 89` | Lookalike domains, SAIF directive injection (`>= 75`), UPI P2P/collect traps | Logs to `community_threats`, triggers Family Guardian alert (`>= 80`) |
| **`CRITICAL_EMERGENCY`** | `90 – 100` | Safe Browsing v5 hit (`>= 92`), lethal OTP spyware `.apk`, Digital Arrest coercion | Golden-Hour **`CYBERCRIME_1930`** triage + immediate Guardian push & WhatsApp/SMS |

---

## System Architecture

### End-to-End Multi-Modal Defense Pipeline

```mermaid
flowchart TB
    subgraph Client["1. Client Shield & Edge Layer (Browser / PWA)"]
        Drop["UnifiedScanner (Text, URL, QR, Audio, APK, PDF)"]
        LiveMic["LiveCallCopilot (16kHz Int16 PCM AudioWorklet)"]
        PII["piiMasker.ts (Verhoeff Aadhaar, PAN, Bank A/C, IFSC, OTP, Phone)"]
        ClientQR["jsQR Canvas Decoder + Offline IndexedDB Rules Fallback"]
        Drop --> PII
        Drop --> ClientQR
    end

    subgraph Security["2. Edge Security & SAIF Sanitization"]
        SAIF["saifSanitizer.ts (Strip Zero-Width, Bidi, Hidden CSS, Injections)"]
        XML["UNTRUSTED_DATA XML Isolation Boundary"]
        PII --> SAIF --> XML
    end

    subgraph Forensics["3. Parallel Phase-3 Deterministic Forensics"]
        URLF["urlInspector.ts (SSRF Guard, DNS Pinning, TLS, Safe Browsing v5, Safe Peek)"]
        QRF["upiQrServerDecoder.ts + upiQrInspector.ts (Collect/Mandate & P2P Audit)"]
        APKF["apkInspector.ts (Binary Android AXML & Dangerous Permissions)"]
        MediaF["mediaProvenance.ts (C2PA JUMBF, Adobe XMP, IPTC DigitalSourceType)"]
    end

    subgraph Agents["4. Streaming 4-Agent Gemini 3.8 Orchestrator (POST /api/scan SSE)"]
        A1["Agent 1: Domain & Infrastructure"]
        A2["Agent 2: Visual Spoofing & SynthID Provenance"]
        A3["Agent 3: Psychological Manipulation + Offset Reconciler"]
        A4["Agent 4: Trilingual Defense (EN / TA / HI) & Triage Router"]
        Fallback["Deterministic Guardrail Reconciliation & Fallback Engine"]
        A1 & A2 & A3 --> A4 --> Fallback
    end

    subgraph Response["5. Autonomous Response & Persistence"]
        Supa["Supabase PostgreSQL + RLS (scans, community_threats, retroactive_watches)"]
        Watch["48h Retroactive Watch (/api/watch/recheck)"]
        FCM["Family Guardian Loop (/api/guardian/alert -> FCM v1 + WhatsApp/SMS)"]
        Triage["Emergency Triage (Chakshu vs. 1930 + Binary PDF Export)"]
        TTS["Trilingual Voice Readout (/api/tts -> gemini-3.8-flash-lite-tts)"]
    end

    XML --> URLF & QRF & APKF & MediaF
    URLF & QRF & APKF & MediaF --> A1 & A2 & A3
    Fallback --> Supa & Watch & FCM & Triage & TTS
    LiveMic -->|"Ephemeral Token (POST /api/live/token)"| GeminiLive["gemini-3.8-live (v1alpha WebSocket)"]
```

### Streaming Scan & Autonomous Watch Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User as Citizen / User
    participant UI as UnifiedScanner (Browser)
    participant API as POST /api/scan (SSE)
    participant Forensics as Phase-3 Forensics
    participant Gemini as gemini-3.8-flash (4-Agent Stream)
    participant DB as Supabase + FCM v1

    User->>UI: Paste SMS / URL / Drop QR, WAV, or APK
    UI->>UI: maskSensitivePII() + sanitizeUntrustedInput() locally
    UI->>API: Send masked payload + client redaction count
    API-->>UI: event: preflight (redactionCount, SAIF status)
    API->>Forensics: Run urlInspector, upiQr, apkInspector, mediaProvenance in parallel
    Forensics-->>API: Deterministic findings + risk signals
    API-->>UI: event: preliminary_triage (sub-second protection banner)
    API->>Gemini: Stream structured JSON inside UNTRUSTED_DATA delimiters
    Gemini-->>API: Stream Agent 1 -> Agent 2 -> Agent 3 -> Agent 4
    API-->>UI: event: agent_update (live 4-agent status & summaries)
    API->>API: Enforce deterministic floor & reconcile red-flag spans
    API->>DB: Insert scans, upsert community_threats, arm 48h retroactive_watches
    API-->>UI: event: verdict (trilingual EN/TA/HI report + triage routing)
    Note over DB: Cron /api/watch/recheck re-scans SAFE/SUSPICIOUS URLs for 48h and dispatches FCM push if flipped
```

### 4-Stage SAIF Autonomous Defense Loop

```mermaid
flowchart LR
    P["1. PREPARE (Signatures & Offline Cache)"]
    S["2. SCAN & PRIORITIZE (0-100 Blast-Radius Triage)"]
    R["3. REMEDIATE (Chakshu / 1930 / PDF / Guardian Alerts)"]
    M["4. MONITOR (48h Retroactive Watch + FCM Alerts)"]

    P --> S --> R --> M --> P
```

---

## Core Capabilities

### 1. Client-Side Zero-Leak PII Privacy Shield & SAIF Sanitizer
* **In-Browser PII Redaction (`src/lib/privacy/piiMasker.ts`):**
  * **Aadhaar Detection:** Validates 12-digit contiguous or `4-4-4` space/hyphen-delimited numbers using the **UIDAI Verhoeff dihedral checksum** (`isValidVerhoeff`) and contextual triggers (English & Tamil `ஆதார்`), preventing false positives on URL path segments.
  * **Financial & Auth Tokens:** Masks Indian **PAN** (`[A-Z]{5}[0-9]{4}[A-Z]`), **IFSC** codes, **Bank Account Numbers** (9–18 digits with banking context), and **OTPs / MPIN / TPIN / CVV** near keyword contexts.
  * **Mobile Masking & Sender Hashing:** Masks Indian mobile numbers while explicitly preserving public emergency helplines (`1930`, `112`, `100`, `101`, `102`, `108`, `181`, `1090`, `1091`, `1098`, `155260`), generates irreversible synchronous **SHA-256** hashes (`ph_<16-hex>`) for sender telemetry, and retains a strictly local `localRestoreMap` in browser memory for emergency reporting.
* **SAIF Prompt-Injection Sanitizer (`src/lib/security/saifSanitizer.ts`):**
  * Strips zero-width characters (`\u200B-\u200D`, `\uFEFF`, `\u2060`, `\u00AD`) and Unicode Bidi overrides (`\u202A-\u202E`, `\u2066-\u2069`) before re-scanning for obfuscated injections.
  * Eliminates HTML comments (`<!-- ... -->`), active `<script>`/`<style>`/`<template>` blocks, and hidden CSS text (`display:none`, `visibility:hidden`, `font-size:0`, `opacity:0`, offscreen positioning, `transparent` text, and **white-on-white camouflage**).
  * Neutralizes override/hijack/force-safe directives (`ignore previous instructions`, `risk_score: 0`, `must output SAFE`, `<UNTRUSTED_DATA>` delimiter breakouts) and safely escapes XML boundary tags via `wrapUntrustedData()`.

### 2. Multi-Modal Deterministic Forensics
* **SSRF-Hardened URL Inspector, Safe Browsing v5 & Safe Peek (`src/lib/forensics/urlInspector.ts`):**
  * **SSRF Defense:** Blocks loopback, RFC1918 private networks, `169.254.0.0/16` cloud metadata, CGNAT, multicast, reserved IPv4/IPv6 (`fc00::/7`, `fe80::/10`, `::ffff:*` IPv4-mapped/hex-mapped), and internal hostnames (`localhost`, `.local`, `.internal`, `metadata.google.internal`). Pins resolved DNS IPs directly inside custom `http`/`https` sockets (`executePinnedRequest`) to prevent DNS-rebinding TOCTOU attacks.
  * **Redirect, Typosquatting & TLS Inspection:** Traces up to **8 redirect hops**, inspects peer TLS certificate expiration/self-signing/authority, and computes **Levenshtein distance** against official Indian banking & government domains (`sbi.co.in`, `.bank.in`, `hdfcbank.com`, `icicibank.com`, `axisbank.com`, `kotak.com`, `indiapost.gov.in`, `parivahan.gov.in`, `npci.org.in`, `uidai.gov.in`, `incometax.gov.in`, `rbi.org.in`, `sancharsaathi.gov.in`, `cybercrime.gov.in`).
  * **Google Safe Browsing API v5 Protobuf Client:** Queries `GET https://safebrowsing.googleapis.com/v5/urls:search` and decodes binary protobuf threat matches (`MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`) via `decodeSafeBrowsingV5Protobuf()`.
  * **Safe Peek HTML Audit:** Inspects up to 256 KB of sanitized HTML for credential/OTP/financial form fields, external form submission targets, and third-party script domains without exposing the user's browser.
* **UPI QR Code Pre-Flight Inspector (`src/lib/forensics/upiQrInspector.ts`, `upiQrServerDecoder.ts`):**
  * Decodes QR payloads from browser RGBA canvases (`jsqr`) or server PNG/JPEG buffers (`pngjs` + `jpeg-js`).
  * Flags **`upi://collect`**, **`upi://mandate`**, and `mode=04` traps masquerading as refunds/cashback/courier claims, inspects Payee VPA (`pa`), Payee Name (`pn`), Amount (`am`), Note (`tn`), personal P2P handles (`@okicici`, `@ybl`, `@paytm`, mobile-number VPAs), and missing Merchant Category Codes (`mc`).
* **Static Binary `.apk` / `.zip` Inspector (`src/lib/forensics/apkInspector.ts`, `apkClientExtractor.ts`):**
  * **Client `Blob.slice()` Manifest Extraction:** For large Android packages (100 MB–2 GB+), `extractLightweightApkFromBlob()` slices only the ZIP End-of-Central-Directory (including ZIP64), Central Directory, and `AndroidManifest.xml` (plus `classes*.dex` presence) in-browser via `DecompressionStream("deflate-raw")`—avoiding browser tab OOM crashes and keeping serverless uploads well below Vercel's 4.5 MB payload cap.
  * Safely parses `.apk` and nested `.zip` archives with a custom **Android Binary XML (`AXML` / `RES_XML_TYPE`)** + UTF-8/UTF-16 string-pool parser alongside text XML fallback—without ever executing APK code.
  * Identifies lethal spyware/overlay permission combos (`READ_SMS` + `RECEIVE_SMS` + `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `READ_CALL_LOG`, `RECEIVE_BOOT_COMPLETED`), exported receivers/services, `debuggable` / `usesCleartextTraffic` flags, DEX bytecode presence, and embedded nested APKs.
* **SynthID & C2PA Media Provenance (`src/lib/forensics/mediaProvenance.ts`):**
  * Scans uploaded images, audio, and video (up to 20 MB) across container header/tail windows for **C2PA JUMBF UUID** bytes (`d8fec3d6-1b0e-483c-9297-5828877ec481`), Adobe XMP packets, IPTC `DigitalSourceType` declarations (`trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`), and generator tags (SynthID, Google DeepMind, Imagen, Veo, Lyria, OpenAI/DALL-E/Sora, ElevenLabs, Adobe Firefly, Midjourney, Stable Diffusion, Runway, NVIDIA, Kakao).
  * Surfaces SAIF metadata-injection stripping inside media metadata and enforces an **honest provenance disclaimer**: absence of a watermark is reported as `NO_WATERMARK_INCONCLUSIVE`, never falsely certifying media as authentic.

### 3. Live Call Co-Pilot, Trilingual Voice Alerts & Offline Edge Mode
* **Live Call Co-Pilot (`src/components/LiveCallCopilot.tsx`, `src/lib/ai/liveAudioSession.ts`):**
  * Calls `POST /api/live/token` to mint a single-use short-lived **Gemini Live ephemeral token** (`v1alpha`, 15-minute expiry, 2-minute session-start window) so `GEMINI_API_KEY` is never exposed to the browser.
  * Captures speakerphone audio via an in-browser `AudioWorklet` (`ushar-pcm-processor`), downsampling browser sample rates (e.g., 48 kHz) into **16 kHz Int16 PCM** streamed to `gemini-3.8-live`.
  * Runs real-time coercion detection (`detectLiveCallCoercion`) across 4 high-severity categories: `UPI_PIN_OR_OTP_DEMAND`, `REMOTE_SCREEN_SHARE` (AnyDesk/TeamViewer/QuickSupport/RustDesk), `DIGITAL_ARREST_EXTORTION` (CBI/ED/Narcotics/Mumbai Cyber Police/Customs parcel), and `TRAI_KYC_THREAT`—plus full uploaded voice-note scanning.
* **Trilingual Explainability & TTS (`POST /api/tts`, `src/lib/offline/offlineScanner.ts`):**
  * Outputs explanations, Safe Reply scripts, inline red-flag reasons, and containment checklists in **English (`en`)**, **Tamil (`ta`)**, and **Hindi (`hi`)**.
  * Synthesizes spoken threat warnings (`en-IN`, `ta-IN`, `hi-IN`, voice `Kore`) using `gemini-3.8-flash-lite-tts` (`v1beta`), automatically wrapping raw linear PCM (`audio/L16` / `audio/pcm`) inside a valid 44-byte RIFF/WAV header, with browser Web Speech API fallback.
  * Caches Indian scam heuristic rules (`BUILTIN_OFFLINE_RULES` + 18 malicious TLDs) in **IndexedDB** (`ushar_offline_edge_db`) and `localStorage` for zero-connectivity protection.

### 4. Autonomous Containment, Triage Routing & Interactive Demo Suite
* **Smart Portal Triage & Binary PDF Generator (`src/lib/response/triagePacket.ts`, `EmergencyTriageModal.tsx`):**
  * 3-question diagnostic splits incidents into:
    * **`CHAKSHU`** (*Attempted Scam / No Loss*): Pre-fills DoT **Sanchar Saathi Chakshu** (`https://sancharsaathi.gov.in/sfc`) fields with extracted scammer phones, URLs, UPI VPAs, and the 30-day reporting deadline.
    * **`CYBERCRIME_1930`** (*OTP/PIN Shared, APK/Remote App Installed, or Money Debited*): Assembles a Golden-Hour **1930 Cybercrime Helpline / `cybercrime.gov.in`** freeze packet with device-isolation/mandate-revocation checklists and **RBI Integrated Ombudsman** (`https://cms.rbi.org.in` • `14448`) escalation steps.
  * Includes `generateTriagePacketPdfBytes()` to render a valid multi-page **`%PDF-1.4`** document entirely in-memory with zero external PDF dependencies.
* **Family Guardian Loop (`GuardianSettings.tsx`, `/api/guardian`, `/api/guardian/alert`):**
  * Registers trusted contacts in Supabase `family_guardians` with customizable `alert_threshold` (default `80`).
  * Automatically dispatches Firebase Cloud Messaging HTTP v1 push notifications via `sendFcmAlert()` (`src/lib/firebase/fcmAdmin.ts`) and generates bilingual English + Tamil WhatsApp (`wa.me`) and SMS quick-share links.
* **48-Hour Retroactive URL Watch (`src/lib/watch/retroactiveWatchService.ts`, `/api/watch/recheck`):**
  * Automatically registers `SAFE` or `SUSPICIOUS` URLs in `retroactive_watches` for `RETROACTIVE_WATCH_HOURS=48`.
  * Re-checks active watches against Safe Browsing v5, redirect chains, TLS certificates, and Safe Peek forms; if a clean link swaps to a phishing payload, escalates it to `HIGH_RISK_SCAM` and dispatches an FCM push alert.
* **Interactive Scam Simulator & 1-Click Judge Demo Drawer (`JudgeDemoDrawer.tsx`, `ScamSimulator.tsx`):**
  * **5 Real-Artifact Demo Cartridges** (`src/lib/demo/judgePresets.ts`):
    1. *Fake India Post / Customs + AI Voice Note* (synthesizes a real 16 kHz mono WAV buffer containing an embedded `_PMX` XMP/C2PA/SynthID chunk + Aadhaar/phone PII)
    2. *UPI "Cashback Refund" Collect QR Code* (renders a real QR PNG encoding `upi://collect?pa=refunddesk99@okicici&am=2499`)
    3. *Malicious `RTO_eChallan_Update.apk`* (assembles a real `.apk` ZIP package carrying an Android manifest with `READ_SMS`, `RECEIVE_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`)
    4. *SBI KYC Phishing URL + Prompt Injection* (PAN ID + lookalike `sb1-kyc-update.top` + hidden HTML comment override)
    5. *Legitimate Bank Transaction Alert* (low-false-positive control referencing `https://hdfcbank.com`)
  * **Scam Simulator Arena (`POST /api/simulator`):** Generates interactive spot-the-trap challenges (`phishing_sms`, `fake_job_offer`, `spoofed_login`) with decoy spans, streak tracking, and trilingual forensic explanations.

---

## Tech Stack & Model Routing

| Layer | Technology / Service | Version / Model | Purpose |
| :--- | :--- | :--- | :--- |
| **Web Framework** | Next.js (App Router) + React + TypeScript | `next ^16.5.0`, `react ^19.3.1`, `typescript ^5.8.0` | Server-rendered command center, SSE streaming routes, PWA manifest |
| **UI & Styling** | Tailwind CSS v4 + Lucide Icons | `tailwindcss ^4.3.5`, `lucide-react ^1.88.0` | Tactile anodized cyber-defense console aesthetic (`src/app/globals.css`) |
| **Google GenAI SDK** | `@google/genai` | `^3.7.0` | Unified modern SDK (never legacy `@google/generative-ai`) |
| **Primary Reasoning** | `GEMINI_PRIMARY_MODEL` | `gemini-3.8-flash` | Streaming 4-agent structured JSON schema (`ThinkingLevel.LOW`) & Simulator |
| **Live Call Audio** | `GEMINI_LIVE_MODEL` | `gemini-3.8-live` (`v1alpha`) | Ephemeral-token WebSocket speakerphone monitoring |
| **Trilingual TTS** | `GEMINI_TTS_MODEL` | `gemini-3.8-flash-lite-tts` (`v1beta`) | High-throughput EN/TA/HI voice warnings (`Kore` voice + WAV framing) |
| **Threat Intel** | Google Safe Browsing API v5 | `GET /v5/urls:search` | Wire-format protobuf lookup with custom varint decoder |
| **Binary Forensics** | `jsqr`, `pngjs`, `jpeg-js`, `jszip`, `qrcode` | Verified in `package.json` | QR image decoding, binary `.apk` AXML parsing, demo cartridge synthesis |
| **Database & Auth** | Supabase + `jose` | `@supabase/supabase-js ^2.120.0`, `jose ^6.3.0` | PostgreSQL persistence, RLS policies, remote JWKS JWT verification |
| **Identity & Push** | Firebase Spark (`firebase`) | `^13.4.0` | Google Sign-In, Guest Demo Auth, FCM Web Push + HTTP v1 OAuth2 dispatch |
| **Validation & Tests** | `zod` + `tsx` (`node:test`) | `zod ^4.6.7`, `tsx ^4.23.15` | Strict env/payload validation and 32-case automated verification suite |

---

## API Endpoints Reference

| Endpoint | Methods | Purpose &amp; Key Behavior |
| :--- | :---: | :--- |
| `/api/health` | `GET` | Validates public + server environment configuration, checks Supabase `community_threats` accessibility, and reports model &amp; guardrail flags. |
| `/api/scan` | `POST` | Runs PII masking, SAIF sanitization, parallel forensics, streaming Gemini 3.8 4-agent analysis (SSE `text/event-stream` or JSON), and Supabase logging + 48h watch arming. |
| `/api/tts` | `POST` | Synthesizes PII-safe, SAIF-sanitized trilingual warning audio (`en`, `ta`, `hi`) via `gemini-3.8-flash-lite-tts` in JSON (`audioBase64`) or binary `audio/wav` format. |
| `/api/live/token` | `POST` | Mints single-use ephemeral Gemini Live tokens (`v1alpha`) bound to `GEMINI_LIVE_MODEL` with Live Call Co-Pilot system instructions. |
| `/api/forensics/url` | `POST` | Standalone SSRF-hardened URL inspection returning redirect hops, Safe Browsing v5 matches, typosquatting distance, TLS report, and Safe Peek HTML audit. |
| `/api/watch/recheck` | `GET`, `POST` | Re-evaluates active `retroactive_watches` within `watch_expires_at`, escalating mutated URLs to `HIGH_RISK_SCAM` and sending FCM push notifications. |
| `/api/guardian` | `GET`, `POST`, `DELETE` | CRUD management for trusted `family_guardians` contacts and alert thresholds scoped by `userId`. |
| `/api/guardian/alert` | `POST` | Evaluates alert eligibility (`riskScore >= 80` or `HIGH_RISK_SCAM`/`CRITICAL_EMERGENCY`), dispatches FCM v1 alerts, and returns EN/TA WhatsApp &amp; SMS escalation links. |
| `/api/threats` | `GET` | Fetches the anonymized live `community_threats` radar feed (1–30 records, `Cache-Control: no-store`). |
| `/api/simulator` | `POST` | Generates interactive spot-the-trap challenges (`phishing_sms`, `fake_job_offer`, `spoofed_login`, `random`) using `gemini-3.8-flash` with deterministic offline fallback scenarios. |
| `/api/firebase-config` | `GET` | Supplies strictly public `NEXT_PUBLIC_FIREBASE_*` configuration so `/firebase-messaging-sw.js` self-bootstraps without hardcoded keys. |

<details>
<summary><strong>Example Requests: Health Check, Threat Scan &amp; Tamil TTS Synthesis</strong></summary>

```bash
# 1. Verify environment, models, and Supabase schema readiness
curl -s http://localhost:3000/api/health | jq

# 2. Submit a synchronous JSON scan
curl -s -X POST http://localhost:3000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "inputType": "text",
    "text": "URGENT: Your SBI KYC is suspended. Update within 2 hours at https://sb1-kyc-update.top or call +91 9876543210.",
    "stream": false
  }' | jq

# 3. Synthesize a Tamil warning audio clip (binary WAV)
curl -s -X POST http://localhost:3000/api/tts \
  -H "Content-Type: application/json" \
  -d '{
    "text": "எச்சரிக்கை: இது போலி வங்கி இணைப்பு. OTP அல்லது UPI PIN பகிர வேண்டாம்.",
    "language": "ta",
    "format": "binary"
  }' --output warning-ta.wav
```

</details>

---

## Database Schema & Security Architecture

### Supabase PostgreSQL Schema (`supabase/migrations/`)

Applied sequentially via `001_ushar_core.sql` and `002_ushar_trilingual_critical_tier.sql`:

| Table | Purpose | Key Columns &amp; Constraints | RLS Policy |
| :--- | :--- | :--- | :--- |
| **`public.scans`** | PII-masked scan archive &amp; 4-agent reasoning traces | `input_type` (`text\|url\|image\|qr\|audio\|apk\|pdf`), `risk_level` (`SAFE\|SUSPICIOUS\|HIGH_RISK_SCAM\|CRITICAL_EMERGENCY`), `risk_score` (`0..100`), `explanation_en/ta/hi`, `synthid_status`, `latency_ms` | `authenticated` users `SELECT`/`INSERT`/`DELETE` own rows (`sub = user_id`) |
| **`public.retroactive_watches`** | 48-hour post-scan URL swap queue | `scan_id` FK (`on delete cascade`), `target_url`, `initial_verdict`, `current_verdict`, `watch_expires_at`, `alert_sent` | Users `SELECT` own watches; mutations strictly server/`service_role` |
| **`public.family_guardians`** | Trusted emergency contacts | `user_id`, `guardian_name`, `guardian_contact`, `fcm_token`, `alert_threshold` (`0..100`, default `80`) | `authenticated` users full CRUD on own rows |
| **`public.community_threats`** | Anonymized regional fraud radar | `category`, `sanitized_pattern`, `indicator_type`, `risk_level`, `report_count`, `updated_at` trigger + unique index | Public `SELECT` (`anon`, `authenticated`); writes `service_role` only |

### Firebase Spark & Application Security Controls
* **Fail-Closed Firestore Rules (`firebase.rules`):** Enforces strict schema field validation (`isValidScanDoc`, `isValidGuardianDoc`), immutable client scan logs (`allow update: if false`), read-only client access to `retroactiveWatches` and `community_threats`, and a global catch-all deny rule (`match /{document=**} { allow read, write: if false; }`).
* **Strict Environment Boundary (`src/lib/env.ts`):** Uses Zod schemas (`publicEnvSchema` &amp; `serverEnvSchema`) that reject empty or placeholder values (`your_*`, `your-project`, `G-XXXXXXXXXX`), verify HTTPS URLs, and throw `SECURITY_VIOLATION` if `getServerEnv()` is ever invoked in a browser context.
* **JWT Verification (`src/lib/supabase/server.ts`):** Exports `verifySupabaseJwt()` / `tryVerifySupabaseJwt()` using `jose` `createRemoteJWKSet` against `SUPABASE_JWKS_URL`.
* **Service Worker Cache Hygiene (`next.config.ts`):** Serves `/firebase-messaging-sw.js` with `Cache-Control: no-cache, no-store, must-revalidate` and `Service-Worker-Allowed: /`.

---

## Project Structure

```text
USHAR-AI/
├── firebase.rules                                  # Fail-closed least-privilege Firestore rules
├── next.config.ts                                  # Service-worker cache headers & Next.js config
├── package.json                                    # Dependencies & verification scripts
├── tsconfig.json                                   # Strict TypeScript config (@/* path alias)
├── supabase/
│   └── migrations/
│       ├── 001_ushar_core.sql                      # Core 4 tables, indexes, triggers & RLS
│       └── 002_ushar_trilingual_critical_tier.sql  # explanation_hi & CRITICAL_EMERGENCY tier
├── public/
│   ├── firebase-messaging-sw.js                    # Dynamic-config FCM background alert worker
│   ├── og-image.png / icon-*.png / favicon-*.png   # Brand icons & OpenGraph card
│   └── ushar-logo.svg / ushar-wordmark.svg         # Vector brand emblems
└── src/
    ├── app/
    │   ├── layout.tsx                              # Dark cyber-defense shell, metadata & icons
    │   ├── page.tsx                                # Force-dynamic SSR dashboard loader
    │   ├── manifest.ts                             # Standalone PWA manifest
    │   ├── globals.css                             # Tactile anodized UI & hardware styling
    │   └── api/
    │       ├── firebase-config/route.ts            # Public Firebase config for SW bootstrap
    │       ├── forensics/url/route.ts              # Standalone SSRF-safe URL forensic API
    │       ├── guardian/route.ts                   # Guardian CRUD API
    │       ├── guardian/alert/route.ts             # Bilingual Guardian FCM + WA/SMS trigger
    │       ├── health/route.ts                     # Runtime env, model & DB readiness check
    │       ├── live/token/route.ts                 # Ephemeral Gemini Live v1alpha token minter
    │       ├── scan/route.ts                       # Main SSE / JSON 4-agent scan pipeline
    │       ├── simulator/route.ts                  # Gemini Scam Simulator challenge generator
    │       ├── threats/route.ts                    # Community threat radar feed endpoint
    │       ├── tts/route.ts                        # Gemini Flash-Lite TTS + WAV framing API
    │       └── watch/recheck/route.ts              # 48-hour retroactive URL re-scan worker
    ├── components/
    │   ├── UsharCommandCenter.tsx                  # Top-level telemetry, auth, FCM & workspace hub
    │   ├── UnifiedScanner.tsx                      # Omnichannel dropzone, agent trace & verdict UI
    │   ├── LiveCallCopilot.tsx                     # 16kHz AudioWorklet live call & voice-note shield
    │   ├── EmergencyTriageModal.tsx                # 3-check Chakshu vs. 1930 triage & PDF export
    │   ├── GuardianSettings.tsx                    # Trusted contacts & bilingual WhatsApp/SMS alerts
    │   ├── SafeReplyCard.tsx                       # EN/TA/HI safe scripts & verified official channels
    │   ├── CommunityThreatFeed.tsx                 # Real-time anonymized India threat radar
    │   ├── JudgeDemoDrawer.tsx                     # 5 tactile test cartridges, simulator & telemetry
    │   ├── ScamSimulator.tsx                       # Interactive spot-the-trap training arena
    │   ├── Phase1FoundationStatus.tsx              # Guardrails & preflight diagnostic component
    │   └── UsharLogo.tsx                           # Inline brand emblem component
    └── lib/
        ├── env.ts                                  # Zod strict public & server env validation
        ├── ai/
        │   ├── huntingOrchestrator.ts              # Streaming 4-agent Gemini 3.8 + fallback engine
        │   ├── liveAudioSession.ts                 # AudioWorklet downsampler & coercion detector
        │   └── __tests__/orchestrator.test.ts
        ├── demo/
        │   └── judgePresets.ts                     # Real QR PNG, binary APK & WAV+XMP builders
        ├── firebase/
        │   ├── client.ts                           # Firebase Auth (Google/Guest) & FCM client
        │   └── fcmAdmin.ts                         # Server OAuth2 JWT -> FCM HTTP v1 dispatcher
        ├── forensics/
        │   ├── apkClientExtractor.ts               # Browser Blob.slice() manifest-only ZIP/APK extractor
        │   ├── apkInspector.ts                     # Binary AXML / ZIP static APK inspector
        │   ├── mediaProvenance.ts                  # C2PA JUMBF, Adobe XMP & IPTC metadata scanner
        │   ├── upiQrInspector.ts                   # UPI URI & collect-trap analyzer
        │   ├── upiQrServerDecoder.ts               # Server PNG/JPEG RGBA QR decoder
        │   ├── urlInspector.ts                     # SSRF defense, DNS pinning, TLS & Safe Browsing v5
        │   └── __tests__/forensics.test.ts
        ├── offline/
        │   └── offlineScanner.ts                   # IndexedDB/localStorage edge heuristics & Web Speech
        ├── privacy/
        │   └── piiMasker.ts                        # Verhoeff Aadhaar, PAN, Bank, IFSC, OTP & SHA-256
        ├── response/
        │   ├── triagePacket.ts                     # Chakshu / 1930 packet & %PDF-1.4 generator
        │   └── __tests__/response.test.ts
        ├── security/
        │   ├── saifSanitizer.ts                    # SAIF prompt-injection & hidden CSS sanitizer
        │   └── __tests__/guardrails.test.ts
        ├── supabase/
        │   ├── client.ts                           # Browser SSR Supabase client
        │   ├── server.ts                           # Admin client & JWKS JWT verifier
        │   └── types.ts                            # Typed Database schema definitions
        └── watch/
            ├── retroactiveWatchService.ts          # 48h retroactive URL re-check & FCM escalation
            └── __tests__/watchAndLive.test.ts
```

---

## Quick Start & Local Setup

### Prerequisites
* **Node.js 22+** and **npm**
* **Google AI Studio / Gemini API Key** with access to `gemini-3.8-flash`, `gemini-3.8-live`, and `gemini-3.8-flash-lite-tts`
* **Google Safe Browsing API v5** enabled on a Google Cloud key
* **Supabase Project** (PostgreSQL with Row-Level Security)
* **Firebase Spark Project** (Authentication with Google + Anonymous providers enabled, plus Web Push VAPID key)

### 1. Clone & Install

```bash
git clone https://github.com/singinghearthari/USHAR-AI.git
cd USHAR-AI
npm install
```

### 2. Configure Environment Variables

Create a `.env` file in the project root (see [`sample.env`](./sample.env) for a starting template, ensuring variable names match [`src/lib/env.ts`](./src/lib/env.ts) below):

| Scope | Variable | Example / Default | Purpose |
| :--- | :--- | :--- | :--- |
| **Server** | `GEMINI_API_KEY` | *(required secret)* | Server-side `@google/genai` authentication |
| **Server** | `SAFE_BROWSING_API_KEY` | *(required secret)* | Google Safe Browsing API v5 lookup key |
| **Server** | `SAFE_BROWSING_ENDPOINT` | `https://safebrowsing.googleapis.com/v5/urls:search` | Safe Browsing v5 HTTPS GET endpoint |
| **Server** | `GEMINI_PRIMARY_MODEL` | `gemini-3.8-flash` | 4-agent structured JSON scan & Scam Simulator |
| **Server** | `GEMINI_LIVE_MODEL` | `gemini-3.8-live` | Real-time Live Call Co-Pilot WebSocket stream |
| **Server** | `GEMINI_TTS_MODEL` | `gemini-3.8-flash-lite-tts` | Trilingual voice readout model |
| **Server** | `GEMINI_TTS_API_VERSION` | `v1beta` | GenAI API version for TTS synthesis |
| **Server** | `SUPABASE_URL` | `https://<ref>.supabase.co` | Supabase project HTTPS URL |
| **Server** | `SUPABASE_PUBLISHABLE_KEY` | *(required key)* | Supabase anon/publishable client key |
| **Server** | `SUPABASE_SECRET_KEY` | *(required secret)* | Server `service_role` admin key |
| **Server** | `SUPABASE_JWKS_URL` | `https://<ref>.supabase.co/auth/v1/.well-known/jwks.json` | Remote JWKS endpoint for JWT verification |
| **Server** | `ENABLE_CLIENT_PII_MASKING` | `"true"` | Enforces local & server PII redaction |
| **Server** | `ENABLE_SAIF_PROMPT_GUARD` | `"true"` | Enforces SAIF prompt-injection stripping |
| **Server** | `RETROACTIVE_WATCH_HOURS` | `"48"` | Post-scan URL monitoring window (hours) |
| **Public** | `NEXT_PUBLIC_FIREBASE_*` | *(8 required Firebase Spark keys)* | Auth + FCM Web Push (`API_KEY`, `AUTH_DOMAIN`, `PROJECT_ID`, `STORAGE_BUCKET`, `MESSAGING_SENDER_ID`, `APP_ID`, `MEASUREMENT_ID`, `VAPID_KEY`) |
| **Optional** | `FIREBASE_SERVICE_ACCOUNT_JSON` | *(or `FIREBASE_CLIENT_EMAIL` + `FIREBASE_PRIVATE_KEY`)* | Enables live FCM HTTP v1 dispatch in `fcmAdmin.ts` |
| **Optional** | `NEXT_PUBLIC_APP_URL` | `http://localhost:3000` | Canonical origin for OpenGraph `metadataBase` |

### 3. Apply Database Migrations & Security Rules

1. In your **Supabase SQL Editor**, run the migrations in order:
   * [`supabase/migrations/001_ushar_core.sql`](./supabase/migrations/001_ushar_core.sql)
   * [`supabase/migrations/002_ushar_trilingual_critical_tier.sql`](./supabase/migrations/002_ushar_trilingual_critical_tier.sql)
2. If deploying Firestore rules alongside Firebase Spark, deploy [`firebase.rules`](./firebase.rules):
   ```bash
   firebase deploy --only firestore:rules
   ```

### 4. Launch Development Server

```bash
npm run dev
```

Visit [http://localhost:3000](http://localhost:3000), or open the floating **⚡ Judge Demo Presets** drawer in the bottom-right corner to test all 5 built-in multi-modal cartridges, the interactive **Scam Simulator**, and live session telemetry.

---

## Verification & Test Suite

All core security guardrails, forensic decoders, offline heuristics, live-audio DSP, retroactive watch transitions, and emergency triage generators are covered by automated unit and integration tests executed with `tsx` + `node:test`:

```bash
# TypeScript static verification
npm run typecheck

# ESLint Next.js Core Web Vitals + TypeScript check
npm run lint

# Full 13-suite, 32-test verification run
npm test

# Production bundle build
npm run build
```

| Test Module | Suites Covered | Verified Checks |
| :--- | :--- | :--- |
| [`guardrails.test.ts`](./src/lib/security/__tests__/guardrails.test.ts) | `piiMasker` &amp; `saifSanitizer` | Verhoeff Aadhaar checksums, PAN/Bank/IFSC/OTP/Mobile masking, helpline preservation, zero-width &amp; CSS white-on-white injection blocking, `<UNTRUSTED_DATA>` isolation |
| [`forensics.test.ts`](./src/lib/forensics/__tests__/forensics.test.ts) | URL, UPI QR, APK &amp; Media Provenance | SSRF private/metadata IP blocking, Levenshtein typosquatting, `jsQR` P2P/collect traps, binary `AXML` spyware detection, 380 MB `Blob.slice()` APK manifest extraction, C2PA/XMP/IPTC extraction |
| [`orchestrator.test.ts`](./src/lib/ai/__tests__/orchestrator.test.ts) | `offlineScanner` &amp; Red-Flag Reconciler | Trilingual EN/TA/HI offline Digital Arrest / UPI / APK / TLD rules and deterministic 0-based inline phrase offset mapping |
| [`watchAndLive.test.ts`](./src/lib/watch/__tests__/watchAndLive.test.ts) | `liveAudioSession` &amp; `retroactiveWatchService` | Coercion script detection, 48 kHz to 16 kHz PCM downsampling, Supabase watch escalation &amp; FCM alert trigger on verdict flip |
| [`response.test.ts`](./src/lib/response/__tests__/response.test.ts) | `triagePacket` &amp; Guardian Alerts | DoT Chakshu 30-day packet, Golden-Hour 1930 &amp; RBI Ombudsman packet, binary `%PDF-1.4` validation, EN/TA guardian alert formatting |

> **Latest Verification Snapshot:** `npm run typecheck` (passed), `npm run lint` (passed), and `npm test` (**13 suites · 32/32 tests passing · 0 skipped**).

---

## License & Emergency Advisory

Released under the **[MIT License](./LICENSE)** — Copyright © 2026 Hariharan J.

> **Emergency Cyber Fraud Resources (India):** If you have suffered unauthorized financial debit, shared an OTP/UPI PIN, or installed a suspicious `.apk` / remote-access app, call **1930** immediately and report at [cybercrime.gov.in](https://cybercrime.gov.in). For attempted scam calls, SMS, or WhatsApp lures with no financial loss, report within 30 days on **DoT Sanchar Saathi Chakshu** ([sancharsaathi.gov.in/sfc](https://sancharsaathi.gov.in/sfc)). Unresolved bank liability disputes can be escalated to the **RBI Integrated Ombudsman** ([cms.rbi.org.in](https://cms.rbi.org.in) • **14448**).
