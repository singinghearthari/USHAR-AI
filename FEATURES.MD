USHAR AI (Unified Scam Hunting & Autonomous Response) — One Step Ahead of Scammers unifies privacy-first multi-modal threat detection, AI watermark provenance, autonomous SAIF-aligned defense loops, and bilingual (English + Tamil) emergency containment into a single real-time security platform.

1. Unified Multi-Modal Threat & Privacy-First Scanners
Omnichannel Dropzone: Inspects raw SMS and WhatsApp messages, forwarded emails, URLs, screenshots, payment receipts, and PDFs from a single unified input.

Client-Side PII "Privacy Shield" (Zero-Leak Redaction): Automatically masks Aadhaar numbers, PAN cards, bank account numbers, OTPs, and phone numbers locally on the user's device before cloud AI inference, displaying a live redaction count badge.

Malicious .apk & Attachment Static Inspector: Scans side-loaded Android .apk or .zip files (common in fake RTO, bank KYC, and wedding-invite scams) by parsing AndroidManifest.xml to flag lethal permission combinations such as READ_SMS + RECEIVE_SMS + BIND_ACCESSIBILITY_SERVICE.

UPI QR Code Pre-Flight Inspector: Decodes QR code images before scanning with a payment app to expose hidden "Collect Money" traps, revealing the actual registered payee name and UPI VPA.

Live Call & Voice Note Audio Shield: Analyzes suspicious voicemails, call recordings, and live speakerphone transcripts to detect synthetic voice cloning markers and high-pressure coercion scripts (such as fake "Digital Arrest," TRAI, or customs threats).

Sandboxed Link Preview ("Safe Peek"): Renders a headless screenshot and full redirect chain of suspicious URLs inside an isolated container so users can inspect phishing pages without exposing their device.

2. AI Provenance & Synthetic Media Forensics
SynthID Watermark Provenance Badge & Region Localization: Scans uploaded images, videos, and audio files for imperceptible SynthID watermarks across Google and participating partner AI platforms (including OpenAI, NVIDIA, Kakao, and Apple), highlighting specific image regions or media segments where synthetic generation or editing occurred—even after cropping, filters, or lossy compression.

C2PA Content Credentials & Artifact Cross-Check: Pairs SynthID watermark detection with cryptographic C2PA metadata verification to validate authentic camera captures versus altered files, explicitly flagging when an absence of watermark is inconclusive rather than assuming authenticity.

Context-Mismatch Fraud Alerting: Combines watermark provenance with Gemini semantic reasoning to flag deceptive use of synthetic media, such as AI-generated celebrity investment endorsements or fabricated legal/KYC notices.

3. Multi-Agent Hunting & Bilingual Explainability Engine
4-Agent Parallel Verification Pipeline:

Domain & Infrastructure Agent: Evaluates WHOIS domain age, typosquatting Levenshtein distance, SSL certificate issuers, and URL redirect hops.

Visual Brand Spoofing Agent: Compares uploaded page layouts and logos against legitimate banks, couriers, and government portals.

Psychological Manipulation Agent: Scores social-engineering triggers including artificial urgency, fear, greed, and authority impersonation.

Actionable Defense Agent: Generates step-by-step containment guidance and pre-filled cybercrime incident packets.

Inline Red-Flag Highlighter: Highlights exact suspicious phrases, mismatched domains, and manipulative hooks directly inside the submitted message.

Bilingual Accessibility & Offline Edge Fallback (English + Tamil): Delivers plain-language risk explanations, Tamil and English text-to-speech (TTS) voice readouts, and cached local heuristic rules (known malicious TLDs and UPI collect-request keywords) that function even on weak or offline rural connections.

4. SAIF & Autonomous AI Threat Defense Architecture
Adversarial Prompt-Injection & Payload Sanitization (SAIF-Aligned): Strips hidden adversarial instructions embedded inside scraped webpages or emails (such as invisible text attempting to trick the AI into marking a phishing page safe) before model inference.

4-Stage Autonomous Defense Loop (Prepare → Scan & Prioritize → Remediate → Monitor):

Prepare: Tracks active Indian scam signatures, including newly registered lookalike bank domains, malicious .apk hashes, and trending UPI/courier scripts.

Scan & Prioritize: Ranks threats by immediate financial blast radius.

Remediate: Triggers instant containment workflows and sandbox isolation.

Monitor (48-Hour Retroactive Watch): Re-checks borderline URLs for 48 hours and pushes a retroactive warning alert if a clean link later switches to a phishing payload.

5. Rapid Response, Recovery & Judge Demo Suite
Smart Portal Routing (Chakshu vs. 1930 Triage):

Attempted Scam (No Money Lost): Auto-formats a structured report ready for the DoT Sanchar Saathi Chakshu portal (sancharsaathi.gov.in/sfc, valid within 30 days of receiving the call, SMS, or WhatsApp message) to disconnect fraudster telecom resources.

Financial Loss / Account Compromised: Triggers the 1930 Cybercrime Helpline / cybercrime.gov.in golden-hour freeze packet pre-filled with extracted scammer phone numbers, UPI IDs, and URLs, alongside RBI Integrated Ombudsman escalation steps.

Family Guardian Alert Loop: Sends an instant automated alert to a designated trusted contact when a critical-severity threat (such as a remote-access .apk link or Digital Arrest call) is detected.

Safe Reply & Official Lookup Generator: Provides safe verification scripts and official customer-care channels so users never reply directly to a suspicious thread.

Live Community Threat Feed: Displays anonymized, real-time examples of trending local scams to build proactive user awareness.

Interactive "Scam Simulator" & 1-Click Judge Demo Drawer: Includes an AI-powered spot-the-trap training mini-game, pre-loaded realistic scam presets for instant live testing, and a Live Accuracy & Latency Telemetry Card displaying precision/recall benchmarks and sub-2-second pipeline latency.