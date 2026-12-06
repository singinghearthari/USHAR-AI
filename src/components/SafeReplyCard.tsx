"use client";

import { useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  MessageSquareOff,
  PhoneCall,
  ShieldCheck,
} from "lucide-react";
import type { OfficialLookupPath } from "@/lib/ai/huntingOrchestrator";

export interface SafeReplyCardProps {
  safeReplyScripts?: {
    en: string;
    ta: string;
    hi: string;
  };
  officialLookupPaths?: OfficialLookupPath[];
  language?: "en" | "ta" | "hi";
}

const DEFAULT_SAFE_REPLY = {
  en: "I will not share any OTP, PIN, or payment details on this channel. I am verifying this request independently through the official helpline or website.",
  ta: "நான் OTP, PIN அல்லது வங்கி விவரங்களை இங்கு பகிர மாட்டேன். அதிகாரப்பூர்வ இணையதளம் அல்லது உதவி எண் மூலம் நேரடியாக சரிபார்ப்பேன்.",
  hi: "मैं इस चैट या कॉल पर कोई OTP, पिन या बैंक विवरण साझा नहीं करूंगा। मैं आधिकारिक वेबसाइट या हेल्पलाइन नंबर से स्वयं पुष्टि करूंगा।",
};

const VERIFIED_OFFICIAL_CHANNELS: OfficialLookupPath[] = [
  {
    entity: "I4C Cybercrime Helpline & Portal",
    officialUrl: "https://cybercrime.gov.in",
    helpline: "1930",
    guidanceEn: "Report active financial fraud, OTP theft, or Digital Arrest.",
  },
  {
    entity: "DoT Sanchar Saathi Chakshu",
    officialUrl: "https://sancharsaathi.gov.in/sfc",
    helpline: null,
    guidanceEn: "Report attempted fraud calls, SMS, and WhatsApp headers (30d).",
  },
  {
    entity: "RBI Integrated Ombudsman",
    officialUrl: "https://cms.rbi.org.in",
    helpline: "14448",
    guidanceEn: "Escalate unresolved bank unauthorized-transaction claims.",
  },
  {
    entity: "State Bank of India (Official)",
    officialUrl: "https://sbi.co.in",
    helpline: "1800-1234",
    guidanceEn: "Official SBI KYC & card blocking helpline (never use Google ad numbers).",
  },
  {
    entity: "NPCI UPI Help & Dispute Portal",
    officialUrl: "https://www.npci.org.in",
    helpline: null,
    guidanceEn: "Official UPI dispute redressal guidelines.",
  },
  {
    entity: "Parivahan Sewa (Official e-Challan)",
    officialUrl: "https://parivahan.gov.in",
    helpline: null,
    guidanceEn: "Verify traffic challans only on .gov.in — never install RTO .apk files.",
  },
];

export function SafeReplyCard({
  safeReplyScripts = DEFAULT_SAFE_REPLY,
  officialLookupPaths = [],
  language = "en",
}: SafeReplyCardProps) {
  const [replyLang, setReplyLang] = useState<"en" | "ta" | "hi">(language);
  const [copied, setCopied] = useState(false);

  const activeScript =
    replyLang === "ta"
      ? safeReplyScripts.ta
      : replyLang === "hi"
        ? safeReplyScripts.hi
        : safeReplyScripts.en;

  const mergedChannels = [...officialLookupPaths];
  for (const fallback of VERIFIED_OFFICIAL_CHANNELS) {
    if (
      !mergedChannels.some(
        (c) =>
          c.officialUrl.toLowerCase() === fallback.officialUrl.toLowerCase(),
      )
    ) {
      mergedChannels.push(fallback);
    }
  }

  async function handleCopyReply() {
    try {
      await navigator.clipboard.writeText(activeScript);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Ignore clipboard failures
    }
  }

  return (
    <section className="chassis-plate relative overflow-hidden p-5 sm:p-6">
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-cyan-400">
            <MessageSquareOff className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-cyan-400">
              <span className="led-pip led-pip-cyan" aria-hidden="true" />
              UNIT 03 // SAFE REPLY &amp; OFFICIAL GROUNDING
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-white">
              Safe Reply &amp; Official Lookup Generator
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Never reply directly inside a suspicious SMS, WhatsApp, or email
              thread. Verify independently using the official portals below.
            </p>
          </div>
        </div>

        <div className="recessed-well flex p-1 text-xs">
          {(
            [
              { id: "en", label: "English" },
              { id: "ta", label: "தமிழ்" },
              { id: "hi", label: "हिन्दी" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setReplyLang(tab.id)}
              className={`px-2.5 py-1 font-mono text-[11px] font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                replyLang === tab.id
                  ? "tactile-btn-latched text-cyan-300"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Non-Engaging Verification Script */}
      <div className="recessed-well mt-5 border-cyan-500/35 p-4">
        <div className="flex items-center justify-between gap-3">
          <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-cyan-300">
            NON-ENGAGING VERIFICATION SCRIPT
          </span>
          <button
            type="button"
            onClick={handleCopyReply}
            className="tactile-btn inline-flex items-center gap-1.5 px-3 py-1 font-mono text-xs font-bold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy Script
              </>
            )}
          </button>
        </div>
        <p className="mt-2.5 border-l-2 border-cyan-400/50 pl-3 text-xs leading-relaxed text-slate-100">
          &ldquo;{activeScript}&rdquo;
        </p>
      </div>

      {/* Verified Official Domains & Helplines */}
      <div className="mt-5">
        <div className="mb-2.5 flex items-center gap-1.5 font-mono text-[11px] font-bold uppercase tracking-wider text-slate-400">
          <ShieldCheck className="h-4 w-4 text-emerald-400" />
          VERIFIED CUSTOMER-CARE &amp; GOVERNMENT PORTALS
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {mergedChannels.slice(0, 6).map((ch) => (
            <div
              key={`${ch.entity}-${ch.officialUrl}`}
              className="recessed-well flex flex-col justify-between p-3.5 text-xs transition hover:border-emerald-500/40"
            >
              <div>
                <div className="font-bold text-white">{ch.entity}</div>
                <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                  {ch.guidanceEn}
                </p>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-white/10 pt-2.5">
                <a
                  href={ch.officialUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-400 hover:underline"
                >
                  {ch.officialUrl.replace(/^https?:\/\//, "")}
                  <ExternalLink className="h-3 w-3" />
                </a>
                {ch.helpline && (
                  <a
                    href={`tel:${ch.helpline}`}
                    className="tactile-btn inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[11px] font-bold text-amber-300"
                  >
                    <PhoneCall className="h-2.5 w-2.5" />
                    {ch.helpline}
                  </a>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
