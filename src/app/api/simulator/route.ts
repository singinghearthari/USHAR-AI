import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getServerEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

const simulatorRequestSchema = z.object({
  category: z
    .enum(["phishing_sms", "fake_job_offer", "spoofed_login", "random"])
    .default("random"),
});

const simulatorOutputZodSchema = z.object({
  title: z.string(),
  channel: z.enum(["SMS", "WhatsApp", "Web Login Card"]),
  senderHeader: z.string(),
  scenarioText: z.string(),
  redFlags: z
    .array(
      z.object({
        phrase: z.string(),
        tactic: z.string(),
        explanationEn: z.string(),
        explanationTa: z.string(),
      }),
    )
    .min(3)
    .max(3),
  decoys: z
    .array(
      z.object({
        phrase: z.string(),
        whySafeEn: z.string(),
        whySafeTa: z.string(),
      }),
    )
    .min(2)
    .max(4),
  forensicBreakdownEn: z.string(),
  forensicBreakdownTa: z.string(),
});

const SIMULATOR_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    title: { type: Type.STRING },
    channel: {
      type: Type.STRING,
      enum: ["SMS", "WhatsApp", "Web Login Card"],
    },
    senderHeader: { type: Type.STRING },
    scenarioText: { type: Type.STRING },
    redFlags: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          phrase: { type: Type.STRING },
          tactic: { type: Type.STRING },
          explanationEn: { type: Type.STRING },
          explanationTa: { type: Type.STRING },
        },
        required: ["phrase", "tactic", "explanationEn", "explanationTa"],
      },
    },
    decoys: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          phrase: { type: Type.STRING },
          whySafeEn: { type: Type.STRING },
          whySafeTa: { type: Type.STRING },
        },
        required: ["phrase", "whySafeEn", "whySafeTa"],
      },
    },
    forensicBreakdownEn: { type: Type.STRING },
    forensicBreakdownTa: { type: Type.STRING },
  },
  required: [
    "title",
    "channel",
    "senderHeader",
    "scenarioText",
    "redFlags",
    "decoys",
    "forensicBreakdownEn",
    "forensicBreakdownTa",
  ],
};

export interface SimulatorSpan {
  id: string;
  kind: "red_flag" | "decoy";
  phrase: string;
  start: number;
  end: number;
  tactic?: string;
  explanationEn: string;
  explanationTa: string;
}

export interface SimulatorScenario {
  id: string;
  category: "phishing_sms" | "fake_job_offer" | "spoofed_login";
  title: string;
  channel: "SMS" | "WhatsApp" | "Web Login Card";
  senderHeader: string;
  scenarioText: string;
  spans: SimulatorSpan[];
  totalRedFlags: number;
  forensicBreakdownEn: string;
  forensicBreakdownTa: string;
  generatedByGemini: boolean;
}

const FALLBACK_SCENARIOS: Record<
  "phishing_sms" | "fake_job_offer" | "spoofed_login",
  z.infer<typeof simulatorOutputZodSchema>
> = {
  phishing_sms: {
    title: "Electricity Disconnection Urgency SMS",
    channel: "SMS",
    senderHeader: "+91-80921-XXXXX",
    scenarioText:
      "Dear Consumer, your monthly power bill is still unpaid. Your electricity connection will be disconnected tonight at 9:30 PM. Install PowerBillUpdate.apk or visit https://tangedco-bill-pay.top immediately. Ignore helpline 1912.",
    redFlags: [
      {
        phrase: "disconnected tonight at 9:30 PM",
        tactic: "Artificial Urgency",
        explanationEn:
          "Utility companies issue formal written notices and never cut power via random mobile SMS at night.",
        explanationTa:
          "மின்வாரியம் இரவில் SMS மூலம் உடனடி மின் துண்டிப்பு செய்யாது.",
      },
      {
        phrase: "Install PowerBillUpdate.apk",
        tactic: "Side-Loaded Malware Lure",
        explanationEn:
          "Legitimate utility apps are only distributed via official app stores, never raw .apk files.",
        explanationTa:
          "அதிகாரப்பூர்வ செயலிகள் எப்போதும் Play Store-இல் மட்டுமே இருக்கும்; .apk கோப்பு ஆபத்தானது.",
      },
      {
        phrase: "https://tangedco-bill-pay.top",
        tactic: "High-Risk Lookalike Domain",
        explanationEn:
          "Official TANGEDCO portal uses .gov.in/.org.in, never a newly registered .top domain.",
        explanationTa:
          "போலி .top இணையதளம்; அரசு இணையதளங்கள் .gov.in-இல் மட்டுமே முடியும்.",
      },
    ],
    decoys: [
      {
        phrase: "Dear Consumer",
        whySafeEn: "Standard generic greeting also seen in legitimate alerts.",
        whySafeTa: "சாதாரண பொதுவான வாழ்த்துச் சொல்.",
      },
      {
        phrase: "monthly power bill",
        whySafeEn: "Routine billing topic before examining the urgency/link.",
        whySafeTa: "வழக்கமான மின்கட்டண குறிப்பு.",
      },
    ],
    forensicBreakdownEn:
      "Classic utility-disconnection scam combining time-pressure panic, a spoofed .top lookalike domain, and an OTP-stealing .apk attachment.",
    forensicBreakdownTa:
      "அவசர மிரட்டல், போலி .top இணையதளம் மற்றும் OTP திருடும் .apk கோப்பு ஆகியவை இணைந்த மின்வாரிய மோசடி.",
  },
  fake_job_offer: {
    title: "WhatsApp Part-Time Task Prepaid Fraud",
    channel: "WhatsApp",
    senderHeader: "HR Desk • +91-74019-XXXXX",
    scenarioText:
      "Hello! Earn Rs. 4,500 daily from home by liking YouTube travel videos. No prior experience needed. Register and pay a refundable Rs. 1,000 VIP onboarding fee via upi://collect?pa=hrtaskpay@okaxis to unlock your wallet.",
    redFlags: [
      {
        phrase: "Earn Rs. 4,500 daily from home by liking YouTube travel videos",
        tactic: "Unrealistic Guaranteed Income",
        explanationEn:
          "High daily payouts for trivial likes are the universal hook of Indian Telegram/WhatsApp task scams.",
        explanationTa:
          "வீடியோ லைக் செய்வதற்கு தினமும் ₹4,500 தருவதாகக் கூறுவது task மோசடியின் முக்கிய அறிகுறி.",
      },
      {
        phrase: "pay a refundable Rs. 1,000 VIP onboarding fee",
        tactic: "Advance-Fee Trap",
        explanationEn:
          "Genuine employers never charge candidates a registration or VIP deposit fee.",
        explanationTa:
          "உண்மையான வேலைவாய்ப்புக்கு முன்பணம் அல்லது VIP கட்டணம் கேட்க மாட்டார்கள்.",
      },
      {
        phrase: "upi://collect?pa=hrtaskpay@okaxis",
        tactic: "Personal P2P Collect Request",
        explanationEn:
          "Uses a personal P2P collect URI to debit your account rather than paying wages.",
        explanationTa:
          "தனிநபர் VPA மூலம் பணம் பறிக்கும் UPI Collect இணைப்பு.",
      },
    ],
    decoys: [
      {
        phrase: "No prior experience needed",
        whySafeEn: "Common phrasing in entry-level job ads on its own.",
        whySafeTa: "தனித்துப் பார்க்கும்போது சாதாரண வேலை விளம்பர வரி.",
      },
      {
        phrase: "Hello!",
        whySafeEn: "Neutral conversational opener.",
        whySafeTa: "சாதாரண வணக்கம்.",
      },
    ],
    forensicBreakdownEn:
      "Task-scam funnel designed to extract small initial deposits before escalating into multi-lakh 'prepaid task' losses.",
    forensicBreakdownTa:
      "சிறிய முன்பணம் பெற்றுப் பின்னர் பெரிய தொகையை ஏமாற்றும் WhatsApp பகுதிநேர வேலை மோசடி.",
  },
  spoofed_login: {
    title: "Spoofed Bank NetBanking KYC Card",
    channel: "Web Login Card",
    senderHeader: "sb1-kyc-portal.xyz",
    scenarioText:
      "YONO OnlineSBI Security Notice: Your PAN and KYC verification expired today. Enter your NetBanking Username, Profile Password, and 6-digit OTP on https://sb1-kyc-portal.xyz/login within 30 minutes to prevent permanent freeze.",
    redFlags: [
      {
        phrase: "https://sb1-kyc-portal.xyz/login",
        tactic: "Typosquatting Brand Spoof",
        explanationEn:
          "Replaces 'i' with '1' (sb1) on an unofficial .xyz domain instead of onlinesbi.sbi or sbi.co.in.",
        explanationTa:
          "sbi.co.in-க்கு பதிலாக '1' பயன்படுத்தி உருவாக்கப்பட்ட போலி .xyz தளம்.",
      },
      {
        phrase: "Profile Password, and 6-digit OTP",
        tactic: "Credential & OTP Harvesting",
        explanationEn:
          "Banks never ask for Profile Password and transaction OTP together for KYC.",
        explanationTa:
          "வங்கிகள் KYC-க்காக Profile Password மற்றும் OTP-ஐ ஒரே நேரத்தில் கேட்காது.",
      },
      {
        phrase: "within 30 minutes to prevent permanent freeze",
        tactic: "Account-Freeze Fear Trigger",
        explanationEn:
          "Pressures victims into bypassing domain checks with false freeze threats.",
        explanationTa:
          "கணக்கு முடக்கப்படும் என பயமுறுத்தி அவசரப்படுத்துகிறது.",
      },
    ],
    decoys: [
      {
        phrase: "Security Notice:",
        whySafeEn: "Banks also send genuine security alerts (check domain carefully).",
        whySafeTa: "வங்கிகளும் பாதுகாப்பு அறிவிப்புகள் அனுப்பும்; ஆனால் இணையதள முகவரியை சரிபார்க்க வேண்டும்.",
      },
      {
        phrase: "KYC verification",
        whySafeEn: "Real banking process when done inside official app/branch.",
        whySafeTa: "அதிகாரப்பூர்வ செயலியில் செய்யப்படும் சாதாரண KYC செயல்முறை.",
      },
    ],
    forensicBreakdownEn:
      "Credential-harvesting spoofed login card utilizing digit-substitution typosquatting (sb1) and panic deadlines.",
    forensicBreakdownTa:
      "எழுத்து மாற்றம் (sb1) மற்றும் அவசர மிரட்டல் மூலம் வங்கி கடவுச்சொல் திருடும் போலி உள்நுழைவு பக்கம்.",
  },
};

function resolveSimulatorSpans(
  scenarioText: string,
  parsed: z.infer<typeof simulatorOutputZodSchema>,
): SimulatorSpan[] {
  const lower = scenarioText.toLowerCase();
  const spans: SimulatorSpan[] = [];
  const used: Array<{ start: number; end: number }> = [];

  const placeSpan = (
    phrase: string,
    kind: SimulatorSpan["kind"],
    meta: { tactic?: string; explanationEn: string; explanationTa: string },
    idx: number,
  ) => {
    const clean = phrase.trim();
    if (!clean) return;
    const pos = lower.indexOf(clean.toLowerCase());
    if (pos === -1) return;
    const end = pos + clean.length;
    if (used.some((u) => pos < u.end && end > u.start)) return;
    used.push({ start: pos, end });
    spans.push({
      id: `${kind}-${idx}`,
      kind,
      phrase: scenarioText.slice(pos, end),
      start: pos,
      end,
      tactic: meta.tactic,
      explanationEn: meta.explanationEn,
      explanationTa: meta.explanationTa,
    });
  };

  parsed.redFlags.forEach((rf, i) =>
    placeSpan(
      rf.phrase,
      "red_flag",
      {
        tactic: rf.tactic,
        explanationEn: rf.explanationEn,
        explanationTa: rf.explanationTa,
      },
      i,
    ),
  );
  parsed.decoys.forEach((d, i) =>
    placeSpan(
      d.phrase,
      "decoy",
      {
        explanationEn: d.whySafeEn,
        explanationTa: d.whySafeTa,
      },
      i,
    ),
  );

  return spans.sort((a, b) => a.start - b.start);
}

export async function POST(req: NextRequest) {
  let rawBody: unknown = {};
  try {
    const text = await req.text();
    if (text.trim()) rawBody = JSON.parse(text);
  } catch {
    return NextResponse.json(
      { ok: false, error: { code: "INVALID_JSON", message: "Invalid JSON." } },
      { status: 400 },
    );
  }

  const parsedReq = simulatorRequestSchema.safeParse(rawBody);
  if (!parsedReq.success) {
    return NextResponse.json(
      { ok: false, error: { code: "VALIDATION_ERROR", message: "Invalid category." } },
      { status: 400 },
    );
  }

  const categories: Array<"phishing_sms" | "fake_job_offer" | "spoofed_login"> = [
    "phishing_sms",
    "fake_job_offer",
    "spoofed_login",
  ];
  const chosenCategory =
    parsedReq.data.category === "random"
      ? categories[Math.floor(Math.random() * categories.length)]
      : parsedReq.data.category;

  const env = getServerEnv();
  let scenarioData: z.infer<typeof simulatorOutputZodSchema> | null = null;
  let generatedByGemini = false;

  try {
    const ai = new GoogleGenAI({ apiKey: env.GEMINI_API_KEY });
    const prompt = [
      `Generate ONE realistic, educational Indian cybersecurity training challenge of category "${chosenCategory}".`,
      "Make it clearly realistic (India context: UPI, SBI/HDFC, India Post, TANGEDCO, Parivahan, or part-time Telegram/WhatsApp job scams) using strictly fictional/synthetic sender strings.",
      "CRITICAL RULES:",
      "1) Return EXACTLY 3 redFlags whose `phrase` field is copied VERBATIM character-for-character from `scenarioText` (no ellipses, non-overlapping).",
      "2) Return 2 to 3 harmless `decoys` whose `phrase` field is also copied VERBATIM from `scenarioText` (non-overlapping with redFlags).",
      "3) Provide natural English and Tamil (தமிழ்) explanations.",
    ].join("\n");

    const res = await ai.models.generateContent({
      model: env.GEMINI_PRIMARY_MODEL,
      contents: prompt,
      config: {
        systemInstruction:
          "You are USHAR AI's Scam Awareness Simulator generator. Produce strict JSON with exact verbatim substring phrases.",
        temperature: 0.5,
        maxOutputTokens: 1600,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: "application/json",
        responseSchema: SIMULATOR_RESPONSE_SCHEMA,
        abortSignal: AbortSignal.timeout(35_000),
      },
    });

    if (res.text) {
      const candidate = simulatorOutputZodSchema.parse(
        JSON.parse(res.text.trim()),
      );
      const testSpans = resolveSimulatorSpans(candidate.scenarioText, candidate);
      const redFlagCount = testSpans.filter((s) => s.kind === "red_flag").length;
      if (redFlagCount === 3) {
        scenarioData = candidate;
        generatedByGemini = true;
      }
    }
  } catch {
    // Fallback cleanly to deterministic pool if upstream Gemini is slow/503
  }

  const finalData = scenarioData ?? FALLBACK_SCENARIOS[chosenCategory];
  const spans = resolveSimulatorSpans(finalData.scenarioText, finalData);

  const scenario: SimulatorScenario = {
    id: `sim-${Date.now()}`,
    category: chosenCategory,
    title: finalData.title,
    channel: finalData.channel,
    senderHeader: finalData.senderHeader,
    scenarioText: finalData.scenarioText,
    spans,
    totalRedFlags: spans.filter((s) => s.kind === "red_flag").length,
    forensicBreakdownEn: finalData.forensicBreakdownEn,
    forensicBreakdownTa: finalData.forensicBreakdownTa,
    generatedByGemini,
  };

  return NextResponse.json({ ok: true, scenario }, { status: 200 });
}
