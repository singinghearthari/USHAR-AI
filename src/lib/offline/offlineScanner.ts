import { maskSensitivePII } from "@/lib/privacy/piiMasker";
import { sanitizeUntrustedInput } from "@/lib/security/saifSanitizer";

export type OfflineLanguage = "en" | "ta" | "hi";

export type OfflineRiskLevel =
  | "SAFE"
  | "SUSPICIOUS"
  | "HIGH_RISK_SCAM"
  | "CRITICAL_EMERGENCY";

export interface OfflineHeuristicRule {
  id: string;
  category: string;
  patternSource: string;
  flags: string;
  weight: number;
  labelEn: string;
  labelTa: string;
  labelHi: string;
}

export interface OfflineHeuristicRuleSet {
  version: number;
  updatedAt: string;
  rules: OfflineHeuristicRule[];
  maliciousTlds: string[];
}

export interface OfflineRedFlagHighlight {
  ruleId: string;
  category: string;
  phrase: string;
  start: number;
  end: number;
  weight: number;
}

export interface OfflineScanResult {
  source: "OFFLINE_EDGE_HEURISTICS";
  cacheBackend: "indexeddb" | "localstorage" | "builtin";
  sanitizedText: string;
  redactionCount: number;
  saifInjectionDetected: boolean;
  saifBlockedPatterns: string[];
  riskLevel: OfflineRiskLevel;
  riskScore: number;
  scamCategory: string | null;
  highlights: OfflineRedFlagHighlight[];
  explanation_en: string;
  explanation_ta: string;
  explanation_hi: string;
  portalRoute: "NONE" | "CHAKSHU" | "CYBERCRIME_1930";
  latencyMs: number;
}

const DB_NAME = "ushar_offline_edge_db";
const DB_VERSION = 1;
const STORE_NAME = "rule_sets";
const RULE_SET_KEY = "active_indian_scam_rules_v1";
const LOCAL_STORAGE_KEY = "ushar_offline_rules_v1";

export const DEFAULT_MALICIOUS_TLDS = [
  "top",
  "xyz",
  "icu",
  "buzz",
  "click",
  "club",
  "loan",
  "win",
  "gq",
  "tk",
  "ml",
  "cf",
  "ga",
  "vip",
  "cc",
  "rest",
  "cam",
  "work",
];

export const BUILTIN_OFFLINE_RULES: OfflineHeuristicRule[] = [
  {
    id: "upi_collect_trap",
    category: "UPI Collect / Refund Trap",
    patternSource:
      "upi:\\/\\/collect|upi:\\/\\/mandate|(?:scan|approve|enter\\s+(?:upi\\s*)?pin)\\s+(?:to|for)\\s+(?:receive|get|claim)\\s+(?:refund|cashback|prize|money)|mode=04",
    flags: "gi",
    weight: 65,
    labelEn: "UPI Collect or fake refund PIN trap",
    labelTa: "போலி UPI பணம் பெறுதல் / Collect மோசடி",
    labelHi: "नकली UPI रिफंड / Collect रिक्वेस्ट जाल",
  },
  {
    id: "digital_arrest_coercion",
    category: "Digital Arrest / Authority Extortion",
    patternSource:
      "digital\\s+arrest|cbi\\s+(?:officer|headquarters|notice)|narcotics\\s+(?:bureau|department)|enforcement\\s+directorate|mumbai\\s+cyber\\s+police|customs\\s+(?:parcel|seized)|drugs\\s+in\\s+(?:your\\s+)?parcel|trai\\s+(?:disconnection|sim\\s+block)|stay\\s+on\\s+(?:video|skype)\\s+call|arrest\\s+warrant\\s+issued",
    flags: "gi",
    weight: 70,
    labelEn: "Digital Arrest / fake law-enforcement coercion script",
    labelTa: "போலி டிஜிட்டல் கைது / TRAI / CBI மிரட்டல்",
    labelHi: "फर्जी डिजिटल अरेस्ट / CBI / TRAI धमकी",
  },
  {
    id: "malicious_apk_lure",
    category: "Malicious Side-Loaded APK Malware",
    patternSource:
      "(?:rto|challan|e-?challan|parivahan|kyc|wedding|invite|pm\\s*kisan|bank|sbi|hdfc|icici)[^\\n]{0,30}\\.apk\\b|enable\\s+unknown\\s+sources|install\\s+(?:this\\s+)?apk|bind_accessibility_service|read_sms",
    flags: "gi",
    weight: 70,
    labelEn: "Dangerous side-loaded .apk malware lure",
    labelTa: "ஆபத்தான போலி .apk செயலி இணைப்பு",
    labelHi: "खतरनाक नकली .apk ऐप डाउनलोड जाल",
  },
  {
    id: "malicious_tld_brand_url",
    category: "Phishing URL / Brand Impersonation",
    patternSource:
      "https?:\\/\\/(?:[a-z0-9-]+\\.)*(?:sbi|hdfc|icici|axis|kotak|parivahan|echallan|indiapost|aadhaar|uidai|npci|epfo|bescom|tangedco)[a-z0-9-]*\\.(?:top|xyz|icu|buzz|click|club|loan|win|gq|tk|ml|cf|ga|vip|cc|site|online|shop)\\b|https?:\\/\\/\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d+)?\\/",
    flags: "gi",
    weight: 60,
    labelEn: "Lookalike banking/government URL on high-risk TLD or raw IP",
    labelTa: "போலி வங்கி / அரசு இணையதள முகவரி",
    labelHi: "नकली बैंक / सरकारी वेबसाइट लिंक",
  },
  {
    id: "kyc_urgency_cutoff",
    category: "KYC / Utility Urgency Phishing",
    patternSource:
      "kyc\\s+(?:expired|suspended|pending|blocked)|account\\s+will\\s+be\\s+(?:blocked|frozen|suspended)|electricity\\s+(?:power\\s+)?will\\s+be\\s+disconnected|pan\\s+card\\s+(?:suspended|disabled)|update\\s+within\\s+\\d+\\s*(?:hours?|hrs?|mins?|minutes?)",
    flags: "gi",
    weight: 45,
    labelEn: "Artificial urgency threatening account or utility disconnection",
    labelTa: "அவசர KYC / மின்சாரம் துண்டிப்பு மிரட்டல்",
    labelHi: "तत्काल KYC / बिजली कनेक्शन काटने की धमकी",
  },
  {
    id: "shortened_url_lure",
    category: "Obfuscated Short Link",
    patternSource:
      "https?:\\/\\/(?:bit\\.ly|tinyurl\\.com|cutt\\.ly|rb\\.gy|is\\.gd|shorturl\\.at|t\\.co|tiny\\.cc)\\/[A-Za-z0-9_-]+",
    flags: "gi",
    weight: 25,
    labelEn: "Shortened URL hiding final destination domain",
    labelTa: "இறுதி முகவரியை மறைக்கும் சுருக்கப்பட்ட இணைப்பு",
    labelHi: "असली वेबसाइट छुपाने वाला शॉर्ट लिंक",
  },
];

export function getDefaultOfflineRuleSet(): OfflineHeuristicRuleSet {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    rules: BUILTIN_OFFLINE_RULES,
    maliciousTlds: DEFAULT_MALICIOUS_TLDS,
  };
}

function openRulesDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || !("indexedDB" in window)) {
      reject(new Error("IndexedDB unavailable"));
      return;
    }

    const request = window.indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error("Failed to open IndexedDB"));
  });
}

async function saveRuleSetToIndexedDb(
  ruleSet: OfflineHeuristicRuleSet,
): Promise<boolean> {
  try {
    const db = await openRulesDatabase();
    return await new Promise<boolean>((resolve) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      store.put(ruleSet, RULE_SET_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve(true);
      };
      tx.onerror = () => {
        db.close();
        resolve(false);
      };
    });
  } catch {
    return false;
  }
}

async function readRuleSetFromIndexedDb(): Promise<OfflineHeuristicRuleSet | null> {
  try {
    const db = await openRulesDatabase();
    return await new Promise<OfflineHeuristicRuleSet | null>((resolve) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(RULE_SET_KEY);
      req.onsuccess = () => {
        db.close();
        const val = req.result as OfflineHeuristicRuleSet | undefined;
        resolve(val && Array.isArray(val.rules) ? val : null);
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    });
  } catch {
    return null;
  }
}

function saveRuleSetToLocalStorage(ruleSet: OfflineHeuristicRuleSet): boolean {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    window.localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(ruleSet));
    return true;
  } catch {
    return false;
  }
}

function readRuleSetFromLocalStorage(): OfflineHeuristicRuleSet | null {
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    const raw = window.localStorage.getItem(LOCAL_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as OfflineHeuristicRuleSet;
    return parsed && Array.isArray(parsed.rules) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Seeds and synchronizes offline Indian scam heuristics into IndexedDB and localStorage.
 */
export async function initializeOfflineRulesCache(
  customRules?: OfflineHeuristicRule[],
): Promise<OfflineHeuristicRuleSet> {
  const base = getDefaultOfflineRuleSet();
  const merged: OfflineHeuristicRuleSet = customRules
    ? {
        ...base,
        updatedAt: new Date().toISOString(),
        rules: [...base.rules, ...customRules],
      }
    : base;

  await saveRuleSetToIndexedDb(merged);
  saveRuleSetToLocalStorage(merged);
  return merged;
}

/**
 * Loads cached offline scam rules from IndexedDB -> localStorage -> built-in rules.
 */
export async function loadCachedOfflineRules(): Promise<{
  ruleSet: OfflineHeuristicRuleSet;
  backend: OfflineScanResult["cacheBackend"];
}> {
  const idb = await readRuleSetFromIndexedDb();
  if (idb) {
    return { ruleSet: idb, backend: "indexeddb" };
  }

  const ls = readRuleSetFromLocalStorage();
  if (ls) {
    return { ruleSet: ls, backend: "localstorage" };
  }

  const fallback = await initializeOfflineRulesCache();
  return { ruleSet: fallback, backend: "builtin" };
}

function buildTrilingualOfflineMessages(
  riskLevel: OfflineRiskLevel,
  highlights: OfflineRedFlagHighlight[],
  topCategory: string | null,
): { en: string; ta: string; hi: string } {
  if (riskLevel === "SAFE") {
    return {
      en: "Offline Shield: No known Indian scam patterns matched locally. Re-run a full cloud scan when connectivity returns.",
      ta: "ஆஃப்லைன் பாதுகாப்பு: தெரிந்த மோசடி அறிகுறிகள் இல்லை. இணையம் கிடைத்தவுடன் முழு சோதனை செய்யவும்.",
      hi: "ऑफ़लाइन सुरक्षा: कोई ज्ञात भारतीय स्कैम पैटर्न नहीं मिला। इंटरनेट आने पर पूर्ण स्कैन करें।",
    };
  }

  const matchedCount = highlights.length;
  const catLabel = topCategory ?? "Suspicious Fraud Pattern";

  if (riskLevel === "CRITICAL_EMERGENCY" || riskLevel === "HIGH_RISK_SCAM") {
    return {
      en: `OFFLINE HIGH-RISK ALERT (${catLabel}): ${matchedCount} dangerous indicator(s) detected locally. Do NOT click links, install APKs, or enter UPI PIN. Call 1930 immediately if money or OTP was shared.`,
      ta: `ஆஃப்லைன் அவசர எச்சரிக்கை (${catLabel}): ${matchedCount} ஆபத்தான அறிகுறிகள் கண்டறியப்பட்டன. இணைப்புகளைத் திறக்கவோ, APK நிறுவவோ, UPI PIN உள்ளிடவோ வேண்டாம். பணம் அல்லது OTP பகிரப்பட்டால் உடனே 1930-க்கு அழைக்கவும்.`,
      hi: `ऑफ़लाइन गंभीर चेतावनी (${catLabel}): ${matchedCount} खतरनाक संकेत मिले हैं। लिंक न खोलें, APK इंस्टॉल न करें, और UPI पिन न डालें। पैसे या OTP साझा होने पर तुरंत 1930 पर कॉल करें।`,
    };
  }

  return {
    en: `Offline Caution (${catLabel}): ${matchedCount} suspicious signal(s) found. Verify independently via official bank or government channels before responding.`,
    ta: `ஆஃப்லைன் எச்சரிக்கை (${catLabel}): ${matchedCount} சந்தேகத்திற்கிடமான அறிகுறிகள் உள்ளன. அதிகாரப்பூர்வ சேவை மூலம் உறுதிப்படுத்திய பின்னரே செயல்படவும்.`,
    hi: `ऑफ़लाइन सावधानी (${catLabel}): ${matchedCount} संदिग्ध संकेत मिले हैं। जवाब देने से पहले आधिकारिक बैंक या सरकारी चैनल से पुष्टि करें।`,
  };
}

/**
 * Runs deterministic edge heuristic scanning completely offline, combining
 * PII masking, SAIF sanitization, cached scam regexes, and trilingual alerts.
 */
export async function runOfflineHeuristicScan(
  rawInput: string,
  options: { enablePiiMasking?: boolean; enableSaifGuard?: boolean } = {},
): Promise<OfflineScanResult> {
  const startedAt =
    typeof performance !== "undefined" ? performance.now() : Date.now();

  const pii = maskSensitivePII(rawInput, {
    enabled: options.enablePiiMasking ?? true,
  });
  const saif = sanitizeUntrustedInput(pii.sanitizedText, {
    enabled: options.enableSaifGuard ?? true,
  });

  const { ruleSet, backend } = await loadCachedOfflineRules();
  const highlights: OfflineRedFlagHighlight[] = [];
  const triggeredRuleWeights = new Map<string, { weight: number; category: string }>();

  for (const rule of ruleSet.rules) {
    try {
      const regex = new RegExp(rule.patternSource, rule.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(saif.cleanContent)) !== null) {
        if (match[0].length === 0) break;
        highlights.push({
          ruleId: rule.id,
          category: rule.category,
          phrase: match[0],
          start: match.index,
          end: match.index + match[0].length,
          weight: rule.weight,
        });
        if (!triggeredRuleWeights.has(rule.id)) {
          triggeredRuleWeights.set(rule.id, {
            weight: rule.weight,
            category: rule.category,
          });
        }
        if (!rule.flags.includes("g")) break;
      }
    } catch {
      // Skip malformed dynamically cached rule without breaking scan
    }
  }

  // Also check dynamic high-risk TLD URL matches
  const tldGroup = ruleSet.maliciousTlds.join("|");
  const genericTldRe = new RegExp(
    `https?:\\/\\/[^\\s]+\\.(?:${tldGroup})(?:[\\/:?#]|$)`,
    "gi",
  );
  let tldMatch: RegExpExecArray | null;
  while ((tldMatch = genericTldRe.exec(saif.cleanContent)) !== null) {
    highlights.push({
      ruleId: "high_risk_tld",
      category: "Suspicious TLD Domain",
      phrase: tldMatch[0],
      start: tldMatch.index,
      end: tldMatch.index + tldMatch[0].length,
      weight: 30,
    });
    if (!triggeredRuleWeights.has("high_risk_tld")) {
      triggeredRuleWeights.set("high_risk_tld", {
        weight: 30,
        category: "Suspicious TLD Domain",
      });
    }
  }

  let totalScore = saif.injectionDetected ? 35 : 0;
  let topCategory: string | null = null;
  let topWeight = 0;

  for (const entry of triggeredRuleWeights.values()) {
    totalScore += entry.weight;
    if (entry.weight > topWeight) {
      topWeight = entry.weight;
      topCategory = entry.category;
    }
  }

  const riskScore = Math.min(100, Math.max(0, totalScore));
  const riskLevel: OfflineRiskLevel =
    riskScore >= 90
      ? "CRITICAL_EMERGENCY"
      : riskScore >= 65
        ? "HIGH_RISK_SCAM"
        : riskScore >= 30
          ? "SUSPICIOUS"
          : "SAFE";

  const msgs = buildTrilingualOfflineMessages(riskLevel, highlights, topCategory);
  const portalRoute: OfflineScanResult["portalRoute"] =
    riskLevel === "CRITICAL_EMERGENCY"
      ? "CYBERCRIME_1930"
      : riskLevel === "HIGH_RISK_SCAM"
        ? "CHAKSHU"
        : "NONE";

  const endedAt =
    typeof performance !== "undefined" ? performance.now() : Date.now();

  return {
    source: "OFFLINE_EDGE_HEURISTICS",
    cacheBackend: backend,
    sanitizedText: saif.cleanContent,
    redactionCount: pii.redactionCount,
    saifInjectionDetected: saif.injectionDetected,
    saifBlockedPatterns: saif.blockedPatterns,
    riskLevel,
    riskScore,
    scamCategory: topCategory,
    highlights,
    explanation_en: msgs.en,
    explanation_ta: msgs.ta,
    explanation_hi: msgs.hi,
    portalRoute,
    latencyMs: Math.max(1, Math.round(endedAt - startedAt)),
  };
}

/**
 * Browser Web Speech API fallback for English, Tamil, and Hindi audio alerts
 * when offline or when Gemini TTS cannot be reached.
 */
export function speakOfflineAlert(
  text: string,
  language: OfflineLanguage = "en",
): { supported: boolean; voiceUsed: string | null } {
  if (
    typeof window === "undefined" ||
    !("speechSynthesis" in window) ||
    typeof SpeechSynthesisUtterance === "undefined"
  ) {
    return { supported: false, voiceUsed: null };
  }

  window.speechSynthesis.cancel();
  const utterance = new SpeechSynthesisUtterance(text);

  const langBcp47 =
    language === "ta" ? "ta-IN" : language === "hi" ? "hi-IN" : "en-IN";
  utterance.lang = langBcp47;
  utterance.rate = 0.96;

  const voices = window.speechSynthesis.getVoices();
  const shortLang = language;
  const preferredVoice =
    voices.find((v) => v.lang.toLowerCase() === langBcp47.toLowerCase()) ??
    voices.find((v) => v.lang.toLowerCase().startsWith(shortLang)) ??
    null;

  if (preferredVoice) {
    utterance.voice = preferredVoice;
  }

  window.speechSynthesis.speak(utterance);
  return {
    supported: true,
    voiceUsed: preferredVoice?.name ?? langBcp47,
  };
}

export function stopOfflineSpeech(): void {
  if (typeof window !== "undefined" && "speechSynthesis" in window) {
    window.speechSynthesis.cancel();
  }
}
