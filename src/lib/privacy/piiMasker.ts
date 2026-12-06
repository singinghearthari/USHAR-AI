export type PiiCategory =
  | "aadhaar"
  | "pan"
  | "bankAccount"
  | "ifsc"
  | "otp"
  | "phone";

export interface RedactionSummary {
  aadhaar: number;
  pan: number;
  bankAccount: number;
  ifsc: number;
  otp: number;
  phone: number;
}

export interface SuspiciousNumberHash {
  token: string;
  hash: string;
  role: "sender" | "callback_or_contact" | "mentioned";
}

export interface MaskSensitivePiiOptions {
  /** Mirrors ENABLE_CLIENT_PII_MASKING; defaults to true. */
  enabled?: boolean;
  /** Optional raw sender/caller number to hash as metadata without cloud exposure. */
  senderNumber?: string;
}

export interface MaskSensitivePiiResult {
  sanitizedText: string;
  redactionCount: number;
  redactionSummary: RedactionSummary;
  localRestoreMap: Record<string, string>;
  suspiciousNumberHashes: SuspiciousNumberHash[];
  preservedHelplines: string[];
  badgeText: string;
  enabled: boolean;
}

export const PRESERVED_PUBLIC_HELPLINES = new Set<string>([
  "1930",
  "112",
  "100",
  "101",
  "102",
  "108",
  "181",
  "1090",
  "1091",
  "1098",
  "155260",
]);

const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV: readonly number[] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/**
 * Validates a numeric string using the Verhoeff dihedral checksum used by UIDAI Aadhaar.
 */
export function isValidVerhoeff(digits: string): boolean {
  if (!/^\d+$/.test(digits)) {
    return false;
  }
  let checksum = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    checksum = VERHOEFF_D[checksum][VERHOEFF_P[i % 8][digit]];
  }
  return checksum === 0;
}

/**
 * Computes the Verhoeff check digit for a partial numeric string.
 */
export function computeVerhoeffCheckDigit(partialDigits: string): string {
  if (!/^\d+$/.test(partialDigits)) {
    throw new Error("partialDigits must contain only ASCII digits.");
  }
  let checksum = 0;
  for (let i = 0; i < partialDigits.length; i++) {
    const digit = partialDigits.charCodeAt(partialDigits.length - 1 - i) - 48;
    checksum = VERHOEFF_D[checksum][VERHOEFF_P[(i + 1) % 8][digit]];
  }
  return String(VERHOEFF_INV[checksum]);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, shift: number): number {
  return (value >>> shift) | (value << (32 - shift));
}

/**
 * Pure TypeScript synchronous SHA-256 digest so sender phone numbers can be
 * irreversibly hashed in-browser without async WebCrypto latency or Node crypto.
 */
function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  view.setUint32(paddedLen - 8, hi, false);
  view.setUint32(paddedLen - 4, lo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

function normalizePhoneForHash(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  if (digits.length === 12 && digits.startsWith("91")) {
    return `+${digits}`;
  }
  if (digits.length === 11 && digits.startsWith("0")) {
    return `+91${digits.slice(1)}`;
  }
  if (digits.length === 10) {
    return `+91${digits}`;
  }
  return `+${digits}`;
}

export function hashSuspiciousPhoneNumber(rawPhone: string): string {
  const normalized = normalizePhoneForHash(rawPhone);
  return `ph_${sha256Hex(`ushar-phone:${normalized}`).slice(0, 16)}`;
}

interface CandidateMatch {
  start: number;
  end: number;
  category: PiiCategory;
  original: string;
  priority: number;
  phoneRole?: SuspiciousNumberHash["role"];
}

const TOKEN_PREFIX: Record<PiiCategory, string> = {
  aadhaar: "AADHAAR_REDACTED",
  pan: "PAN_REDACTED",
  bankAccount: "BANK_ACC_REDACTED",
  ifsc: "IFSC_REDACTED",
  otp: "OTP_REDACTED",
  phone: "PHONE_REDACTED",
};

const AADHAAR_CONTEXT_BEFORE_RE =
  /(?:aadhaar|aadhar|uidai|e-?aadhaar|vid|ஆதார்)[^0-9]{0,35}$/i;
const AADHAAR_CONTEXT_AFTER_RE =
  /^[^0-9]{0,20}(?:aadhaar|aadhar|uidai|vid|ஆதார்)/i;

const BANK_CONTEXT_BEFORE_RE =
  /(?:bank\s*(?:a\/c|acc(?:ount)?|no\.?)|a\/c(?:\s*no\.?)?|acct(?:\s*no\.?)?|account(?:\s*no\.?|\s*number|\s*#)?|savings|current\s*a\/c|beneficiary|ifsc|neft|rtgs|imps|passbook|iban|வங்கி\s*கணக்கு)[^0-9]{0,40}$/i;
const BANK_CONTEXT_AFTER_RE =
  /^[^0-9]{0,25}(?:a\/c|acct|account|savings|ifsc|bank)/i;

const OTP_CONTEXT_BEFORE_RE =
  /(?:otp|one[- ]time[- ]pass(?:word|code)|verification\s*code|verify\s*code|passcode|auth(?:entication)?\s*code|security\s*code|secret\s*code|mpin|upi\s*pin|tpin|pin(?:\s*code|\s*is|\s*:)?|cvv|do\s+not\s+share(?:\s+the)?(?:\s+code)?|ஒருமுறை\s*கடவுச்சொல்|கடவுச்சொல்)[^0-9]{0,30}$/i;
const OTP_CONTEXT_AFTER_RE =
  /^[^0-9]{0,25}(?:is\s+(?:your|the)\s+(?:otp|verification\s*code|passcode|pin|secret\s*code)|otp|verification\s*code)/i;

const SENDER_CONTEXT_BEFORE_RE =
  /(?:from|sender|caller|whatsapp|wa|sms|call(?:\s+now|\s+us|\s+at)?|contact|dial|msg|reply\s+to|helpline|support\s+no|phone|mobile|mob)[^0-9+]{0,20}$/i;

function isWordBoundaryChar(ch: string | undefined): boolean {
  if (!ch) return true;
  return !/[a-zA-Z0-9]/.test(ch);
}

function isDigitChar(ch: string | undefined): boolean {
  if (!ch) return false;
  return /[0-9]/.test(ch);
}

function collectUrlRanges(text: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  const urlRe = /https?:\/\/[^\s<>"')]+/gi;
  let match: RegExpExecArray | null;
  while ((match = urlRe.exec(text)) !== null) {
    ranges.push({ start: match.index, end: match.index + match[0].length });
  }
  return ranges;
}

function isInsideRanges(
  start: number,
  end: number,
  ranges: Array<{ start: number; end: number }>,
): boolean {
  return ranges.some((r) => start >= r.start && end <= r.end);
}

function formatBadgeText(redactionCount: number): string {
  if (redactionCount === 0) {
    return "🔒 0 sensitive PII items detected before AI scan";
  }
  const noun = redactionCount === 1 ? "item" : "items";
  return `🔒 ${redactionCount} sensitive PII ${noun} masked locally before AI scan`;
}

/**
 * Masks Indian PII (Aadhaar, PAN, Bank A/C, IFSC, OTP, mobile numbers) locally
 * in browser memory before any payload leaves the user's device.
 */
export function maskSensitivePII(
  inputText: string,
  options: MaskSensitivePiiOptions = {},
): MaskSensitivePiiResult {
  const enabled = options.enabled ?? true;
  const suspiciousNumberHashes: SuspiciousNumberHash[] = [];
  const preservedHelplinesSet = new Set<string>();

  if (!enabled || !inputText) {
    return {
      sanitizedText: inputText,
      redactionCount: 0,
      redactionSummary: {
        aadhaar: 0,
        pan: 0,
        bankAccount: 0,
        ifsc: 0,
        otp: 0,
        phone: 0,
      },
      localRestoreMap: {},
      suspiciousNumberHashes,
      preservedHelplines: [],
      badgeText: enabled
        ? formatBadgeText(0)
        : "🔒 Client PII Privacy Shield disabled",
      enabled,
    };
  }

  // Record known public helplines present in the text so they remain unmasked
  const helplineRe = /\b(1930|112|100|101|102|108|181|1090|1091|1098|155260)\b/g;
  let helplineMatch: RegExpExecArray | null;
  while ((helplineMatch = helplineRe.exec(inputText)) !== null) {
    preservedHelplinesSet.add(helplineMatch[1]);
  }

  const urlRanges = collectUrlRanges(inputText);
  const candidates: CandidateMatch[] = [];

  // 1. PAN numbers: [A-Z]{5}[0-9]{4}[A-Z] (case-insensitive only when labeled PAN)
  const panRe = /\b([A-Za-z]{5}[0-9]{4}[A-Za-z])\b/g;
  let match: RegExpExecArray | null;
  while ((match = panRe.exec(inputText)) !== null) {
    const raw = match[1];
    const start = match.index;
    const end = start + raw.length;
    const before = inputText.slice(Math.max(0, start - 24), start);
    const isUpperPan = /^[A-Z]{5}[0-9]{4}[A-Z]$/.test(raw);
    const hasPanLabel = /\bpan\b[^a-z0-9]{0,16}$/i.test(before);
    if (isUpperPan || hasPanLabel) {
      candidates.push({
        start,
        end,
        category: "pan",
        original: raw,
        priority: 95,
      });
    }
  }

  // 2. IFSC codes: 4 letters + '0' + 6 alphanumeric (at least 1 digit unless IFSC-labeled)
  const ifscRe = /\b([A-Za-z]{4}0[A-Za-z0-9]{6})\b/g;
  while ((match = ifscRe.exec(inputText)) !== null) {
    const raw = match[1];
    const start = match.index;
    const end = start + raw.length;
    const before = inputText.slice(Math.max(0, start - 24), start);
    const isUpperIfsc = /^[A-Z]{4}0(?=[A-Z0-9]*\d)[A-Z0-9]{6}$/.test(raw);
    const hasIfscLabel = /\b(?:ifsc|bank|branch)\b[^a-z0-9]{0,16}$/i.test(before);
    if (isUpperIfsc || hasIfscLabel) {
      candidates.push({
        start,
        end,
        category: "ifsc",
        original: raw,
        priority: 92,
      });
    }
  }

  // 3. Aadhaar numbers (12 digits: contiguous or 4-4-4 space/hyphen delimited)
  const aadhaarRe = /(?:\d{4}[\s-]\d{4}[\s-]\d{4}|\d{12})/g;
  while ((match = aadhaarRe.exec(inputText)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;
    if (isDigitChar(inputText[start - 1]) || isDigitChar(inputText[end])) {
      continue;
    }

    const digits = raw.replace(/\D/g, "");
    if (digits.length !== 12) continue;

    const before = inputText.slice(Math.max(0, start - 45), start);
    const after = inputText.slice(end, Math.min(inputText.length, end + 25));

    const hasAadhaarContext =
      AADHAAR_CONTEXT_BEFORE_RE.test(before) ||
      AADHAAR_CONTEXT_AFTER_RE.test(after);
    const hasBankContext =
      BANK_CONTEXT_BEFORE_RE.test(before) ||
      BANK_CONTEXT_AFTER_RE.test(after);
    const startsValid = /^[2-9]/.test(digits);
    const verhoeffValid = startsValid && isValidVerhoeff(digits);

    if (
      (hasAadhaarContext && /^[1-9]/.test(digits)) ||
      (verhoeffValid && !hasBankContext)
    ) {
      candidates.push({
        start,
        end,
        category: "aadhaar",
        original: raw,
        priority: hasAadhaarContext ? 98 : 90,
      });
    }
  }

  // 4. Bank account numbers (9 to 18 digits)
  const bankGroupedRe = /\d(?:[\s-]?\d){8,17}/g;
  while ((match = bankGroupedRe.exec(inputText)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;
    if (isDigitChar(inputText[start - 1]) || isDigitChar(inputText[end])) {
      continue;
    }

    const digits = raw.replace(/\D/g, "");
    if (digits.length < 9 || digits.length > 18) continue;

    const before = inputText.slice(Math.max(0, start - 45), start);
    const after = inputText.slice(end, Math.min(inputText.length, end + 25));
    const hasBankContext =
      BANK_CONTEXT_BEFORE_RE.test(before) ||
      BANK_CONTEXT_AFTER_RE.test(after);
    const hasAadhaarContext =
      AADHAAR_CONTEXT_BEFORE_RE.test(before) ||
      AADHAAR_CONTEXT_AFTER_RE.test(after);

    if (hasAadhaarContext && digits.length === 12) continue;

    // Exclude +91/91/0 prefixed Indian mobile numbers unless explicitly labeled as bank account
    const looksLikeIndianMobileWithPrefix =
      (digits.length === 12 &&
        digits.startsWith("91") &&
        /^[6-9]/.test(digits.slice(2))) ||
      (digits.length === 11 &&
        digits.startsWith("0") &&
        /^[6-9]/.test(digits.slice(1))) ||
      (digits.length === 10 && /^[6-9]/.test(digits));

    const prevNonSpace = inputText.slice(Math.max(0, start - 2), start);
    const hasPlusPrefix = prevNonSpace.endsWith("+");

    if (hasBankContext && !hasPlusPrefix) {
      candidates.push({
        start,
        end,
        category: "bankAccount",
        original: raw,
        priority: 94,
      });
      continue;
    }

    // Without explicit bank context: catch contiguous 11 or 13-18 digit accounts outside URLs
    const isContiguous = /^\d+$/.test(raw);
    const insideUrl = isInsideRanges(start, end, urlRanges);
    if (
      isContiguous &&
      !insideUrl &&
      !looksLikeIndianMobileWithPrefix &&
      (digits.length === 11 || (digits.length >= 13 && digits.length <= 18))
    ) {
      candidates.push({
        start,
        end,
        category: "bankAccount",
        original: raw,
        priority: 70,
      });
    }
  }

  // 5. OTP codes (4 to 8 digits near OTP / verification keywords)
  const otpRe = /\d{4,8}/g;
  while ((match = otpRe.exec(inputText)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;
    if (
      !isWordBoundaryChar(inputText[start - 1]) ||
      !isWordBoundaryChar(inputText[end])
    ) {
      continue;
    }
    if (PRESERVED_PUBLIC_HELPLINES.has(raw)) {
      continue;
    }

    const before = inputText.slice(Math.max(0, start - 38), start);
    const after = inputText.slice(end, Math.min(inputText.length, end + 35));

    const hasOtpContext =
      OTP_CONTEXT_BEFORE_RE.test(before) || OTP_CONTEXT_AFTER_RE.test(after);
    if (!hasOtpContext) continue;

    // Avoid mistaking calendar years for OTP unless explicitly labeled OTP/PIN/CVV
    if (
      /^(19|20)\d{2}$/.test(raw) &&
      !/(?:otp|pin|cvv|passcode|code)\s*[:=-]?\s*$/i.test(before)
    ) {
      continue;
    }

    candidates.push({
      start,
      end,
      category: "otp",
      original: raw,
      priority: 88,
    });
  }

  // 6. Indian mobile numbers (+91 / 0 / 10-digit patterns)
  const phoneRe =
    /(?:\+91[\s-]?[6-9]\d{4}[\s-]?\d{5}|(?:\b91|\b0)[\s-]?[6-9]\d{4}[\s-]?\d{5}|[6-9]\d{4}[\s-]?\d{5})/g;
  while ((match = phoneRe.exec(inputText)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;

    if (isDigitChar(inputText[start - 1]) || isDigitChar(inputText[end])) {
      continue;
    }
    if (!isWordBoundaryChar(inputText[start - 1]) && raw[0] !== "+") {
      continue;
    }

    const digits = raw.replace(/\D/g, "");
    if (PRESERVED_PUBLIC_HELPLINES.has(digits)) {
      continue;
    }

    const before = inputText.slice(Math.max(0, start - 35), start);
    if (BANK_CONTEXT_BEFORE_RE.test(before) && raw[0] !== "+") {
      continue;
    }

    const isExplicitPhoneContext = SENDER_CONTEXT_BEFORE_RE.test(before);
    const phoneRole: SuspiciousNumberHash["role"] = isExplicitPhoneContext
      ? "callback_or_contact"
      : "mentioned";

    candidates.push({
      start,
      end,
      category: "phone",
      original: raw,
      priority: isExplicitPhoneContext ? 93 : 85,
      phoneRole,
    });
  }

  // Resolve overlapping spans deterministically (higher priority, then earlier, then longer)
  const sorted = [...candidates].sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    if (a.start !== b.start) return a.start - b.start;
    return b.end - a.end - (a.end - a.start);
  });

  const accepted: CandidateMatch[] = [];
  for (const item of sorted) {
    const overlaps = accepted.some(
      (existing) => item.start < existing.end && item.end > existing.start,
    );
    if (!overlaps) {
      accepted.push(item);
    }
  }

  // Sort left-to-right for deterministic sequential token numbering
  accepted.sort((a, b) => a.start - b.start);

  const counters: Record<PiiCategory, number> = {
    aadhaar: 0,
    pan: 0,
    bankAccount: 0,
    ifsc: 0,
    otp: 0,
    phone: 0,
  };
  const redactionSummary: RedactionSummary = {
    aadhaar: 0,
    pan: 0,
    bankAccount: 0,
    ifsc: 0,
    otp: 0,
    phone: 0,
  };

  const valueToToken = new Map<string, string>();
  const localRestoreMap: Record<string, string> = {};
  const seenPhoneHashes = new Set<string>();

  let result = "";
  let cursor = 0;

  for (const item of accepted) {
    result += inputText.slice(cursor, item.start);
    const cacheKey = `${item.category}::${item.original}`;
    let token = valueToToken.get(cacheKey);
    if (!token) {
      counters[item.category] += 1;
      token = `[${TOKEN_PREFIX[item.category]}_${counters[item.category]}]`;
      valueToToken.set(cacheKey, token);
      localRestoreMap[token] = item.original;

      if (item.category === "phone") {
        const hash = hashSuspiciousPhoneNumber(item.original);
        if (!seenPhoneHashes.has(hash)) {
          seenPhoneHashes.add(hash);
          suspiciousNumberHashes.push({
            token,
            hash,
            role: item.phoneRole ?? "mentioned",
          });
        }
      }
    }

    redactionSummary[item.category] += 1;
    result += token;
    cursor = item.end;
  }

  result += inputText.slice(cursor);

  if (options.senderNumber && options.senderNumber.trim().length > 0) {
    const senderDigits = options.senderNumber.replace(/\D/g, "");
    if (
      senderDigits.length >= 7 &&
      !PRESERVED_PUBLIC_HELPLINES.has(senderDigits)
    ) {
      const senderHash = hashSuspiciousPhoneNumber(options.senderNumber);
      if (!seenPhoneHashes.has(senderHash)) {
        seenPhoneHashes.add(senderHash);
        suspiciousNumberHashes.push({
          token: "[SENDER_METADATA_HASH]",
          hash: senderHash,
          role: "sender",
        });
      }
    }
  }

  const redactionCount = accepted.length;

  return {
    sanitizedText: result,
    redactionCount,
    redactionSummary,
    localRestoreMap,
    suspiciousNumberHashes,
    preservedHelplines: Array.from(preservedHelplinesSet),
    badgeText: formatBadgeText(redactionCount),
    enabled: true,
  };
}

/**
 * Restores locally masked tokens back to original PII values strictly inside browser memory.
 */
export function restoreMaskedPII(
  maskedText: string,
  localRestoreMap: Record<string, string>,
): string {
  let restored = maskedText;
  for (const [token, original] of Object.entries(localRestoreMap)) {
    restored = restored.split(token).join(original);
  }
  return restored;
}
