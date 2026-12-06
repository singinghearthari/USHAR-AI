import jsQR from "jsqr";

export type UpiQrErrorCode =
  | "EMPTY_IMAGE"
  | "UNSUPPORTED_ENVIRONMENT"
  | "IMAGE_DECODE_FAILED"
  | "QR_NOT_FOUND"
  | "EMPTY_PAYLOAD";

export interface UpiQrError {
  code: UpiQrErrorCode;
  message: string;
}

export interface UpiParsedFields {
  scheme: "pay" | "collect" | "mandate" | "unknown";
  pa: string | null;
  pn: string | null;
  am: string | null;
  amountInr: number | null;
  cu: string | null;
  mc: string | null;
  mode: string | null;
  orgid: string | null;
  tn: string | null;
  tr: string | null;
  tid: string | null;
  mam: string | null;
  sign: string | null;
  recur: string | null;
}

export type UpiPayloadCategory =
  | "UPI_PAY"
  | "UPI_COLLECT"
  | "UPI_MANDATE"
  | "NON_UPI_URL"
  | "NON_UPI_TEXT";

export interface UpiInspectionData {
  rawPayload: string;
  payloadCategory: UpiPayloadCategory;
  fields: UpiParsedFields | null;
  vpaHandle: string | null;
  isLikelyPersonalP2PVpa: boolean;
  hasVerifiedMerchantCode: boolean;
  isCollectTrap: boolean;
  isMandateTrap: boolean;
  hasRefundOrLureKeywords: boolean;
  matchedLureKeywords: string[];
  riskLevel: "SAFE" | "SUSPICIOUS" | "HIGH_RISK_SCAM";
  riskScore: number;
  warnings: string[];
  recommendedGuidance: string;
}

export type UpiInspectionResult =
  | { ok: true; data: UpiInspectionData }
  | { ok: false; error: UpiQrError };

const PERSONAL_P2P_HANDLES = new Set([
  "okicici",
  "okaxis",
  "okhdfcbank",
  "oksbi",
  "ybl",
  "ibl",
  "axl",
  "paytm",
  "apl",
  "upi",
  "icici",
  "sbi",
  "hdfcbank",
  "axisbank",
  "kotak",
  "indus",
  "waicici",
  "wahdfcbank",
  "wasbi",
  "fam",
  "slice",
  "jupiteraxis",
  "ptyes",
  "ptaxis",
  "ptsbi",
  "pthdfc",
  "naviaxis",
]);

const REFUND_AND_LURE_KEYWORDS = [
  "refund",
  "cashback",
  "reward",
  "prize",
  "lottery",
  "claim",
  "receive",
  "credit",
  "bonus",
  "courier",
  "india post",
  "indiapost",
  "delhivery",
  "bluedart",
  "fedex",
  "dhl",
  "rto",
  "challan",
  "kyc",
  "customs",
  "electricity",
  "tangedco",
  "bescom",
  "merchant",
  "olx",
  "quikr",
  "army",
  "official",
  "support",
];

function extractVpaHandle(pa: string | null): string | null {
  if (!pa) return null;
  const atIndex = pa.lastIndexOf("@");
  if (atIndex === -1 || atIndex === pa.length - 1) return null;
  return pa.slice(atIndex + 1).trim().toLowerCase();
}

function isPersonalVpa(pa: string | null, handle: string | null): boolean {
  if (!pa || !handle) return false;
  if (PERSONAL_P2P_HANDLES.has(handle)) {
    return true;
  }
  const localPart = pa.slice(0, pa.lastIndexOf("@")).trim();
  // Mobile-number-based VPAs (e.g., 9876543210@ybl or 919876543210@okicici) are P2P
  if (/^(?:91)?[6-9]\d{9}$/.test(localPart)) {
    return true;
  }
  return false;
}

/**
 * Decodes raw QR code string payload from an RGBA pixel buffer using jsQR.
 */
export function decodeQrFromRgba(
  rgbaData: Uint8ClampedArray,
  width: number,
  height: number,
):
  | { ok: true; rawPayload: string }
  | { ok: false; error: UpiQrError } {
  if (!rgbaData || rgbaData.length === 0 || width <= 0 || height <= 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_IMAGE",
        message: "Provided image pixel buffer is empty or has invalid dimensions.",
      },
    };
  }

  if (rgbaData.length < width * height * 4) {
    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message: `RGBA buffer length (${rgbaData.length}) does not match ${width}x${height}x4.`,
      },
    };
  }

  try {
    const decoded = jsQR(rgbaData, width, height, {
      inversionAttempts: "attemptBoth",
    });
    if (!decoded || !decoded.data || !decoded.data.trim()) {
      return {
        ok: false,
        error: {
          code: "QR_NOT_FOUND",
          message: "No readable QR code was detected inside the uploaded image.",
        },
      };
    }
    return { ok: true, rawPayload: decoded.data.trim() };
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message:
          err instanceof Error
            ? `QR decoding failed: ${err.message}`
            : "QR decoding failed.",
      },
    };
  }
}

/**
 * Browser-native QR image decoder using createImageBitmap + Canvas + jsQR.
 */
export async function inspectUpiQrBlobInBrowser(
  blob: Blob,
): Promise<UpiInspectionResult> {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return {
      ok: false,
      error: {
        code: "UNSUPPORTED_ENVIRONMENT",
        message:
          "inspectUpiQrBlobInBrowser requires a browser DOM/Canvas environment.",
      },
    };
  }

  if (!blob || blob.size === 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_IMAGE",
        message: "Uploaded QR image file is empty.",
      },
    };
  }

  try {
    const bitmap = await createImageBitmap(blob);
    const canvas = document.createElement("canvas");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      bitmap.close();
      return {
        ok: false,
        error: {
          code: "IMAGE_DECODE_FAILED",
          message: "Unable to initialize 2D canvas context for QR decoding.",
        },
      };
    }

    ctx.drawImage(bitmap, 0, 0);
    bitmap.close();
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return inspectUpiQrRgba(imageData.data, imageData.width, imageData.height);
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message:
          err instanceof Error
            ? `Failed to decode QR image in browser: ${err.message}`
            : "Failed to decode QR image in browser.",
      },
    };
  }
}

/**
 * Decodes an RGBA buffer and evaluates its UPI / URL payload for fraud traps.
 */
export function inspectUpiQrRgba(
  rgbaData: Uint8ClampedArray,
  width: number,
  height: number,
): UpiInspectionResult {
  const qrRes = decodeQrFromRgba(rgbaData, width, height);
  if (!qrRes.ok) {
    return qrRes;
  }
  return inspectUpiPayload(qrRes.rawPayload);
}

/**
 * Parses a raw QR payload string (`upi://pay?...`, `upi://collect?...`, or non-UPI URL)
 * and evaluates P2P collect traps, missing merchant category codes (`mc`), and refund lures.
 */
export function inspectUpiPayload(rawPayloadInput: string): UpiInspectionResult {
  const rawPayload = rawPayloadInput.trim();
  if (!rawPayload) {
    return {
      ok: false,
      error: {
        code: "EMPTY_PAYLOAD",
        message: "QR payload string is empty.",
      },
    };
  }

  const lower = rawPayload.toLowerCase();
  if (!lower.startsWith("upi://")) {
    const isHttpUrl =
      lower.startsWith("http://") || lower.startsWith("https://");
    return {
      ok: true,
      data: {
        rawPayload,
        payloadCategory: isHttpUrl ? "NON_UPI_URL" : "NON_UPI_TEXT",
        fields: null,
        vpaHandle: null,
        isLikelyPersonalP2PVpa: false,
        hasVerifiedMerchantCode: false,
        isCollectTrap: false,
        isMandateTrap: false,
        hasRefundOrLureKeywords: false,
        matchedLureKeywords: [],
        riskLevel: isHttpUrl ? "SUSPICIOUS" : "SAFE",
        riskScore: isHttpUrl ? 55 : 10,
        warnings: isHttpUrl
          ? [
              "QR code contains an external web URL instead of a standard upi://pay URI — inspect link via Safe Peek / Safe Browsing before opening.",
            ]
          : ["QR payload is plain text, not a UPI payment URI."],
        recommendedGuidance: isHttpUrl
          ? "Do not open QR-embedded URLs directly; inspect the destination URL first."
          : "Verify this QR text content manually before acting on it.",
      },
    };
  }

  const withoutScheme = rawPayload.slice("upi://".length);
  const queryStart = withoutScheme.indexOf("?");
  const actionRaw = (
    queryStart === -1 ? withoutScheme : withoutScheme.slice(0, queryStart)
  )
    .trim()
    .toLowerCase();
  const queryString =
    queryStart === -1 ? "" : withoutScheme.slice(queryStart + 1);

  const params = new URLSearchParams(queryString);
  const getParam = (key: string): string | null => {
    for (const [k, v] of params.entries()) {
      if (k.toLowerCase() === key) {
        const trimmedVal = v.trim();
        return trimmedVal.length > 0 ? trimmedVal : null;
      }
    }
    return null;
  };

  const scheme: UpiParsedFields["scheme"] =
    actionRaw === "pay"
      ? "pay"
      : actionRaw === "collect"
        ? "collect"
        : actionRaw === "mandate"
          ? "mandate"
          : "unknown";

  const pa = getParam("pa");
  const pn = getParam("pn");
  const am = getParam("am");
  const cu = getParam("cu");
  const mc = getParam("mc");
  const mode = getParam("mode");
  const orgid = getParam("orgid");
  const tn = getParam("tn");
  const tr = getParam("tr");
  const tid = getParam("tid");
  const mam = getParam("mam");
  const sign = getParam("sign");
  const recur = getParam("recur");

  const parsedAmount = am !== null ? Number.parseFloat(am) : Number.NaN;
  const amountInr =
    Number.isFinite(parsedAmount) && parsedAmount >= 0 ? parsedAmount : null;

  const fields: UpiParsedFields = {
    scheme,
    pa,
    pn,
    am,
    amountInr,
    cu,
    mc,
    mode,
    orgid,
    tn,
    tr,
    tid,
    mam,
    sign,
    recur,
  };

  const vpaHandle = extractVpaHandle(pa);
  const isLikelyPersonalP2PVpa = isPersonalVpa(pa, vpaHandle);
  const hasVerifiedMerchantCode =
    Boolean(mc) && /^\d{4}$/.test(mc ?? "") && mc !== "0000";

  const isCollectTrap =
    scheme === "collect" ||
    Boolean(tn && /\bcollect\b/i.test(tn)) ||
    Boolean(pn && /\bcollect\b/i.test(pn));
  const isMandateTrap =
    scheme === "mandate" ||
    mode === "04" ||
    Boolean(recur);

  const searchableText = [pa ?? "", pn ?? "", tn ?? ""].join(" ").toLowerCase();
  const matchedLureKeywords = REFUND_AND_LURE_KEYWORDS.filter((kw) =>
    searchableText.includes(kw),
  );
  const hasRefundOrLureKeywords = matchedLureKeywords.length > 0;

  const warnings: string[] = [];
  let riskScore = 10;

  if (!pa || !/^[^@\s]+@[^@\s]+$/.test(pa)) {
    warnings.push(
      "Malformed or missing Payee VPA (`pa`) parameter in UPI QR URI.",
    );
    riskScore += 35;
  }

  if (isCollectTrap) {
    warnings.push(
      "CRITICAL: UPI Collect trap detected (`upi://collect`). Approving this request debits money from your bank account.",
    );
    riskScore += 65;
  }

  if (isMandateTrap) {
    warnings.push(
      "UPI AutoPay / Mandate parameters detected (`upi://mandate` or `mode=04`/`recur`), which can authorize recurring debits.",
    );
    riskScore += 45;
  }

  if (hasRefundOrLureKeywords) {
    warnings.push(
      `Refund/lure terminology detected (${matchedLureKeywords.join(", ")}): scanning a UPI QR NEVER credits money to you—it always debits your account.`,
    );
    riskScore += 45;
  }

  if (!hasVerifiedMerchantCode) {
    if (hasRefundOrLureKeywords || (pn && /\b(?:ltd|pvt|corp|govt|bank|store|mart|service)\b/i.test(pn))) {
      warnings.push(
        `Missing or zero Merchant Category Code (\`mc=${mc ?? "missing"}\`) on a supposed merchant/refund QR — likely a personal P2P VPA impersonation trap.`,
      );
      riskScore += 30;
    } else {
      warnings.push(
        `Merchant Category Code (\`mc\`) is ${mc === "0000" ? "0000 (unregistered P2P)" : "missing"} — verify the payee name "${pn ?? "Unknown"}" before paying.`,
      );
      riskScore += 15;
    }
  }

  if (isLikelyPersonalP2PVpa && hasRefundOrLureKeywords) {
    warnings.push(
      `Payee VPA "${pa}" uses a personal P2P handle (@${vpaHandle}) while claiming a refund, cashback, or official service.`,
    );
    riskScore += 25;
  } else if (isLikelyPersonalP2PVpa && !hasVerifiedMerchantCode) {
    warnings.push(
      `Payee VPA "${pa}" resolves to a personal P2P account (@${vpaHandle}), not a verified business merchant.`,
    );
    riskScore += 10;
  }

  if (amountInr !== null && amountInr > 0 && hasRefundOrLureKeywords) {
    warnings.push(
      `Pre-filled debit amount of ₹${amountInr.toLocaleString("en-IN")} embedded inside a supposed refund/reward QR.`,
    );
    riskScore += 20;
  }

  if (cu && cu.toUpperCase() !== "INR") {
    warnings.push(`Unexpected currency code "${cu}" (expected INR).`);
    riskScore += 15;
  }

  riskScore = Math.min(100, Math.max(0, riskScore));

  const riskLevel: UpiInspectionData["riskLevel"] =
    riskScore >= 70
      ? "HIGH_RISK_SCAM"
      : riskScore >= 35
        ? "SUSPICIOUS"
        : "SAFE";

  const payloadCategory: UpiPayloadCategory =
    scheme === "collect"
      ? "UPI_COLLECT"
      : scheme === "mandate"
        ? "UPI_MANDATE"
        : "UPI_PAY";

  const recommendedGuidance =
    riskLevel === "HIGH_RISK_SCAM"
      ? `DO NOT SCAN OR ENTER YOUR UPI PIN. You never scan a QR code or approve a request to receive refunds, cashback, or courier reimbursements. True payee VPA: ${pa ?? "unknown"}.`
      : riskLevel === "SUSPICIOUS"
        ? `Confirm true Payee Name (${pn ?? "Unknown"}) and VPA (${pa ?? "Unknown"}) independently before authorizing any payment.`
        : `Payee VPA ${pa ?? "unknown"} (${pn ?? "Unlabelled"}) inspected. Confirm payee identity and amount before entering UPI PIN.`;

  return {
    ok: true,
    data: {
      rawPayload,
      payloadCategory,
      fields,
      vpaHandle,
      isLikelyPersonalP2PVpa,
      hasVerifiedMerchantCode,
      isCollectTrap,
      isMandateTrap,
      hasRefundOrLureKeywords,
      matchedLureKeywords,
      riskLevel,
      riskScore,
      warnings,
      recommendedGuidance,
    },
  };
}
