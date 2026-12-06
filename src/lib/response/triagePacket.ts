import type { ScanVerdictResult } from "@/lib/ai/huntingOrchestrator";
import { restoreMaskedPII } from "@/lib/privacy/piiMasker";

export interface TriageDiagnosticAnswers {
  /** Q1: Did you share an OTP, PIN, or banking password? */
  sharedOtpOrPin: boolean;
  /** Q2: Did you install an .apk file or remote-access app (AnyDesk/TeamViewer/RustDesk)? */
  installedApkOrRemoteApp: boolean;
  /** Q3: Was money debited or a UPI mandate approved? */
  moneyDebitedOrMandateApproved: boolean;
}

export interface ExtractedScamEntities {
  scammerPhones: string[];
  scammerUpiIds: string[];
  maliciousUrls: string[];
  apkPackages: string[];
  incidentTimestampIso: string;
  chakshuDeadlineIso: string;
  scamCategory: string;
  summaryExcerpt: string;
}

export interface TriageCopyField {
  id: string;
  label: string;
  value: string;
}

export interface TriagePacketResult {
  route: "CHAKSHU" | "CYBERCRIME_1930";
  urgencyBadge: string;
  portalName: string;
  portalUrl: string;
  helplineNumber: string | null;
  reportingWindowNote: string;
  entities: ExtractedScamEntities;
  copyFields: TriageCopyField[];
  actionSteps: string[];
  rbiOmbudsmanGuidance: string[] | null;
  plainTextReport: string;
}

const HELPLINE_EXCLUSIONS = new Set([
  "1930",
  "112",
  "100",
  "101",
  "102",
  "108",
  "14448",
  "181",
  "1091",
  "1098",
  "155260",
]);

/**
 * Extracts scammer phone numbers, UPI VPAs, URLs, and APK packages from a scan verdict
 * (optionally restoring locally masked indicators strictly in browser memory).
 */
export function extractScamEntitiesFromScan(
  scan: Partial<ScanVerdictResult> | null | undefined,
  options: {
    rawFallbackText?: string;
    localRestoreMap?: Record<string, string>;
    incidentTimestampIso?: string;
  } = {},
): ExtractedScamEntities {
  const incidentIso = options.incidentTimestampIso ?? new Date().toISOString();
  const deadlineMs = Date.parse(incidentIso) + 30 * 86_400_000;
  const chakshuDeadlineIso = new Date(deadlineMs).toISOString();

  const basePayload =
    scan?.maskedPayload || options.rawFallbackText || "";
  const searchableText = options.localRestoreMap
    ? restoreMaskedPII(basePayload, options.localRestoreMap)
    : basePayload;

  const phones = new Set<string>();
  const upis = new Set<string>();
  const urls = new Set<string>();
  const apks = new Set<string>();

  // Extract from structured Phase 3 forensic modules when available
  const urlData = scan?.forensics?.url;
  if (urlData?.ok) {
    urls.add(urlData.data.inputUrl);
    urls.add(urlData.data.finalUrl);
  }

  const qrData = scan?.forensics?.qr;
  if (qrData?.ok) {
    if (qrData.data.fields?.pa) {
      upis.add(qrData.data.fields.pa);
    }
    if (qrData.data.payloadCategory === "NON_UPI_URL") {
      urls.add(qrData.data.rawPayload);
    }
  }

  const apkData = scan?.forensics?.apk;
  if (apkData?.ok && apkData.data.packageName) {
    apks.add(apkData.data.packageName);
  }

  // Extract from payload text
  const urlMatches = searchableText.match(/https?:\/\/[^\s<>"')]+/gi) ?? [];
  for (const u of urlMatches) {
    urls.add(u.replace(/[.,;!?]+$/, ""));
  }

  const upiMatches =
    searchableText.match(/\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}\b/g) ?? [];
  for (const vpa of upiMatches) {
    // Exclude standard email TLD domains unless paired with known UPI handles
    const domainPart = vpa.split("@")[1]?.toLowerCase() ?? "";
    if (!domainPart.includes(".")) {
      upis.add(vpa);
    }
  }

  const phoneMatches =
    searchableText.match(
      /(?:\+91[\s-]?[6-9]\d{4}[\s-]?\d{5}|(?:\b91|\b0)?[\s-]?[6-9]\d{9}\b|\[PHONE_REDACTED_\d+\])/g,
    ) ?? [];
  for (const p of phoneMatches) {
    const cleaned = p.trim();
    const digits = cleaned.replace(/\D/g, "");
    if (!HELPLINE_EXCLUSIONS.has(digits)) {
      phones.add(cleaned);
    }
  }

  const apkMatches =
    searchableText.match(/\b[A-Za-z0-9_.-]+\.apk\b/gi) ?? [];
  for (const a of apkMatches) {
    apks.add(a);
  }

  return {
    scammerPhones: Array.from(phones),
    scammerUpiIds: Array.from(upis),
    maliciousUrls: Array.from(urls),
    apkPackages: Array.from(apks),
    incidentTimestampIso: incidentIso,
    chakshuDeadlineIso,
    scamCategory: scan?.scamCategory || "Suspected Digital Fraud",
    summaryExcerpt: searchableText.slice(0, 320),
  };
}

/**
 * Generates either a DoT Sanchar Saathi Chakshu report (no financial loss)
 * or a Golden-Hour 1930 Cybercrime & RBI Ombudsman freeze packet (compromise/loss).
 */
export function buildTriagePacket(
  answers: TriageDiagnosticAnswers,
  scan: Partial<ScanVerdictResult> | null | undefined,
  options: {
    rawFallbackText?: string;
    localRestoreMap?: Record<string, string>;
    incidentTimestampIso?: string;
  } = {},
): TriagePacketResult {
  const entities = extractScamEntitiesFromScan(scan, options);
  const isCompromisedOrLoss =
    answers.sharedOtpOrPin ||
    answers.installedApkOrRemoteApp ||
    answers.moneyDebitedOrMandateApproved;

  const formattedTime = new Date(entities.incidentTimestampIso).toLocaleString(
    "en-IN",
    { timeZone: "Asia/Kolkata", hour12: true },
  );
  const formattedDeadline = new Date(
    entities.chakshuDeadlineIso,
  ).toLocaleDateString("en-IN", { timeZone: "Asia/Kolkata" });

  if (!isCompromisedOrLoss) {
    const copyFields: TriageCopyField[] = [
      {
        id: "chakshu_portal",
        label: "Official Portal URL",
        value: "https://sancharsaathi.gov.in/sfc",
      },
      {
        id: "chakshu_category",
        label: "Suspected Fraud Category",
        value: entities.scamCategory,
      },
      {
        id: "chakshu_sender",
        label: "Fraudster Phone / WhatsApp Header",
        value:
          entities.scammerPhones.join(", ") ||
          "Not present in text — paste caller/sender number on Chakshu",
      },
      {
        id: "chakshu_timestamp",
        label: "Communication Timestamp (IST)",
        value: `${formattedTime} (Report valid until ${formattedDeadline} — 30-day window)`,
      },
      {
        id: "chakshu_indicators",
        label: "Extracted URLs / UPI VPAs",
        value:
          [...entities.maliciousUrls, ...entities.scammerUpiIds].join(", ") ||
          "None extracted",
      },
      {
        id: "chakshu_summary",
        label: "Incident Description",
        value: `Attempted ${entities.scamCategory} detected by USHAR AI (no money lost). Content excerpt: ${entities.summaryExcerpt || "N/A"}`,
      },
    ];

    const actionSteps = [
      "Open https://sancharsaathi.gov.in/sfc (Chakshu — Report Suspected Fraud Communications) within 30 days of receiving the message/call.",
      "Attach a screenshot of the SMS, WhatsApp thread, or call log showing the sender number/header.",
      "Do NOT reply to the scammer or click any links; block and delete the thread after submitting on Chakshu.",
    ];

    const plainTextReport = [
      "=== USHAR AI — SANCHAR SAATHI CHAKSHU REPORT PACKET ===",
      "Route: CHAKSHU (Attempted Scam — No Financial Loss / Compromise)",
      ...copyFields.map((f) => `${f.label}: ${f.value}`),
      "",
      "Recommended Steps:",
      ...actionSteps.map((s, idx) => `${idx + 1}. ${s}`),
    ].join("\n");

    return {
      route: "CHAKSHU",
      urgencyBadge: "REPORT WITHIN 30 DAYS (NO LOSS)",
      portalName: "DoT Sanchar Saathi Chakshu",
      portalUrl: "https://sancharsaathi.gov.in/sfc",
      helplineNumber: null,
      reportingWindowNote: `Valid for 30 days from receipt (deadline: ${formattedDeadline}) to help DoT disconnect fraudster telecom numbers.`,
      entities,
      copyFields,
      actionSteps,
      rbiOmbudsmanGuidance: null,
      plainTextReport,
    };
  }

  // Financial Loss / Compromise -> 1930 Golden-Hour Freeze Packet
  const copyFields: TriageCopyField[] = [
    {
      id: "cyber_helpline",
      label: "Emergency Helpline & Portal",
      value: "Call 1930 Immediately | File Online: https://cybercrime.gov.in",
    },
    {
      id: "cyber_category",
      label: "Incident Classification",
      value: entities.scamCategory,
    },
    {
      id: "cyber_upi",
      label: "Suspected Scammer UPI ID(s)",
      value: entities.scammerUpiIds.join(", ") || "None extracted — add from UPI app history",
    },
    {
      id: "cyber_phones",
      label: "Scammer Phone Number(s)",
      value: entities.scammerPhones.join(", ") || "None extracted — add from call log/SMS",
    },
    {
      id: "cyber_urls",
      label: "Phishing URL(s) / APK Package(s)",
      value:
        [...entities.maliciousUrls, ...entities.apkPackages].join(", ") ||
        "None extracted",
    },
    {
      id: "cyber_flags",
      label: "Compromise Assessment",
      value: [
        answers.sharedOtpOrPin ? "OTP/PIN/Password Shared" : null,
        answers.installedApkOrRemoteApp
          ? "Malicious APK / Remote-Access App Installed"
          : null,
        answers.moneyDebitedOrMandateApproved
          ? "Unauthorized Debit / UPI Mandate Approved"
          : null,
      ]
        .filter(Boolean)
        .join(" | "),
    },
    {
      id: "cyber_time",
      label: "Incident Timestamp (IST)",
      value: formattedTime,
    },
  ];

  const actionSteps: string[] = [
    "GOLDEN HOUR ACTION: Dial 1930 right now (and register at https://cybercrime.gov.in) to freeze trailing funds across beneficiary bank accounts.",
  ];

  if (answers.installedApkOrRemoteApp) {
    actionSteps.push(
      "DEVICE ISOLATION: Turn on Airplane Mode / turn off Wi-Fi & Mobile Data immediately to stop live remote-access or SMS OTP exfiltration.",
      "UNINSTALL & REVOKE: Remove any side-loaded .apk, AnyDesk, TeamViewer, or RustDesk app and disable Accessibility permissions from a safe offline state.",
    );
  }
  if (answers.sharedOtpOrPin) {
    actionSteps.push(
      "CREDENTIAL LOCKDOWN: Call your bank's official 24x7 fraud desk to freeze net-banking/cards and reset UPI PIN/passwords from a SEPARATE clean device.",
    );
  }
  if (answers.moneyDebitedOrMandateApproved) {
    actionSteps.push(
      "MANDATE & UTR EVIDENCE: Open your UPI app -> Autopay/Mandates to revoke active mandates, and keep UTR / 12-digit transaction reference numbers ready for 1930.",
    );
  }

  const rbiOmbudsmanGuidance = [
    "Report unauthorized electronic transactions to your bank in writing within 3 working days under RBI Customer Liability Guidelines.",
    "Save the bank complaint acknowledgement number and 1930 Cybercrime acknowledgement receipt.",
    "If the bank fails to resolve or compensate within 30 days, escalate to the RBI Integrated Ombudsman at https://cms.rbi.org.in (Toll-Free Helpline: 14448).",
  ];

  const plainTextReport = [
    "=== USHAR AI — GOLDEN-HOUR 1930 CYBERCRIME FREEZE PACKET ===",
    "Route: CYBERCRIME_1930 (Active Compromise / Financial Loss)",
    ...copyFields.map((f) => `${f.label}: ${f.value}`),
    "",
    "Immediate Containment & Bank Freeze Steps:",
    ...actionSteps.map((s, idx) => `${idx + 1}. ${s}`),
    "",
    "RBI Integrated Ombudsman Escalation:",
    ...rbiOmbudsmanGuidance.map((s, idx) => `${idx + 1}. ${s}`),
  ].join("\n");

  return {
    route: "CYBERCRIME_1930",
    urgencyBadge: "GOLDEN-HOUR CRITICAL EMERGENCY",
    portalName: "1930 Cybercrime Helpline & I4C Portal",
    portalUrl: "https://cybercrime.gov.in",
    helplineNumber: "1930",
    reportingWindowNote:
      "Report within the Golden Hour (first 60-120 minutes) so 1930 nodal officers can place an immediate lien on scammer accounts.",
    entities,
    copyFields,
    actionSteps,
    rbiOmbudsmanGuidance,
    plainTextReport,
  };
}

function escapePdfText(text: string): string {
  // Convert non-ASCII characters cleanly to ASCII fallback for standard PDF Helvetica Type1 font
  const asciiSafe = text.replace(/[^\x20-\x7e]/g, " ");
  return asciiSafe
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapLine(line: string, maxChars = 88): string[] {
  if (line.length <= maxChars) return [line];
  const words = line.split(/\s+/);
  const out: string[] = [];
  let current = "";
  for (const w of words) {
    if (!current) {
      current = w;
    } else if (current.length + 1 + w.length <= maxChars) {
      current += ` ${w}`;
    } else {
      out.push(current);
      current = w;
    }
  }
  if (current) out.push(current);
  return out.length > 0 ? out : [line.slice(0, maxChars)];
}

/**
 * Generates a valid binary %PDF-1.4 document for offline filing/printing of
 * Chakshu or 1930 Cybercrime emergency packets without external PDF dependencies.
 */
export function generateTriagePacketPdfBytes(
  packet: TriagePacketResult,
): Uint8Array {
  const rawLines = packet.plainTextReport.split(/\r?\n/);
  const wrappedLines: string[] = [];
  for (const line of rawLines) {
    if (!line.trim()) {
      wrappedLines.push("");
    } else {
      wrappedLines.push(...wrapLine(line, 88));
    }
  }

  // Split across pages (48 lines per page)
  const linesPerPage = 48;
  const pages: string[][] = [];
  for (let i = 0; i < wrappedLines.length; i += linesPerPage) {
    pages.push(wrappedLines.slice(i, i + linesPerPage));
  }
  if (pages.length === 0) pages.push(["USHAR AI Triage Report"]);

  const objects: string[] = [];
  const addObj = (body: string): number => {
    objects.push(body);
    return objects.length;
  };

  // Object 1: Catalog (placeholder updated after pages)
  const catalogId = addObj("");
  // Object 2: Pages (placeholder)
  const pagesId = addObj("");
  // Object 3: Font Helvetica
  const fontId = addObj(
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  );

  const pageIds: number[] = [];
  for (const pageLines of pages) {
    const contentCmds: string[] = [
      "BT",
      "/F1 10 Tf",
      "45 755 Td",
      "14 TL",
    ];
    for (let idx = 0; idx < pageLines.length; idx++) {
      const escaped = escapePdfText(pageLines[idx]);
      if (idx === 0) {
        contentCmds.push(`(${escaped}) Tj`);
      } else {
        contentCmds.push(`T* (${escaped}) Tj`);
      }
    }
    contentCmds.push("ET");
    const streamStr = contentCmds.join("\n");
    const contentId = addObj(
      `<< /Length ${streamStr.length} >>\nstream\n${streamStr}\nendstream`,
    );
    const pageId = addObj(
      `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${fontId} 0 R >> >> /Contents ${contentId} 0 R >>`,
    );
    pageIds.push(pageId);
  }

  objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objects[pagesId - 1] =
    `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }

  const xrefStart = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefStart}\n%%EOF`;

  return new TextEncoder().encode(pdf);
}
