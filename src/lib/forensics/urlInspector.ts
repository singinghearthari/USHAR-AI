import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { getServerEnv } from "@/lib/env";
import { sanitizeUntrustedInput } from "@/lib/security/saifSanitizer";

if (typeof window !== "undefined") {
  throw new Error("urlInspector must only be imported in a server runtime.");
}

export type UrlErrorCode =
  | "INVALID_URL"
  | "UNSUPPORTED_SCHEME"
  | "SSRF_BLOCKED"
  | "DNS_RESOLUTION_FAILED"
  | "REDIRECT_LIMIT_EXCEEDED"
  | "FETCH_ERROR";

export interface UrlInspectionError {
  code: UrlErrorCode;
  message: string;
  targetUrl: string;
}

export interface RedirectHop {
  hop: number;
  url: string;
  method: "HEAD" | "GET";
  statusCode: number;
  location: string | null;
  resolvedIp: string;
}

export interface SafeBrowsingThreatMatch {
  url: string;
  threatTypes: string[];
}

export interface SafeBrowsingReport {
  checked: boolean;
  flagged: boolean;
  matches: SafeBrowsingThreatMatch[];
  error?: string;
}

export interface TyposquattingReport {
  isOfficialTrustedDomain: boolean;
  matchedOfficialDomain: string | null;
  closestDomain: string;
  levenshteinDistance: number;
  isLookalikeSuspect: boolean;
  brandKeywordImpersonation: string | null;
  reason: string;
}

export interface TlsCertificateReport {
  checked: boolean;
  authorized: boolean;
  authorizationError: string | null;
  subjectCn: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  isExpired: boolean;
  isSelfSigned: boolean;
  fingerprint256: string | null;
  error?: string;
}

export interface SafePeekFormSummary {
  actionUrl: string | null;
  method: string;
  hasPasswordField: boolean;
  hasOtpOrPinField: boolean;
  hasFinancialField: boolean;
  submitsToExternalDomain: boolean;
}

export interface SafePeekReport {
  inspected: boolean;
  contentType: string | null;
  pageTitle: string | null;
  forms: SafePeekFormSummary[];
  externalScriptDomains: string[];
  saifInjectionDetected: boolean;
  saifBlockedPatterns: string[];
  saifSeverity: "clear" | "amber" | "red";
  truncated: boolean;
}

export interface UrlInspectionData {
  inputUrl: string;
  finalUrl: string;
  isShortenedInput: boolean;
  redirectHops: RedirectHop[];
  safeBrowsing: SafeBrowsingReport;
  typosquatting: TyposquattingReport;
  tlsCertificate: TlsCertificateReport;
  safePeek: SafePeekReport;
  riskSignals: string[];
}

export type UrlInspectionResult =
  | { ok: true; data: UrlInspectionData }
  | { ok: false; error: UrlInspectionError };

const MAX_REDIRECT_HOPS = 8;
const HOP_TIMEOUT_MS = 4500;
const MAX_HTML_BYTES = 256 * 1024;

const KNOWN_SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "cutt.ly",
  "t.co",
  "goo.gl",
  "rb.gy",
  "is.gd",
  "ow.ly",
  "tiny.cc",
  "buff.ly",
  "rebrand.ly",
  "shorturl.at",
  "s.id",
  "lnkd.in",
]);

export const TRUSTED_INDIAN_DOMAINS = [
  { domain: "sbi.co.in", brand: "sbi", label: "State Bank of India" },
  { domain: "sbi.bank.in", brand: "sbi", label: "State Bank of India (.bank.in)" },
  { domain: "onlinesbi.sbi", brand: "onlinesbi", label: "OnlineSBI" },
  { domain: "hdfcbank.com", brand: "hdfcbank", label: "HDFC Bank" },
  { domain: "hdfc.bank.in", brand: "hdfc", label: "HDFC Bank (.bank.in)" },
  { domain: "icicibank.com", brand: "icicibank", label: "ICICI Bank" },
  { domain: "icici.bank.in", brand: "icici", label: "ICICI Bank (.bank.in)" },
  { domain: "axisbank.com", brand: "axisbank", label: "Axis Bank" },
  { domain: "axis.bank.in", brand: "axis", label: "Axis Bank (.bank.in)" },
  { domain: "kotak.com", brand: "kotak", label: "Kotak Mahindra Bank" },
  { domain: "kotak.bank.in", brand: "kotak", label: "Kotak Mahindra Bank (.bank.in)" },
  { domain: "indiapost.gov.in", brand: "indiapost", label: "India Post" },
  { domain: "parivahan.gov.in", brand: "parivahan", label: "Parivahan Sewa" },
  { domain: "npci.org.in", brand: "npci", label: "NPCI" },
  { domain: "uidai.gov.in", brand: "uidai", label: "UIDAI Aadhaar" },
  { domain: "incometax.gov.in", brand: "incometax", label: "Income Tax India" },
  { domain: "rbi.org.in", brand: "rbi", label: "Reserve Bank of India" },
  {
    domain: "sancharsaathi.gov.in",
    brand: "sancharsaathi",
    label: "Sanchar Saathi",
  },
  { domain: "cybercrime.gov.in", brand: "cybercrime", label: "I4C Cybercrime" },
] as const;

const BRAND_IMPERSONATION_TOKENS = [
  { token: "sbi", domain: "sbi.co.in" },
  { token: "onlinesbi", domain: "onlinesbi.sbi" },
  { token: "yono", domain: "sbi.co.in" },
  { token: "hdfc", domain: "hdfcbank.com" },
  { token: "icici", domain: "icicibank.com" },
  { token: "indiapost", domain: "indiapost.gov.in" },
  { token: "parivahan", domain: "parivahan.gov.in" },
  { token: "echallan", domain: "parivahan.gov.in" },
  { token: "npci", domain: "npci.org.in" },
  { token: "uidai", domain: "uidai.gov.in" },
  { token: "aadhaar", domain: "uidai.gov.in" },
];

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function inCidr4(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const baseInt = ipv4ToUint32(baseIp);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

/**
 * Blocks loopback, private RFC1918, link-local / cloud metadata (169.254.x),
 * CGNAT, multicast, and reserved IPv4/IPv6 ranges to prevent SSRF.
 */
export function isBlockedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().split("%")[0];
  const version = net.isIP(ip);
  if (version === 0) {
    return true;
  }

  if (version === 4) {
    const num = ipv4ToUint32(ip);
    if (num === null) return true;
    return (
      inCidr4(num, "0.0.0.0", 8) ||
      inCidr4(num, "10.0.0.0", 8) ||
      inCidr4(num, "100.64.0.0", 10) ||
      inCidr4(num, "127.0.0.0", 8) ||
      inCidr4(num, "169.254.0.0", 16) ||
      inCidr4(num, "172.16.0.0", 12) ||
      inCidr4(num, "192.0.0.0", 24) ||
      inCidr4(num, "192.0.2.0", 24) ||
      inCidr4(num, "192.168.0.0", 16) ||
      inCidr4(num, "198.18.0.0", 15) ||
      inCidr4(num, "198.51.100.0", 24) ||
      inCidr4(num, "203.0.113.0", 24) ||
      inCidr4(num, "224.0.0.0", 4) ||
      inCidr4(num, "240.0.0.0", 4)
    );
  }

  // IPv6 checks
  if (ip === "::" || ip === "::1") {
    return true;
  }

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
  const v4Mapped = ip.match(/^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4Mapped) {
    return isBlockedIpAddress(v4Mapped[1]);
  }

  // Handle hex-encoded IPv4-mapped IPv6 like ::ffff:7f00:1
  const v4HexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (v4HexMapped) {
    const hi = Number.parseInt(v4HexMapped[1], 16);
    const lo = Number.parseInt(v4HexMapped[2], 16);
    const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isBlockedIpAddress(reconstructed);
  }

  // ULA fc00::/7 (fc.. or fd..), Link-local fe80::/10 (fe80..febf), Multicast ff00::/8
  const firstSegmentHex = ip.split(":")[0] || "0";
  const firstHextet = Number.parseInt(firstSegmentHex, 16);
  if (Number.isNaN(firstHextet)) return true;

  if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7
  if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10
  if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8
  if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
  if (ip.startsWith("100::")) return true;

  return false;
}

function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!lower) return true;
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower === "metadata.google.internal"
  ) {
    return true;
  }
  return false;
}

async function resolveAndValidateHost(
  hostname: string,
  targetUrl: string,
): Promise<
  | { ok: true; ip: string; family: 4 | 6 }
  | { ok: false; error: UrlInspectionError }
> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "");

  if (isBlockedHostname(cleanHost)) {
    return {
      ok: false,
      error: {
        code: "SSRF_BLOCKED",
        message: `Blocked internal hostname "${cleanHost}" under SSRF policy.`,
        targetUrl,
      },
    };
  }

  const literalFamily = net.isIP(cleanHost);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isBlockedIpAddress(cleanHost)) {
      return {
        ok: false,
        error: {
          code: "SSRF_BLOCKED",
          message: `Blocked private/reserved IP address "${cleanHost}" under SSRF policy.`,
          targetUrl,
        },
      };
    }
    return { ok: true, ip: cleanHost, family: literalFamily };
  }

  try {
    const records = await dns.lookup(cleanHost, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return {
        ok: false,
        error: {
          code: "DNS_RESOLUTION_FAILED",
          message: `No DNS A/AAAA records found for "${cleanHost}".`,
          targetUrl,
        },
      };
    }

    for (const record of records) {
      if (isBlockedIpAddress(record.address)) {
        return {
          ok: false,
          error: {
            code: "SSRF_BLOCKED",
            message: `Hostname "${cleanHost}" resolved to blocked IP "${record.address}" under SSRF policy.`,
            targetUrl,
          },
        };
      }
    }

    const first = records[0];
    return {
      ok: true,
      ip: first.address,
      family: first.family === 6 ? 6 : 4,
    };
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "DNS_RESOLUTION_FAILED",
        message:
          err instanceof Error
            ? `DNS resolution failed for "${cleanHost}": ${err.message}`
            : `DNS resolution failed for "${cleanHost}".`,
        targetUrl,
      },
    };
  }
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp = new Array<number>(n + 1);
  for (let j = 0; j <= n; j++) dp[j] = j;

  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      if (a[i - 1] === b[j - 1]) {
        dp[j] = prev;
      } else {
        dp[j] = 1 + Math.min(prev, dp[j], dp[j - 1]);
      }
      prev = temp;
    }
  }
  return dp[n];
}

export function analyzeTyposquatting(hostname: string): TyposquattingReport {
  const normalized = hostname
    .trim()
    .toLowerCase()
    .replace(/\.$/, "")
    .replace(/^www\./, "");

  for (const target of TRUSTED_INDIAN_DOMAINS) {
    if (
      normalized === target.domain ||
      normalized.endsWith(`.${target.domain}`)
    ) {
      return {
        isOfficialTrustedDomain: true,
        matchedOfficialDomain: target.domain,
        closestDomain: target.domain,
        levenshteinDistance: 0,
        isLookalikeSuspect: false,
        brandKeywordImpersonation: null,
        reason: `Verified official ${target.label} domain (${target.domain}).`,
      };
    }
  }

  let closestDomain: string = TRUSTED_INDIAN_DOMAINS[0].domain;
  let minDistance = Number.POSITIVE_INFINITY;
  const hostPrimaryLabel = normalized.split(".")[0] ?? normalized;

  for (const target of TRUSTED_INDIAN_DOMAINS) {
    const fullDist = levenshteinDistance(normalized, target.domain);
    const labelDist = levenshteinDistance(hostPrimaryLabel, target.brand);
    const effectiveDist = Math.min(fullDist, labelDist);
    if (effectiveDist < minDistance) {
      minDistance = effectiveDist;
      closestDomain = target.domain;
    }
  }

  // Also check if URL embeds a trusted Indian brand keyword on an unofficial domain
  let impersonatedDomain: string | null = null;
  for (const entry of BRAND_IMPERSONATION_TOKENS) {
    if (normalized.includes(entry.token)) {
      impersonatedDomain = entry.domain;
      break;
    }
  }

  const isLookalikeSuspect = minDistance <= 3 || impersonatedDomain !== null;
  let reason = `No close typosquatting match to tracked Indian banking/government portals (min distance ${minDistance} to ${closestDomain}).`;
  if (minDistance <= 3) {
    reason = `Potential typosquatting domain: "${normalized}" is Levenshtein distance ${minDistance} from official "${closestDomain}".`;
  } else if (impersonatedDomain) {
    reason = `Potential brand impersonation: unofficial domain "${normalized}" embeds protected Indian portal keyword targeting "${impersonatedDomain}".`;
  }

  return {
    isOfficialTrustedDomain: false,
    matchedOfficialDomain: null,
    closestDomain,
    levenshteinDistance: minDistance,
    isLookalikeSuspect,
    brandKeywordImpersonation: impersonatedDomain,
    reason,
  };
}

interface SingleHttpFetchResult {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
  truncated: boolean;
}

function executePinnedRequest(
  target: URL,
  method: "HEAD" | "GET",
  resolvedIp: string,
  family: 4 | 6,
  readBody: boolean,
): Promise<SingleHttpFetchResult> {
  return new Promise((resolve, reject) => {
    const isHttps = target.protocol === "https:";
    const port = target.port ? Number(target.port) : isHttps ? 443 : 80;
    const path = `${target.pathname || "/"}${target.search}`;

    const pinnedLookup: net.LookupFunction = (_hostname, opts, cb) => {
      if (opts && opts.all) {
        cb(null, [{ address: resolvedIp, family }]);
        return;
      }
      cb(null, resolvedIp, family);
    };

    const commonOptions: http.RequestOptions = {
      hostname: target.hostname,
      port,
      path,
      method,
      timeout: HOP_TIMEOUT_MS,
      lookup: pinnedLookup,
      headers: {
        Host: target.host,
        "User-Agent": "USHAR-AI-SafePeek/1.0 (+security-sandbox)",
        Accept:
          method === "GET"
            ? "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
            : "*/*",
        "Accept-Encoding": "identity",
        Connection: "close",
      },
    };

    const transport = isHttps ? https : http;
    const req = transport.request(
      isHttps
        ? {
            ...commonOptions,
            servername: target.hostname,
          }
        : commonOptions,
      (res) => {
        const statusCode = res.statusCode ?? 0;

        if (!readBody || method === "HEAD" || (statusCode >= 300 && statusCode < 400)) {
          res.resume();
          resolve({
            statusCode,
            headers: res.headers,
            bodyText: "",
            truncated: false,
          });
          return;
        }

        const contentType = String(res.headers["content-type"] ?? "").toLowerCase();
        const isTextual =
          contentType.includes("text/") ||
          contentType.includes("xhtml") ||
          contentType.includes("xml") ||
          contentType === "";

        if (!isTextual) {
          res.destroy();
          resolve({
            statusCode,
            headers: res.headers,
            bodyText: "",
            truncated: false,
          });
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;

        res.on("data", (chunk: Buffer) => {
          if (totalBytes + chunk.length > MAX_HTML_BYTES) {
            const allowed = MAX_HTML_BYTES - totalBytes;
            if (allowed > 0) {
              chunks.push(chunk.subarray(0, allowed));
            }
            truncated = true;
            res.destroy();
            return;
          }
          chunks.push(chunk);
          totalBytes += chunk.length;
        });

        res.on("end", () => {
          resolve({
            statusCode,
            headers: res.headers,
            bodyText: Buffer.concat(chunks).toString("utf8"),
            truncated,
          });
        });

        res.on("close", () => {
          if (truncated) {
            resolve({
              statusCode,
              headers: res.headers,
              bodyText: Buffer.concat(chunks).toString("utf8"),
              truncated: true,
            });
          }
        });

        res.on("error", (err) => {
          reject(err);
        });
      },
    );

    req.on("timeout", () => {
      req.destroy(new Error(`Request timed out after ${HOP_TIMEOUT_MS}ms`));
    });

    req.on("error", (err) => {
      reject(err);
    });

    req.end();
  });
}

async function inspectTlsCertificate(
  hostname: string,
  port: number,
  resolvedIp: string,
): Promise<TlsCertificateReport> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (report: TlsCertificateReport) => {
      if (!settled) {
        settled = true;
        resolve(report);
      }
    };

    const socket = tls.connect({
      host: resolvedIp,
      port,
      servername: hostname,
      rejectUnauthorized: false,
      timeout: HOP_TIMEOUT_MS,
    });

    socket.on("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError
          ? String(socket.authorizationError)
          : null;

        const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : Number.NaN;
        const validFromMs = cert.valid_from
          ? Date.parse(cert.valid_from)
          : Number.NaN;
        const now = Date.now();
        const daysRemaining = Number.isFinite(validToMs)
          ? Math.floor((validToMs - now) / 86_400_000)
          : null;
        const isExpired =
          (Number.isFinite(validToMs) && validToMs < now) ||
          (Number.isFinite(validFromMs) && validFromMs > now);

        const firstField = (
          val: string | string[] | undefined,
        ): string | null => {
          if (Array.isArray(val)) return val[0] ?? null;
          return typeof val === "string" && val.length > 0 ? val : null;
        };
        const subjectCn = firstField(cert.subject?.CN);
        const issuerOrg =
          firstField(cert.issuer?.O) ?? firstField(cert.issuer?.CN);
        const isSelfSigned =
          Boolean(cert.subject && cert.issuer) &&
          JSON.stringify(cert.subject) === JSON.stringify(cert.issuer);

        finish({
          checked: true,
          authorized,
          authorizationError,
          subjectCn,
          issuer: issuerOrg,
          validFrom: cert.valid_from ?? null,
          validTo: cert.valid_to ?? null,
          daysRemaining,
          isExpired,
          isSelfSigned,
          fingerprint256: cert.fingerprint256 ?? null,
        });
      } catch (err) {
        finish({
          checked: false,
          authorized: false,
          authorizationError: null,
          subjectCn: null,
          issuer: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          isExpired: false,
          isSelfSigned: false,
          fingerprint256: null,
          error:
            err instanceof Error
              ? err.message
              : "Failed to read TLS peer certificate.",
        });
      } finally {
        socket.destroy();
      }
    });

    socket.on("timeout", () => {
      socket.destroy();
      finish({
        checked: false,
        authorized: false,
        authorizationError: null,
        subjectCn: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        isExpired: false,
        isSelfSigned: false,
        fingerprint256: null,
        error: "TLS handshake timed out.",
      });
    });

    socket.on("error", (err) => {
      socket.destroy();
      finish({
        checked: false,
        authorized: false,
        authorizationError: null,
        subjectCn: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        isExpired: false,
        isSelfSigned: false,
        fingerprint256: null,
        error: err.message,
      });
    });
  });
}

const SAFE_BROWSING_THREAT_TYPES: Record<number, string> = {
  0: "THREAT_TYPE_UNSPECIFIED",
  1: "MALWARE",
  2: "SOCIAL_ENGINEERING",
  3: "UNWANTED_SOFTWARE",
  4: "POTENTIALLY_HARMFUL_APPLICATION",
};

function readProtobufVarint(
  bytes: Uint8Array,
  startPos: number,
): { value: number; nextPos: number } {
  let result = 0;
  let shift = 0;
  let pos = startPos;
  while (pos < bytes.length) {
    const byte = bytes[pos++];
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextPos: pos };
    }
    shift += 7;
    if (shift > 49) break;
  }
  throw new Error("Malformed protobuf varint");
}

function skipProtobufField(
  bytes: Uint8Array,
  pos: number,
  wireType: number,
): number {
  switch (wireType) {
    case 0:
      return readProtobufVarint(bytes, pos).nextPos;
    case 1:
      return pos + 8;
    case 2: {
      const len = readProtobufVarint(bytes, pos);
      return len.nextPos + len.value;
    }
    case 5:
      return pos + 4;
    default:
      throw new Error(`Unsupported protobuf wireType ${wireType}`);
  }
}

function decodeThreatUrlMessage(bytes: Uint8Array): SafeBrowsingThreatMatch | null {
  let pos = 0;
  let url = "";
  const threatTypes: string[] = [];

  while (pos < bytes.length) {
    const tag = readProtobufVarint(bytes, pos);
    pos = tag.nextPos;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const len = readProtobufVarint(bytes, pos);
      pos = len.nextPos;
      url = new TextDecoder("utf-8").decode(bytes.subarray(pos, pos + len.value));
      pos += len.value;
    } else if (fieldNumber === 2 && wireType === 2) {
      const len = readProtobufVarint(bytes, pos);
      pos = len.nextPos;
      const end = pos + len.value;
      while (pos < end) {
        const enumVarint = readProtobufVarint(bytes, pos);
        pos = enumVarint.nextPos;
        threatTypes.push(
          SAFE_BROWSING_THREAT_TYPES[enumVarint.value] ??
            `THREAT_${enumVarint.value}`,
        );
      }
    } else if (fieldNumber === 2 && wireType === 0) {
      const enumVarint = readProtobufVarint(bytes, pos);
      pos = enumVarint.nextPos;
      threatTypes.push(
        SAFE_BROWSING_THREAT_TYPES[enumVarint.value] ??
          `THREAT_${enumVarint.value}`,
      );
    } else {
      pos = skipProtobufField(bytes, pos, wireType);
    }
  }

  return url ? { url, threatTypes } : null;
}

export function decodeSafeBrowsingV5Protobuf(
  bytes: Uint8Array,
): SafeBrowsingThreatMatch[] {
  const matches: SafeBrowsingThreatMatch[] = [];
  let pos = 0;
  while (pos < bytes.length) {
    const tag = readProtobufVarint(bytes, pos);
    pos = tag.nextPos;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const len = readProtobufVarint(bytes, pos);
      pos = len.nextPos;
      const subBytes = bytes.subarray(pos, pos + len.value);
      pos += len.value;
      const threat = decodeThreatUrlMessage(subBytes);
      if (threat) matches.push(threat);
    } else {
      pos = skipProtobufField(bytes, pos, wireType);
    }
  }
  return matches;
}

async function querySafeBrowsingV5(
  urlsToCheck: string[],
): Promise<SafeBrowsingReport> {
  const uniqueUrls = Array.from(new Set(urlsToCheck)).slice(0, 50);
  if (uniqueUrls.length === 0) {
    return { checked: false, flagged: false, matches: [] };
  }

  try {
    const env = getServerEnv();
    const endpoint = new URL(env.SAFE_BROWSING_ENDPOINT);
    endpoint.searchParams.set("key", env.SAFE_BROWSING_API_KEY);
    for (const target of uniqueUrls) {
      endpoint.searchParams.append("urls", target);
    }

    const res = await fetch(endpoint.toString(), {
      method: "GET",
      signal: AbortSignal.timeout(4500),
    });

    if (!res.ok) {
      return {
        checked: false,
        flagged: false,
        matches: [],
        error: `Safe Browsing v5 returned HTTP ${res.status}`,
      };
    }

    const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
    let matches: SafeBrowsingThreatMatch[];

    if (contentType.includes("application/json")) {
      const json = (await res.json()) as {
        threats?: Array<{ url?: string; threatTypes?: string[] }>;
      };
      matches = (json.threats ?? [])
        .filter((t) => Boolean(t.url))
        .map((t) => ({
          url: String(t.url),
          threatTypes: Array.isArray(t.threatTypes) ? t.threatTypes : [],
        }));
    } else {
      const buf = new Uint8Array(await res.arrayBuffer());
      matches = decodeSafeBrowsingV5Protobuf(buf);
    }

    return {
      checked: true,
      flagged: matches.length > 0,
      matches,
    };
  } catch (err) {
    return {
      checked: false,
      flagged: false,
      matches: [],
      error:
        err instanceof Error
          ? err.message
          : "Safe Browsing v5 request failed.",
    };
  }
}

function extractSafePeekMetadata(
  rawHtml: string,
  finalUrlObj: URL,
  contentType: string | null,
  truncated: boolean,
  saifEnabled: boolean,
): SafePeekReport {
  if (!rawHtml) {
    return {
      inspected: false,
      contentType,
      pageTitle: null,
      forms: [],
      externalScriptDomains: [],
      saifInjectionDetected: false,
      saifBlockedPatterns: [],
      saifSeverity: "clear",
      truncated,
    };
  }

  // Run SAIF sanitization across raw HTML first to detect hidden CSS/comment prompt injections
  const saifOverall = sanitizeUntrustedInput(rawHtml, {
    enabled: saifEnabled,
    stripHtmlTags: true,
  });

  // Extract <title> and sanitize it
  const titleMatch = rawHtml.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const rawTitle = titleMatch ? titleMatch[1] : "";
  const sanitizedTitle = rawTitle
    ? sanitizeUntrustedInput(rawTitle, {
        enabled: saifEnabled,
        stripHtmlTags: true,
      }).cleanContent.slice(0, 200)
    : null;

  // Inspect <form> tags read-only for credential/OTP/payment harvesting indicators
  const forms: SafePeekFormSummary[] = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch: RegExpExecArray | null;
  while ((formMatch = formRe.exec(rawHtml)) !== null && forms.length < 10) {
    const attrs = formMatch[1] ?? "";
    const inner = formMatch[2] ?? "";

    const actionMatch = attrs.match(
      /\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i,
    );
    const rawAction = actionMatch
      ? (actionMatch[1] ?? actionMatch[2] ?? actionMatch[3] ?? "").trim()
      : "";
    let resolvedAction: string | null = null;
    let submitsToExternalDomain = false;
    if (rawAction) {
      try {
        const parsedAction = new URL(rawAction, finalUrlObj);
        resolvedAction = parsedAction.toString();
        submitsToExternalDomain =
          parsedAction.hostname.toLowerCase() !==
          finalUrlObj.hostname.toLowerCase();
      } catch {
        resolvedAction = rawAction.slice(0, 120);
      }
    }

    const methodMatch = attrs.match(
      /\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i,
    );
    const method = (
      methodMatch
        ? (methodMatch[1] ?? methodMatch[2] ?? methodMatch[3] ?? "GET")
        : "GET"
    ).toUpperCase();

    const hasPasswordField =
      /type\s*=\s*["']?password["']?/i.test(inner) ||
      /\b(?:pin|passcode|password)\b/i.test(inner);
    const hasOtpOrPinField = /\b(?:otp|mpin|tpin|verification.?code)\b/i.test(
      inner,
    );
    const hasFinancialField =
      /\b(?:card|cvv|expiry|aadhaar|aadhar|pan|ifsc|account.?no|upi)\b/i.test(
        inner,
      );

    forms.push({
      actionUrl: resolvedAction,
      method,
      hasPasswordField,
      hasOtpOrPinField,
      hasFinancialField,
      submitsToExternalDomain,
    });
  }

  // Extract external <script src="..."> domains
  const scriptDomains = new Set<string>();
  const scriptRe =
    /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptRe.exec(rawHtml)) !== null) {
    const src = (
      scriptMatch[1] ??
      scriptMatch[2] ??
      scriptMatch[3] ??
      ""
    ).trim();
    if (!src) continue;
    try {
      const parsedSrc = new URL(src, finalUrlObj);
      if (
        (parsedSrc.protocol === "http:" || parsedSrc.protocol === "https:") &&
        parsedSrc.hostname.toLowerCase() !== finalUrlObj.hostname.toLowerCase()
      ) {
        scriptDomains.add(parsedSrc.hostname.toLowerCase());
      }
    } catch {
      // Ignore malformed script URLs
    }
  }

  return {
    inspected: true,
    contentType,
    pageTitle: sanitizedTitle || null,
    forms,
    externalScriptDomains: Array.from(scriptDomains).slice(0, 25),
    saifInjectionDetected: saifOverall.injectionDetected,
    saifBlockedPatterns: saifOverall.blockedPatterns,
    saifSeverity: saifOverall.severity,
    truncated,
  };
}

/**
 * Performs SSRF-hardened redirect expansion, Google Safe Browsing v5 lookup,
 * Indian portal typosquatting analysis, TLS inspection, and SAIF-sanitized Safe Peek.
 */
export async function inspectUrl(rawInput: string): Promise<UrlInspectionResult> {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      ok: false,
      error: {
        code: "INVALID_URL",
        message: "URL input cannot be empty.",
        targetUrl: rawInput,
      },
    };
  }

  let parsedInitial: URL;
  try {
    parsedInitial = new URL(trimmed);
  } catch {
    return {
      ok: false,
      error: {
        code: "INVALID_URL",
        message: `Malformed URL syntax: "${trimmed}".`,
        targetUrl: trimmed,
      },
    };
  }

  if (
    parsedInitial.protocol !== "http:" &&
    parsedInitial.protocol !== "https:"
  ) {
    return {
      ok: false,
      error: {
        code: "UNSUPPORTED_SCHEME",
        message: `Unsupported URL protocol "${parsedInitial.protocol}". Only http: and https: are permitted.`,
        targetUrl: trimmed,
      },
    };
  }

  const isShortenedInput = KNOWN_SHORTENER_DOMAINS.has(
    parsedInitial.hostname.toLowerCase().replace(/^www\./, ""),
  );

  const redirectHops: RedirectHop[] = [];
  const visitedUrls = new Set<string>();
  const chainUrls: string[] = [parsedInitial.toString()];

  let currentUrl = parsedInitial;
  let finalHtml = "";
  let finalContentType: string | null = null;
  let finalTruncated = false;
  let finalResolvedIp = "";
  let finalPort = currentUrl.protocol === "https:" ? 443 : 80;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const currentUrlStr = currentUrl.toString();
    if (visitedUrls.has(currentUrlStr)) {
      return {
        ok: false,
        error: {
          code: "REDIRECT_LIMIT_EXCEEDED",
          message: `Redirect loop detected at "${currentUrlStr}".`,
          targetUrl: currentUrlStr,
        },
      };
    }
    visitedUrls.add(currentUrlStr);

    const dnsCheck = await resolveAndValidateHost(
      currentUrl.hostname,
      currentUrlStr,
    );
    if (!dnsCheck.ok) {
      return dnsCheck;
    }

    finalResolvedIp = dnsCheck.ip;
    finalPort = currentUrl.port
      ? Number(currentUrl.port)
      : currentUrl.protocol === "https:"
        ? 443
        : 80;

    let method: "HEAD" | "GET" =
      hop === 0 && isShortenedInput ? "HEAD" : "GET";
    let fetchRes: SingleHttpFetchResult;

    try {
      fetchRes = await executePinnedRequest(
        currentUrl,
        method,
        dnsCheck.ip,
        dnsCheck.family,
        method === "GET",
      );

      // Some URL shorteners disallow HEAD or suppress Location on HEAD; fallback to GET
      if (
        method === "HEAD" &&
        (fetchRes.statusCode === 403 ||
          fetchRes.statusCode === 405 ||
          fetchRes.statusCode === 501 ||
          (fetchRes.statusCode >= 200 &&
            fetchRes.statusCode < 300 &&
            !fetchRes.headers.location))
      ) {
        method = "GET";
        fetchRes = await executePinnedRequest(
          currentUrl,
          "GET",
          dnsCheck.ip,
          dnsCheck.family,
          true,
        );
      }
    } catch (err) {
      return {
        ok: false,
        error: {
          code: "FETCH_ERROR",
          message:
            err instanceof Error
              ? `Failed to fetch "${currentUrlStr}": ${err.message}`
              : `Failed to fetch "${currentUrlStr}".`,
          targetUrl: currentUrlStr,
        },
      };
    }

    const rawLocation = fetchRes.headers.location;
    const locationHeader = Array.isArray(rawLocation)
      ? rawLocation[0]
      : (rawLocation ?? null);

    redirectHops.push({
      hop,
      url: currentUrlStr,
      method,
      statusCode: fetchRes.statusCode,
      location: locationHeader,
      resolvedIp: dnsCheck.ip,
    });

    const isRedirectStatus =
      fetchRes.statusCode >= 300 &&
      fetchRes.statusCode < 400 &&
      Boolean(locationHeader);

    if (isRedirectStatus && locationHeader) {
      if (hop === MAX_REDIRECT_HOPS) {
        return {
          ok: false,
          error: {
            code: "REDIRECT_LIMIT_EXCEEDED",
            message: `Exceeded maximum of ${MAX_REDIRECT_HOPS} redirect hops.`,
            targetUrl: currentUrlStr,
          },
        };
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(locationHeader, currentUrl);
      } catch {
        return {
          ok: false,
          error: {
            code: "INVALID_URL",
            message: `Invalid redirect Location header "${locationHeader}".`,
            targetUrl: currentUrlStr,
          },
        };
      }

      if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
        return {
          ok: false,
          error: {
            code: "UNSUPPORTED_SCHEME",
            message: `Blocked redirect to unsupported protocol "${nextUrl.protocol}".`,
            targetUrl: nextUrl.toString(),
          },
        };
      }

      currentUrl = nextUrl;
      chainUrls.push(nextUrl.toString());
      continue;
    }

    finalHtml = fetchRes.bodyText;
    finalContentType = fetchRes.headers["content-type"]
      ? String(fetchRes.headers["content-type"])
      : null;
    finalTruncated = fetchRes.truncated;
    break;
  }

  const env = getServerEnv();
  const finalUrlStr = currentUrl.toString();
  const [safeBrowsing, tlsCertificate] = await Promise.all([
    querySafeBrowsingV5(chainUrls),
    currentUrl.protocol === "https:"
      ? inspectTlsCertificate(currentUrl.hostname, finalPort, finalResolvedIp)
      : Promise.resolve<TlsCertificateReport>({
          checked: false,
          authorized: false,
          authorizationError: "Plaintext HTTP (no TLS encryption)",
          subjectCn: null,
          issuer: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          isExpired: false,
          isSelfSigned: false,
          fingerprint256: null,
        }),
  ]);

  const typosquatting = analyzeTyposquatting(currentUrl.hostname);
  const safePeek = extractSafePeekMetadata(
    finalHtml,
    currentUrl,
    finalContentType,
    finalTruncated,
    env.ENABLE_SAIF_PROMPT_GUARD,
  );

  const riskSignals: string[] = [];
  if (safeBrowsing.flagged) {
    riskSignals.push(
      `Google Safe Browsing v5 threat match: ${safeBrowsing.matches
        .flatMap((m) => m.threatTypes)
        .join(", ")}`,
    );
  }
  if (typosquatting.isLookalikeSuspect) {
    riskSignals.push(typosquatting.reason);
  }
  if (currentUrl.protocol !== "https:") {
    riskSignals.push("Destination uses unencrypted HTTP instead of HTTPS.");
  } else if (tlsCertificate.checked && !tlsCertificate.authorized) {
    riskSignals.push(
      `TLS certificate verification failed (${tlsCertificate.authorizationError ?? "untrusted chain"}).`,
    );
  }
  if (tlsCertificate.isExpired) {
    riskSignals.push("TLS certificate is expired or not yet valid.");
  }
  if (tlsCertificate.isSelfSigned) {
    riskSignals.push("TLS certificate appears to be self-signed.");
  }
  if (safePeek.saifSeverity === "red") {
    riskSignals.push(
      `SAIF Guard stripped hidden/adversarial prompt injection (${safePeek.saifBlockedPatterns.join(", ")}).`,
    );
  }
  if (
    safePeek.forms.some(
      (f) => f.hasPasswordField || f.hasOtpOrPinField || f.hasFinancialField,
    ) &&
    !typosquatting.isOfficialTrustedDomain
  ) {
    riskSignals.push(
      "Unofficial domain hosts credential, OTP, or financial input forms.",
    );
  }

  return {
    ok: true,
    data: {
      inputUrl: parsedInitial.toString(),
      finalUrl: finalUrlStr,
      isShortenedInput,
      redirectHops,
      safeBrowsing,
      typosquatting,
      tlsCertificate,
      safePeek,
      riskSignals,
    },
  };
}
