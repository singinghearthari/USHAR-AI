import JSZip from "jszip";

export type ApkErrorCode =
  | "EMPTY_FILE"
  | "FILE_TOO_LARGE"
  | "INVALID_ARCHIVE"
  | "MANIFEST_NOT_FOUND"
  | "MALFORMED_MANIFEST";

export interface ApkInspectionError {
  code: ApkErrorCode;
  message: string;
}

export interface ApkExportedComponent {
  name: string;
  exported: boolean | "implicit";
  permission: string | null;
  intentActions: string[];
}

export interface ApkThreatBreakdownItem {
  id: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  matchedIndicators: string[];
  description: string;
}

export interface ApkInspectionData {
  archiveName: string;
  nestedApkName: string | null;
  manifestFormat: "AXML_BINARY" | "TEXT_XML";
  packageName: string | null;
  versionName: string | null;
  versionCode: string | null;
  minSdkVersion: string | null;
  targetSdkVersion: string | null;
  applicationFlags: {
    debuggable: boolean;
    usesCleartextTraffic: boolean;
    allowBackup: boolean;
  };
  permissions: string[];
  dangerousPermissions: string[];
  exportedReceivers: ApkExportedComponent[];
  exportedServices: ApkExportedComponent[];
  exportedActivities: ApkExportedComponent[];
  hasDexBytecode: boolean;
  embeddedApks: string[];
  threatBreakdown: ApkThreatBreakdownItem[];
  riskLevel: "SAFE" | "SUSPICIOUS" | "HIGH_RISK_SCAM";
  riskScore: number;
}

export type ApkInspectionResult =
  | { ok: true; data: ApkInspectionData }
  | { ok: false; error: ApkInspectionError };

const MAX_ARCHIVE_BYTES = 80 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 10 * 1024 * 1024;

const RES_XML_TYPE = 0x0003;
const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const UTF8_FLAG = 0x00000100;

const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

const ANDROID_RES_ATTR_NAMES: Record<number, string> = {
  0x01010001: "label",
  0x01010003: "name",
  0x01010006: "permission",
  0x0101000f: "debuggable",
  0x01010010: "exported",
  0x0101001c: "priority",
  0x0101020c: "minSdkVersion",
  0x0101021b: "versionCode",
  0x0101021c: "versionName",
  0x01010270: "targetSdkVersion",
  0x01010280: "allowBackup",
  0x010104ec: "usesCleartextTraffic",
};

const DANGEROUS_PERMISSIONS = new Set([
  "android.permission.READ_SMS",
  "android.permission.RECEIVE_SMS",
  "android.permission.SEND_SMS",
  "android.permission.RECEIVE_MMS",
  "android.permission.BIND_ACCESSIBILITY_SERVICE",
  "android.permission.REQUEST_INSTALL_PACKAGES",
  "android.permission.SYSTEM_ALERT_WINDOW",
  "android.permission.READ_CALL_LOG",
  "android.permission.WRITE_CALL_LOG",
  "android.permission.PROCESS_OUTGOING_CALLS",
  "android.permission.READ_CONTACTS",
  "android.permission.RECEIVE_BOOT_COMPLETED",
  "android.permission.QUERY_ALL_PACKAGES",
  "android.permission.CALL_PHONE",
  "android.permission.RECORD_AUDIO",
  "android.permission.READ_PHONE_STATE",
  "android.permission.ACCESS_FINE_LOCATION",
  "android.permission.WRITE_SETTINGS",
  "android.permission.MANAGE_EXTERNAL_STORAGE",
]);

interface ParsedElementNode {
  tag: string;
  attrs: Record<string, string>;
  children: ParsedElementNode[];
}

function readUtf8PoolString(bytes: Uint8Array, pos: number): string {
  let cursor = pos;
  if (cursor >= bytes.length) return "";

  // UTF-16 char length (1 or 2 bytes)
  const u16LenFirst = bytes[cursor++];
  if ((u16LenFirst & 0x80) !== 0 && cursor < bytes.length) {
    cursor += 1;
  }

  if (cursor >= bytes.length) return "";
  // UTF-8 byte length (1 or 2 bytes)
  let byteLen = bytes[cursor++];
  if ((byteLen & 0x80) !== 0 && cursor < bytes.length) {
    byteLen = ((byteLen & 0x7f) << 8) | bytes[cursor++];
  }

  const end = Math.min(bytes.length, cursor + byteLen);
  return new TextDecoder("utf-8", { fatal: false }).decode(
    bytes.subarray(cursor, end),
  );
}

function readUtf16PoolString(
  bytes: Uint8Array,
  view: DataView,
  pos: number,
): string {
  if (pos + 2 > bytes.length) return "";
  let cursor = pos;
  let charLen = view.getUint16(cursor, true);
  cursor += 2;
  if ((charLen & 0x8000) !== 0 && cursor + 2 <= bytes.length) {
    charLen = ((charLen & 0x7fff) << 16) | view.getUint16(cursor, true);
    cursor += 2;
  }
  const end = Math.min(bytes.length, cursor + charLen * 2);
  return new TextDecoder("utf-16le", { fatal: false }).decode(
    bytes.subarray(cursor, end),
  );
}

/**
 * Pure TypeScript Android Binary XML (AXML) parser for compiled AndroidManifest.xml.
 */
export function parseBinaryAndroidManifest(bytes: Uint8Array): ParsedElementNode {
  if (bytes.length < 8) {
    throw new Error("Binary AndroidManifest.xml is too short.");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const rootType = view.getUint16(0, true);
  const rootHeaderSize = view.getUint16(2, true);
  const rootTotalSize = view.getUint32(4, true);

  if (rootType !== RES_XML_TYPE) {
    throw new Error(
      `Invalid AXML magic chunk type 0x${rootType.toString(16)} (expected 0x0003).`,
    );
  }

  const limit = Math.min(bytes.length, rootTotalSize);
  let offset = rootHeaderSize;
  const stringPool: string[] = [];
  const resourceMap: number[] = [];

  const roots: ParsedElementNode[] = [];
  const stack: ParsedElementNode[] = [];

  while (offset + 8 <= limit) {
    const chunkType = view.getUint16(offset, true);
    const chunkHeaderSize = view.getUint16(offset + 2, true);
    const chunkSize = view.getUint32(offset + 4, true);

    if (chunkSize < 8 || offset + chunkSize > limit) {
      break;
    }

    if (chunkType === RES_STRING_POOL_TYPE && chunkSize >= 28) {
      const stringCount = view.getUint32(offset + 8, true);
      const flags = view.getUint32(offset + 16, true);
      const stringsStart = view.getUint32(offset + 20, true);
      const isUtf8 = (flags & UTF8_FLAG) !== 0;

      const offsetsBase = offset + chunkHeaderSize;
      const dataBase = offset + stringsStart;

      for (let i = 0; i < stringCount; i++) {
        const entryPos = offsetsBase + i * 4;
        if (entryPos + 4 > offset + chunkSize) break;
        const relOffset = view.getUint32(entryPos, true);
        const absPos = dataBase + relOffset;
        if (absPos >= offset + chunkSize) {
          stringPool.push("");
          continue;
        }
        stringPool.push(
          isUtf8
            ? readUtf8PoolString(bytes, absPos)
            : readUtf16PoolString(bytes, view, absPos),
        );
      }
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      const entryCount = Math.floor((chunkSize - chunkHeaderSize) / 4);
      const mapBase = offset + chunkHeaderSize;
      for (let i = 0; i < entryCount; i++) {
        resourceMap.push(view.getUint32(mapBase + i * 4, true));
      }
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE && chunkSize >= 36) {
      const nameIdx = view.getInt32(offset + 20, true);
      const attributeStart = view.getUint16(offset + 24, true);
      const attributeSize = Math.max(20, view.getUint16(offset + 26, true));
      const attributeCount = view.getUint16(offset + 28, true);

      const tagName =
        (nameIdx >= 0 && nameIdx < stringPool.length
          ? stringPool[nameIdx]
          : "") || "unknown";

      const attrs: Record<string, string> = {};
      const attrsBase = offset + 16 + attributeStart;

      for (let i = 0; i < attributeCount; i++) {
        const aOff = attrsBase + i * attributeSize;
        if (aOff + 20 > offset + chunkSize) break;

        const attrNameIdx = view.getInt32(aOff + 4, true);
        const attrRawValueIdx = view.getInt32(aOff + 8, true);
        const attrValueType = bytes[aOff + 15];
        const attrValueData = view.getUint32(aOff + 16, true);

        let attrName =
          attrNameIdx >= 0 && attrNameIdx < stringPool.length
            ? stringPool[attrNameIdx]
            : "";
        if (!attrName && attrNameIdx >= 0 && attrNameIdx < resourceMap.length) {
          attrName = ANDROID_RES_ATTR_NAMES[resourceMap[attrNameIdx]] ?? "";
        }
        if (!attrName) continue;

        let attrValue = "";
        if (attrRawValueIdx >= 0 && attrRawValueIdx < stringPool.length) {
          attrValue = stringPool[attrRawValueIdx];
        } else if (
          attrValueType === TYPE_STRING &&
          attrValueData < stringPool.length
        ) {
          attrValue = stringPool[attrValueData];
        } else if (attrValueType === TYPE_INT_BOOLEAN) {
          attrValue = attrValueData !== 0 ? "true" : "false";
        } else if (attrValueType === TYPE_INT_DEC) {
          attrValue = String(view.getInt32(aOff + 16, true));
        } else if (attrValueType === TYPE_INT_HEX) {
          attrValue = `0x${attrValueData.toString(16)}`;
        } else if (attrValueType === TYPE_REFERENCE) {
          attrValue = `@0x${attrValueData.toString(16)}`;
        }

        attrs[attrName] = attrValue;
      }

      const node: ParsedElementNode = {
        tag: tagName,
        attrs,
        children: [],
      };
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(node);
      } else {
        roots.push(node);
      }
      stack.push(node);
    } else if (chunkType === RES_XML_END_ELEMENT_TYPE) {
      if (stack.length > 0) {
        stack.pop();
      }
    }

    offset += chunkSize;
  }

  const manifestNode =
    roots.find((r) => r.tag === "manifest") ?? roots[0] ?? null;
  if (!manifestNode) {
    throw new Error("No <manifest> root element found in binary AXML.");
  }
  return manifestNode;
}

/**
 * Lightweight parser for plain-text XML AndroidManifest.xml (e.g., source bundles).
 */
export function parseTextAndroidManifest(xmlText: string): ParsedElementNode {
  const roots: ParsedElementNode[] = [];
  const stack: ParsedElementNode[] = [];
  const cleaned = xmlText.replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "");
  const tagRe = /<(\/?)([a-zA-Z0-9_:-]+)([^>]*)>/g;

  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(cleaned)) !== null) {
    const isClosing = match[1] === "/";
    const tag = match[2];
    const attrRaw = match[3] ?? "";
    const isSelfClosing = attrRaw.trimEnd().endsWith("/");

    if (isClosing) {
      if (stack.length > 0) stack.pop();
      continue;
    }

    const attrs: Record<string, string> = {};
    const attrRe = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
    let attrMatch: RegExpExecArray | null;
    while ((attrMatch = attrRe.exec(attrRaw)) !== null) {
      const fullKey = attrMatch[1];
      const shortKey = fullKey.includes(":")
        ? fullKey.slice(fullKey.indexOf(":") + 1)
        : fullKey;
      attrs[shortKey] = attrMatch[2] ?? attrMatch[3] ?? "";
    }

    const node: ParsedElementNode = { tag, attrs, children: [] };
    if (stack.length > 0) {
      stack[stack.length - 1].children.push(node);
    } else {
      roots.push(node);
    }

    if (!isSelfClosing) {
      stack.push(node);
    }
  }

  const manifestNode =
    roots.find((r) => r.tag === "manifest") ?? roots[0] ?? null;
  if (!manifestNode) {
    throw new Error("No <manifest> element found in XML AndroidManifest.xml.");
  }
  return manifestNode;
}

function collectNodesByTag(
  node: ParsedElementNode,
  targetTag: string,
  out: ParsedElementNode[] = [],
): ParsedElementNode[] {
  if (node.tag === targetTag) {
    out.push(node);
  }
  for (const child of node.children) {
    collectNodesByTag(child, targetTag, out);
  }
  return out;
}

function extractIntentActions(componentNode: ParsedElementNode): string[] {
  const actions: string[] = [];
  const intentFilters = componentNode.children.filter(
    (c) => c.tag === "intent-filter",
  );
  for (const filter of intentFilters) {
    for (const child of filter.children) {
      if (child.tag === "action" && child.attrs.name) {
        actions.push(child.attrs.name);
      }
    }
  }
  return actions;
}

function extractComponents(
  appNode: ParsedElementNode | undefined,
  tag: "receiver" | "service" | "activity",
): ApkExportedComponent[] {
  if (!appNode) return [];
  const items: ApkExportedComponent[] = [];
  for (const child of appNode.children) {
    if (child.tag !== tag) continue;
    const intentActions = extractIntentActions(child);
    const exportedAttr = child.attrs.exported;
    const exported: boolean | "implicit" =
      exportedAttr === "true"
        ? true
        : exportedAttr === "false"
          ? false
          : intentActions.length > 0
            ? "implicit"
            : false;

    if (exported === true || exported === "implicit") {
      items.push({
        name: child.attrs.name || "(unnamed)",
        exported,
        permission: child.attrs.permission ?? null,
        intentActions,
      });
    }
  }
  return items;
}

function evaluateApkThreats(
  packageName: string | null,
  permissions: string[],
  exportedReceivers: ApkExportedComponent[],
  exportedServices: ApkExportedComponent[],
  applicationFlags: ApkInspectionData["applicationFlags"],
): {
  dangerousPermissions: string[];
  threatBreakdown: ApkThreatBreakdownItem[];
  riskScore: number;
  riskLevel: ApkInspectionData["riskLevel"];
} {
  const permSet = new Set(permissions);
  const dangerousPermissions = permissions.filter((p) =>
    DANGEROUS_PERMISSIONS.has(p),
  );
  const threatBreakdown: ApkThreatBreakdownItem[] = [];
  let riskScore = 5;

  const hasReadSms = permSet.has("android.permission.READ_SMS");
  const hasReceiveSms = permSet.has("android.permission.RECEIVE_SMS");
  const hasSendSms = permSet.has("android.permission.SEND_SMS");
  const hasInternet = permSet.has("android.permission.INTERNET");
  const hasAccessibility = permSet.has(
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
  );
  const hasInstallPackages = permSet.has(
    "android.permission.REQUEST_INSTALL_PACKAGES",
  );
  const hasOverlay = permSet.has("android.permission.SYSTEM_ALERT_WINDOW");
  const hasBoot = permSet.has("android.permission.RECEIVE_BOOT_COMPLETED");
  const hasCallLog =
    permSet.has("android.permission.READ_CALL_LOG") ||
    permSet.has("android.permission.PROCESS_OUTGOING_CALLS");

  const accessibilityServiceExported = exportedServices.some(
    (s) =>
      s.permission === "android.permission.BIND_ACCESSIBILITY_SERVICE" ||
      s.intentActions.includes(
        "android.accessibilityservice.AccessibilityService",
      ),
  );

  // 1. SMS + Network/Accessibility OTP Harvester (classic Indian RTO / Bank KYC APK trojan)
  if ((hasReadSms || hasReceiveSms) && (hasInternet || hasSendSms || hasAccessibility || accessibilityServiceExported)) {
    const matched = [
      hasReadSms ? "READ_SMS" : null,
      hasReceiveSms ? "RECEIVE_SMS" : null,
      hasSendSms ? "SEND_SMS" : null,
      hasInternet ? "INTERNET" : null,
      hasAccessibility || accessibilityServiceExported
        ? "BIND_ACCESSIBILITY_SERVICE"
        : null,
    ].filter((x): x is string => Boolean(x));

    threatBreakdown.push({
      id: "LETHAL_SMS_OTP_HARVESTER",
      title: "SMS & Banking OTP Exfiltration Combination",
      severity: "CRITICAL",
      matchedIndicators: matched,
      description:
        "App requests SMS interception alongside network/accessibility access—a signature of Indian fake RTO, bank KYC, and wedding-invite OTP stealing malware.",
    });
    riskScore += 65;
  } else if (hasReadSms || hasReceiveSms || hasSendSms) {
    threatBreakdown.push({
      id: "HIGH_SMS_ACCESS",
      title: "Sensitive SMS Permission Requested",
      severity: "HIGH",
      matchedIndicators: [
        hasReadSms ? "READ_SMS" : null,
        hasReceiveSms ? "RECEIVE_SMS" : null,
        hasSendSms ? "SEND_SMS" : null,
      ].filter((x): x is string => Boolean(x)),
      description: "App requests access to read, intercept, or send SMS messages.",
    });
    riskScore += 35;
  }

  // 2. Accessibility Service Takeover / Overlay Hijack
  if (hasAccessibility || accessibilityServiceExported) {
    const matched = ["BIND_ACCESSIBILITY_SERVICE"];
    if (hasOverlay) matched.push("SYSTEM_ALERT_WINDOW");
    if (hasBoot) matched.push("RECEIVE_BOOT_COMPLETED");

    threatBreakdown.push({
      id: "CRITICAL_ACCESSIBILITY_HIJACK",
      title: "Accessibility Service Remote UI Takeover",
      severity: "CRITICAL",
      matchedIndicators: matched,
      description:
        "Can read screen contents, inject taps inside UPI/banking apps, and prevent uninstallation.",
    });
    riskScore += 45;
  }

  // 3. Silent Dropper / APK Self-Update Malware
  if (hasInstallPackages) {
    const isDropperCombo =
      hasReadSms || hasReceiveSms || hasAccessibility || hasInternet;
    threatBreakdown.push({
      id: "DROPPER_INSTALL_PACKAGES",
      title: isDropperCombo
        ? "Malicious Secondary APK Dropper Capability"
        : "Requests Package Installation Permission",
      severity: isDropperCombo ? "CRITICAL" : "HIGH",
      matchedIndicators: ["REQUEST_INSTALL_PACKAGES"],
      description:
        "Can prompt or drop additional side-loaded APKs onto the victim's Android device.",
    });
    riskScore += isDropperCombo ? 30 : 20;
  }

  // 4. Exported SMS / Boot Receivers
  const smsOrBootReceivers = exportedReceivers.filter((r) =>
    r.intentActions.some(
      (a) =>
        a.includes("SMS_RECEIVED") ||
        a.includes("BOOT_COMPLETED") ||
        a.includes("NEW_OUTGOING_CALL") ||
        a.includes("WAP_PUSH_RECEIVED"),
    ),
  );
  if (smsOrBootReceivers.length > 0) {
    threatBreakdown.push({
      id: "EXPORTED_INTERCEPT_RECEIVERS",
      title: "Exported SMS / Boot Persistence Receivers",
      severity: "HIGH",
      matchedIndicators: smsOrBootReceivers.map(
        (r) => `${r.name} (${r.intentActions.join(", ")})`,
      ),
      description:
        "Exported broadcast receivers wake automatically on incoming SMS OTPs or device reboot.",
    });
    riskScore += 25;
  }

  // 5. Call Log / Outgoing Call Surveillance
  if (hasCallLog) {
    threatBreakdown.push({
      id: "CALL_SURVEILLANCE",
      title: "Call Log & Outgoing Call Interception",
      severity: "MEDIUM",
      matchedIndicators: [
        permSet.has("android.permission.READ_CALL_LOG")
          ? "READ_CALL_LOG"
          : null,
        permSet.has("android.permission.PROCESS_OUTGOING_CALLS")
          ? "PROCESS_OUTGOING_CALLS"
          : null,
      ].filter((x): x is string => Boolean(x)),
      description:
        "Allows monitoring call history or intercepting helpline verification calls.",
    });
    riskScore += 15;
  }

  // 6. Debuggable / Cleartext / Lure Package Naming
  if (applicationFlags.debuggable || applicationFlags.usesCleartextTraffic) {
    threatBreakdown.push({
      id: "INSECURE_APP_FLAGS",
      title: "Insecure Application Manifest Flags",
      severity: "MEDIUM",
      matchedIndicators: [
        applicationFlags.debuggable ? "android:debuggable=true" : null,
        applicationFlags.usesCleartextTraffic
          ? "android:usesCleartextTraffic=true"
          : null,
      ].filter((x): x is string => Boolean(x)),
      description:
        "App allows cleartext HTTP exfiltration or debuggable runtime attachment.",
    });
    riskScore += 10;
  }

  if (
    packageName &&
    /(?:rto|challan|parivahan|kyc|sbi|hdfc|icici|wedding|invite|e.?challan|pm.?kisan|electricity)/i.test(
      packageName,
    )
  ) {
    threatBreakdown.push({
      id: "SUSPICIOUS_LURE_PACKAGE_NAME",
      title: "High-Risk Indian Scam Lure Package Identifier",
      severity: "HIGH",
      matchedIndicators: [packageName],
      description:
        "Side-loaded APK package name mimics common Indian RTO/e-Challan, banking KYC, or wedding-invite lures.",
    });
    riskScore += 20;
  }

  riskScore = Math.min(100, Math.max(0, riskScore));
  const riskLevel: ApkInspectionData["riskLevel"] =
    riskScore >= 70
      ? "HIGH_RISK_SCAM"
      : riskScore >= 35
        ? "SUSPICIOUS"
        : "SAFE";

  return {
    dangerousPermissions,
    threatBreakdown,
    riskScore,
    riskLevel,
  };
}

/**
 * Inspects an uploaded `.apk` or `.zip` archive (including nested `.apk` entries)
 * using JSZip and a custom binary AXML AndroidManifest.xml parser.
 */
export async function inspectApkOrZipBuffer(
  input: Uint8Array | ArrayBuffer,
  archiveName = "upload.apk",
  nestingDepth = 0,
): Promise<ApkInspectionResult> {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);

  if (!bytes || bytes.length === 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_FILE",
        message: `Uploaded archive "${archiveName}" is empty.`,
      },
    };
  }

  if (bytes.length > MAX_ARCHIVE_BYTES) {
    return {
      ok: false,
      error: {
        code: "FILE_TOO_LARGE",
        message: `Archive "${archiveName}" exceeds ${MAX_ARCHIVE_BYTES} bytes limit.`,
      },
    };
  }

  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(bytes);
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "INVALID_ARCHIVE",
        message:
          err instanceof Error
            ? `Unable to parse "${archiveName}" as a valid APK/ZIP archive: ${err.message}`
            : `Unable to parse "${archiveName}" as a valid APK/ZIP archive.`,
      },
    };
  }

  const allEntries = Object.keys(zip.files);
  const embeddedApks = allEntries.filter(
    (name) => name.toLowerCase().endsWith(".apk") && !zip.files[name].dir,
  );

  // Locate AndroidManifest.xml directly (case-insensitive)
  const manifestKey = allEntries.find(
    (name) =>
      !zip.files[name].dir &&
      name.toLowerCase() === "androidmanifest.xml",
  );

  // If this is a .zip wrapper (e.g. RTO_Challan.zip containing app.apk), recurse 1 level
  if (!manifestKey && embeddedApks.length > 0 && nestingDepth === 0) {
    const firstNestedApk = embeddedApks[0];
    const nestedBytes = await zip.files[firstNestedApk].async("uint8array");
    const nestedResult = await inspectApkOrZipBuffer(
      nestedBytes,
      archiveName,
      nestingDepth + 1,
    );
    if (nestedResult.ok) {
      return {
        ok: true,
        data: {
          ...nestedResult.data,
          nestedApkName: firstNestedApk,
          embeddedApks,
        },
      };
    }
    return nestedResult;
  }

  if (!manifestKey) {
    return {
      ok: false,
      error: {
        code: "MANIFEST_NOT_FOUND",
        message: `No AndroidManifest.xml (or embedded .apk) found inside "${archiveName}".`,
      },
    };
  }

  const manifestBytes = await zip.files[manifestKey].async("uint8array");
  if (manifestBytes.length === 0 || manifestBytes.length > MAX_MANIFEST_BYTES) {
    return {
      ok: false,
      error: {
        code: "MALFORMED_MANIFEST",
        message: `AndroidManifest.xml size (${manifestBytes.length} bytes) is invalid.`,
      },
    };
  }

  let manifestNode: ParsedElementNode;
  let manifestFormat: ApkInspectionData["manifestFormat"];

  try {
    const view = new DataView(
      manifestBytes.buffer,
      manifestBytes.byteOffset,
      manifestBytes.byteLength,
    );
    const isBinaryAxml =
      manifestBytes.length >= 8 && view.getUint16(0, true) === RES_XML_TYPE;

    if (isBinaryAxml) {
      manifestFormat = "AXML_BINARY";
      manifestNode = parseBinaryAndroidManifest(manifestBytes);
    } else {
      const asText = new TextDecoder("utf-8", { fatal: false }).decode(
        manifestBytes,
      );
      if (!asText.includes("<manifest")) {
        return {
          ok: false,
          error: {
            code: "MALFORMED_MANIFEST",
            message:
              "AndroidManifest.xml is neither valid binary AXML nor plain XML.",
          },
        };
      }
      manifestFormat = "TEXT_XML";
      manifestNode = parseTextAndroidManifest(asText);
    }
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "MALFORMED_MANIFEST",
        message:
          err instanceof Error
            ? `Failed to decode AndroidManifest.xml: ${err.message}`
            : "Failed to decode AndroidManifest.xml.",
      },
    };
  }

  const packageName = manifestNode.attrs.package ?? null;
  const versionName = manifestNode.attrs.versionName ?? null;
  const versionCode = manifestNode.attrs.versionCode ?? null;

  const usesSdkNode = collectNodesByTag(manifestNode, "uses-sdk")[0];
  const minSdkVersion = usesSdkNode?.attrs.minSdkVersion ?? null;
  const targetSdkVersion = usesSdkNode?.attrs.targetSdkVersion ?? null;

  const permissionSet = new Set<string>();
  for (const tag of ["uses-permission", "uses-permission-sdk-23"]) {
    for (const pNode of collectNodesByTag(manifestNode, tag)) {
      if (pNode.attrs.name) {
        permissionSet.add(pNode.attrs.name);
      }
    }
  }
  const permissions = Array.from(permissionSet).sort();

  const appNode = collectNodesByTag(manifestNode, "application")[0];
  const applicationFlags = {
    debuggable: appNode?.attrs.debuggable === "true",
    usesCleartextTraffic: appNode?.attrs.usesCleartextTraffic === "true",
    allowBackup: appNode?.attrs.allowBackup === "true",
  };

  const exportedReceivers = extractComponents(appNode, "receiver");
  const exportedServices = extractComponents(appNode, "service");
  const exportedActivities = extractComponents(appNode, "activity");

  const hasDexBytecode = allEntries.some((entry) =>
    /^classes\d*\.dex$/i.test(entry),
  );

  const threatEval = evaluateApkThreats(
    packageName,
    permissions,
    exportedReceivers,
    exportedServices,
    applicationFlags,
  );

  return {
    ok: true,
    data: {
      archiveName,
      nestedApkName: null,
      manifestFormat,
      packageName,
      versionName,
      versionCode,
      minSdkVersion,
      targetSdkVersion,
      applicationFlags,
      permissions,
      dangerousPermissions: threatEval.dangerousPermissions,
      exportedReceivers,
      exportedServices,
      exportedActivities,
      hasDexBytecode,
      embeddedApks,
      threatBreakdown: threatEval.threatBreakdown,
      riskLevel: threatEval.riskLevel,
      riskScore: threatEval.riskScore,
    },
  };
}
