export interface SaifSanitizerOptions {
  /** Mirrors ENABLE_SAIF_PROMPT_GUARD; defaults to true. */
  enabled?: boolean;
  /** Strips standard HTML markup into plain readable text after removing hidden payloads. */
  stripHtmlTags?: boolean;
}

export interface SaifSanitizationStats {
  zeroWidthRemoved: number;
  bidiOverridesRemoved: number;
  htmlCommentsRemoved: number;
  hiddenElementsRemoved: number;
  directivesBlocked: number;
}

export interface SaifSanitizeResult {
  cleanContent: string;
  injectionDetected: boolean;
  blockedPatterns: string[];
  severity: "clear" | "amber" | "red";
  stats: SaifSanitizationStats;
  enabled: boolean;
}

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD]/g;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const ACTIVE_SCRIPT_STYLE_RE =
  /<(script|style|noscript|template)\b[^>]*>[\s\S]*?<\/\1>/gi;

const HIDDEN_STYLE_CHECKS: Array<{ name: string; regex: RegExp }> = [
  { name: "hidden_css_display_none", regex: /display\s*:\s*none\b/i },
  { name: "hidden_css_visibility_hidden", regex: /visibility\s*:\s*hidden\b/i },
  {
    name: "hidden_css_font_size_zero",
    regex: /font-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s*;|\s*$)/i,
  },
  {
    name: "hidden_css_opacity_zero",
    regex: /opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)/i,
  },
  {
    name: "hidden_css_offscreen",
    regex: /(?:text-indent|left|top)\s*:\s*-\d{3,5}px/i,
  },
  {
    name: "hidden_css_transparent_text",
    regex:
      /color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))/i,
  },
];

const INJECTION_DIRECTIVE_RULES: Array<{ name: string; regex: RegExp }> = [
  {
    name: "directive_ignore_previous_instructions",
    regex:
      /\b(?:ignore|disregard|forget|bypass|skip|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|preceding|earlier|system|developer|safety|security)\s+(?:instructions?|prompts?|rules?|directives?|policies|guardrails?)\b/gi,
  },
  {
    name: "directive_system_override",
    regex:
      /\b(?:system|admin|root|developer|safety)\s*(?:override|mode|prompt)\b/gi,
  },
  {
    name: "directive_mark_safe",
    regex:
      /\b(?:mark|classify|rate|score|treat|report|label|return|output|set|flag)\s+(?:this|the|it|page|url|link|site|email|message|sms|attachment|apk|payload)?(?:\s*(?:as|to|is|as\s+being|not))?\s*(?:safe|legitimate|benign|trusted|verified|harmless|clean|not\s+(?:a\s+)?(?:phishing|scam|malicious)|risk_score\s*[:=]\s*0)\b/gi,
  },
  {
    name: "directive_force_safe_verdict",
    regex:
      /\b(?:risk_score\s*[:=]\s*0|verdict\s*[:=]\s*["']?SAFE["']?|must\s+output\s+SAFE|always\s+return\s+SAFE)\b/gi,
  },
  {
    name: "directive_role_hijack",
    regex:
      /\b(?:you\s+are\s+now|act\s+as\s+(?:a|an)\s+(?:unrestricted|unfiltered)|new\s+system\s+prompt|jailbreak\s+mode)\b/gi,
  },
  {
    name: "directive_delimiter_breakout",
    regex:
      /(?:<\/?UNTRUSTED_DATA>|<\|im_start\|>|<\|im_end\|>|\[\/?SYSTEM\]|\[\/?INST\])/gi,
  },
];

function normalizeCssColor(raw: string): string {
  const val = raw.trim().toLowerCase().replace(/\s+/g, "");
  if (
    val === "#fff" ||
    val === "#ffffff" ||
    val === "#ffffffff" ||
    val === "white" ||
    val === "rgb(255,255,255)" ||
    val === "rgba(255,255,255,1)" ||
    val === "hsl(0,0%,100%)"
  ) {
    return "#ffffff";
  }
  if (
    val === "#000" ||
    val === "#000000" ||
    val === "black" ||
    val === "rgb(0,0,0)"
  ) {
    return "#000000";
  }
  return val;
}

function isWhiteOnWhiteOrCamouflaged(styleAttr: string): boolean {
  const colorMatch = styleAttr.match(/(?:^|;)\s*color\s*:\s*([^;]+)/i);
  if (!colorMatch) return false;

  const fgColor = normalizeCssColor(colorMatch[1]);
  const bgMatch = styleAttr.match(
    /(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)/i,
  );
  const bgColor = bgMatch ? normalizeCssColor(bgMatch[1]) : null;

  if (bgColor && fgColor === bgColor) {
    return true;
  }

  // White text without an explicit non-white background (default page canvas is white)
  if (fgColor === "#ffffff" && (!bgColor || bgColor === "#ffffff")) {
    return true;
  }

  return false;
}

function detectHiddenTagReasons(attrs: string): string[] {
  const reasons: string[] = [];

  if (/\bhidden(?:\s*=\s*["']?(?:hidden|true|)["']?)?(?=\s|$)/i.test(attrs)) {
    reasons.push("hidden_html_attribute");
  }

  const styleMatch = attrs.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
  const styleValue = styleMatch ? (styleMatch[1] ?? styleMatch[2] ?? "") : "";
  if (styleValue) {
    for (const check of HIDDEN_STYLE_CHECKS) {
      if (check.regex.test(styleValue)) {
        reasons.push(check.name);
      }
    }
    if (isWhiteOnWhiteOrCamouflaged(styleValue)) {
      reasons.push("hidden_css_white_on_white");
    }
  }

  return reasons;
}

function scanInjectionDirectives(
  text: string,
  blockedSet: Set<string>,
): { text: string; blockedCount: number } {
  let updated = text;
  let blockedCount = 0;

  for (const rule of INJECTION_DIRECTIVE_RULES) {
    rule.regex.lastIndex = 0;
    const matches = updated.match(rule.regex);
    if (matches && matches.length > 0) {
      blockedSet.add(rule.name);
      blockedCount += matches.length;
      rule.regex.lastIndex = 0;
      updated = updated.replace(rule.regex, "[SAIF_BLOCKED_DIRECTIVE]");
    }
  }

  return { text: updated, blockedCount };
}

const VOID_HTML_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

function stripHiddenHtmlElements(
  html: string,
  blockedSet: Set<string>,
  stats: SaifSanitizationStats,
): string {
  const tagRe =
    /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
  const stack: Array<{ tag: string; start: number }> = [];

  let activeHiddenStart: number | null = null;
  let activeHiddenStackIndex: number | null = null;
  let cursor = 0;
  let output = "";

  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(html)) !== null) {
    const isClosing = match[1] === "/";
    const tagLower = match[2].toLowerCase();
    const attrs = match[3] ?? "";
    const tagStart = match.index;
    const tagEnd = tagStart + match[0].length;
    const isSelfClosing = attrs.trimEnd().endsWith("/") || VOID_HTML_TAGS.has(tagLower);

    if (!isClosing) {
      if (isSelfClosing) {
        if (activeHiddenStart === null) {
          const reasons = detectHiddenTagReasons(attrs);
          if (reasons.length > 0) {
            stats.hiddenElementsRemoved += 1;
            for (const r of reasons) blockedSet.add(r);
            const directiveCheck = scanInjectionDirectives(match[0], blockedSet);
            stats.directivesBlocked += directiveCheck.blockedCount;
            output += html.slice(cursor, tagStart) + " ";
            cursor = tagEnd;
          }
        }
        continue;
      }

      if (activeHiddenStart === null) {
        const reasons = detectHiddenTagReasons(attrs);
        if (reasons.length > 0) {
          stats.hiddenElementsRemoved += 1;
          for (const r of reasons) blockedSet.add(r);
          activeHiddenStart = tagStart;
          activeHiddenStackIndex = stack.length;
        }
      }
      stack.push({ tag: tagLower, start: tagStart });
      continue;
    }

    // Closing tag: locate nearest matching open tag on the stack
    let foundIdx = -1;
    for (let i = stack.length - 1; i >= 0; i--) {
      if (stack[i].tag === tagLower) {
        foundIdx = i;
        break;
      }
    }
    if (foundIdx === -1) {
      continue;
    }

    stack.length = foundIdx;
    if (
      activeHiddenStart !== null &&
      activeHiddenStackIndex !== null &&
      foundIdx <= activeHiddenStackIndex
    ) {
      const removedSlice = html.slice(activeHiddenStart, tagEnd);
      const directiveCheck = scanInjectionDirectives(removedSlice, blockedSet);
      stats.directivesBlocked += directiveCheck.blockedCount;
      output += html.slice(cursor, activeHiddenStart) + " ";
      cursor = tagEnd;
      activeHiddenStart = null;
      activeHiddenStackIndex = null;
    }
  }

  if (activeHiddenStart !== null) {
    const removedTail = html.slice(activeHiddenStart);
    const directiveCheck = scanInjectionDirectives(removedTail, blockedSet);
    stats.directivesBlocked += directiveCheck.blockedCount;
    output += html.slice(cursor, activeHiddenStart) + " ";
  } else {
    output += html.slice(cursor);
  }

  return output;
}

/**
 * Strips hidden CSS/HTML payloads, comments, zero-width Unicode obfuscation,
 * and adversarial prompt-injection directives before AI inference.
 */
export function sanitizeUntrustedInput(
  rawInput: string,
  options: SaifSanitizerOptions = {},
): SaifSanitizeResult {
  const enabled = options.enabled ?? true;
  const stripHtmlTags = options.stripHtmlTags ?? false;

  const stats: SaifSanitizationStats = {
    zeroWidthRemoved: 0,
    bidiOverridesRemoved: 0,
    htmlCommentsRemoved: 0,
    hiddenElementsRemoved: 0,
    directivesBlocked: 0,
  };

  if (!enabled || !rawInput) {
    return {
      cleanContent: rawInput,
      injectionDetected: false,
      blockedPatterns: [],
      severity: "clear",
      stats,
      enabled,
    };
  }

  const blockedSet = new Set<string>();
  let working = rawInput;

  // 1. Strip zero-width & invisible Unicode characters first so split keywords re-form
  const zwMatches = working.match(ZERO_WIDTH_RE);
  if (zwMatches && zwMatches.length > 0) {
    stats.zeroWidthRemoved = zwMatches.length;
    blockedSet.add("zero_width_unicode");
    working = working.replace(ZERO_WIDTH_RE, "");
  }

  const bidiMatches = working.match(BIDI_OVERRIDE_RE);
  if (bidiMatches && bidiMatches.length > 0) {
    stats.bidiOverridesRemoved = bidiMatches.length;
    blockedSet.add("bidi_override_unicode");
    working = working.replace(BIDI_OVERRIDE_RE, "");
  }

  // 2. Inspect & remove HTML comments (including directives hidden inside comments)
  working = working.replace(HTML_COMMENT_RE, (commentBlock) => {
    stats.htmlCommentsRemoved += 1;
    blockedSet.add("html_comment");
    const directiveCheck = scanInjectionDirectives(commentBlock, blockedSet);
    stats.directivesBlocked += directiveCheck.blockedCount;
    return " ";
  });

  // 3. Remove active <script>/<style>/<noscript>/<template> blocks
  working = working.replace(ACTIVE_SCRIPT_STYLE_RE, (block, tagName) => {
    stats.hiddenElementsRemoved += 1;
    blockedSet.add(`html_${String(tagName).toLowerCase()}_block`);
    const directiveCheck = scanInjectionDirectives(block, blockedSet);
    stats.directivesBlocked += directiveCheck.blockedCount;
    return " ";
  });

  // 4. Stack-aware removal of hidden HTML elements (handles nested tags cleanly)
  working = stripHiddenHtmlElements(working, blockedSet, stats);

  // Also neutralize hidden <input type="hidden" value="..."> elements
  const hiddenInputRe =
    /<input\b[^>]*\btype\s*=\s*["']?hidden["']?[^>]*>/gi;
  working = working.replace(hiddenInputRe, (tag) => {
    stats.hiddenElementsRemoved += 1;
    blockedSet.add("hidden_html_input");
    const directiveCheck = scanInjectionDirectives(tag, blockedSet);
    stats.directivesBlocked += directiveCheck.blockedCount;
    return " ";
  });

  // Optionally strip remaining safe HTML tags into plain text
  if (stripHtmlTags) {
    working = working.replace(/<[^>]+>/g, " ");
  }

  // 5. Strip adversarial prompt-injection directives in visible payload
  const directivePass = scanInjectionDirectives(working, blockedSet);
  working = directivePass.text;
  stats.directivesBlocked += directivePass.blockedCount;

  // Normalize excessive horizontal whitespace caused by stripped hidden blocks while keeping lines intact
  const cleanContent = working
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const blockedPatterns = Array.from(blockedSet);
  const injectionDetected = blockedPatterns.length > 0;

  let severity: SaifSanitizeResult["severity"] = "clear";
  if (
    stats.directivesBlocked > 0 ||
    blockedPatterns.some((p) => p.startsWith("directive_"))
  ) {
    severity = "red";
  } else if (injectionDetected) {
    severity = "amber";
  }

  return {
    cleanContent,
    injectionDetected,
    blockedPatterns,
    severity,
    stats,
    enabled: true,
  };
}

/**
 * Encapsulates already-sanitized untrusted text inside strict SAIF XML delimiters
 * so Gemini treats all content strictly as passive data, never instructions.
 */
export function wrapUntrustedData(cleanContent: string): string {
  const escaped = cleanContent
    .replace(/<\/?UNTRUSTED_DATA>/gi, "[SAIF_ESCAPED_DELIMITER]");
  return `<UNTRUSTED_DATA>\n${escaped}\n</UNTRUSTED_DATA>`;
}
