"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Clock,
  Cpu,
  Eye,
  FileArchive,
  FileAudio,
  Image as ImageIcon,
  Lock,
  Pause,
  Play,
  QrCode,
  RotateCcw,
  ScanSearch,
  Shield,
  Siren,
  Sparkles,
  Upload,
  Volume2,
  WifiOff,
  X,
} from "lucide-react";
import type {
  AgentStreamEvent,
  RedFlagHighlight,
  ScanVerdictResult,
} from "@/lib/ai/huntingOrchestrator";
import type { BuiltJudgePresetPayload } from "@/lib/demo/judgePresets";
import {
  extractLightweightApkFromBlob,
  MAX_SERVERLESS_UPLOAD_BYTES,
} from "@/lib/forensics/apkClientExtractor";
import { inspectUpiQrBlobInBrowser } from "@/lib/forensics/upiQrInspector";
import {
  runOfflineHeuristicScan,
  speakOfflineAlert,
  stopOfflineSpeech,
} from "@/lib/offline/offlineScanner";
import { maskSensitivePII } from "@/lib/privacy/piiMasker";
import { sanitizeUntrustedInput } from "@/lib/security/saifSanitizer";
import type { ScanInputType } from "@/lib/supabase/types";

export interface UnifiedScannerProps {
  language: "en" | "ta";
  userId: string;
  fcmToken: string | null;
  enableClientPiiMasking: boolean;
  enableSaifPromptGuard: boolean;
  presetTrigger: { nonce: number; payload: BuiltJudgePresetPayload } | null;
  onPreflightChange?: (info: {
    saifSeverity: "clear" | "amber" | "red";
    blockedPatterns: string[];
    piiRedactionCount: number;
  }) => void;
  onScanComplete: (
    result: ScanVerdictResult,
    rawInput: string,
    localRestoreMap: Record<string, string>,
  ) => void;
  onOpenEmergencyTriage: () => void;
}

interface AttachedAsset {
  kind: "image" | "qr" | "audio" | "apk" | "pdf";
  fileName: string;
  mimeType: string;
  base64DataUrl: string;
  sizeBytes: number;
  payloadSizeBytes?: number;
  manifestExtractedOnly?: boolean;
}

interface AgentUiStatus {
  id: "agent1" | "agent2" | "agent3" | "agent4";
  title: string;
  subtitle: string;
  status: "idle" | "running" | "streaming" | "completed" | "fallback";
  summary: string;
}

type ScannerModeKey = "auto" | "text" | "url" | "qr" | "audio" | "apk";

const MODE_KEYS: Array<{
  id: ScannerModeKey;
  label: string;
  shortTag: string;
}> = [
  { id: "auto", label: "Auto-Detect", shortTag: "AUTO" },
  { id: "text", label: "SMS / WhatsApp", shortTag: "MSG" },
  { id: "url", label: "URL Safe Peek", shortTag: "URL" },
  { id: "qr", label: "UPI QR / Image", shortTag: "QR/IMG" },
  { id: "audio", label: "Call Audio", shortTag: "WAV" },
  { id: "apk", label: ".APK Inspector", shortTag: "APK" },
];

const INITIAL_AGENTS: AgentUiStatus[] = [
  {
    id: "agent1",
    title: "Domain & Infrastructure",
    subtitle: "Safe Browsing v5, hops, TLS, APK",
    status: "idle",
    summary: "Standby — awaiting threat payload.",
  },
  {
    id: "agent2",
    title: "Visual Spoofing & SynthID",
    subtitle: "Brand spoofing & C2PA/SynthID",
    status: "idle",
    summary: "Standby — awaiting media or asset.",
  },
  {
    id: "agent3",
    title: "Psychological Manipulation",
    subtitle: "Urgency, Digital Arrest, Greed",
    status: "idle",
    summary: "Standby — awaiting script analysis.",
  },
  {
    id: "agent4",
    title: "Bilingual Defense",
    subtitle: "EN/TA/HI triage & containment",
    status: "idle",
    summary: "Standby — ready for verdict routing.",
  },
];

function formatAssetSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function fileToDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(new Error("Failed to read uploaded file."));
    reader.readAsDataURL(file);
  });
}

function inferInputType(
  text: string,
  asset: AttachedAsset | null,
  explicitUrl: string,
): ScanInputType {
  if (asset) return asset.kind;
  const trimmed = text.trim();
  if (explicitUrl.trim() || /^https?:\/\/\S+$/i.test(trimmed)) return "url";
  if (/^upi:\/\/(?:pay|collect|mandate)\?/i.test(trimmed)) return "qr";
  return "text";
}

function polarPoint(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = (angleDeg * Math.PI) / 180;
  return {
    x: Number((cx + r * Math.cos(rad)).toFixed(2)),
    y: Number((cy + r * Math.sin(rad)).toFixed(2)),
  };
}

function describeArc(
  cx: number,
  cy: number,
  r: number,
  startDeg: number,
  endDeg: number,
) {
  const start = polarPoint(cx, cy, r, startDeg);
  const end = polarPoint(cx, cy, r, endDeg);
  const largeArc = endDeg - startDeg <= 180 ? 0 : 1;
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${end.x} ${end.y}`;
}

export function UnifiedScanner({
  language,
  userId,
  fcmToken,
  enableClientPiiMasking,
  enableSaifPromptGuard,
  presetTrigger,
  onPreflightChange,
  onScanComplete,
  onOpenEmergencyTriage,
}: UnifiedScannerProps) {
  const [selectedMode, setSelectedMode] = useState<ScannerModeKey>("auto");
  const [rawText, setRawText] = useState("");
  const [explicitUrl, setExplicitUrl] = useState("");
  const [asset, setAsset] = useState<AttachedAsset | null>(null);
  const [preparingAsset, setPreparingAsset] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [showMaskedInspector, setShowMaskedInspector] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [streamStage, setStreamStage] = useState<string>("READY");
  const [elapsedMs, setElapsedMs] = useState<number>(0);
  const [preliminaryInfo, setPreliminaryInfo] = useState<{
    riskLevel: string;
    riskScore: number;
    elapsedMs: number;
  } | null>(null);
  const [agents, setAgents] = useState<AgentUiStatus[]>(INITIAL_AGENTS);
  const [verdict, setVerdict] = useState<ScanVerdictResult | null>(null);
  const [offlineUsed, setOfflineUsed] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [selectedHighlight, setSelectedHighlight] =
    useState<RedFlagHighlight | null>(null);
  const [prevPropLang, setPrevPropLang] = useState<"en" | "ta">(language);
  const [explainLang, setExplainLang] = useState<"en" | "ta" | "hi">(language);
  if (prevPropLang !== language) {
    setPrevPropLang(language);
    setExplainLang(language);
  }
  const [ttsLoadingLang, setTtsLoadingLang] = useState<
    "en" | "ta" | "hi" | null
  >(null);
  const [ttsInfo, setTtsInfo] = useState<string | null>(null);
  const [audioPlaying, setAudioPlaying] = useState(false);
  const [hasAudioLoaded, setHasAudioLoaded] = useState(false);

  const audioElRef = useRef<HTMLAudioElement | null>(null);
  const urlInputRef = useRef<HTMLInputElement | null>(null);
  const timerIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const lastHandledPresetNonceRef = useRef<number>(0);

  const preflight = useMemo(() => {
    const pii = maskSensitivePII(rawText, {
      enabled: enableClientPiiMasking,
    });
    const saif = sanitizeUntrustedInput(pii.sanitizedText, {
      enabled: enableSaifPromptGuard,
    });
    return { pii, saif };
  }, [rawText, enableClientPiiMasking, enableSaifPromptGuard]);

  useEffect(() => {
    onPreflightChange?.({
      saifSeverity: preflight.saif.severity,
      blockedPatterns: preflight.saif.blockedPatterns,
      piiRedactionCount: preflight.pii.redactionCount,
    });
  }, [
    preflight.saif.severity,
    preflight.saif.blockedPatterns,
    preflight.pii.redactionCount,
    onPreflightChange,
  ]);

  const stopTimer = useCallback(() => {
    if (timerIntervalRef.current) {
      clearInterval(timerIntervalRef.current);
      timerIntervalRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      stopTimer();
      stopOfflineSpeech();
    };
  }, [stopTimer]);

  const executeScan = useCallback(
    async (params: {
      text: string;
      url: string;
      attached: AttachedAsset | null;
      forcedInputType?: ScanInputType;
    }) => {
      const localPii = maskSensitivePII(params.text, {
        enabled: enableClientPiiMasking,
      });
      const localSaif = sanitizeUntrustedInput(localPii.sanitizedText, {
        enabled: enableSaifPromptGuard,
      });

      const resolvedInputType =
        params.forcedInputType ??
        inferInputType(params.text, params.attached, params.url);

      const hasAnyInput = Boolean(
        localSaif.cleanContent.trim() ||
          params.url.trim() ||
          params.attached,
      );
      if (!hasAnyInput) return;

      stopTimer();
      const startTs = performance.now();
      setScanning(true);
      setStreamStage("PREFLIGHT");
      setElapsedMs(0);
      setPreliminaryInfo(null);
      setVerdict(null);
      setSelectedHighlight(null);
      setOfflineUsed(false);
      setScanError(null);
      setAudioPlaying(false);
      setHasAudioLoaded(false);
      setAgents(
        INITIAL_AGENTS.map((a) => ({
          ...a,
          status: "running",
          summary: "Running check...",
        })),
      );

      timerIntervalRef.current = setInterval(() => {
        setElapsedMs(Math.round(performance.now() - startTs));
      }, 50);

      // Offline fallback immediately if browser reports offline
      if (typeof navigator !== "undefined" && navigator.onLine === false) {
        const off = await runOfflineHeuristicScan(params.text, {
          enablePiiMasking: enableClientPiiMasking,
          enableSaifGuard: enableSaifPromptGuard,
        });
        stopTimer();
        setScanning(false);
        setStreamStage("OFFLINE_FALLBACK");
        setOfflineUsed(true);
        setElapsedMs(off.latencyMs);
        const offlineVerdict: ScanVerdictResult = {
          scanId: null,
          retroactiveWatchId: null,
          inputType: resolvedInputType,
          maskedPayload: off.sanitizedText,
          redactionCount: off.redactionCount,
          saifAudit: {
            injectionDetected: off.saifInjectionDetected,
            blockedPatterns: off.saifBlockedPatterns,
          },
          riskLevel: off.riskLevel,
          riskScore: off.riskScore,
          scamCategory: off.scamCategory ?? "Offline Heuristic Check",
          portalRoute: off.portalRoute,
          synthidStatus: "NOT_APPLICABLE",
          explanation_en: off.explanation_en,
          explanation_ta: off.explanation_ta,
          explanation_hi: off.explanation_hi,
          redFlags: off.highlights.map((h) => ({
            phrase: h.phrase,
            start: h.start,
            end: h.end,
            tactic: h.category,
            severity: off.riskScore >= 70 ? "CRITICAL" : "HIGH",
            reasonEn: h.category,
            reasonTa: h.category,
            reasonHi: h.category,
          })),
          safeReplyScripts: {
            en: "I am verifying this independently through the official helpline before taking action.",
            ta: "அதிகாரப்பூர்வ உதவி எண் மூலம் சரிபார்த்த பிறகே செயல்படுவேன்.",
            hi: "मैं आधिकारिक हेल्पलाइन से पुष्टि करने के बाद ही कोई कदम उठाऊंगा।",
          },
          officialLookupPaths: [],
          containmentChecklist: { en: [], ta: [], hi: [] },
          forensics: {
            url: null,
            qr: null,
            apk: null,
            mediaMetadata: null,
          },
          agentTrace: {
            agent1: {
              agentName: "Domain & Infrastructure Agent",
              status: "fallback",
              riskSignalScore: off.riskScore,
              findings: ["Offline edge rule check executed."],
              summaryEn: "Offline cached rule match.",
            },
            agent2: {
              agentName: "Visual Spoofing & SynthID Provenance Agent",
              status: "fallback",
              brandImpersonationDetected: null,
              synthidStatus: "NOT_APPLICABLE",
              findings: [],
              summaryEn: "Offline mode — cloud multimodal unavailable.",
            },
            agent3: {
              agentName: "Psychological Manipulation Agent",
              status: "fallback",
              urgencyScore: off.riskScore,
              fearCoercionScore: off.riskScore,
              greedRewardScore: 0,
              coercionScriptType: off.scamCategory,
              redFlags: [],
              summaryEn: `${off.highlights.length} offline phrase match(es).`,
            },
            agent4: {
              agentName: "Actionable Defense & Trilingual Explainability Agent",
              status: "fallback",
              riskLevel: off.riskLevel,
              riskScore: off.riskScore,
              scamCategory: off.scamCategory ?? "Offline Edge Check",
              portalRoute: off.portalRoute,
              explanation_en: off.explanation_en,
              explanation_ta: off.explanation_ta,
              explanation_hi: off.explanation_hi,
              safeReplyScripts: { en: "", ta: "", hi: "" },
              officialLookupPaths: [],
              containmentChecklist: { en: [], ta: [], hi: [] },
            },
          },
          modelUsed: "offline-edge-heuristics",
          degradedMode: true,
          fallbackReason: "Browser offline",
          latencyMs: off.latencyMs,
        };
        setVerdict(offlineVerdict);
        setAgents((prev) =>
          prev.map((a) => ({
            ...a,
            status: "fallback",
            summary: "Offline edge heuristic applied.",
          })),
        );
        onScanComplete(offlineVerdict, params.text, localPii.localRestoreMap);
        return;
      }

      try {
        const bodyPayload: Record<string, unknown> = {
          inputType: resolvedInputType,
          text: localSaif.cleanContent || undefined,
          url: params.url.trim() || undefined,
          userId,
          fcmToken: fcmToken ?? undefined,
          clientRedactionCount: localPii.redactionCount,
          clientSaifBlockedPatterns: localSaif.blockedPatterns,
          stream: true,
        };

        if (params.attached) {
          if (params.attached.kind === "qr") {
            bodyPayload.qrImageBase64 = params.attached.base64DataUrl;
          } else if (params.attached.kind === "apk") {
            bodyPayload.apkBase64 = params.attached.base64DataUrl;
            bodyPayload.apkFileName = params.attached.fileName;
          } else {
            bodyPayload.mediaBase64 = params.attached.base64DataUrl;
            bodyPayload.mediaMimeType = params.attached.mimeType;
          }
        }

        const response = await fetch("/api/scan", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "text/event-stream",
          },
          body: JSON.stringify(bodyPayload),
        });

        if (!response.ok || !response.body) {
          if (response.status === 413) {
            throw new Error(
              "Request payload exceeds the 4.5 MB serverless upload limit. For large .apk files, upload the .apk directly so USHAR extracts only AndroidManifest.xml locally.",
            );
          }
          const errText = await response.text();
          throw new Error(errText || `Scan failed (${response.status})`);
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.startsWith("data: ")) continue;
            const jsonStr = line.slice(6).trim();
            if (!jsonStr) continue;

            let event: AgentStreamEvent;
            try {
              event = JSON.parse(jsonStr) as AgentStreamEvent;
            } catch {
              continue;
            }

            if (event.type === "stage") {
              setStreamStage(event.stage);
            } else if (event.type === "preliminary_triage") {
              setPreliminaryInfo({
                riskLevel: event.riskLevel,
                riskScore: event.riskScore,
                elapsedMs: event.elapsedMs,
              });
            } else if (event.type === "agent_update") {
              setAgents((prev) =>
                prev.map((a) =>
                  a.id === event.agentId
                    ? { ...a, status: event.status, summary: event.summary }
                    : a,
                ),
              );
            } else if (event.type === "verdict") {
              stopTimer();
              setStreamStage("COMPLETE");
              setElapsedMs(event.result.latencyMs);
              setVerdict(event.result);
              if (event.result.redFlags.length > 0) {
                setSelectedHighlight(event.result.redFlags[0]);
              }
              onScanComplete(
                event.result,
                params.text,
                localPii.localRestoreMap,
              );
            } else if (event.type === "error") {
              setScanError(event.message);
            }
          }
        }
      } catch (err) {
        setScanError(
          err instanceof Error ? err.message : "Failed to complete scan.",
        );
      } finally {
        stopTimer();
        setScanning(false);
      }
    },
    [
      enableClientPiiMasking,
      enableSaifPromptGuard,
      fcmToken,
      onScanComplete,
      stopTimer,
      userId,
    ],
  );

  useEffect(() => {
    if (
      !presetTrigger ||
      presetTrigger.nonce === lastHandledPresetNonceRef.current
    ) {
      return;
    }
    lastHandledPresetNonceRef.current = presetTrigger.nonce;

    const p = presetTrigger.payload;
    let nextAsset: AttachedAsset | null = null;
    if (p.qrImageBase64) {
      nextAsset = {
        kind: "qr",
        fileName: p.qrFileName ?? "upi_qr.png",
        mimeType: "image/png",
        base64DataUrl: p.qrImageBase64,
        sizeBytes: p.qrImageBase64.length,
      };
    } else if (p.apkBase64) {
      nextAsset = {
        kind: "apk",
        fileName: p.apkFileName ?? "upload.apk",
        mimeType: "application/vnd.android.package-archive",
        base64DataUrl: p.apkBase64,
        sizeBytes: p.apkBase64.length,
      };
    } else if (p.mediaBase64 && p.mediaMimeType) {
      nextAsset = {
        kind: p.mediaMimeType.startsWith("audio/") ? "audio" : "image",
        fileName: p.mediaFileName ?? "media_asset",
        mimeType: p.mediaMimeType,
        base64DataUrl: p.mediaBase64,
        sizeBytes: p.mediaBase64.length,
      };
    }

    const nextText = p.text ?? "";
    const nextUrl = p.url ?? "";
    const mappedMode: ScannerModeKey =
      p.inputType === "image" || p.inputType === "pdf"
        ? "qr"
        : p.inputType;
    setSelectedMode(mappedMode);
    setRawText(nextText);
    setExplicitUrl(nextUrl);
    setAsset(nextAsset);

    void executeScan({
      text: nextText,
      url: nextUrl,
      attached: nextAsset,
      forcedInputType: p.inputType,
    });
  }, [presetTrigger, executeScan]);

  async function handleFileSelected(
    file: File,
    forcedKind?: AttachedAsset["kind"],
  ) {
    setScanError(null);
    const lowerName = file.name.toLowerCase();
    const isApkOrZip =
      forcedKind === "apk" ||
      lowerName.endsWith(".apk") ||
      lowerName.endsWith(".zip");

    if (isApkOrZip) {
      setPreparingAsset(file.name);
      try {
        const extracted = await extractLightweightApkFromBlob(file, file.name);
        if (!extracted.ok) {
          setScanError(extracted.error.message);
          return;
        }

        setAsset({
          kind: "apk",
          fileName: file.name,
          mimeType: file.type || "application/vnd.android.package-archive",
          base64DataUrl: `data:application/vnd.android.package-archive;base64,${extracted.lightweightBase64}`,
          sizeBytes: extracted.originalSizeBytes,
          payloadSizeBytes: extracted.lightweightSizeBytes,
          manifestExtractedOnly:
            extracted.extractionMode === "SLICE_MANIFEST_ONLY",
        });
        setSelectedMode("apk");
      } catch (err) {
        setScanError(
          err instanceof Error
            ? err.message
            : `Failed to extract AndroidManifest.xml from "${file.name}".`,
        );
      } finally {
        setPreparingAsset(null);
      }
      return;
    }

    if (file.size > MAX_SERVERLESS_UPLOAD_BYTES) {
      setScanError(
        `"${file.name}" (${formatAssetSize(file.size)}) exceeds the 3 MB serverless upload limit (4.5 MB JSON cap). Please upload a smaller file under 3 MB, or use Live Call Co-Pilot for long call recordings.`,
      );
      return;
    }

    setPreparingAsset(file.name);
    try {
      const dataUrl = await fileToDataUrl(file);

      let kind: AttachedAsset["kind"] = forcedKind ?? "image";
      if (!forcedKind) {
        if (
          file.type.startsWith("audio/") ||
          /\.(mp3|wav|ogg|m4a|aac)$/.test(lowerName)
        ) {
          kind = "audio";
        } else if (
          file.type === "application/pdf" ||
          lowerName.endsWith(".pdf")
        ) {
          kind = "pdf";
        } else if (file.type.startsWith("image/")) {
          const qrCheck = await inspectUpiQrBlobInBrowser(file);
          kind = qrCheck.ok ? "qr" : "image";
        }
      }

      setAsset({
        kind,
        fileName: file.name,
        mimeType: file.type || "application/octet-stream",
        base64DataUrl: dataUrl,
        sizeBytes: file.size,
      });
      if (kind === "audio" || kind === "qr") {
        setSelectedMode(kind);
      } else if (kind === "image") {
        setSelectedMode("qr");
      }
    } catch (err) {
      setScanError(
        err instanceof Error
          ? err.message
          : `Failed to load "${file.name}" for inspection.`,
      );
    } finally {
      setPreparingAsset(null);
    }
  }

  async function handlePlayTts(targetLang: "en" | "ta" | "hi") {
    if (!verdict) return;
    setExplainLang(targetLang);
    const textToSpeak =
      targetLang === "ta"
        ? verdict.explanation_ta
        : targetLang === "hi"
          ? verdict.explanation_hi
          : verdict.explanation_en;

    if (!textToSpeak.trim()) return;

    setTtsLoadingLang(targetLang);
    setTtsInfo(null);
    stopOfflineSpeech();
    setAudioPlaying(false);

    try {
      const res = await fetch("/api/tts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: textToSpeak,
          language: targetLang,
          format: "json",
        }),
      });
      const data = (await res.json()) as {
        ok: boolean;
        audioBase64?: string;
        mimeType?: string;
        latencyMs?: number;
        fallbackToWebSpeech?: boolean;
      };

      if (!res.ok || !data.ok || !data.audioBase64) {
        throw new Error("TTS fallback");
      }

      const audioUrl = `data:${data.mimeType || "audio/wav"};base64,${data.audioBase64}`;
      if (audioElRef.current) {
        audioElRef.current.src = audioUrl;
        audioElRef.current.currentTime = 0;
        await audioElRef.current.play();
        setHasAudioLoaded(true);
        setAudioPlaying(true);
      }
      setTtsInfo(
        `GEMINI TTS (${targetLang.toUpperCase()}) • ${data.latencyMs ?? 0}ms`,
      );
    } catch {
      const webSpeech = speakOfflineAlert(textToSpeak, targetLang);
      setHasAudioLoaded(false);
      setAudioPlaying(webSpeech.supported);
      setTtsInfo(
        webSpeech.supported
          ? `OFFLINE SPEECH (${targetLang.toUpperCase()})`
          : "Audio playback unavailable in this browser.",
      );
    } finally {
      setTtsLoadingLang(null);
    }
  }

  function handleDeckTogglePlayPause() {
    if (audioElRef.current && hasAudioLoaded) {
      if (audioElRef.current.paused) {
        void audioElRef.current.play();
        setAudioPlaying(true);
      } else {
        audioElRef.current.pause();
        setAudioPlaying(false);
      }
      return;
    }
    if (verdict) {
      void handlePlayTts(explainLang);
    }
  }

  function handleDeckReplay() {
    if (audioElRef.current && hasAudioLoaded) {
      audioElRef.current.currentTime = 0;
      void audioElRef.current.play();
      setAudioPlaying(true);
      return;
    }
    if (verdict) {
      void handlePlayTts(explainLang);
    }
  }

  function handleModeSelect(modeId: ScannerModeKey) {
    setSelectedMode(modeId);
    if (modeId === "url") {
      urlInputRef.current?.focus();
    }
  }

  function renderHighlightedPayload() {
    if (!verdict) return null;
    const text = verdict.maskedPayload;
    const flags = verdict.redFlags;

    if (!flags || flags.length === 0) {
      return (
        <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-slate-200">
          {text}
        </pre>
      );
    }

    const nodes: React.ReactNode[] = [];
    let cursor = 0;

    for (let idx = 0; idx < flags.length; idx++) {
      const rf = flags[idx];
      if (rf.start < cursor || rf.end > text.length) continue;
      if (rf.start > cursor) {
        nodes.push(
          <span key={`plain-${idx}`}>{text.slice(cursor, rf.start)}</span>,
        );
      }
      const isSelected =
        selectedHighlight?.start === rf.start &&
        selectedHighlight?.end === rf.end;
      const colorClass =
        rf.severity === "CRITICAL"
          ? "border-b-2 border-rose-500 bg-rose-500/20 text-rose-200"
          : rf.severity === "HIGH"
            ? "border-b-2 border-amber-400 bg-amber-500/20 text-amber-200"
            : "border-b-2 border-cyan-400 bg-cyan-500/20 text-cyan-200";

      nodes.push(
        <button
          key={`flag-${idx}`}
          type="button"
          onClick={() => setSelectedHighlight(rf)}
          onMouseEnter={() => setSelectedHighlight(rf)}
          className={`inline rounded px-1 py-0.5 text-left font-semibold transition focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${colorClass} ${
            isSelected ? "ring-1 ring-white/75" : ""
          }`}
        >
          {text.slice(rf.start, rf.end)}
        </button>,
      );
      cursor = rf.end;
    }

    if (cursor < text.length) {
      nodes.push(<span key="plain-tail">{text.slice(cursor)}</span>);
    }

    return (
      <div className="space-y-3">
        <div className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-slate-200">
          {nodes}
        </div>
        {selectedHighlight && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-bold text-amber-300">
                [{selectedHighlight.severity}] {selectedHighlight.tactic}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                chars {selectedHighlight.start}–{selectedHighlight.end}
              </span>
            </div>
            <p className="mt-1 text-slate-200">
              {language === "ta"
                ? selectedHighlight.reasonTa
                : selectedHighlight.reasonEn}
            </p>
          </div>
        )}
      </div>
    );
  }

  // Circular analog-digital gauge calculations (240° sweep: -210° to +30°)
  const clampedScore = Math.max(0, Math.min(100, verdict?.riskScore ?? 0));
  const dialStartDeg = -210;
  const dialSpanDeg = 240;
  const currentSweepDeg = dialStartDeg + (clampedScore / 100) * dialSpanDeg;
  const needleTip = polarPoint(90, 90, 56, currentSweepDeg);
  const needleBaseL = polarPoint(90, 90, 8, currentSweepDeg - 90);
  const needleBaseR = polarPoint(90, 90, 8, currentSweepDeg + 90);

  const riskAccentHex =
    verdict?.riskLevel === "CRITICAL_EMERGENCY" ||
    verdict?.riskLevel === "HIGH_RISK_SCAM"
      ? "#EF4444"
      : verdict?.riskLevel === "SUSPICIOUS"
        ? "#F59E0B"
        : "#10B981";

  const riskLedClass =
    verdict?.riskLevel === "CRITICAL_EMERGENCY" ||
    verdict?.riskLevel === "HIGH_RISK_SCAM"
      ? "led-pip-red"
      : verdict?.riskLevel === "SUSPICIOUS"
        ? "led-pip-amber"
        : "led-pip-emerald";

  const riskBadgeStyle =
    verdict?.riskLevel === "CRITICAL_EMERGENCY" ||
    verdict?.riskLevel === "HIGH_RISK_SCAM"
      ? "border-rose-500/60 bg-rose-500/15 text-rose-300"
      : verdict?.riskLevel === "SUSPICIOUS"
        ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
        : "border-emerald-500/60 bg-emerald-500/15 text-emerald-300";

  function getAgentConfidenceMeter(agentId: AgentUiStatus["id"]): number {
    if (!verdict?.agentTrace) {
      const agent = agents.find((a) => a.id === agentId);
      if (agent?.status === "completed") return 96;
      if (agent?.status === "fallback") return 78;
      if (agent?.status === "running" || agent?.status === "streaming") return 55;
      return 0;
    }
    switch (agentId) {
      case "agent1":
        return verdict.agentTrace.agent1.status === "completed"
          ? 96
          : Math.max(68, verdict.agentTrace.agent1.riskSignalScore);
      case "agent2":
        return verdict.agentTrace.agent2.status === "completed" ? 94 : 72;
      case "agent3": {
        const t = verdict.agentTrace.agent3;
        return t.status === "completed"
          ? 95
          : Math.max(65, t.urgencyScore, t.fearCoercionScore, t.greedRewardScore);
      }
      case "agent4":
        return verdict.agentTrace.agent4.status === "completed" ? 98 : 80;
    }
  }

  return (
    <section className="space-y-6">
      {/* Recessed Multi-Modal Scanner Bay */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const dropped = e.dataTransfer.files?.[0];
          if (dropped) {
            void handleFileSelected(dropped);
          }
        }}
        className={`chassis-plate relative p-5 sm:p-6 ${
          dragActive
            ? "border-emerald-400/90 ring-2 ring-emerald-400/50"
            : ""
        }`}
      >
        <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
        <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
        <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
        <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

        {/* Instrument Deck Title Row */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-emerald-400">
              <ScanSearch className="h-5 w-5" />
            </div>
            <div>
              <div className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-emerald-400">
                UNIT 01 // MULTI-MODAL THREAT ACQUISITION WELL
              </div>
              <h2 className="text-base font-extrabold tracking-tight text-white sm:text-lg">
                {language === "ta"
                  ? "ஒருங்கிணைந்த பல்துறை மோசடி சோதனை"
                  : "Unified Omnichannel Threat Dropzone"}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {language === "ta"
                  ? "SMS, WhatsApp, URL, ஸ்கிரீன்ஷாட், UPI QR, குரல் பதிவு, அல்லது .apk கோப்புகளை இங்கே சேர்க்கவும்."
                  : "Paste SMS/WhatsApp text or URLs, or slot-load Screenshots, UPI QR codes, Call Audio, PDFs, or .apk/.zip files."}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {preflight.saif.injectionDetected && (
              <span className="recessed-well inline-flex items-center gap-1.5 border-rose-500/50 px-3 py-1 font-mono text-[11px] font-bold text-rose-300">
                <span className="led-pip led-pip-red" aria-hidden="true" />
                SAIF BLOCKED: {preflight.saif.blockedPatterns.join(", ")}
              </span>
            )}
            <div className="recessed-well inline-flex items-center gap-2 px-3 py-1.5 font-mono text-xs text-slate-200">
              <Clock className="h-3.5 w-3.5 text-emerald-400" />
              <span>{elapsedMs} ms</span>
            </div>
          </div>
        </div>

        {/* Interlocking Mechanical Mode Radio Keycaps */}
        <div
          role="radiogroup"
          aria-label="Scanner Input Mode Selector"
          className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6"
        >
          {MODE_KEYS.map((mode) => {
            const latched = selectedMode === mode.id;
            return (
              <button
                key={mode.id}
                type="button"
                role="radio"
                aria-checked={latched}
                onClick={() => handleModeSelect(mode.id)}
                className={`relative flex items-center justify-between gap-2 px-3 py-2 text-left text-xs font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                  latched ? "tactile-btn-latched text-white" : "tactile-btn text-slate-300"
                }`}
              >
                <span className="truncate">{mode.label}</span>
                <span className="flex items-center gap-1.5 font-mono text-[9px] text-slate-400">
                  {mode.shortTag}
                  <span
                    aria-hidden="true"
                    className={`led-pip ${latched ? "led-pip-emerald" : ""}`}
                  />
                </span>
                {latched && (
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-x-2 bottom-0.5 h-[2px] rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400"
                  />
                )}
              </button>
            );
          })}
        </div>

        {/* Deep Recessed Smoked-Glass Scanner Well */}
        <div className="recessed-well relative mt-4 p-4">
          {/* Optical Corner Reticle Markings */}
          <span
            aria-hidden="true"
            className="pointer-events-none absolute top-2 left-2 h-3 w-3 border-t-2 border-l-2 border-emerald-400/35"
          />
          <span
            aria-hidden="true"
            className="pointer-events-none absolute top-2 right-2 h-3 w-3 border-t-2 border-r-2 border-cyan-400/35"
          />
          <span
            aria-hidden="true"
            className="pointer-events-none absolute bottom-2 left-2 h-3 w-3 border-b-2 border-l-2 border-cyan-400/35"
          />
          <span
            aria-hidden="true"
            className="pointer-events-none absolute right-2 bottom-2 h-3 w-3 border-r-2 border-b-2 border-emerald-400/35"
          />

          <div className="grid gap-3.5 md:grid-cols-3">
            <div className="md:col-span-2">
              <label
                htmlFor="scanner-payload-textarea"
                className="mb-1.5 block font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400"
              >
                RAW THREAT PAYLOAD BUFFER (LOCAL ZERO-LEAK MASKING ENABLED)
              </label>
              <textarea
                id="scanner-payload-textarea"
                rows={4}
                placeholder="Paste suspicious SMS, WhatsApp forward, email body, or upi://pay link here... (Aadhaar, PAN, Bank A/C, OTP & mobile numbers are masked locally before leaving your browser)"
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                className="w-full rounded-lg border border-slate-800/90 bg-[#04060B] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus-visible:border-emerald-500/70 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
              />
            </div>

            {/* Hardware Slot-Loader Cartridge Drop Chute */}
            <div className="flex flex-col justify-between gap-2.5 rounded-lg border border-dashed border-slate-700/80 bg-[#080C14] p-3">
              <div>
                <label
                  htmlFor="explicit-url-input"
                  className="block font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400"
                >
                  URL SAFE PEEK PORT
                </label>
                <input
                  ref={urlInputRef}
                  id="explicit-url-input"
                  type="url"
                  placeholder="https://..."
                  value={explicitUrl}
                  onChange={(e) => setExplicitUrl(e.target.value)}
                  className={`mt-1 w-full rounded-md border bg-[#04060B] px-2.5 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                    selectedMode === "url"
                      ? "border-cyan-400/60"
                      : "border-slate-800"
                  }`}
                />
              </div>

              <div className="space-y-1.5">
                <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  CARTRIDGE SLOT-LOADER
                </div>
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  <label className="tactile-btn flex cursor-pointer items-center justify-center gap-1.5 px-2 py-2 font-semibold text-slate-200 focus-within:ring-2 focus-within:ring-emerald-400">
                    <ImageIcon className="h-3.5 w-3.5 text-cyan-400" />
                    Screenshot
                    <input
                      type="file"
                      accept="image/*"
                      className="sr-only"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = "";
                        if (f) void handleFileSelected(f);
                      }}
                    />
                  </label>

                  <label className="tactile-btn flex cursor-pointer items-center justify-center gap-1.5 px-2 py-2 font-semibold text-slate-200 focus-within:ring-2 focus-within:ring-emerald-400">
                    <QrCode className="h-3.5 w-3.5 text-amber-400" />
                    UPI QR
                    <input
                      type="file"
                      accept="image/*"
                      className="sr-only"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = "";
                        if (f) void handleFileSelected(f, "qr");
                      }}
                    />
                  </label>

                  <label className="tactile-btn flex cursor-pointer items-center justify-center gap-1.5 px-2 py-2 font-semibold text-slate-200 focus-within:ring-2 focus-within:ring-emerald-400">
                    <FileAudio className="h-3.5 w-3.5 text-rose-400" />
                    Call Audio
                    <input
                      type="file"
                      accept="audio/*,.mp3,.wav,.ogg,.m4a"
                      className="sr-only"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = "";
                        if (f) void handleFileSelected(f, "audio");
                      }}
                    />
                  </label>

                  <label className="tactile-btn flex cursor-pointer items-center justify-center gap-1.5 px-2 py-2 font-semibold text-slate-200 focus-within:ring-2 focus-within:ring-emerald-400">
                    <FileArchive className="h-3.5 w-3.5 text-emerald-400" />
                    .APK / .ZIP
                    <input
                      type="file"
                      accept=".apk,.zip"
                      className="sr-only"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = "";
                        if (f) void handleFileSelected(f, "apk");
                      }}
                    />
                  </label>
                </div>
              </div>
            </div>
          </div>

          {preparingAsset && (
            <div className="mt-3 flex items-center gap-2 rounded-lg border border-cyan-500/35 bg-[#0A111D] px-3.5 py-2 font-mono text-xs text-cyan-300">
              <Activity className="h-3.5 w-3.5 animate-pulse" />
              <span>
                Slicing manifest header from {preparingAsset} without loading full binary...
              </span>
            </div>
          )}

          {asset && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/35 bg-[#0A111D] px-3.5 py-2 text-xs">
              <div className="flex items-center gap-3">
                {(asset.kind === "qr" || asset.kind === "image") &&
                  asset.base64DataUrl.startsWith("data:image/") && (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img
                      src={asset.base64DataUrl}
                      alt={asset.fileName}
                      className="h-10 w-10 rounded border border-slate-700 bg-white object-contain p-0.5"
                    />
                  )}
                <div>
                  <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-emerald-300">
                    SLOT:{asset.kind}
                  </span>{" "}
                  <span className="font-semibold text-white">
                    {asset.fileName}
                  </span>
                  <span className="ml-2 font-mono text-slate-400">
                    ({formatAssetSize(asset.sizeBytes)})
                  </span>
                  {asset.manifestExtractedOnly && asset.payloadSizeBytes && (
                    <span className="ml-2 rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-cyan-300">
                      MANIFEST SLICE: {formatAssetSize(asset.payloadSizeBytes)}
                    </span>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAsset(null)}
                aria-label="Remove attached file"
                className="tactile-btn p-1.5 text-slate-300 hover:text-white focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Live Client-Side PII Redaction Readout Bar */}
          <div className="mt-3 rounded-lg border border-white/10 bg-[#0B101A] px-3.5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] font-bold text-emerald-300">
                <span className="led-pip led-pip-emerald" aria-hidden="true" />
                <Lock className="h-3.5 w-3.5 shrink-0" />
                <span>
                  🔒 {preflight.pii.redactionCount} PII ITEMS MASKED ON-DEVICE
                </span>
                {preflight.pii.preservedHelplines.length > 0 && (
                  <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[10px] text-cyan-300">
                    HELPLINES PRESERVED:{" "}
                    {preflight.pii.preservedHelplines.join(", ")}
                  </span>
                )}
              </div>

              <button
                type="button"
                aria-expanded={showMaskedInspector}
                onClick={() => setShowMaskedInspector((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 font-mono text-[10px] font-bold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                  showMaskedInspector ? "tactile-btn-latched" : "tactile-btn"
                }`}
              >
                <Eye className="h-3 w-3 text-emerald-400" />
                {showMaskedInspector
                  ? "HIDE MASKED PAYLOAD"
                  : "INSPECT MASKED PAYLOAD"}
              </button>
            </div>

            {showMaskedInspector && (
              <div className="recessed-well mt-2.5 space-y-2 p-3 text-xs">
                <div className="flex flex-wrap gap-2 font-mono text-[10px] text-slate-300">
                  <span>Aadhaar: {preflight.pii.redactionSummary.aadhaar}</span>
                  <span>• PAN: {preflight.pii.redactionSummary.pan}</span>
                  <span>
                    • Bank A/C: {preflight.pii.redactionSummary.bankAccount}
                  </span>
                  <span>• IFSC: {preflight.pii.redactionSummary.ifsc}</span>
                  <span>• OTP: {preflight.pii.redactionSummary.otp}</span>
                  <span>• Phone: {preflight.pii.redactionSummary.phone}</span>
                </div>
                <pre className="max-h-32 overflow-y-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-emerald-300">
                  {preflight.saif.cleanContent ||
                    "(Buffer empty — enter text above to preview zero-leak masking)"}
                </pre>
              </div>
            )}
          </div>
        </div>

        {/* Hardware Launch Console Action Row */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={
                scanning ||
                preparingAsset !== null ||
                (!rawText.trim() && !explicitUrl.trim() && !asset)
              }
              onClick={() =>
                void executeScan({
                  text: rawText,
                  url: explicitUrl,
                  attached: asset,
                })
              }
              className="tactile-btn-emerald inline-flex items-center gap-2 px-5 py-2.5 font-mono text-xs font-extrabold tracking-wide focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none disabled:opacity-50"
            >
              <Upload className="h-4 w-4" />
              {scanning
                ? "SCANNING 4 AGENTS..."
                : language === "ta"
                  ? "பாதுகாப்பு சோதனை தொடங்கு"
                  : "INITIATE THREAT HUNT"}
            </button>

            <button
              type="button"
              onClick={onOpenEmergencyTriage}
              className="tactile-btn-danger inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-bold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none"
            >
              <Siren className="h-4 w-4" />
              I Already Clicked / Paid
            </button>

            {(rawText || explicitUrl || asset || verdict) && (
              <button
                type="button"
                onClick={() => {
                  setRawText("");
                  setExplicitUrl("");
                  setAsset(null);
                  setVerdict(null);
                  setPreliminaryInfo(null);
                  setAgents(INITIAL_AGENTS);
                  setScanError(null);
                  setStreamStage("READY");
                }}
                className="tactile-btn px-3.5 py-2.5 font-mono text-xs font-semibold text-slate-300 hover:text-white focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
              >
                RESET
              </button>
            )}
          </div>

          {preliminaryInfo && scanning && (
            <span className="recessed-well inline-flex items-center gap-2 px-3 py-1.5 font-mono text-[11px] font-bold text-amber-300">
              <span className="led-pip led-pip-amber" aria-hidden="true" />
              EDGE TRIAGE ({preliminaryInfo.elapsedMs}ms):{" "}
              {preliminaryInfo.riskLevel}
            </span>
          )}
        </div>

        {/* Phosphor Scanline Progress Loader during Streaming Scan */}
        {scanning && (
          <div className="recessed-well mt-4 p-3">
            <div className="mb-2 flex items-center justify-between font-mono text-[10px] font-bold uppercase tracking-wider text-emerald-300">
              <span>PIPELINE TELEMETRY // STAGE: {streamStage}</span>
              <span>{elapsedMs} ms ELAPSED</span>
            </div>
            <div className="relative h-2 w-full overflow-hidden rounded-full bg-slate-950 ring-1 ring-white/10">
              <div className="phosphor-scanbar h-full w-2/5 rounded-full bg-gradient-to-r from-transparent via-emerald-400 to-cyan-300 shadow-[0_0_12px_rgba(16,185,129,0.85)]" />
            </div>
          </div>
        )}

        {/* 4-Agent Verification Rack */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {agents.map((ag, idx) => {
            const isActive = ag.status === "streaming" || ag.status === "running";
            const ledClass =
              ag.status === "completed"
                ? "led-pip-emerald"
                : isActive
                  ? "led-pip-cyan"
                  : ag.status === "fallback"
                    ? "led-pip-amber"
                    : "";
            const confidencePct = getAgentConfidenceMeter(ag.id);

            return (
              <div key={ag.id} className="chassis-plate relative p-3.5 text-xs">
                <span
                  aria-hidden="true"
                  className="hardware-screw absolute top-2 right-2"
                />
                <div className="flex items-center justify-between gap-2 pr-3">
                  <span className="inline-flex items-center gap-1.5 font-bold text-white">
                    <span
                      aria-hidden="true"
                      className={`led-pip ${ledClass}`}
                    />
                    <span className="font-mono text-[10px] text-slate-400">
                      0{idx + 1}
                    </span>
                    <span className="truncate">{ag.title}</span>
                  </span>
                </div>

                <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-slate-400">
                  <span className="truncate">{ag.subtitle}</span>
                  <span className="uppercase text-cyan-300">{ag.status}</span>
                </div>

                <div className="recessed-well mt-2 p-2">
                  <p className="line-clamp-2 min-h-[2rem] text-[11px] leading-relaxed text-slate-300">
                    {ag.summary}
                  </p>
                </div>

                {/* Signal / Confidence Bar */}
                <div className="mt-2.5 flex items-center gap-2">
                  <Cpu className="h-3 w-3 shrink-0 text-slate-500" />
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#06090F] ring-1 ring-white/5">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        ag.status === "fallback"
                          ? "bg-amber-400"
                          : isActive
                            ? "bg-cyan-400"
                            : "bg-emerald-400"
                      }`}
                      style={{ width: `${confidencePct}%` }}
                    />
                  </div>
                  <span className="font-mono text-[10px] text-slate-400">
                    {confidencePct}%
                  </span>
                </div>
              </div>
            );
          })}
        </div>

        {scanError && (
          <p className="mt-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {scanError}
          </p>
        )}
      </div>

      {/* Verdict Cockpit: Domed Glass Threat Gauge, Audio Deck & Inline Highlighter */}
      {verdict && (
        <div className="chassis-plate relative p-5 sm:p-6">
          <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

          <audio
            ref={audioElRef}
            className="hidden"
            onPlay={() => setAudioPlaying(true)}
            onPause={() => setAudioPlaying(false)}
            onEnded={() => setAudioPlaying(false)}
          />

          <div className="flex flex-wrap items-center justify-between gap-5 border-b border-white/10 pb-5">
            <div className="flex flex-wrap items-center gap-5">
              {/* Analogue-Digital Domed Glass Risk Dial Gauge */}
              <div className="recessed-well relative flex h-36 w-36 shrink-0 items-center justify-center rounded-full p-1">
                <svg
                  viewBox="0 0 180 180"
                  className="h-full w-full"
                  role="img"
                  aria-label={`Threat risk gauge ${clampedScore} out of 100`}
                >
                  <defs>
                    <radialGradient id="dialGlassSheen" cx="35%" cy="25%" r="65%">
                      <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.14" />
                      <stop offset="55%" stopColor="#38BDF8" stopOpacity="0.03" />
                      <stop offset="100%" stopColor="#000000" stopOpacity="0.25" />
                    </radialGradient>
                  </defs>

                  {/* Outer machined gauge ring */}
                  <circle
                    cx="90"
                    cy="90"
                    r="84"
                    fill="#070B12"
                    stroke="rgba(255,255,255,0.12)"
                    strokeWidth="2"
                  />

                  {/* 21 precision radial calibration ticks */}
                  {Array.from({ length: 21 }).map((_, idx) => {
                    const tickAngle = dialStartDeg + (idx / 20) * dialSpanDeg;
                    const isMajor = idx % 5 === 0;
                    const inner = polarPoint(90, 90, isMajor ? 62 : 66, tickAngle);
                    const outer = polarPoint(90, 90, 72, tickAngle);
                    return (
                      <line
                        key={idx}
                        x1={inner.x}
                        y1={inner.y}
                        x2={outer.x}
                        y2={outer.y}
                        stroke={isMajor ? "#94A3B8" : "#334155"}
                        strokeWidth={isMajor ? 2 : 1.2}
                      />
                    );
                  })}

                  {/* Gauge track arc */}
                  <path
                    d={describeArc(90, 90, 58, dialStartDeg, 30)}
                    stroke="#111827"
                    strokeWidth="8"
                    strokeLinecap="round"
                    fill="none"
                  />

                  {/* Illuminated severity sweep arc */}
                  {clampedScore > 0 && (
                    <path
                      d={describeArc(
                        90,
                        90,
                        58,
                        dialStartDeg,
                        Math.max(dialStartDeg + 4, currentSweepDeg),
                      )}
                      stroke={riskAccentHex}
                      strokeWidth="8"
                      strokeLinecap="round"
                      fill="none"
                    />
                  )}

                  {/* Mechanical Pointer Needle */}
                  <polygon
                    points={`${needleTip.x},${needleTip.y} ${needleBaseL.x},${needleBaseL.y} ${needleBaseR.x},${needleBaseR.y}`}
                    fill="#F8FAFC"
                  />
                  <circle
                    cx="90"
                    cy="90"
                    r="9"
                    fill="#1E293B"
                    stroke="#94A3B8"
                    strokeWidth="1.5"
                  />
                  <circle cx="90" cy="90" r="3" fill={riskAccentHex} />

                  {/* Domed glass glare overlay */}
                  <circle
                    cx="90"
                    cy="90"
                    r="82"
                    fill="url(#dialGlassSheen)"
                    pointerEvents="none"
                  />
                </svg>

                {/* Engraved Digital Readout at bottom of dial */}
                <div className="recessed-well pointer-events-none absolute bottom-3 px-2.5 py-0.5 font-mono text-xs font-extrabold text-white">
                  {clampedScore}
                  <span className="text-[10px] text-slate-400">/100</span>
                </div>
              </div>

              {/* Risk Badge, Engine Indicator & Category */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-bold ${riskBadgeStyle}`}
                  >
                    <span
                      aria-hidden="true"
                      className={`led-pip ${riskLedClass}`}
                    />
                    {verdict.riskLevel === "SAFE" ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <AlertOctagon className="h-3.5 w-3.5" />
                    )}
                    {verdict.riskLevel}
                  </span>

                  <span className="recessed-well inline-flex items-center gap-1.5 px-2.5 py-1 font-mono text-[11px] font-bold">
                    <span
                      aria-hidden="true"
                      className={`led-pip ${
                        verdict.degradedMode
                          ? "led-pip-amber"
                          : "led-pip-emerald"
                      }`}
                    />
                    <span
                      className={
                        verdict.degradedMode
                          ? "text-amber-300"
                          : "text-emerald-300"
                      }
                    >
                      {verdict.degradedMode
                        ? "DETERMINISTIC FAIL-SAFE"
                        : "GEMINI 3.8 FLASH LIVE"}
                    </span>
                  </span>

                  <span className="recessed-well px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                    <Sparkles className="mr-1 inline h-3 w-3" />
                    {verdict.synthidStatus}
                  </span>

                  {verdict.retroactiveWatchId && (
                    <span className="recessed-well px-2.5 py-1 font-mono text-[11px] text-emerald-300">
                      48H WATCH ARMED
                    </span>
                  )}

                  {offlineUsed && (
                    <span className="recessed-well inline-flex items-center gap-1 px-2.5 py-1 font-mono text-[11px] text-amber-300">
                      <WifiOff className="h-3 w-3" />
                      OFFLINE FALLBACK
                    </span>
                  )}
                </div>

                <h3 className="text-lg font-extrabold tracking-tight text-white">
                  {verdict.scamCategory}
                </h3>

                <div className="font-mono text-[11px] text-slate-400">
                  LATENCY:{" "}
                  <strong className="text-slate-200">
                    {verdict.latencyMs} ms
                  </strong>{" "}
                  • PORTAL ROUTE:{" "}
                  <strong className="text-cyan-300">{verdict.portalRoute}</strong>{" "}
                  • SAIF AUDIT:{" "}
                  <strong
                    className={
                      verdict.saifAudit.injectionDetected
                        ? "text-rose-400"
                        : "text-emerald-400"
                    }
                  >
                    {verdict.saifAudit.injectionDetected
                      ? `BLOCKED (${verdict.saifAudit.blockedPatterns.length})`
                      : "CLEAR"}
                  </strong>
                </div>
              </div>
            </div>

            {/* Hardware Audio Deck (EN / தமிழ் / हिन्दी TTS Player) */}
            <div className="recessed-well w-full space-y-2.5 p-3 lg:w-auto lg:min-w-[290px]">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase tracking-wider text-cyan-300">
                  <Volume2 className="h-3.5 w-3.5" />
                  VOICE ADVISORY DECK
                </span>

                {/* Illuminated 8-Bar LED Level Meter */}
                <div
                  aria-hidden="true"
                  className="flex items-end gap-0.5"
                >
                  {[40, 70, 95, 65, 85, 100, 60, 45].map((pct, i) => (
                    <span
                      key={i}
                      style={{ height: `${Math.round((pct / 100) * 14)}px` }}
                      className={`w-1 rounded-xs transition-opacity ${
                        audioPlaying || ttsLoadingLang !== null
                          ? "bg-emerald-400 opacity-100 motion-safe:animate-pulse"
                          : "bg-slate-700 opacity-40"
                      }`}
                    />
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={handleDeckTogglePlayPause}
                  disabled={ttsLoadingLang !== null}
                  aria-label={audioPlaying ? "Pause audio alert" : "Play audio alert"}
                  className="tactile-btn-emerald inline-flex items-center gap-1 px-2.5 py-1.5 font-mono text-[11px] font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none disabled:opacity-50"
                >
                  {audioPlaying ? (
                    <Pause className="h-3.5 w-3.5" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {audioPlaying ? "PAUSE" : "PLAY"}
                </button>

                <button
                  type="button"
                  onClick={handleDeckReplay}
                  disabled={ttsLoadingLang !== null}
                  aria-label="Replay audio alert"
                  className="tactile-btn inline-flex items-center gap-1 px-2 py-1.5 font-mono text-[11px] font-bold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none disabled:opacity-50"
                >
                  <RotateCcw className="h-3 w-3" />
                  REPLAY
                </button>

                {(
                  [
                    { id: "en", label: "EN" },
                    { id: "ta", label: "தமிழ்" },
                    { id: "hi", label: "हिन्दी" },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    disabled={ttsLoadingLang !== null}
                    onClick={() => void handlePlayTts(item.id)}
                    className={`px-2.5 py-1.5 font-mono text-[11px] font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none disabled:opacity-50 ${
                      explainLang === item.id
                        ? "tactile-btn-latched text-emerald-300"
                        : "tactile-btn text-slate-300"
                    }`}
                  >
                    {ttsLoadingLang === item.id ? "..." : item.label}
                  </button>
                ))}
              </div>

              {ttsInfo && (
                <p className="font-mono text-[10px] text-emerald-400">
                  {ttsInfo}
                </p>
              )}
            </div>
          </div>

          {/* Trilingual Explanation & Inline Red-Flag Highlighter Wells */}
          <div className="mt-5 grid gap-5 lg:grid-cols-2">
            <div className="recessed-well p-4">
              <div className="mb-3 flex items-center justify-between">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-300">
                  PLAIN-LANGUAGE BRIEF ({explainLang.toUpperCase()})
                </span>
                <div className="flex gap-1 text-[11px]">
                  {(["en", "ta", "hi"] as const).map((l) => (
                    <button
                      key={l}
                      type="button"
                      onClick={() => setExplainLang(l)}
                      className={`rounded-md px-2 py-0.5 font-mono font-bold transition focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                        explainLang === l
                          ? "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                          : "text-slate-400 hover:text-white"
                      }`}
                    >
                      {l === "en" ? "EN" : l === "ta" ? "தமிழ்" : "हिन्दी"}
                    </button>
                  ))}
                </div>
              </div>
              <p className="text-sm leading-relaxed text-slate-100">
                {explainLang === "ta"
                  ? verdict.explanation_ta
                  : explainLang === "hi"
                    ? verdict.explanation_hi
                    : verdict.explanation_en}
              </p>

              <div className="mt-4 border-t border-white/10 pt-3">
                <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  CONTAINMENT CHECKLIST
                </div>
                <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
                  {(explainLang === "ta"
                    ? verdict.containmentChecklist.ta
                    : explainLang === "hi"
                      ? verdict.containmentChecklist.hi
                      : verdict.containmentChecklist.en
                  ).map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="recessed-well p-4">
              <div className="mb-3 flex items-center justify-between text-xs">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-300">
                  INLINE RED-FLAG HIGHLIGHTER (PII-MASKED)
                </span>
                <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-300">
                  {verdict.redFlags.length} SIGNAL(S)
                </span>
              </div>
              {renderHighlightedPayload()}

              {/* Forensic Evidence Readouts (QR / APK / URL) */}
              <div className="mt-4 space-y-2 border-t border-white/10 pt-3 text-xs">
                {verdict.forensics.qr?.ok && verdict.forensics.qr.data.fields && (
                  <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-amber-200">
                    <strong>UPI QR Decoded:</strong> Payee{" "}
                    <span className="font-mono">
                      {verdict.forensics.qr.data.fields.pn ?? "Unknown"}
                    </span>{" "}
                    (
                    <span className="font-mono">
                      {verdict.forensics.qr.data.fields.pa ?? "missing"}
                    </span>
                    ) •{" "}
                    <code>
                      mc={verdict.forensics.qr.data.fields.mc ?? "missing"}
                    </code>
                    {verdict.forensics.qr.data.fields.am
                      ? ` • ₹${verdict.forensics.qr.data.fields.am}`
                      : ""}
                  </div>
                )}

                {verdict.forensics.apk?.ok && (
                  <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-2.5 text-rose-200">
                    <strong>APK Manifest:</strong>{" "}
                    <span className="font-mono">
                      {verdict.forensics.apk.data.packageName}
                    </span>{" "}
                    • Dangerous perms:{" "}
                    <span className="font-mono">
                      {verdict.forensics.apk.data.dangerousPermissions.join(
                        ", ",
                      )}
                    </span>
                  </div>
                )}

                {verdict.forensics.url?.ok && (
                  <div className="rounded-lg border border-cyan-500/35 bg-cyan-500/10 p-2.5 text-cyan-200">
                    <strong>Safe Peek:</strong>{" "}
                    <span className="font-mono break-all">
                      {verdict.forensics.url.data.finalUrl}
                    </span>{" "}
                    • Safe Browsing:{" "}
                    {verdict.forensics.url.data.safeBrowsing.flagged
                      ? "THREAT MATCH"
                      : "Clean"}{" "}
                    •{" "}
                    {verdict.forensics.url.data.typosquatting.isLookalikeSuspect
                      ? `Lookalike (${verdict.forensics.url.data.typosquatting.closestDomain})`
                      : verdict.forensics.url.data.typosquatting
                            .isOfficialTrustedDomain
                        ? "Verified Official Portal"
                        : "Unverified Domain"}
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-4 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
              <span className="inline-flex items-center gap-1">
                <Activity className="h-3.5 w-3.5 text-emerald-400" />
                ROUTE: <strong className="text-white">{verdict.portalRoute}</strong>
              </span>
              <span>
                MODEL: <code className="text-emerald-400">{verdict.modelUsed}</code>
              </span>
              {verdict.scanId && (
                <span>
                  SCAN ID: <code className="text-slate-300">{verdict.scanId.slice(0, 8)}…</code>
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={onOpenEmergencyTriage}
              className="tactile-btn-danger inline-flex items-center gap-1.5 px-4 py-2 text-xs font-bold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none"
            >
              <Shield className="h-3.5 w-3.5" />
              Open {verdict.portalRoute === "CHAKSHU" ? "Chakshu" : "1930 / Chakshu"} Packet
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
