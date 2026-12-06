import { GoogleGenAI, Modality, type Session } from "@google/genai";
import type { ScanVerdictResult } from "@/lib/ai/huntingOrchestrator";

export type LiveSessionState =
  | "idle"
  | "requesting_permission"
  | "connecting"
  | "listening"
  | "permission_denied"
  | "unsupported"
  | "error"
  | "stopped";

export interface LiveTranscriptChip {
  id: string;
  speaker: "caller" | "copilot";
  text: string;
  timestamp: string;
  flaggedAlert: string | null;
}

export interface LiveCoercionAlert {
  id: string;
  severity: "HIGH" | "CRITICAL";
  titleEn: string;
  titleTa: string;
  titleHi: string;
  matchedPhrase: string;
  category:
    | "UPI_PIN_OR_OTP_DEMAND"
    | "REMOTE_SCREEN_SHARE"
    | "DIGITAL_ARREST_EXTORTION"
    | "TRAI_KYC_THREAT";
}

export interface LiveAudioSessionCallbacks {
  onStateChange: (state: LiveSessionState, detail?: string) => void;
  onVolumeChange?: (levelPercent: number) => void;
  onTranscript?: (chip: LiveTranscriptChip) => void;
  onAlert?: (alert: LiveCoercionAlert) => void;
  onError?: (message: string) => void;
}

interface LiveTokenApiResponse {
  ok: boolean;
  token?: string;
  model?: string;
  apiVersion?: string;
  systemInstruction?: string;
  error?: { code?: string; message?: string };
}

const TARGET_SAMPLE_RATE = 16000;

const LIVE_WORKLET_CODE = `
class UsharPcmProcessor extends AudioWorkletProcessor {
  process(inputs) {
    const input = inputs[0];
    if (input && input[0] && input[0].length > 0) {
      this.port.postMessage(input[0].slice());
    }
    return true;
  }
}
registerProcessor("ushar-pcm-processor", UsharPcmProcessor);
`;

const COERCION_RULES: Array<{
  category: LiveCoercionAlert["category"];
  severity: LiveCoercionAlert["severity"];
  regex: RegExp;
  titleEn: string;
  titleTa: string;
  titleHi: string;
}> = [
  {
    category: "UPI_PIN_OR_OTP_DEMAND",
    severity: "CRITICAL",
    regex:
      /\b(?:upi\s*pin|enter\s+(?:your\s+)?pin|mpin|tpin|share\s+(?:the\s+)?otp|tell\s+(?:me\s+)?(?:the\s+)?otp|cvv|scan\s+(?:this\s+)?qr|approve\s+(?:the\s+)?collect|safe\s+account|rbi\s+verification\s+account)\b/i,
    titleEn:
      "🚨 Caller demanding UPI PIN, OTP, or transfer — Hang Up Immediately",
    titleTa:
      "🚨 அழைப்பாளர் UPI PIN அல்லது OTP கேட்கிறார் — உடனே அழைப்பைத் துண்டிக்கவும்",
    titleHi:
      "🚨 कॉलर UPI पिन या OTP मांग रहा है — तुरंत कॉल काट दें",
  },
  {
    category: "REMOTE_SCREEN_SHARE",
    severity: "CRITICAL",
    regex:
      /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*share|share\s+your\s+screen|remote\s+access|download\s+support\s+app)\b/i,
    titleEn:
      "🚨 Caller demanding UPI PIN or remote screen-share — Hang Up Immediately",
    titleTa:
      "🚨 திரை பகிர்வு (AnyDesk/TeamViewer) கேட்கிறார் — உடனே அழைப்பைத் துண்டிக்கவும்",
    titleHi:
      "🚨 कॉलर रिमोट स्क्रीन-शेयर ऐप मांग रहा है — तुरंत कॉल काट दें",
  },
  {
    category: "DIGITAL_ARREST_EXTORTION",
    severity: "CRITICAL",
    regex:
      /\b(?:digital\s+arrest|cbi\s+officer|narcotics|enforcement\s+directorate|mumbai\s+cyber\s+police|delhi\s+crime\s+branch|drugs\s+in\s+(?:your\s+)?parcel|customs\s+parcel|arrest\s+warrant|money\s+laundering|stay\s+on\s+(?:video|skype)\s+call|do\s+not\s+disconnect)\b/i,
    titleEn:
      "🚨 Fake Digital Arrest / Police Extortion Script Detected — Hang Up & Dial 1930",
    titleTa:
      "🚨 போலி டிஜிட்டல் கைது / போலீஸ் மிரட்டல் — அழைப்பைத் துண்டித்து 1930-க்கு அழைக்கவும்",
    titleHi:
      "🚨 फर्जी डिजिटल अरेस्ट / पुलिस धमकी — कॉल काटें और 1930 पर कॉल करें",
  },
  {
    category: "TRAI_KYC_THREAT",
    severity: "HIGH",
    regex:
      /\b(?:trai|sim\s+(?:will\s+be\s+)?block|mobile\s+number\s+disconnect|kyc\s+(?:expired|suspended)|account\s+blocked\s+within)\b/i,
    titleEn:
      "⚠️ Fake TRAI / KYC Disconnection Coercion — Never Share Personal Details",
    titleTa:
      "⚠️ போலி TRAI / KYC இணைப்புத் துண்டிப்பு மிரட்டல் — விவரங்களைப் பகிர வேண்டாம்",
    titleHi:
      "⚠️ फर्जी TRAI / KYC नंबर बंद करने की धमकी — कोई जानकारी साझा न करें",
  },
];

/**
 * Evaluates live call transcript text for high-pressure scam coercion triggers.
 */
export function detectLiveCallCoercion(
  transcriptText: string,
): LiveCoercionAlert | null {
  const clean = transcriptText.trim();
  if (!clean) return null;

  for (const rule of COERCION_RULES) {
    const match = clean.match(rule.regex);
    if (match) {
      return {
        id: `${rule.category}-${Date.now()}`,
        severity: rule.severity,
        titleEn: rule.titleEn,
        titleTa: rule.titleTa,
        titleHi: rule.titleHi,
        matchedPhrase: match[0],
        category: rule.category,
      };
    }
  }
  return null;
}

/**
 * Downsamples Float32 PCM audio from sourceSampleRate to 16kHz Int16 PCM bytes.
 */
export function downsampleTo16kInt16Pcm(
  float32Input: Float32Array,
  sourceSampleRate: number,
): Int16Array {
  if (sourceSampleRate === TARGET_SAMPLE_RATE) {
    const pcm = new Int16Array(float32Input.length);
    for (let i = 0; i < float32Input.length; i++) {
      const clamped = Math.max(-1, Math.min(1, float32Input[i]));
      pcm[i] = clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff;
    }
    return pcm;
  }

  const ratio = sourceSampleRate / TARGET_SAMPLE_RATE;
  const outputLength = Math.max(1, Math.floor(float32Input.length / ratio));
  const pcm = new Int16Array(outputLength);

  for (let i = 0; i < outputLength; i++) {
    const srcPos = i * ratio;
    const idx0 = Math.floor(srcPos);
    const idx1 = Math.min(float32Input.length - 1, idx0 + 1);
    const frac = srcPos - idx0;
    const sample =
      float32Input[idx0] * (1 - frac) + float32Input[idx1] * frac;
    const clamped = Math.max(-1, Math.min(1, sample));
    pcm[i] = clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff;
  }
  return pcm;
}

function int16ToBase64(pcm: Int16Array): string {
  const bytes = new Uint8Array(pcm.buffer, pcm.byteOffset, pcm.byteLength);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/**
 * Checks whether the current browser environment supports live microphone PCM capture.
 */
export function isLiveAudioCaptureSupported(): boolean {
  if (typeof window === "undefined") return false;
  const hasMedia = Boolean(navigator?.mediaDevices?.getUserMedia);
  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  return hasMedia && Boolean(AudioCtx);
}

/**
 * Manages a real-time 16kHz PCM microphone stream connected over WebSocket to
 * GEMINI_LIVE_MODEL (`gemini-3.8-live`) using a server-minted ephemeral token.
 */
export class LiveCallCopilotSession {
  private readonly callbacks: LiveAudioSessionCallbacks;
  private state: LiveSessionState = "idle";
  private mediaStream: MediaStream | null = null;
  private audioContext: AudioContext | null = null;
  private sourceNode: MediaStreamAudioSourceNode | null = null;
  private workletNode: AudioWorkletNode | null = null;
  private scriptProcessor: ScriptProcessorNode | null = null;
  private liveSession: Session | null = null;
  private workletUrl: string | null = null;
  private pcmRemainder: Float32Array = new Float32Array(0);
  private callerTranscriptBuffer = "";
  private activeAlerts = new Set<string>();

  constructor(callbacks: LiveAudioSessionCallbacks) {
    this.callbacks = callbacks;
  }

  getState(): LiveSessionState {
    return this.state;
  }

  private setState(next: LiveSessionState, detail?: string): void {
    this.state = next;
    this.callbacks.onStateChange(next, detail);
  }

  async start(): Promise<void> {
    if (!isLiveAudioCaptureSupported()) {
      this.setState(
        "unsupported",
        "Web Audio API or microphone capture is unavailable in this browser.",
      );
      return;
    }

    if (
      this.state === "listening" ||
      this.state === "connecting" ||
      this.state === "requesting_permission"
    ) {
      return;
    }

    this.callerTranscriptBuffer = "";
    this.activeAlerts.clear();
    this.setState("requesting_permission", "Requesting microphone access...");

    try {
      this.mediaStream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          sampleRate: TARGET_SAMPLE_RATE,
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
    } catch (err) {
      const domErr = err as { name?: string; message?: string };
      if (
        domErr.name === "NotAllowedError" ||
        domErr.name === "PermissionDeniedError"
      ) {
        this.setState(
          "permission_denied",
          "Microphone permission was denied. Allow mic access in browser settings or upload a voice recording instead.",
        );
      } else {
        this.setState(
          "error",
          domErr.message || "Unable to access microphone hardware.",
        );
      }
      this.cleanup();
      return;
    }

    this.setState(
      "connecting",
      "Minting ephemeral Live token & connecting WebSocket...",
    );

    try {
      const tokenRes = await fetch("/api/live/token", { method: "POST" });
      const tokenJson = (await tokenRes.json()) as LiveTokenApiResponse;
      if (!tokenRes.ok || !tokenJson.ok || !tokenJson.token || !tokenJson.model) {
        throw new Error(
          tokenJson.error?.message ||
            "Failed to obtain ephemeral Gemini Live session token.",
        );
      }

      const ai = new GoogleGenAI({
        apiKey: tokenJson.token,
        apiVersion: tokenJson.apiVersion || "v1alpha",
      });

      this.liveSession = await ai.live.connect({
        model: tokenJson.model,
        config: {
          responseModalities: [Modality.AUDIO],
          inputAudioTranscription: {},
          outputAudioTranscription: {},
          systemInstruction: tokenJson.systemInstruction,
        },
        callbacks: {
          onopen: () => {
            this.setState("listening", "Live Call Shield active (16kHz PCM)");
          },
          onmessage: (msg) => {
            this.handleLiveServerMessage(msg);
          },
          onerror: (err) => {
            const msg =
              err instanceof Error
                ? err.message
                : "Gemini Live WebSocket error.";
            this.callbacks.onError?.(msg);
            this.setState("error", msg);
          },
          onclose: () => {
            if (this.state === "listening" || this.state === "connecting") {
              this.setState("stopped", "Live session closed.");
              this.cleanupAudioOnly();
            }
          },
        },
      });

      await this.startPcmCapturePipeline();
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Unable to establish Gemini Live audio stream.";
      this.callbacks.onError?.(msg);
      this.setState("error", msg);
      this.cleanup();
    }
  }

  private handleLiveServerMessage(msg: {
    serverContent?: {
      inputTranscription?: { text?: string };
      outputTranscription?: { text?: string };
    };
  }): void {
    const sc = msg.serverContent;
    if (!sc) return;

    const callerText = sc.inputTranscription?.text?.trim();
    if (callerText) {
      this.callerTranscriptBuffer = `${this.callerTranscriptBuffer} ${callerText}`
        .trim()
        .slice(-1200);
      const alert = detectLiveCallCoercion(this.callerTranscriptBuffer);
      if (alert && !this.activeAlerts.has(alert.category)) {
        this.activeAlerts.add(alert.category);
        this.callbacks.onAlert?.(alert);
      }

      this.callbacks.onTranscript?.({
        id: `caller-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        speaker: "caller",
        text: callerText,
        timestamp: new Date().toLocaleTimeString(),
        flaggedAlert: alert?.titleEn ?? null,
      });
    }

    const copilotText = sc.outputTranscription?.text?.trim();
    if (copilotText) {
      const alert = detectLiveCallCoercion(copilotText);
      if (alert && !this.activeAlerts.has(alert.category)) {
        this.activeAlerts.add(alert.category);
        this.callbacks.onAlert?.(alert);
      }
      this.callbacks.onTranscript?.({
        id: `copilot-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        speaker: "copilot",
        text: copilotText,
        timestamp: new Date().toLocaleTimeString(),
        flaggedAlert: alert?.titleEn ?? null,
      });
    }
  }

  private async startPcmCapturePipeline(): Promise<void> {
    if (!this.mediaStream) return;

    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext: typeof AudioContext })
        .webkitAudioContext;

    this.audioContext = new AudioCtx({ sampleRate: TARGET_SAMPLE_RATE });
    if (this.audioContext.state === "suspended") {
      await this.audioContext.resume();
    }

    const actualSampleRate = this.audioContext.sampleRate;
    this.sourceNode = this.audioContext.createMediaStreamSource(
      this.mediaStream,
    );

    const handleFrame = (samples: Float32Array) => {
      // Compute RMS volume percentage for live UI meter
      let sumSq = 0;
      for (let i = 0; i < samples.length; i++) {
        sumSq += samples[i] * samples[i];
      }
      const rms = Math.sqrt(sumSq / samples.length);
      this.callbacks.onVolumeChange?.(
        Math.min(100, Math.round(rms * 350)),
      );

      // Buffer ~2048 samples (~128ms at 16kHz) before sending over WebSocket
      const merged = new Float32Array(
        this.pcmRemainder.length + samples.length,
      );
      merged.set(this.pcmRemainder);
      merged.set(samples, this.pcmRemainder.length);

      const batchSamples = Math.max(1024, Math.floor(actualSampleRate * 0.16));
      if (merged.length < batchSamples) {
        this.pcmRemainder = merged;
        return;
      }

      this.pcmRemainder = new Float32Array(0);
      if (!this.liveSession || this.state !== "listening") return;

      const pcm16k = downsampleTo16kInt16Pcm(merged, actualSampleRate);
      const base64Pcm = int16ToBase64(pcm16k);
      this.liveSession.sendRealtimeInput({
        audio: {
          data: base64Pcm,
          mimeType: "audio/pcm;rate=16000",
        },
      });
    };

    if (this.audioContext.audioWorklet) {
      const blob = new Blob([LIVE_WORKLET_CODE], {
        type: "application/javascript",
      });
      this.workletUrl = URL.createObjectURL(blob);
      await this.audioContext.audioWorklet.addModule(this.workletUrl);
      this.workletNode = new AudioWorkletNode(
        this.audioContext,
        "ushar-pcm-processor",
      );
      this.workletNode.port.onmessage = (ev: MessageEvent<Float32Array>) => {
        if (ev.data) handleFrame(ev.data);
      };
      this.sourceNode.connect(this.workletNode);
      this.workletNode.connect(this.audioContext.destination);
    } else {
      this.scriptProcessor = this.audioContext.createScriptProcessor(2048, 1, 1);
      this.scriptProcessor.onaudioprocess = (ev) => {
        handleFrame(ev.inputBuffer.getChannelData(0));
      };
      this.sourceNode.connect(this.scriptProcessor);
      this.scriptProcessor.connect(this.audioContext.destination);
    }
  }

  stop(): void {
    try {
      this.liveSession?.sendRealtimeInput({ audioStreamEnd: true });
      this.liveSession?.close();
    } catch {
      // Ignore close errors during teardown
    }
    this.liveSession = null;
    this.cleanup();
    if (this.state !== "permission_denied" && this.state !== "unsupported") {
      this.setState("stopped", "Live Call Shield stopped.");
    }
  }

  private cleanupAudioOnly(): void {
    try {
      this.workletNode?.disconnect();
      this.scriptProcessor?.disconnect();
      this.sourceNode?.disconnect();
      if (this.audioContext && this.audioContext.state !== "closed") {
        void this.audioContext.close();
      }
      if (this.mediaStream) {
        for (const track of this.mediaStream.getTracks()) {
          track.stop();
        }
      }
      if (this.workletUrl) {
        URL.revokeObjectURL(this.workletUrl);
      }
    } catch {
      // Best-effort cleanup
    }
    this.workletNode = null;
    this.scriptProcessor = null;
    this.sourceNode = null;
    this.audioContext = null;
    this.mediaStream = null;
    this.workletUrl = null;
    this.pcmRemainder = new Float32Array(0);
  }

  private cleanup(): void {
    this.cleanupAudioOnly();
    this.liveSession = null;
  }
}

export interface VoiceNoteAnalysisResponse extends ScanVerdictResult {
  ok: boolean;
}

/**
 * Reads an uploaded `.mp3`, `.wav`, `.ogg`, or `.m4a` audio file as base64
 * and sends it to `/api/scan` (`inputType: "audio"`) for Gemini 3.8 Flash
 * voice-cloning and coercion script detection.
 */
export async function analyzeUploadedVoiceNote(
  file: File,
  options: { userId?: string; fcmToken?: string } = {},
): Promise<VoiceNoteAnalysisResponse> {
  const MAX_AUDIO_BYTES = 18 * 1024 * 1024;
  if (!file || file.size === 0) {
    throw new Error("Selected audio file is empty.");
  }
  if (file.size > MAX_AUDIO_BYTES) {
    throw new Error("Audio recording exceeds 18 MB inline analysis limit.");
  }

  const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
  const mimeFallback: Record<string, string> = {
    mp3: "audio/mpeg",
    wav: "audio/wav",
    ogg: "audio/ogg",
    m4a: "audio/mp4",
    aac: "audio/aac",
    webm: "audio/webm",
  };
  const mimeType =
    file.type && file.type.startsWith("audio/")
      ? file.type
      : mimeFallback[ext] ?? "audio/mpeg";

  const arrayBuffer = await file.arrayBuffer();
  const bytes = new Uint8Array(arrayBuffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  const base64 = btoa(binary);

  const res = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      inputType: "audio",
      mediaBase64: base64,
      mediaMimeType: mimeType,
      text: `Analyze uploaded call recording (${file.name}) for AI voice cloning cues, SynthID markers, and scam coercion scripts.`,
      userId: options.userId,
      fcmToken: options.fcmToken,
      stream: false,
    }),
  });

  const data = (await res.json()) as VoiceNoteAnalysisResponse & {
    error?: { message?: string };
  };
  if (!res.ok || !data.ok) {
    throw new Error(
      data.error?.message || "Voice note forensic analysis failed.",
    );
  }
  return data;
}
