"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import {
  AlertTriangle,
  FileAudio,
  Mic,
  MicOff,
  PhoneOff,
  Radio,
  ShieldAlert,
  Upload,
  Volume2,
} from "lucide-react";
import {
  analyzeUploadedVoiceNote,
  detectLiveCallCoercion,
  isLiveAudioCaptureSupported,
  LiveCallCopilotSession,
  type LiveCoercionAlert,
  type LiveSessionState,
  type LiveTranscriptChip,
  type VoiceNoteAnalysisResponse,
} from "@/lib/ai/liveAudioSession";

export interface LiveCallCopilotProps {
  userId?: string;
  fcmToken?: string | null;
  language?: "en" | "ta" | "hi";
}

const emptySubscribe = () => () => {};

export function LiveCallCopilot({
  userId,
  fcmToken,
  language = "en",
}: LiveCallCopilotProps) {
  const [mode, setMode] = useState<"live" | "upload">("live");
  const [liveState, setLiveState] = useState<LiveSessionState>("idle");
  const [statusDetail, setStatusDetail] = useState<string>(
    "Ready to monitor speakerphone audio at 16kHz PCM.",
  );
  const micSupported = useSyncExternalStore(
    emptySubscribe,
    () => isLiveAudioCaptureSupported(),
    () => true,
  );
  const [micVolume, setMicVolume] = useState<number>(0);
  const [transcriptChips, setTranscriptChips] = useState<LiveTranscriptChip[]>(
    [],
  );
  const [activeAlerts, setActiveAlerts] = useState<LiveCoercionAlert[]>([]);
  const [liveError, setLiveError] = useState<string | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadingAudio, setUploadingAudio] = useState(false);
  const [voiceNoteError, setVoiceNoteError] = useState<string | null>(null);
  const [voiceNoteResult, setVoiceNoteResult] =
    useState<VoiceNoteAnalysisResponse | null>(null);

  const sessionRef = useRef<LiveCallCopilotSession | null>(null);

  useEffect(() => {
    return () => {
      sessionRef.current?.stop();
    };
  }, []);

  async function handleStartLiveMonitor() {
    setLiveError(null);
    setTranscriptChips([]);
    setActiveAlerts([]);

    const session = new LiveCallCopilotSession({
      onStateChange: (nextState, detail) => {
        setLiveState(nextState);
        if (detail) setStatusDetail(detail);
      },
      onVolumeChange: (level) => setMicVolume(level),
      onTranscript: (chip) => {
        setTranscriptChips((prev) => [...prev.slice(-14), chip]);
      },
      onAlert: (alert) => {
        setActiveAlerts((prev) => [alert, ...prev]);
      },
      onError: (msg) => setLiveError(msg),
    });

    sessionRef.current = session;
    await session.start();
  }

  function handleStopLiveMonitor() {
    sessionRef.current?.stop();
    sessionRef.current = null;
    setMicVolume(0);
  }

  function handleSimulateLiveScriptCheck() {
    const sample =
      "Hello sir, this is Mumbai Cyber Police. You are under Digital Arrest. Install AnyDesk now and share your UPI PIN to verify your safe account.";
    const alert = detectLiveCallCoercion(sample);
    setTranscriptChips((prev) => [
      ...prev.slice(-14),
      {
        id: `sim-${Date.now()}`,
        speaker: "caller",
        text: sample,
        timestamp: new Date().toLocaleTimeString(),
        flaggedAlert: alert?.titleEn ?? null,
      },
    ]);
    if (alert) {
      setActiveAlerts((prev) => [alert, ...prev]);
    }
  }

  async function handleAnalyzeVoiceNote() {
    if (!selectedFile) return;
    setUploadingAudio(true);
    setVoiceNoteError(null);
    try {
      const res = await analyzeUploadedVoiceNote(selectedFile, {
        userId,
        fcmToken: fcmToken ?? undefined,
      });
      setVoiceNoteResult(res);
    } catch (err) {
      setVoiceNoteError(
        err instanceof Error ? err.message : "Voice note analysis failed.",
      );
    } finally {
      setUploadingAudio(false);
    }
  }

  const isListening = liveState === "listening";
  const isBusyConnecting =
    liveState === "requesting_permission" || liveState === "connecting";

  return (
    <section className="chassis-plate relative overflow-hidden p-5 sm:p-6">
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-rose-400">
            <Radio className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-rose-400">
              <span
                aria-hidden="true"
                className={`led-pip ${isListening ? "led-pip-red" : "led-pip-amber"}`}
              />
              UNIT 02 // REAL-TIME VOICE COERCION SHIELD
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-white">
              Live Call &amp; Voice Note Audio Shield
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Detects AI voice cloning markers, Digital Arrest coercion, and
              live UPI PIN / remote screen-sharing demands.
            </p>
          </div>
        </div>

        <div className="recessed-well flex p-1 text-xs">
          <button
            type="button"
            onClick={() => setMode("live")}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-[11px] font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
              mode === "live"
                ? "tactile-btn-latched text-rose-300"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Mic className="h-3.5 w-3.5" />
            Live Speakerphone Co-Pilot
          </button>
          <button
            type="button"
            onClick={() => setMode("upload")}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-[11px] font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
              mode === "upload"
                ? "tactile-btn-latched text-emerald-300"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <FileAudio className="h-3.5 w-3.5" />
            Voice Note Upload
          </button>
        </div>
      </div>

      {/* Immediate Red-Alert Coercion Banner */}
      {activeAlerts.length > 0 && (
        <div
          role="alert"
          className="mt-4 rounded-xl border border-rose-500/70 bg-rose-500/15 p-4 text-rose-100"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <PhoneOff className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
              <div>
                <p className="text-sm font-bold text-rose-200">
                  {language === "ta"
                    ? activeAlerts[0].titleTa
                    : language === "hi"
                      ? activeAlerts[0].titleHi
                      : activeAlerts[0].titleEn}
                </p>
                <p className="mt-1 text-xs text-rose-300">
                  Matched trigger phrase:{" "}
                  <span className="rounded bg-rose-950/80 px-1.5 py-0.5 font-mono text-rose-200">
                    {activeAlerts[0].matchedPhrase}
                  </span>
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setActiveAlerts([])}
              className="text-xs font-semibold text-rose-300 hover:text-white"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {mode === "live" ? (
        <div className="mt-5 space-y-4">
          <div className="ushar-subcard flex flex-wrap items-center justify-between gap-3 p-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs">
                {isListening && (
                  <span className="h-2 w-2 rounded-full bg-rose-400 motion-safe:animate-ping" />
                )}
                <span className="text-slate-400">Co-Pilot Status:</span>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${
                    isListening
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      : liveState === "permission_denied" ||
                          liveState === "error" ||
                          liveState === "unsupported"
                        ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                        : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {liveState}
                </span>
              </div>
              <p className="text-xs text-slate-400">{statusDetail}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {!isListening && !isBusyConnecting ? (
                <button
                  type="button"
                  disabled={!micSupported}
                  onClick={handleStartLiveMonitor}
                  className="tactile-btn-danger inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none disabled:opacity-50"
                >
                  <Mic className="h-3.5 w-3.5" />
                  Start Live Call Shield
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleStopLiveMonitor}
                  className="tactile-btn inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-100 focus-visible:ring-2 focus-visible:ring-rose-400 focus-visible:outline-none"
                >
                  <MicOff className="h-3.5 w-3.5 text-rose-400" />
                  Stop Monitoring
                </button>
              )}

              <button
                type="button"
                onClick={handleSimulateLiveScriptCheck}
                className="tactile-btn inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-200 focus-visible:ring-2 focus-visible:ring-amber-400 focus-visible:outline-none"
              >
                <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                Test Coercion Trigger
              </button>
            </div>
          </div>

          {/* 16kHz PCM Audio Level Meter */}
          <div className="ushar-subcard space-y-2 p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <Volume2 className="h-3.5 w-3.5 text-emerald-400" />
                16kHz PCM Input Gain
              </span>
              <span className="font-mono text-slate-200">{micVolume}%</span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-900 ring-1 ring-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-100 ${
                  micVolume > 70
                    ? "bg-gradient-to-r from-amber-400 to-rose-500"
                    : micVolume > 30
                      ? "bg-gradient-to-r from-emerald-400 to-amber-400"
                      : "bg-gradient-to-r from-emerald-500 to-sky-400"
                }`}
                style={{ width: `${micVolume}%` }}
              />
            </div>
          </div>

          {liveError && (
            <p className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {liveError}
            </p>
          )}

          {/* Real-Time Transcript Chips */}
          <div className="ushar-subcard p-3.5">
            <div className="mb-2 text-xs font-medium text-slate-400">
              Live Transcript Chips
            </div>
            {transcriptChips.length === 0 ? (
              <p className="text-xs text-slate-500">
                No call speech captured yet. Put caller on speakerphone and
                start Live Call Shield, or click Test Coercion Trigger.
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {transcriptChips.map((chip) => (
                  <div
                    key={chip.id}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs ${
                      chip.flaggedAlert
                        ? "border-rose-500/60 bg-rose-500/15 text-rose-200"
                        : chip.speaker === "copilot"
                          ? "border-sky-500/40 bg-sky-500/10 text-sky-200"
                          : "border-slate-700 bg-slate-900 text-slate-200"
                    }`}
                  >
                    <span className="mr-1.5 font-mono text-[10px] uppercase text-slate-400">
                      [{chip.speaker} • {chip.timestamp}]
                    </span>
                    <span>{chip.text}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-slate-700 bg-slate-950/70 p-4">
            <div className="flex items-center gap-3">
              <Upload className="h-5 w-5 text-emerald-400" />
              <div className="text-xs">
                <p className="font-medium text-slate-200">
                  Upload Voice Note or Call Recording (.mp3, .wav, .ogg, .m4a)
                </p>
                <p className="text-slate-400">
                  {selectedFile
                    ? `${selectedFile.name} (${Math.round(selectedFile.size / 1024)} KB)`
                    : "Routed to Gemini 3.8 Flash for AI voice-cloning & SynthID checks."}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <label className="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500/50">
                Choose Audio
                <input
                  type="file"
                  accept=".mp3,.wav,.ogg,.m4a,audio/*"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0] ?? null;
                    setSelectedFile(f);
                    setVoiceNoteError(null);
                  }}
                />
              </label>

              <button
                type="button"
                disabled={!selectedFile || uploadingAudio}
                onClick={handleAnalyzeVoiceNote}
                className="rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                {uploadingAudio ? "Analyzing Audio..." : "Scan Voice Note"}
              </button>
            </div>
          </div>

          {voiceNoteError && (
            <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {voiceNoteError}
            </p>
          )}

          {voiceNoteResult && (
            <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-amber-400" />
                  <span className="font-semibold text-white">
                    {voiceNoteResult.scamCategory}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 font-mono text-amber-300">
                    {voiceNoteResult.riskLevel} ({voiceNoteResult.riskScore}/100)
                  </span>
                  <span className="rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 py-0.5 font-mono text-sky-300">
                    {voiceNoteResult.synthidStatus}
                  </span>
                </div>
              </div>
              <p className="mt-2 leading-relaxed text-slate-300">
                {language === "ta"
                  ? voiceNoteResult.explanation_ta
                  : language === "hi"
                    ? voiceNoteResult.explanation_hi
                    : voiceNoteResult.explanation_en}
              </p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
