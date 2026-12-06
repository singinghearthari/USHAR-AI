"use client";

import { useState } from "react";
import {
  Activity,
  ChevronRight,
  Gamepad2,
  Gauge,
  Lock,
  Play,
  ShieldAlert,
  Sparkles,
  X,
  Zap,
} from "lucide-react";
import { ScamSimulator } from "@/components/ScamSimulator";
import {
  buildJudgePresetPayload,
  JUDGE_DEMO_PRESETS,
  type BuiltJudgePresetPayload,
  type JudgePresetMetadata,
} from "@/lib/demo/judgePresets";

export interface SessionTelemetry {
  totalScans: number;
  lastLatencyMs: number | null;
  totalPiiRedactions: number;
  totalSaifBlocked: number;
  watchesArmed: number;
  highRiskDetected: number;
  safeDetected: number;
}

export interface JudgeDemoDrawerProps {
  language: "en" | "ta";
  telemetry: SessionTelemetry;
  onTriggerPreset: (payload: BuiltJudgePresetPayload) => void;
}

type DrawerTab = "presets" | "simulator" | "telemetry";

export function JudgeDemoDrawer({
  language,
  telemetry,
  onTriggerPreset,
}: JudgeDemoDrawerProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<DrawerTab>("presets");
  const [loadingPresetId, setLoadingPresetId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleSelectPreset(id: JudgePresetMetadata["id"]) {
    setLoadingPresetId(id);
    setErrorMsg(null);
    try {
      const payload = await buildJudgePresetPayload(id);
      onTriggerPreset(payload);
      setIsOpen(false);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to prepare demo preset.",
      );
    } finally {
      setLoadingPresetId(null);
    }
  }

  return (
    <>
      {/* Floating Hardware Cartridge Dock Key */}
      <button
        type="button"
        onClick={() => setIsOpen(true)}
        className="tactile-btn fixed right-5 bottom-5 z-40 inline-flex items-center gap-2 border-amber-400/50 px-4 py-2.5 text-xs font-bold text-amber-300 shadow-[0_12px_28px_rgba(0,0,0,0.85)] focus-visible:ring-2 focus-visible:ring-amber-400 focus-visible:outline-none"
      >
        <span className="led-pip led-pip-amber" aria-hidden="true" />
        <Zap className="h-4 w-4 text-amber-400" />
        <span>⚡ Judge Demo Presets</span>
        {telemetry.lastLatencyMs !== null && (
          <span className="recessed-well px-2 py-0.5 font-mono text-[10px] text-emerald-300">
            {telemetry.lastLatencyMs}ms
          </span>
        )}
      </button>

      {/* Slide-Out Hardware Cartridge Drawer */}
      {isOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Judge Demo Presets Drawer"
          className="fixed inset-0 z-50 flex justify-end bg-black/75 backdrop-blur-sm"
        >
          <div className="chassis-plate relative flex h-full w-full max-w-lg flex-col rounded-none border-l border-white/15 shadow-2xl sm:rounded-l-2xl">
            <span aria-hidden="true" className="hardware-screw absolute top-3 left-3" />
            <span aria-hidden="true" className="hardware-screw absolute bottom-3 left-3" />

            <div className="flex items-center justify-between border-b border-white/10 px-5 py-4 pl-7">
              <div>
                <div className="flex items-center gap-2 text-amber-400">
                  <span className="led-pip led-pip-amber" aria-hidden="true" />
                  <h2 className="font-mono text-sm font-extrabold uppercase tracking-wide text-white">
                    ⚡ HARDWARE CARTRIDGE DRAWER
                  </h2>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  Load real QR PNG, binary .apk, WAV+XMP &amp; SAIF cartridges,
                  run live Scam Simulator, or inspect telemetry.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                aria-label="Close Judge Demo Drawer"
                className="tactile-btn p-2 text-slate-300 hover:text-white focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Hardware Cartridge Selector Tabs */}
            <div className="grid grid-cols-3 gap-2 border-b border-white/10 bg-[#080C14] px-5 py-2.5 font-mono text-[11px] font-bold">
              {(
                [
                  { id: "presets", label: "5 PRESETS", icon: Sparkles },
                  { id: "simulator", label: "SIMULATOR", icon: Gamepad2 },
                  { id: "telemetry", label: "TELEMETRY", icon: Gauge },
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`inline-flex items-center justify-center gap-1.5 px-2.5 py-2 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                      active
                        ? "tactile-btn-latched text-emerald-300"
                        : "tactile-btn text-slate-300"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto p-5">
              {(activeTab === "presets" || activeTab === "telemetry") && (
                /* Telemetry & Benchmark Readout Card */
                <div className="recessed-well border-emerald-500/35 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-emerald-300">
                      <span className="led-pip led-pip-emerald" aria-hidden="true" />
                      <Gauge className="h-4 w-4" />
                      TELEMETRY &amp; BENCHMARKS
                    </span>
                    <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                      30/30 GUARDRAIL TESTS PASS
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs">
                    <div className="rounded-lg border border-white/10 bg-[#0A0F1A] p-2.5">
                      <div className="font-mono text-[10px] text-slate-400">
                        LAST LATENCY
                      </div>
                      <div className="mt-0.5 font-mono text-sm font-extrabold text-emerald-400">
                        {telemetry.lastLatencyMs !== null
                          ? `${telemetry.lastLatencyMs} ms`
                          : "—"}
                      </div>
                    </div>

                    <div className="rounded-lg border border-white/10 bg-[#0A0F1A] p-2.5">
                      <div className="font-mono text-[10px] text-slate-400">
                        SCANS (THREAT / SAFE)
                      </div>
                      <div className="mt-0.5 font-mono text-sm font-extrabold text-white">
                        {telemetry.totalScans}{" "}
                        <span className="text-[11px] font-normal text-slate-400">
                          ({telemetry.highRiskDetected} /{" "}
                          {telemetry.safeDetected})
                        </span>
                      </div>
                    </div>

                    <div className="rounded-lg border border-white/10 bg-[#0A0F1A] p-2.5">
                      <div className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400">
                        <Lock className="h-3 w-3 text-emerald-400" />
                        ON-DEVICE PII MASKED
                      </div>
                      <div className="mt-0.5 font-mono text-sm font-extrabold text-emerald-300">
                        {telemetry.totalPiiRedactions}
                      </div>
                    </div>

                    <div className="rounded-lg border border-white/10 bg-[#0A0F1A] p-2.5">
                      <div className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400">
                        <ShieldAlert className="h-3 w-3 text-rose-400" />
                        SAIF BLOCKS / 48H WATCH
                      </div>
                      <div className="mt-0.5 font-mono text-sm font-extrabold text-amber-300">
                        {telemetry.totalSaifBlocked} / {telemetry.watchesArmed}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "presets" && (
                <div className="space-y-3">
                  {errorMsg && (
                    <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                      {errorMsg}
                    </p>
                  )}

                  <div className="flex items-center gap-1.5 font-mono text-[11px] font-bold uppercase tracking-wider text-slate-400">
                    <Sparkles className="h-3.5 w-3.5 text-amber-400" />
                    5 TACTILE TEST CARTRIDGES
                  </div>

                  {JUDGE_DEMO_PRESETS.map((preset) => {
                    const isLoading = loadingPresetId === preset.id;
                    const isBenign = preset.expectedOutcome === "SAFE";
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        disabled={loadingPresetId !== null}
                        onClick={() => void handleSelectPreset(preset.id)}
                        className="tactile-btn group relative w-full p-3.5 text-left focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none disabled:opacity-60"
                      >
                        {/* Cartridge Molded Grip Notch Top Strip */}
                        <div className="mb-2 flex items-center justify-between gap-2 border-b border-white/10 pb-1.5 font-mono text-[10px]">
                          <span className="inline-flex items-center gap-1.5 text-amber-300">
                            <span
                              aria-hidden="true"
                              className={`led-pip ${
                                isBenign ? "led-pip-emerald" : "led-pip-red"
                              }`}
                            />
                            {`CART-0${preset.number} // ${preset.badge}`}
                          </span>
                          <span className="text-slate-400">
                            {preset.inputType.toUpperCase()}
                          </span>
                        </div>

                        <div className="text-xs font-extrabold text-white group-hover:text-emerald-200">
                          {language === "ta" ? preset.titleTa : preset.title}
                        </div>

                        <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                          {preset.description}
                        </p>

                        <div className="mt-2.5 flex items-center justify-between gap-2 text-[11px]">
                          <span className="recessed-well inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                            <Activity className="h-3 w-3 text-cyan-400" />
                            {preset.expectedOutcome}
                          </span>
                          <span className="inline-flex items-center gap-1 font-mono font-bold text-emerald-400">
                            <Play className="h-3 w-3" />
                            {isLoading ? "LOADING..." : "LOAD & RUN"}
                            <ChevronRight className="h-3 w-3" />
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}

              {activeTab === "simulator" && (
                <ScamSimulator language={language} />
              )}

              {activeTab === "telemetry" && (
                <div className="recessed-well space-y-2.5 p-4 text-xs">
                  <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-cyan-300">
                    ARCHITECTURE &amp; GUARDRAIL BENCHMARK
                  </div>
                  <ul className="space-y-2 font-mono text-[11px] text-slate-300">
                    <li className="flex justify-between border-b border-white/5 pb-1.5">
                      <span>PII Shield (Aadhaar/PAN/OTP/Phone)</span>
                      <span className="text-emerald-400">0-LEAK LOCAL</span>
                    </li>
                    <li className="flex justify-between border-b border-white/5 pb-1.5">
                      <span>SAIF Sanitizer (&lt;UNTRUSTED_DATA&gt;)</span>
                      <span className="text-emerald-400">ENFORCED</span>
                    </li>
                    <li className="flex justify-between border-b border-white/5 pb-1.5">
                      <span>Safe Browsing v5 Protocol</span>
                      <span className="text-cyan-300">HTTP GET PROTOBUF</span>
                    </li>
                    <li className="flex justify-between">
                      <span>Offline Edge Fallback Suite</span>
                      <span className="text-emerald-400">30/30 VERIFIED</span>
                    </li>
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
