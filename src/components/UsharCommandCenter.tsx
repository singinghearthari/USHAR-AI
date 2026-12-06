"use client";

import { useCallback, useEffect, useState } from "react";
import type { User } from "firebase/auth";
import {
  Bell,
  ChevronRight,
  LogOut,
  MessageSquareOff,
  Radio,
  ShieldAlert,
  Siren,
  UserCheck,
  Users,
  X,
} from "lucide-react";
import {
  CommunityThreatFeed,
  type CommunityThreatItem,
} from "@/components/CommunityThreatFeed";
import { EmergencyTriageModal } from "@/components/EmergencyTriageModal";
import { GuardianSettings } from "@/components/GuardianSettings";
import {
  JudgeDemoDrawer,
  type SessionTelemetry,
} from "@/components/JudgeDemoDrawer";
import { LiveCallCopilot } from "@/components/LiveCallCopilot";
import { SafeReplyCard } from "@/components/SafeReplyCard";
import { ScamSimulator } from "@/components/ScamSimulator";
import { UnifiedScanner } from "@/components/UnifiedScanner";
import { UsharLogo } from "@/components/UsharLogo";
import type { ScanVerdictResult } from "@/lib/ai/huntingOrchestrator";
import type { BuiltJudgePresetPayload } from "@/lib/demo/judgePresets";
import {
  registerFcmPushToken,
  signInAsDemoGuest,
  signInWithGoogle,
  signOutFirebaseUser,
  subscribeToAuthState,
  subscribeToForegroundAlerts,
  type FcmRegistrationStatus,
} from "@/lib/firebase/client";
import { initializeOfflineRulesCache } from "@/lib/offline/offlineScanner";

export interface UsharCommandCenterProps {
  guardrails: {
    clientPiiMasking: boolean;
    saifPromptGuard: boolean;
    retroactiveWatchHours: number;
  };
  models: {
    primary: string;
    live: string;
    tts: string;
    ttsApiVersion: string;
  };
  firebaseProjectId: string;
  initialThreats: CommunityThreatItem[];
}

type DiagnosticModuleId = "pii" | "saif" | "synthid" | "watch";

export function UsharCommandCenter({
  guardrails,
  models,
  firebaseProjectId,
  initialThreats,
}: UsharCommandCenterProps) {
  const [lang, setLang] = useState<"en" | "ta">("en");
  const [offlineRulesStatus, setOfflineRulesStatus] = useState<
    "CACHING" | "CACHED"
  >("CACHING");

  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [fcmStatus, setFcmStatus] = useState<FcmRegistrationStatus>("default");
  const [fcmToken, setFcmToken] = useState<string | null>(null);
  const [foregroundAlert, setForegroundAlert] = useState<string | null>(null);

  const [saifSeverity, setSaifSeverity] = useState<"clear" | "amber" | "red">(
    "clear",
  );
  const [saifBlockedCount, setSaifBlockedCount] = useState(0);
  const [piiLiveCount, setPiiLiveCount] = useState(0);
  const [openModulePopover, setOpenModulePopover] =
    useState<DiagnosticModuleId | null>(null);

  const [presetTrigger, setPresetTrigger] = useState<{
    nonce: number;
    payload: BuiltJudgePresetPayload;
  } | null>(null);

  const [activeScan, setActiveScan] = useState<ScanVerdictResult | null>(null);
  const [rawScanText, setRawScanText] = useState("");
  const [localRestoreMap, setLocalRestoreMap] = useState<
    Record<string, string>
  >({});
  const [triageOpen, setTriageOpen] = useState(false);
  const [threatRefreshKey, setThreatRefreshKey] = useState(0);

  const [telemetry, setTelemetry] = useState<SessionTelemetry>({
    totalScans: 0,
    lastLatencyMs: null,
    totalPiiRedactions: 0,
    totalSaifBlocked: 0,
    watchesArmed: 0,
    highRiskDetected: 0,
    safeDetected: 0,
  });

  useEffect(() => {
    let cancelled = false;
    void initializeOfflineRulesCache().then(() => {
      if (!cancelled) setOfflineRulesStatus("CACHED");
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const unsub = subscribeToAuthState((nextUser) => {
      setUser(nextUser);
    });
    return () => unsub();
  }, []);

  useEffect(() => {
    let cleanup: (() => void) | null = null;
    void subscribeToForegroundAlerts((payload) => {
      const title =
        payload.notification?.title ??
        payload.data?.title ??
        "USHAR AI Security Alert";
      const body = payload.notification?.body ?? payload.data?.body ?? "";
      setForegroundAlert(body ? `${title}: ${body}` : title);
    }).then((fn) => {
      cleanup = fn;
    });
    return () => {
      if (cleanup) cleanup();
    };
  }, []);

  useEffect(() => {
    if (!openModulePopover) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setOpenModulePopover(null);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [openModulePopover]);

  const handlePreflightChange = useCallback(
    (info: {
      saifSeverity: "clear" | "amber" | "red";
      blockedPatterns: string[];
      piiRedactionCount: number;
    }) => {
      setSaifSeverity(info.saifSeverity);
      setSaifBlockedCount(info.blockedPatterns.length);
      setPiiLiveCount(info.piiRedactionCount);
    },
    [],
  );

  const handleScanComplete = useCallback(
    (
      result: ScanVerdictResult,
      rawInput: string,
      restoreMap: Record<string, string>,
    ) => {
      setActiveScan(result);
      setRawScanText(rawInput);
      setLocalRestoreMap(restoreMap);
      setThreatRefreshKey((k) => k + 1);

      const isThreat =
        result.riskLevel === "HIGH_RISK_SCAM" ||
        result.riskLevel === "CRITICAL_EMERGENCY";

      setTelemetry((prev) => ({
        totalScans: prev.totalScans + 1,
        lastLatencyMs: result.latencyMs,
        totalPiiRedactions: prev.totalPiiRedactions + result.redactionCount,
        totalSaifBlocked:
          prev.totalSaifBlocked + result.saifAudit.blockedPatterns.length,
        watchesArmed:
          prev.watchesArmed + (result.retroactiveWatchId ? 1 : 0),
        highRiskDetected: prev.highRiskDetected + (isThreat ? 1 : 0),
        safeDetected:
          prev.safeDetected + (result.riskLevel === "SAFE" ? 1 : 0),
      }));
    },
    [],
  );

  const handleTriggerPreset = useCallback((payload: BuiltJudgePresetPayload) => {
    setPresetTrigger((prev) => ({
      nonce: (prev?.nonce ?? 0) + 1,
      payload,
    }));
  }, []);

  async function handleGoogleAuth() {
    setAuthLoading(true);
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : "Google Sign-In failed.",
      );
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleGuestAuth() {
    setAuthLoading(true);
    setAuthError(null);
    try {
      await signInAsDemoGuest();
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : "Guest Demo Sign-In failed.",
      );
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleSignOut() {
    setAuthLoading(true);
    try {
      await signOutFirebaseUser();
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleEnableFcm() {
    const res = await registerFcmPushToken();
    setFcmStatus(res.status);
    if (res.token) {
      setFcmToken(res.token);
    }
  }

  const hardwareModules: Array<{
    id: DiagnosticModuleId;
    label: string;
    stateText: string;
    active: boolean;
    ledClass: string;
    detailTitle: string;
    detailBody: string;
    metric: string;
  }> = [
    {
      id: "pii",
      label: "🔒 PII SHIELD",
      stateText: guardrails.clientPiiMasking ? "ON" : "OFF",
      active: guardrails.clientPiiMasking,
      ledClass: guardrails.clientPiiMasking
        ? "led-pip-emerald"
        : "led-pip-amber",
      detailTitle: "On-Device Zero-Leak Privacy Shield",
      detailBody:
        "Masks Indian Aadhaar (Verhoeff), PAN, Bank A/C, IFSC, OTPs, and phone numbers locally in browser memory before cloud transmission, while preserving 1930 / 112 / 100.",
      metric: `Live Input Masked: ${piiLiveCount} • Session Total: ${telemetry.totalPiiRedactions}`,
    },
    {
      id: "saif",
      label: "🛡️ SAIF GUARD",
      stateText: !guardrails.saifPromptGuard
        ? "OFF"
        : saifSeverity === "clear"
          ? "ACTIVE"
          : `BLK:${saifBlockedCount}`,
      active: guardrails.saifPromptGuard,
      ledClass: !guardrails.saifPromptGuard
        ? "led-pip-amber"
        : saifSeverity === "red"
          ? "led-pip-red"
          : saifSeverity === "amber"
            ? "led-pip-amber"
            : "led-pip-emerald",
      detailTitle: "SAIF Prompt-Injection Sanitizer & Delimiter Firewall",
      detailBody:
        "Strips zero-width Unicode obfuscation, hidden CSS/HTML instruction text, and encloses external text inside strict <UNTRUSTED_DATA> isolation tags.",
      metric: `Active Input Blocked: ${saifBlockedCount} • Session Blocks: ${telemetry.totalSaifBlocked}`,
    },
    {
      id: "synthid",
      label: "🧬 SYNTHID",
      stateText: "READY",
      active: true,
      ledClass: "led-pip-cyan",
      detailTitle: "SynthID & C2PA Media Provenance Inspector",
      detailBody:
        "Evaluates uploaded audio/images for SynthID watermarks, C2PA manifests, XMP/IPTC metadata, and context-mismatch manipulation via Gemini Multimodal.",
      metric: `Engine: ${models.primary} • Voice Live: ${models.live}`,
    },
    {
      id: "watch",
      label: "📡 48H WATCH",
      stateText: offlineRulesStatus === "CACHED" ? "ARMED" : "SYNC",
      active: true,
      ledClass: "led-pip-emerald",
      detailTitle: "48h Retroactive URL Monitor & Edge Heuristics",
      detailBody:
        "Logs borderline URLs in Supabase retroactive_watches for 48 hours and caches offline edge detection rules locally for low-connectivity resilience.",
      metric: `Watches Armed: ${telemetry.watchesArmed} • Edge Cache: ${offlineRulesStatus} • Firebase: ${firebaseProjectId}`,
    },
  ];

  const activeDiagnostic = hardwareModules.find(
    (m) => m.id === openModulePopover,
  );

  const isCriticalOrHigh =
    activeScan?.riskLevel === "HIGH_RISK_SCAM" ||
    activeScan?.riskLevel === "CRITICAL_EMERGENCY";

  return (
    <div className="ushar-grid-bg relative min-h-screen pb-24 text-slate-100">
      {/* Tactile Anodized Instrument Console Header */}
      <header className="sticky top-0 z-30 border-b border-black/85 bg-[#0A0E17]/92 shadow-[0_14px_34px_rgba(0,0,0,0.8)] backdrop-blur-xl">
        <div
          aria-hidden="true"
          className="h-px w-full bg-gradient-to-r from-transparent via-emerald-400/50 to-transparent"
        />
        <div className="mx-auto max-w-7xl px-4 py-3 sm:px-6">
          <div className="chassis-plate relative px-4 py-3 sm:px-5">
            {/* Corner Precision Screw Accents */}
            <span
              aria-hidden="true"
              className="hardware-screw absolute top-2 left-2"
            />
            <span
              aria-hidden="true"
              className="hardware-screw absolute top-2 right-2"
            />
            <span
              aria-hidden="true"
              className="hardware-screw absolute bottom-2 left-2"
            />
            <span
              aria-hidden="true"
              className="hardware-screw absolute right-2 bottom-2"
            />

            <div className="flex flex-wrap items-center justify-between gap-3">
              <UsharLogo variant="full" size={48} lang={lang} />

              {/* Auth, Emergency & Mechanical EN | தமிழ் Rocker */}
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {!user ? (
                  <>
                    <button
                      type="button"
                      disabled={authLoading}
                      onClick={() => void handleGoogleAuth()}
                      className="tactile-btn-emerald px-3 py-1.5 font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none disabled:opacity-50"
                    >
                      Google Sign-In
                    </button>
                    <button
                      type="button"
                      disabled={authLoading}
                      onClick={() => void handleGuestAuth()}
                      className="tactile-btn px-3 py-1.5 font-semibold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none disabled:opacity-50"
                    >
                      Guest Demo
                    </button>
                  </>
                ) : (
                  <div className="recessed-well inline-flex items-center gap-2 px-2.5 py-1.5">
                    <UserCheck className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="max-w-[130px] truncate font-mono text-[11px] text-slate-200">
                      {user.isAnonymous
                        ? `GUEST:${user.uid.slice(0, 6)}`
                        : user.displayName || user.email}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleSignOut()}
                      aria-label="Sign out"
                      className="rounded p-0.5 text-slate-400 transition hover:text-rose-400 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => void handleEnableFcm()}
                  className="tactile-btn inline-flex items-center gap-1.5 px-2.5 py-1.5 font-mono text-[11px] font-semibold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                >
                  <span
                    aria-hidden="true"
                    className={`led-pip ${fcmToken ? "led-pip-emerald" : "led-pip-amber"}`}
                  />
                  <Bell className="h-3.5 w-3.5 text-amber-300" />
                  {fcmToken ? "FCM ARMED" : `PUSH:${fcmStatus.toUpperCase()}`}
                </button>

                <button
                  type="button"
                  onClick={() => setTriageOpen(true)}
                  className="tactile-btn-danger inline-flex items-center gap-1.5 px-3 py-1.5 font-bold focus-visible:ring-2 focus-visible:ring-rose-400 focus-visible:outline-none"
                >
                  <Siren className="h-3.5 w-3.5" />
                  1930 / Chakshu
                </button>

                {/* Mechanical Sliding EN | தமிழ் Rocker Switch */}
                <button
                  type="button"
                  role="switch"
                  aria-checked={lang === "ta"}
                  aria-label="Toggle interface language between English and Tamil"
                  onClick={() => setLang((p) => (p === "en" ? "ta" : "en"))}
                  className="recessed-well relative inline-flex h-8 w-[108px] shrink-0 items-center justify-between p-1 font-mono text-[11px] font-bold transition focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                >
                  <span
                    aria-hidden="true"
                    className={`absolute top-1 bottom-1 w-[48px] rounded-md border border-white/15 bg-gradient-to-b from-slate-700 to-slate-800 shadow-md transition-transform duration-200 ${
                      lang === "ta" ? "translate-x-[50px]" : "translate-x-0"
                    }`}
                  />
                  <span
                    className={`relative z-10 flex-1 text-center ${
                      lang === "en" ? "text-emerald-300" : "text-slate-400"
                    }`}
                  >
                    EN
                  </span>
                  <span
                    className={`relative z-10 flex-1 text-center ${
                      lang === "ta" ? "text-emerald-300" : "text-slate-400"
                    }`}
                  >
                    தமிழ்
                  </span>
                </button>
              </div>
            </div>

            {/* Hardware LED Rocker Status Bank & Nav Strip */}
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-2.5">
              <div className="flex flex-wrap items-center gap-2">
                {hardwareModules.map((mod) => {
                  const isOpen = openModulePopover === mod.id;
                  return (
                    <button
                      key={mod.id}
                      type="button"
                      aria-expanded={isOpen}
                      aria-label={`Inspect ${mod.label} diagnostic details`}
                      onClick={() =>
                        setOpenModulePopover((curr) =>
                          curr === mod.id ? null : mod.id,
                        )
                      }
                      className={`inline-flex items-center gap-2 px-2.5 py-1 font-mono text-[10px] font-bold tracking-wide focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                        isOpen ? "tactile-btn-latched" : "tactile-btn"
                      }`}
                    >
                      {/* Miniature Rocker Toggle Notch */}
                      <span
                        aria-hidden="true"
                        className="inline-flex h-3.5 w-5 items-center rounded-sm border border-black bg-[#06090F] p-0.5"
                      >
                        <span
                          className={`h-2 w-2 rounded-[2px] transition-transform ${
                            mod.active
                              ? "translate-x-2 bg-emerald-400"
                              : "translate-x-0 bg-amber-400"
                          }`}
                        />
                      </span>
                      <span
                        aria-hidden="true"
                        className={`led-pip ${mod.ledClass}`}
                      />
                      <span className="text-slate-200">{mod.label}</span>
                      <span className="text-slate-400">{mod.stateText}</span>
                    </button>
                  );
                })}
              </div>

              <nav
                aria-label="Console Quick Navigation"
                className="hidden flex-wrap items-center gap-1 lg:flex"
              >
                {[
                  { href: "#module-scanner", label: "01.SCAN" },
                  { href: "#module-live-call", label: "02.VOICE" },
                  { href: "#module-safe-reply", label: "03.REPLY" },
                  { href: "#module-guardian", label: "04.GUARD" },
                  { href: "#module-simulator", label: "05.ARENA" },
                  { href: "#module-threats", label: "06.INTEL" },
                ].map((nav) => (
                  <a
                    key={nav.href}
                    href={nav.href}
                    className="rounded-md border border-transparent px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-400 transition hover:border-white/10 hover:bg-slate-900 hover:text-emerald-300 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                  >
                    {nav.label}
                  </a>
                ))}
              </nav>
            </div>

            {/* Diagnostic Rocker Popover Panel */}
            {activeDiagnostic && (
              <div
                role="region"
                aria-label={activeDiagnostic.detailTitle}
                className="recessed-well mt-2.5 flex flex-wrap items-start justify-between gap-3 p-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-mono font-bold text-emerald-300">
                    <span
                      aria-hidden="true"
                      className={`led-pip ${activeDiagnostic.ledClass}`}
                    />
                    {activeDiagnostic.detailTitle}
                  </div>
                  <p className="text-slate-300">
                    {activeDiagnostic.detailBody}
                  </p>
                  <p className="font-mono text-[11px] text-cyan-300">
                    {activeDiagnostic.metric}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setOpenModulePopover(null)}
                  aria-label="Close diagnostic readout"
                  className="tactile-btn p-1.5 text-slate-300 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            {authError && (
              <p className="mt-2 text-xs text-rose-400">{authError}</p>
            )}
          </div>
        </div>
      </header>

      <main className="relative z-10 mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        {foregroundAlert && (
          <div
            role="alert"
            className="chassis-plate flex items-center justify-between gap-4 border-rose-500/50 px-4 py-3 text-xs text-rose-100"
          >
            <div className="flex items-center gap-2.5">
              <span className="led-pip led-pip-red" aria-hidden="true" />
              <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{foregroundAlert}</span>
            </div>
            <button
              type="button"
              onClick={() => setForegroundAlert(null)}
              className="tactile-btn px-2.5 py-1 text-xs font-semibold text-rose-200 hover:text-white"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 1. Recessed Omnichannel Scanner Well, 4-Agent Rack & Gauge */}
        <div id="module-scanner" className="scroll-mt-36">
          <UnifiedScanner
            language={lang}
            userId={user?.uid ?? "anonymous"}
            fcmToken={fcmToken}
            enableClientPiiMasking={guardrails.clientPiiMasking}
            enableSaifPromptGuard={guardrails.saifPromptGuard}
            presetTrigger={presetTrigger}
            onPreflightChange={handlePreflightChange}
            onScanComplete={handleScanComplete}
            onOpenEmergencyTriage={() => setTriageOpen(true)}
          />
        </div>

        {/* Hazard-Striped Metallic Containment Bay on HIGH_RISK_SCAM / CRITICAL_EMERGENCY */}
        {isCriticalOrHigh && activeScan && (
          <section
            aria-label="Hazard Containment Command Bay"
            className="chassis-plate hazard-bay overflow-hidden border-rose-500/60 p-1.5 shadow-[0_20px_40px_rgba(239,68,68,0.18)]"
          >
            <div className="rounded-xl bg-[#0D1119]/95 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3.5">
                <div className="flex items-center gap-3">
                  <span className="led-pip led-pip-red" aria-hidden="true" />
                  <div>
                    <div className="font-mono text-[10px] font-bold uppercase tracking-[0.2em] text-rose-400">
                      CONTAINMENT BAY // ACTIVE THREAT ISOLATION
                    </div>
                    <h3 className="text-sm font-extrabold text-white sm:text-base">
                      Immediate Action Deck ({activeScan.riskLevel} •{" "}
                      {activeScan.riskScore}/100)
                    </h3>
                  </div>
                </div>
                <span className="recessed-well px-2.5 py-1 font-mono text-[11px] font-bold text-amber-300">
                  PORTAL ROUTE: {activeScan.portalRoute}
                </span>
              </div>

              <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <button
                  type="button"
                  onClick={() => setTriageOpen(true)}
                  className="tactile-btn-danger flex items-center justify-between gap-2 px-4 py-3 text-left text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none"
                >
                  <span className="flex items-center gap-2">
                    <Siren className="h-4 w-4 shrink-0" />
                    1930 Cybercrime / Bank Freeze
                  </span>
                  <ChevronRight className="h-4 w-4 shrink-0" />
                </button>

                <button
                  type="button"
                  onClick={() => setTriageOpen(true)}
                  className="tactile-btn flex items-center justify-between gap-2 border-amber-500/40 px-4 py-3 text-left text-xs font-bold text-amber-200 focus-visible:ring-2 focus-visible:ring-amber-400 focus-visible:outline-none"
                >
                  <span className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                    Sanchar Saathi Chakshu
                  </span>
                  <ChevronRight className="h-4 w-4 shrink-0 text-amber-400" />
                </button>

                <a
                  href="#module-safe-reply"
                  className="tactile-btn flex items-center justify-between gap-2 border-cyan-500/40 px-4 py-3 text-left text-xs font-bold text-cyan-200 focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:outline-none"
                >
                  <span className="flex items-center gap-2">
                    <MessageSquareOff className="h-4 w-4 shrink-0 text-cyan-400" />
                    Safe Reply Script
                  </span>
                  <ChevronRight className="h-4 w-4 shrink-0 text-cyan-400" />
                </a>

                <a
                  href="#module-guardian"
                  className="tactile-btn-emerald flex items-center justify-between gap-2 px-4 py-3 text-left text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none"
                >
                  <span className="flex items-center gap-2">
                    <Users className="h-4 w-4 shrink-0" />
                    Family Guardian Alert
                  </span>
                  <ChevronRight className="h-4 w-4 shrink-0" />
                </a>
              </div>
            </div>
          </section>
        )}

        {/* 2. Live Call & Voice Note Audio Shield */}
        <div id="module-live-call" className="scroll-mt-36">
          <LiveCallCopilot
            userId={user?.uid}
            fcmToken={fcmToken}
            language={lang}
          />
        </div>

        {/* 3. Safe Reply & Official Lookup Generator */}
        <div id="module-safe-reply" className="scroll-mt-36">
          <SafeReplyCard
            safeReplyScripts={activeScan?.safeReplyScripts}
            officialLookupPaths={activeScan?.officialLookupPaths}
            language={lang}
          />
        </div>

        {/* 4. Family Guardian Protection Loop */}
        <div id="module-guardian" className="scroll-mt-36">
          <GuardianSettings
            userId={user?.uid ?? "anonymous"}
            activeScan={activeScan}
            browserFcmToken={fcmToken}
          />
        </div>

        {/* 5. Interactive Scam Simulator Arena */}
        <div id="module-simulator" className="scroll-mt-36">
          <ScamSimulator language={lang} />
        </div>

        {/* 6. Live Anonymized Community Threat Feed */}
        <div id="module-threats" className="scroll-mt-36">
          <CommunityThreatFeed
            initialThreats={initialThreats}
            refreshKey={threatRefreshKey}
          />
        </div>

        {/* Hardware Chassis Posture Footer */}
        <footer className="chassis-plate flex flex-wrap items-center justify-between gap-3 px-5 py-4 text-[11px] text-slate-400">
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span className="led-pip led-pip-emerald" aria-hidden="true" />
            <span className="font-bold text-slate-200">
              UNIT // USHAR-01 // SAIF-READY
            </span>
            <span className="text-slate-600">•</span>
            <span>{models.primary}</span>
            <span className="text-slate-600">•</span>
            <span>{models.tts}</span>
          </div>
          <div className="flex flex-wrap items-center gap-3 font-mono">
            <span className="inline-flex items-center gap-1">
              <Radio className="h-3 w-3 text-cyan-400" />
              Helpline <strong className="text-rose-400">1930</strong>
            </span>
            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noopener noreferrer"
              className="text-emerald-400 hover:underline"
            >
              cybercrime.gov.in
            </a>
            <a
              href="https://sancharsaathi.gov.in/sfc"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400 hover:underline"
            >
              Chakshu Portal
            </a>
          </div>
        </footer>
      </main>

      {/* Slide-Out Hardware Cartridge Demo & Telemetry Drawer */}
      <JudgeDemoDrawer
        language={lang}
        telemetry={telemetry}
        onTriggerPreset={handleTriggerPreset}
      />

      {/* 1-Tap Emergency Triage Modal */}
      <EmergencyTriageModal
        isOpen={triageOpen}
        onClose={() => setTriageOpen(false)}
        scanResult={activeScan}
        rawInputText={rawScanText}
        localRestoreMap={localRestoreMap}
      />
    </div>
  );
}
