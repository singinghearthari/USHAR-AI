"use client";

import { useEffect, useRef, useState } from "react";
import {
  BellRing,
  Check,
  Copy,
  MessageSquareShare,
  Plus,
  Send,
  ShieldAlert,
  Trash2,
  Users,
} from "lucide-react";
import type { ScanVerdictResult } from "@/lib/ai/huntingOrchestrator";
import { registerFcmPushToken } from "@/lib/firebase/client";

export interface FamilyGuardianRecord {
  id: string;
  user_id: string;
  guardian_name: string;
  guardian_contact: string;
  fcm_token: string | null;
  alert_threshold: number;
}

interface GuardianAlertResponse {
  ok: boolean;
  triggered?: boolean;
  guardiansMatched?: number;
  shareTargets?: Array<{
    id: string;
    guardianName: string;
    guardianContact: string;
    whatsappUrl: string;
    smsUrl: string | null;
  }>;
  genericWhatsappUrl?: string;
  genericSmsUrl?: string;
  messages?: {
    en: string;
    ta: string;
    combinedEnTa: string;
  };
  fcmDispatch?: {
    dispatched: boolean;
    sentCount: number;
    reason?: string;
  } | null;
}

export interface GuardianSettingsProps {
  userId?: string;
  activeScan?: Partial<ScanVerdictResult> | null;
  browserFcmToken?: string | null;
}

export function GuardianSettings({
  userId = "anonymous",
  activeScan,
  browserFcmToken,
}: GuardianSettingsProps) {
  const [guardians, setGuardians] = useState<FamilyGuardianRecord[]>([]);
  const [loadingList, setLoadingList] = useState(true);

  const [guardianName, setGuardianName] = useState("");
  const [guardianContact, setGuardianContact] = useState("");
  const [guardianFcmToken, setGuardianFcmToken] = useState("");
  const [alertThreshold, setAlertThreshold] = useState<number>(80);
  const [saving, setSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [alertResult, setAlertResult] = useState<GuardianAlertResponse | null>(
    null,
  );
  const [sendingAlert, setSendingAlert] = useState(false);
  const [copiedWarning, setCopiedWarning] = useState(false);
  const autoAlertedScanKeyRef = useRef<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/guardian?userId=${encodeURIComponent(userId)}`)
      .then((res) => res.json())
      .then(
        (data: { ok: boolean; guardians?: FamilyGuardianRecord[] }) => {
          if (!cancelled && data.ok && Array.isArray(data.guardians)) {
            setGuardians(data.guardians);
          }
        },
      )
      .catch(() => {
        // Non-fatal offline state
      })
      .finally(() => {
        if (!cancelled) setLoadingList(false);
      });
    return () => {
      cancelled = true;
    };
  }, [userId]);

  async function dispatchGuardianAlertRequest(scanPayload: {
    riskLevel: "SAFE" | "SUSPICIOUS" | "HIGH_RISK_SCAM" | "CRITICAL_EMERGENCY";
    riskScore: number;
    scamCategory: string;
    scanId?: string | null;
    summaryEn?: string;
    summaryTa?: string;
  }) {
    const res = await fetch("/api/guardian/alert", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        userId,
        riskLevel: scanPayload.riskLevel,
        riskScore: scanPayload.riskScore,
        scamCategory: scanPayload.scamCategory,
        scanId: scanPayload.scanId ?? null,
        summaryEn: scanPayload.summaryEn,
        summaryTa: scanPayload.summaryTa,
        fcmTokenOverride: browserFcmToken ?? null,
      }),
    });
    return (await res.json()) as GuardianAlertResponse;
  }

  async function triggerGuardianAlert(scanPayload: {
    riskLevel: "SAFE" | "SUSPICIOUS" | "HIGH_RISK_SCAM" | "CRITICAL_EMERGENCY";
    riskScore: number;
    scamCategory: string;
    scanId?: string | null;
    summaryEn?: string;
    summaryTa?: string;
  }) {
    setSendingAlert(true);
    try {
      const data = await dispatchGuardianAlertRequest(scanPayload);
      if (data.ok) {
        setAlertResult(data);
      }
    } catch {
      // Best-effort alert loop
    } finally {
      setSendingAlert(false);
    }
  }

  // Automatically execute the Family Guardian Alert Loop on HIGH_RISK_SCAM or CRITICAL_EMERGENCY scans
  useEffect(() => {
    if (!activeScan) return;
    const isHighRisk =
      activeScan.riskLevel === "HIGH_RISK_SCAM" ||
      activeScan.riskLevel === "CRITICAL_EMERGENCY";
    if (!isHighRisk) return;

    const scanKey = `${activeScan.scanId ?? "local"}-${activeScan.riskLevel}-${activeScan.riskScore}`;
    if (autoAlertedScanKeyRef.current === scanKey) return;
    autoAlertedScanKeyRef.current = scanKey;

    let cancelled = false;
    fetch("/api/guardian/alert", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        userId,
        riskLevel: activeScan.riskLevel!,
        riskScore: activeScan.riskScore ?? 85,
        scamCategory: activeScan.scamCategory || "High-Risk Digital Scam",
        scanId: activeScan.scanId ?? null,
        summaryEn: activeScan.explanation_en,
        summaryTa: activeScan.explanation_ta,
        fcmTokenOverride: browserFcmToken ?? null,
      }),
    })
      .then((res) => res.json())
      .then((data: GuardianAlertResponse) => {
        if (!cancelled && data.ok) {
          setAlertResult(data);
        }
      })
      .catch(() => {
        // Best-effort alert loop
      });
    return () => {
      cancelled = true;
    };
  }, [activeScan, userId, browserFcmToken]);

  async function handleAddGuardian(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    setStatusMessage(null);

    try {
      const res = await fetch("/api/guardian", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId,
          guardianName,
          guardianContact,
          fcmToken: guardianFcmToken.trim() || null,
          alertThreshold,
        }),
      });
      const data = (await res.json()) as {
        ok: boolean;
        guardian?: FamilyGuardianRecord;
        error?: { message?: string };
      };
      if (!res.ok || !data.ok || !data.guardian) {
        throw new Error(data.error?.message || "Could not save guardian.");
      }
      setGuardians((prev) => [...prev, data.guardian!]);
      setGuardianName("");
      setGuardianContact("");
      setGuardianFcmToken("");
      setStatusMessage("Trusted Family Guardian saved to Supabase.");
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to save guardian.",
      );
    } finally {
      setSaving(false);
    }
  }

  async function handleDeleteGuardian(id: string) {
    try {
      const res = await fetch(
        `/api/guardian?id=${encodeURIComponent(id)}&userId=${encodeURIComponent(userId)}`,
        { method: "DELETE" },
      );
      const data = (await res.json()) as { ok: boolean };
      if (data.ok) {
        setGuardians((prev) => prev.filter((g) => g.id !== id));
      }
    } catch {
      // Ignore
    }
  }

  async function handleAttachBrowserFcm() {
    const res = await registerFcmPushToken();
    if (res.token) {
      setGuardianFcmToken(res.token);
      setStatusMessage("Linked current browser FCM Web Push token.");
    } else if (res.error) {
      setErrorMsg(res.error);
    }
  }

  async function handleCopyCombinedWarning() {
    if (!alertResult?.messages?.combinedEnTa) return;
    try {
      await navigator.clipboard.writeText(alertResult.messages.combinedEnTa);
      setCopiedWarning(true);
      setTimeout(() => setCopiedWarning(false), 2000);
    } catch {
      // Ignore clipboard restrictions
    }
  }

  return (
    <section className="chassis-plate relative overflow-hidden p-5 sm:p-6">
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-emerald-400">
            <Users className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-emerald-400">
              <span className="led-pip led-pip-emerald" aria-hidden="true" />
              UNIT 04 // TRUSTED ELDER &amp; FAMILY ESCALATION
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-white">
              Family Guardian Protection Loop
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Register a parent, sibling, or trusted guardian in Supabase to
              trigger instant FCM alerts and EN/தமிழ் WhatsApp/SMS warnings on
              high-risk scans.
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={sendingAlert}
          onClick={() =>
            void triggerGuardianAlert({
              riskLevel:
                activeScan?.riskLevel === "HIGH_RISK_SCAM" ||
                activeScan?.riskLevel === "CRITICAL_EMERGENCY"
                  ? activeScan.riskLevel
                  : "CRITICAL_EMERGENCY",
              riskScore: activeScan?.riskScore ?? 92,
              scamCategory:
                activeScan?.scamCategory ??
                "Digital Arrest / Malicious APK Alert",
              scanId: activeScan?.scanId ?? null,
              summaryEn: activeScan?.explanation_en,
              summaryTa: activeScan?.explanation_ta,
            })
          }
          className="tactile-btn-danger inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none disabled:opacity-50"
        >
          <BellRing className="h-3.5 w-3.5" />
          {sendingAlert ? "Alerting..." : "Preview / Trigger Guardian Alert"}
        </button>
      </div>

      <div className="mt-5 grid gap-6 lg:grid-cols-2">
        {/* Registration Form + Saved List */}
        <div className="space-y-4">
          <form
            onSubmit={handleAddGuardian}
            className="recessed-well space-y-3 p-4"
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="guardian-name"
                  className="block text-[11px] font-medium text-slate-400"
                >
                  Guardian Name
                </label>
                <input
                  id="guardian-name"
                  type="text"
                  required
                  placeholder="e.g., Appa / Priya"
                  value={guardianName}
                  onChange={(e) => setGuardianName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="guardian-contact"
                  className="block text-[11px] font-medium text-slate-400"
                >
                  WhatsApp / Phone / Email
                </label>
                <input
                  id="guardian-contact"
                  type="text"
                  required
                  placeholder="+91 98765 43210"
                  value={guardianContact}
                  onChange={(e) => setGuardianContact(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="guardian-fcm"
                  className="block text-[11px] font-medium text-slate-400"
                >
                  Optional FCM Push Token
                </label>
                <div className="mt-1 flex gap-1.5">
                  <input
                    id="guardian-fcm"
                    type="text"
                    placeholder="Paste or link browser token"
                    value={guardianFcmToken}
                    onChange={(e) => setGuardianFcmToken(e.target.value)}
                    className="w-full rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-2 font-mono text-[11px] text-slate-200 focus:border-emerald-500/60 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handleAttachBrowserFcm}
                    className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-amber-300 hover:border-amber-400/50"
                  >
                    Link Push
                  </button>
                </div>
              </div>

              <div>
                <label
                  htmlFor="guardian-threshold"
                  className="block text-[11px] font-medium text-slate-400"
                >
                  Alert Risk Threshold ({alertThreshold}/100)
                </label>
                <input
                  id="guardian-threshold"
                  type="range"
                  min={50}
                  max={95}
                  step={5}
                  value={alertThreshold}
                  onChange={(e) => setAlertThreshold(Number(e.target.value))}
                  className="mt-2.5 w-full accent-emerald-500"
                />
              </div>
            </div>

            {errorMsg && <p className="text-xs text-rose-400">{errorMsg}</p>}
            {statusMessage && (
              <p className="text-xs text-emerald-400">{statusMessage}</p>
            )}

            <button
              type="submit"
              disabled={saving}
              className="tactile-btn-emerald inline-flex w-full items-center justify-center gap-1.5 px-3 py-2 text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              {saving ? "Saving Guardian..." : "Register Family Guardian"}
            </button>
          </form>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5">
            <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
              <span>Registered Trusted Contacts</span>
              <span className="font-mono">{guardians.length}</span>
            </div>
            {loadingList ? (
              <p className="text-xs text-slate-500">Loading guardians...</p>
            ) : guardians.length === 0 ? (
              <p className="text-xs text-slate-500">
                No trusted guardian registered yet for session{" "}
                <span className="font-mono">{userId.slice(0, 10)}</span>.
              </p>
            ) : (
              <ul className="space-y-2">
                {guardians.map((g) => (
                  <li
                    key={g.id}
                    className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs"
                  >
                    <div>
                      <div className="font-semibold text-white">
                        {g.guardian_name}
                      </div>
                      <div className="text-slate-400">
                        {g.guardian_contact} • Threshold ≥ {g.alert_threshold}
                        {g.fcm_token ? " • FCM Linked" : ""}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeleteGuardian(g.id)}
                      aria-label={`Remove guardian ${g.guardian_name}`}
                      className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        {/* 1-Tap Bilingual EN/TA WhatsApp & SMS Warning Card */}
        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-amber-400">
              <MessageSquareShare className="h-4 w-4" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
                1-Tap WhatsApp / SMS Guardian Warning Card (EN + தமிழ்)
              </h3>
            </div>
            {alertResult?.fcmDispatch && (
              <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                {alertResult.fcmDispatch.dispatched
                  ? `FCM Sent (${alertResult.fcmDispatch.sentCount})`
                  : "FCM Ready"}
              </span>
            )}
          </div>

          {!alertResult?.messages ? (
            <div className="mt-4 flex flex-col items-start gap-2 rounded-lg border border-dashed border-slate-800 p-4 text-xs text-slate-400">
              <ShieldAlert className="h-5 w-5 text-slate-500" />
              <p>
                Automatically activates when a scan returns{" "}
                <span className="font-mono text-rose-400">HIGH_RISK_SCAM</span>{" "}
                or{" "}
                <span className="font-mono text-rose-400">
                  CRITICAL_EMERGENCY
                </span>
                , or click <strong>Preview / Trigger Guardian Alert</strong> above.
              </p>
            </div>
          ) : (
            <div className="mt-3 space-y-3">
              <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-3 text-xs">
                <div className="font-semibold text-rose-300">English</div>
                <p className="mt-1 whitespace-pre-wrap text-slate-200">
                  {alertResult.messages.en}
                </p>
              </div>

              <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3 text-xs">
                <div className="font-semibold text-amber-300">
                  தமிழ் (Tamil)
                </div>
                <p className="mt-1 whitespace-pre-wrap text-slate-200">
                  {alertResult.messages.ta}
                </p>
              </div>

              {alertResult.fcmDispatch?.reason && (
                <p className="text-[11px] text-slate-400">
                  Push dispatch note: {alertResult.fcmDispatch.reason}
                </p>
              )}

              <div className="flex flex-wrap gap-2 pt-1">
                {(alertResult.shareTargets &&
                alertResult.shareTargets.length > 0
                  ? alertResult.shareTargets.slice(0, 2)
                  : [
                      {
                        id: "generic",
                        guardianName: "Guardian",
                        guardianContact: "",
                        whatsappUrl: alertResult.genericWhatsappUrl ?? "#",
                        smsUrl: alertResult.genericSmsUrl ?? "#",
                      },
                    ]
                ).map((target) => (
                  <div key={target.id} className="flex flex-wrap gap-2">
                    <a
                      href={target.whatsappUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                    >
                      <Send className="h-3.5 w-3.5" />
                      WhatsApp {target.guardianName}
                    </a>
                    {target.smsUrl && (
                      <a
                        href={target.smsUrl}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-amber-400/50"
                      >
                        SMS {target.guardianName}
                      </a>
                    )}
                  </div>
                ))}

                <button
                  type="button"
                  onClick={handleCopyCombinedWarning}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-400/50"
                >
                  {copiedWarning ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copied EN+TA
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy EN+TA
                    </>
                  )}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
