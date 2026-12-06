"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  FileText,
  PhoneCall,
  ShieldAlert,
  X,
} from "lucide-react";
import type { ScanVerdictResult } from "@/lib/ai/huntingOrchestrator";
import {
  buildTriagePacket,
  generateTriagePacketPdfBytes,
  type TriageDiagnosticAnswers,
} from "@/lib/response/triagePacket";

export interface EmergencyTriageModalProps {
  isOpen: boolean;
  onClose: () => void;
  scanResult?: Partial<ScanVerdictResult> | null;
  rawInputText?: string;
  localRestoreMap?: Record<string, string>;
}

const DEFAULT_ANSWERS: TriageDiagnosticAnswers = {
  sharedOtpOrPin: false,
  installedApkOrRemoteApp: false,
  moneyDebitedOrMandateApproved: false,
};

export function EmergencyTriageModal({
  isOpen,
  onClose,
  scanResult,
  rawInputText,
  localRestoreMap,
}: EmergencyTriageModalProps) {
  const [answers, setAnswers] =
    useState<TriageDiagnosticAnswers>(DEFAULT_ANSWERS);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [clipboardError, setClipboardError] = useState<string | null>(null);

  const packet = useMemo(
    () =>
      buildTriagePacket(answers, scanResult, {
        rawFallbackText: rawInputText,
        localRestoreMap,
      }),
    [answers, scanResult, rawInputText, localRestoreMap],
  );

  if (!isOpen) {
    return null;
  }

  async function handleCopy(id: string, value: string) {
    setClipboardError(null);
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 2000);
    } catch {
      setClipboardError(
        "Clipboard access blocked in browser — select text manually to copy.",
      );
    }
  }

  function handleExportPdf() {
    const pdfBytes = generateTriagePacketPdfBytes(packet);
    const pdfBuffer = pdfBytes.buffer.slice(
      pdfBytes.byteOffset,
      pdfBytes.byteOffset + pdfBytes.byteLength,
    ) as ArrayBuffer;
    const blob = new Blob([pdfBuffer], { type: "application/pdf" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download =
      packet.route === "CYBERCRIME_1930"
        ? "USHAR-1930-Golden-Hour-Freeze-Packet.pdf"
        : "USHAR-Chakshu-Report-Packet.pdf";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  const is1930 = packet.route === "CYBERCRIME_1930";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="triage-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-md"
    >
      <div className="chassis-plate hazard-bay relative max-h-[92vh] w-full max-w-3xl overflow-y-auto border-rose-500/50 p-1.5 shadow-[0_28px_60px_rgba(0,0,0,0.92)]">
        <div className="relative rounded-xl bg-[#0D1119]/98 p-6">
          <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
          <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

          <div className="flex items-start justify-between gap-4 border-b border-white/10 pb-4">
            <div className="flex items-start gap-3">
              <div
                className={`recessed-well mt-0.5 flex h-11 w-11 shrink-0 items-center justify-center ${
                  is1930 ? "text-rose-400" : "text-amber-400"
                }`}
              >
                <ShieldAlert className="h-5 w-5" />
              </div>
              <div>
                <span
                  className={`recessed-well inline-flex items-center gap-1.5 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${
                    is1930 ? "text-rose-300" : "text-amber-300"
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`led-pip ${is1930 ? "led-pip-red" : "led-pip-amber"}`}
                  />
                  {packet.urgencyBadge}
                </span>
                <h2
                  id="triage-modal-title"
                  className="mt-1.5 text-lg font-extrabold tracking-tight text-white"
                >
                  1-Tap Emergency Triage &amp; Containment Bay
                </h2>
                <p className="text-xs text-slate-400">
                  Answer 3 quick diagnostic checks to route between Sanchar
                  Saathi Chakshu and the 1930 Golden-Hour Cybercrime Freeze
                  Packet.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close emergency triage modal"
              className="tactile-btn p-2 text-slate-300 hover:text-white focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* 3-Question Rapid Diagnostic Switch Bank */}
          <div className="mt-5 space-y-2.5">
            <h3 className="font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-slate-400">
              RAPID 3-QUESTION DIAGNOSTIC MATRIX
            </h3>

            {(
              [
                {
                  key: "sharedOtpOrPin",
                  q: "Q1: Did you share an OTP, PIN, or banking password?",
                },
                {
                  key: "installedApkOrRemoteApp",
                  q: "Q2: Did you install an .apk file or remote-access app (AnyDesk / TeamViewer / RustDesk)?",
                },
                {
                  key: "moneyDebitedOrMandateApproved",
                  q: "Q3: Was money debited or a UPI mandate approved?",
                },
              ] as const
            ).map((item) => {
              const active = answers[item.key];
              return (
                <div
                  key={item.key}
                  className="recessed-well flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <span className="text-xs font-medium text-slate-200">
                    {item.q}
                  </span>
                  <div className="flex gap-2 font-mono text-xs">
                    <button
                      type="button"
                      onClick={() =>
                        setAnswers((prev) => ({ ...prev, [item.key]: false }))
                      }
                      className={`px-3 py-1 font-bold focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none ${
                        !active
                          ? "tactile-btn-latched text-emerald-300"
                          : "tactile-btn text-slate-400"
                      }`}
                    >
                      NO
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setAnswers((prev) => ({ ...prev, [item.key]: true }))
                      }
                      className={`px-3 py-1 font-bold focus-visible:ring-2 focus-visible:ring-rose-400 focus-visible:outline-none ${
                        active
                          ? "tactile-btn-danger"
                          : "tactile-btn text-slate-400"
                      }`}
                    >
                      YES
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Routed Official Containment Console */}
          <div
            className={`chassis-plate mt-5 p-5 ${
              is1930 ? "border-rose-500/45" : "border-amber-500/40"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  RECOMMENDED OFFICIAL PORTAL ROUTE
                </p>
                <h3 className="mt-0.5 text-base font-extrabold text-white">
                  {packet.portalName}
                </h3>
                <p className="mt-1 text-xs text-slate-300">
                  {packet.reportingWindowNote}
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {packet.helplineNumber && (
                  <a
                    href={`tel:${packet.helplineNumber}`}
                    className="tactile-btn-danger inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-rose-300 focus-visible:outline-none"
                  >
                    <PhoneCall className="h-3.5 w-3.5" />
                    Call {packet.helplineNumber}
                  </a>
                )}
                <a
                  href={packet.portalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="tactile-btn inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold text-slate-100 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                >
                  Open Portal
                  <ExternalLink className="h-3.5 w-3.5 text-cyan-400" />
                </a>
              </div>
            </div>

            {/* Pre-Filled Structured Copy Fields */}
            <div className="mt-4 space-y-2">
              {packet.copyFields.map((field) => (
                <div
                  key={field.id}
                  className="recessed-well flex items-start justify-between gap-3 p-3 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-400">
                      {field.label}
                    </div>
                    <div className="mt-0.5 break-all font-mono text-slate-100">
                      {field.value}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy(field.id, field.value)}
                    className="tactile-btn inline-flex shrink-0 items-center gap-1 px-2.5 py-1.5 font-mono text-[11px] font-bold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
                  >
                    {copiedId === field.id ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              ))}
            </div>

            {/* Containment & RBI Ombudsman Steps */}
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div className="recessed-well p-3.5">
                <h4 className="flex items-center gap-1.5 font-mono text-xs font-bold text-white">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                  IMMEDIATE ACTION STEPS
                </h4>
                <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
                  {packet.actionSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              {packet.rbiOmbudsmanGuidance ? (
                <div className="recessed-well p-3.5">
                  <h4 className="flex items-center gap-1.5 font-mono text-xs font-bold text-white">
                    <FileText className="h-3.5 w-3.5 text-cyan-400" />
                    RBI INTEGRATED OMBUDSMAN ESCALATION
                  </h4>
                  <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
                    {packet.rbiOmbudsmanGuidance.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ol>
                </div>
              ) : (
                <div className="recessed-well p-3.5">
                  <h4 className="flex items-center gap-1.5 font-mono text-xs font-bold text-white">
                    <FileText className="h-3.5 w-3.5 text-emerald-400" />
                    30-DAY CHAKSHU WINDOW
                  </h4>
                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    DoT Sanchar Saathi Chakshu accepts reports of suspected fraud
                    SMS, WhatsApp messages, and voice calls received within the
                    last 30 days so telecom operators can disconnect scammer
                    SIMs and headers nationwide.
                  </p>
                </div>
              )}
            </div>

            {clipboardError && (
              <p className="mt-3 text-xs text-amber-300">{clipboardError}</p>
            )}

            {/* Export / Copy Full Packet Footer */}
            <div className="mt-5 flex flex-wrap justify-end gap-2.5 border-t border-white/10 pt-4">
              <button
                type="button"
                onClick={() => handleCopy("full_packet", packet.plainTextReport)}
                className="tactile-btn inline-flex items-center gap-1.5 px-4 py-2 text-xs font-bold text-slate-100 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
              >
                {copiedId === "full_packet" ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    Full Packet Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy Full Packet
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleExportPdf}
                className="tactile-btn-emerald inline-flex items-center gap-1.5 px-4 py-2 text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none"
              >
                <Download className="h-3.5 w-3.5" />
                Export PDF Packet
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
