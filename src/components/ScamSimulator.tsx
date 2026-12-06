"use client";

import { useState } from "react";
import {
  Award,
  CheckCircle2,
  Gamepad2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";
import type {
  SimulatorScenario,
  SimulatorSpan,
} from "@/app/api/simulator/route";

export interface ScamSimulatorProps {
  language: "en" | "ta";
}

export function ScamSimulator({ language }: ScamSimulatorProps) {
  const [category, setCategory] = useState<
    "random" | "phishing_sms" | "fake_job_offer" | "spoofed_login"
  >("random");
  const [scenario, setScenario] = useState<SimulatorScenario | null>(null);
  const [selectedSpanIds, setSelectedSpanIds] = useState<string[]>([]);
  const [revealed, setRevealed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [streak, setStreak] = useState(0);

  async function handleGenerateChallenge() {
    setLoading(true);
    setErrorMsg(null);
    setSelectedSpanIds([]);
    setRevealed(false);

    try {
      const res = await fetch("/api/simulator", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category }),
      });
      const data = (await res.json()) as {
        ok: boolean;
        scenario?: SimulatorScenario;
        error?: { message?: string };
      };
      if (!res.ok || !data.ok || !data.scenario) {
        throw new Error(
          data.error?.message || "Failed to generate simulator challenge.",
        );
      }
      setScenario(data.scenario);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Simulator request failed.",
      );
    } finally {
      setLoading(false);
    }
  }

  function handleToggleSpan(span: SimulatorSpan) {
    if (revealed) return;
    setSelectedSpanIds((prev) =>
      prev.includes(span.id)
        ? prev.filter((id) => id !== span.id)
        : prev.length < 3
          ? [...prev, span.id]
          : prev,
    );
  }

  function handleRevealAnswer() {
    if (!scenario) return;
    setRevealed(true);
    const correctPicked = scenario.spans.filter(
      (s) => s.kind === "red_flag" && selectedSpanIds.includes(s.id),
    ).length;
    if (correctPicked === scenario.totalRedFlags) {
      setStreak((s) => s + 1);
    } else {
      setStreak(0);
    }
  }

  function renderInteractiveScenario() {
    if (!scenario) return null;
    const text = scenario.scenarioText;
    const nodes: React.ReactNode[] = [];
    let cursor = 0;

    for (const span of scenario.spans) {
      if (span.start < cursor || span.end > text.length) continue;
      if (span.start > cursor) {
        nodes.push(
          <span key={`txt-${cursor}`}>{text.slice(cursor, span.start)}</span>,
        );
      }

      const isPicked = selectedSpanIds.includes(span.id);
      let styleClass =
        "border border-slate-700 bg-slate-900/90 text-slate-100 hover:border-amber-400/70";

      if (!revealed && isPicked) {
        styleClass =
          "border border-amber-400 bg-amber-500/25 text-amber-200 ring-1 ring-amber-400/40";
      } else if (revealed) {
        if (span.kind === "red_flag" && isPicked) {
          styleClass =
            "border border-emerald-400 bg-emerald-500/25 text-emerald-200";
        } else if (span.kind === "red_flag" && !isPicked) {
          styleClass =
            "border border-rose-500 bg-rose-500/25 text-rose-200";
        } else if (span.kind === "decoy" && isPicked) {
          styleClass =
            "border border-amber-500 bg-amber-500/20 text-amber-200 line-through";
        } else {
          styleClass = "border border-slate-800 bg-slate-900/50 text-slate-400";
        }
      }

      nodes.push(
        <button
          key={span.id}
          type="button"
          onClick={() => handleToggleSpan(span)}
          className={`mx-0.5 inline rounded-md px-1.5 py-0.5 text-left font-mono text-xs transition ${styleClass}`}
        >
          {text.slice(span.start, span.end)}
        </button>,
      );

      cursor = span.end;
    }

    if (cursor < text.length) {
      nodes.push(<span key="txt-tail">{text.slice(cursor)}</span>);
    }

    return (
      <div className="whitespace-pre-wrap break-words font-mono text-xs leading-loose text-slate-200">
        {nodes}
      </div>
    );
  }

  const hits = scenario
    ? scenario.spans.filter(
        (s) => s.kind === "red_flag" && selectedSpanIds.includes(s.id),
      ).length
    : 0;

  return (
    <section className="chassis-plate relative overflow-hidden p-5 sm:p-6">
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-cyan-400">
            <Gamepad2 className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-cyan-400">
              <span className="led-pip led-pip-cyan" aria-hidden="true" />
              UNIT 05 // ADVERSARIAL TRAINING SIMULATOR
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-white">
              Interactive &ldquo;Spot the 3 Traps&rdquo; Scam Simulator
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Powered by Gemini 3.8 Flash — click the 3 hidden manipulation red
              flags inside a fresh Indian scam scenario before revealing the
              forensic breakdown.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="recessed-well inline-flex items-center gap-1.5 px-3 py-1 font-mono text-xs font-bold text-amber-300">
            <span className="led-pip led-pip-amber" aria-hidden="true" />
            <Award className="h-3.5 w-3.5" />
            Streak: {streak}
          </span>

          <select
            aria-label="Simulator scenario category"
            value={category}
            onChange={(e) =>
              setCategory(e.target.value as typeof category)
            }
            className="recessed-well px-3 py-1.5 font-mono text-xs text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
          >
            <option value="random">Surprise Scenario</option>
            <option value="phishing_sms">Phishing SMS</option>
            <option value="fake_job_offer">Fake Job Offer</option>
            <option value="spoofed_login">Spoofed Login Card</option>
          </select>

          <button
            type="button"
            disabled={loading}
            onClick={handleGenerateChallenge}
            className="tactile-btn-emerald inline-flex items-center gap-1.5 px-3.5 py-2 font-mono text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            {loading
              ? "Generating..."
              : scenario
                ? "New Challenge"
                : "Start Scam Challenge"}
          </button>
        </div>
      </div>

      {errorMsg && (
        <p className="mt-3 text-xs text-rose-400">{errorMsg}</p>
      )}

      {!scenario ? (
        <div className="ushar-subcard mt-5 flex flex-col items-center justify-center border-dashed border-slate-700/80 p-8 text-center">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Sparkles className="h-5 w-5" />
          </div>
          <p className="mt-3 text-xs text-slate-300">
            Click <strong>Start Scam Challenge</strong> to generate a realistic
            phishing SMS, fake job offer, or spoofed login card.
          </p>
        </div>
      ) : (
        <div className="mt-5 space-y-4">
          <div className="ushar-subcard p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5 text-xs">
              <div className="flex items-center gap-2">
                <span className="rounded-md border border-sky-500/30 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-300">
                  {scenario.channel}
                </span>
                <span className="font-semibold text-white">
                  {scenario.title}
                </span>
              </div>
              <span className="font-mono text-slate-400">
                Sender: {scenario.senderHeader}
              </span>
            </div>

            {renderInteractiveScenario()}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-3">
              <span className="text-xs text-slate-400">
                Selected:{" "}
                <strong className="font-mono text-amber-300">
                  {selectedSpanIds.length} / {scenario.totalRedFlags}
                </strong>{" "}
                highlighted phrases
              </span>

              {!revealed ? (
                <button
                  type="button"
                  disabled={selectedSpanIds.length === 0}
                  onClick={handleRevealAnswer}
                  className="tactile-btn-emerald px-4 py-1.5 font-mono text-xs font-extrabold focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:outline-none disabled:opacity-50"
                >
                  Check My Score &amp; Reveal Forensics
                </button>
              ) : (
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-bold ${
                    hits === scenario.totalRedFlags
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                      : "border-amber-500/50 bg-amber-500/15 text-amber-300"
                  }`}
                >
                  {hits === scenario.totalRedFlags ? (
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5" />
                  )}
                  Spotted {hits} / {scenario.totalRedFlags} Red Flags
                </span>
              )}
            </div>
          </div>

          {revealed && (
            <div className="ushar-subcard space-y-3 p-4 text-xs">
              <div className="flex items-center gap-2 font-semibold text-white">
                <ShieldAlert className="h-4 w-4 text-rose-400" />
                Forensic Breakdown
              </div>
              <p className="text-slate-300">
                {language === "ta"
                  ? scenario.forensicBreakdownTa
                  : scenario.forensicBreakdownEn}
              </p>

              <div className="grid gap-2.5 md:grid-cols-3">
                {scenario.spans
                  .filter((s) => s.kind === "red_flag")
                  .map((rf) => (
                    <div
                      key={rf.id}
                      className="rounded-xl border border-rose-500/30 bg-rose-950/20 p-3"
                    >
                      <div className="font-semibold text-rose-300">
                        {rf.tactic}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-200">
                        &ldquo;{rf.phrase}&rdquo;
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400">
                        {language === "ta" ? rf.explanationTa : rf.explanationEn}
                      </p>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
