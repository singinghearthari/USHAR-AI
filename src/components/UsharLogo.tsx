"use client";

import { useId } from "react";

export interface UsharLogoMarkProps {
  /** Pixel dimensions of the emblem bezel. Defaults to 48. */
  size?: number;
  /** Enables subtle glow pulse on the 4-point AI sentinel spark. */
  animated?: boolean;
  className?: string;
}

/**
 * Machined circular metallic emblem for USHAR AI (`120x120` viewBox):
 * Recessed circular titanium bezel + engraved calibration ring +
 * Dual-Wing Aegis "U" monogram + 4-Point AI Sentinel Spark.
 */
export function UsharLogoMark({
  size = 48,
  animated = true,
  className = "",
}: UsharLogoMarkProps) {
  const uid = useId().replace(/:/g, "");
  const ids = {
    outerBezel: `ushar-bezel-${uid}`,
    chamberWell: `ushar-well-${uid}`,
    wingLeft: `ushar-wingl-${uid}`,
    wingRight: `ushar-wingr-${uid}`,
    wingHighlight: `ushar-whi-${uid}`,
    sparkGlow: `ushar-sglow-${uid}`,
    bevelRim: `ushar-brim-${uid}`,
  };

  return (
    <div
      className={`group relative inline-flex shrink-0 select-none items-center justify-center ${className}`}
      style={{ width: size, height: size }}
    >
      {animated && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute -inset-1 rounded-full bg-gradient-to-br from-emerald-500/25 via-cyan-500/10 to-slate-900/0 opacity-75 blur-md transition duration-500 group-hover:opacity-100"
        />
      )}

      <svg
        viewBox="0 0 120 120"
        width={size}
        height={size}
        fill="none"
        role="img"
        aria-label="USHAR AI Machined Aegis Emblem"
        className="relative drop-shadow-[0_6px_14px_rgba(0,0,0,0.85)]"
      >
        <defs>
          {/* Brushed anodized metallic outer ring */}
          <linearGradient
            id={ids.outerBezel}
            x1="12"
            y1="8"
            x2="108"
            y2="112"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#384457" />
            <stop offset="38%" stopColor="#1A2230" />
            <stop offset="72%" stopColor="#0E131D" />
            <stop offset="100%" stopColor="#263143" />
          </linearGradient>

          {/* Sunken dark instrument chamber */}
          <radialGradient id={ids.chamberWell} cx="42%" cy="32%" r="72%">
            <stop offset="0%" stopColor="#0F1727" />
            <stop offset="58%" stopColor="#070B13" />
            <stop offset="100%" stopColor="#030509" />
          </radialGradient>

          {/* Specular ring bevel */}
          <linearGradient
            id={ids.bevelRim}
            x1="16"
            y1="14"
            x2="104"
            y2="106"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#94A3B8" stopOpacity="0.45" />
            <stop offset="45%" stopColor="#1E293B" stopOpacity="0.2" />
            <stop offset="100%" stopColor="#34D399" stopOpacity="0.35" />
          </linearGradient>

          {/* Dual-Wing Aegis Left Blade (Brushed Emerald) */}
          <linearGradient
            id={ids.wingLeft}
            x1="28"
            y1="30"
            x2="60"
            y2="92"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#D1FAE5" />
            <stop offset="30%" stopColor="#34D399" />
            <stop offset="74%" stopColor="#059669" />
            <stop offset="100%" stopColor="#0891B2" />
          </linearGradient>

          {/* Dual-Wing Aegis Right Blade (Brushed Cyan-Titanium) */}
          <linearGradient
            id={ids.wingRight}
            x1="92"
            y1="30"
            x2="60"
            y2="92"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#E0F2FE" />
            <stop offset="32%" stopColor="#38BDF8" />
            <stop offset="76%" stopColor="#0284C7" />
            <stop offset="100%" stopColor="#059669" />
          </linearGradient>

          <linearGradient
            id={ids.wingHighlight}
            x1="30"
            y1="30"
            x2="54"
            y2="84"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.6" />
            <stop offset="100%" stopColor="#34D399" stopOpacity="0" />
          </linearGradient>

          <radialGradient id={ids.sparkGlow} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.95" />
            <stop offset="38%" stopColor="#6EE7B7" stopOpacity="0.55" />
            <stop offset="72%" stopColor="#38BDF8" stopOpacity="0.2" />
            <stop offset="100%" stopColor="#030509" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Outer Brushed Titanium Bezel Housing */}
        <circle
          cx="60"
          cy="60"
          r="56"
          fill={`url(#${ids.outerBezel})`}
          stroke={`url(#${ids.bevelRim})`}
          strokeWidth="1.5"
        />

        {/* Recessed Smoked Instrument Chamber */}
        <circle
          cx="60"
          cy="60"
          r="49"
          fill={`url(#${ids.chamberWell})`}
          stroke="#020408"
          strokeWidth="2.5"
        />

        {/* Engraved Inner Calibration Ring & Cardinal Marks */}
        <circle
          cx="60"
          cy="60"
          r="43"
          stroke="#334155"
          strokeOpacity="0.55"
          strokeWidth="0.9"
          strokeDasharray="2.5 3.5"
        />
        <line x1="60" y1="13.5" x2="60" y2="17" stroke="#34D399" strokeWidth="1.4" strokeOpacity="0.7" />
        <line x1="60" y1="103" x2="60" y2="106.5" stroke="#38BDF8" strokeWidth="1.4" strokeOpacity="0.7" />
        <line x1="13.5" y1="60" x2="17" y2="60" stroke="#64748B" strokeWidth="1.2" strokeOpacity="0.65" />
        <line x1="103" y1="60" x2="106.5" y2="60" stroke="#64748B" strokeWidth="1.2" strokeOpacity="0.65" />

        {/* Dual-Wing Aegis "U" Monogram */}
        <path
          d="M31 32 L42 39 L40 58 C40 70 47 78 59.4 84 L59.4 94 C39 85 31 72 31 55 Z"
          fill={`url(#${ids.wingLeft})`}
        />
        <path
          d="M31 32 L35 34.5 L34 55 C34 70 42 81 59.4 90 L59.4 94 C39 85 31 72 31 55 Z"
          fill={`url(#${ids.wingHighlight})`}
        />

        <path
          d="M89 32 L78 39 L80 58 C80 70 73 78 60.6 84 L60.6 94 C81 85 89 72 89 55 Z"
          fill={`url(#${ids.wingRight})`}
        />
        <path
          d="M89 32 L85 34.5 L86 55 C86 70 78 81 60.6 90 L60.6 94 C81 85 89 72 89 55 Z"
          fill="#E0F2FE"
          fillOpacity="0.18"
        />

        {/* Interlocked Bottom Keel Keystone */}
        <path
          d="M60 80 L62.2 84.5 L60 96.5 L57.8 84.5 Z"
          fill="#ECFDF5"
        />

        {/* Recessed Optical Iris Cradle + Softly Glowing 4-Point AI Sentinel Spark */}
        <circle
          cx="60"
          cy="47"
          r="15"
          fill={`url(#${ids.sparkGlow})`}
          opacity="0.72"
        />
        <path
          d="M45.5 47 C51 40 55.8 38.8 60 38.8 C64.2 38.8 69 40 74.5 47 C69 54 64.2 55.2 60 55.2 C55.8 55.2 51 54 45.5 47 Z"
          fill="#030711"
          stroke="#6EE7B7"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <path
          d="M60 39 L62.3 44.7 L68 47 L62.3 49.3 L60 55 L57.7 49.3 L52 47 L57.7 44.7 Z"
          fill="#FFFFFF"
          className={animated ? "motion-safe:animate-pulse" : ""}
        />
        <circle cx="60" cy="47" r="1.4" fill="#ECFDF5" />
      </svg>
    </div>
  );
}

export interface UsharLogoProps {
  /** Switch between full engraved hardware lockup and circular bezel mark. */
  variant?: "full" | "mark";
  /** Legacy alias kept for compatibility. */
  showWordmark?: boolean;
  size?: number;
  lang?: "en" | "ta";
  subtitleOverride?: string;
  compact?: boolean;
  className?: string;
}

/**
 * Full USHAR AI engraved hardware badge combining the machined circular
 * emblem, brushed metal wordmark, Tamil `உஷார் AI` plate, and serial code.
 */
export function UsharLogo({
  variant,
  showWordmark = true,
  size = 48,
  lang = "en",
  subtitleOverride,
  compact = false,
  className = "",
}: UsharLogoProps) {
  const effectiveVariant = variant ?? (showWordmark ? "full" : "mark");

  if (effectiveVariant === "mark") {
    return <UsharLogoMark size={size} className={className} />;
  }

  const subtitleText =
    subtitleOverride ??
    (lang === "ta"
      ? "ஒருங்கிணைந்த மோசடி கண்டறிதல் • கண்டறி. விளக்கு. தடு."
      : "Unified Scam Hunting & Autonomous Response • Detect. Explain. Contain.");

  return (
    <div className={`inline-flex items-center gap-3.5 ${className}`}>
      <UsharLogoMark size={size} />
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="flex items-center gap-1.5">
            <span className="bg-gradient-to-b from-white via-slate-200 to-slate-400 bg-clip-text text-lg font-black tracking-[0.07em] text-transparent sm:text-xl">
              USHAR
            </span>
            <span className="recessed-well inline-flex items-center px-1.5 py-0.5 font-mono text-[11px] font-extrabold tracking-widest text-emerald-300">
              AI
            </span>
          </span>

          {/* Engraved Tamil Identity Plate */}
          <span className="recessed-well inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-semibold text-cyan-300">
            <span className="led-pip led-pip-emerald" aria-hidden="true" />
            உஷார் AI
          </span>

          {!compact && (
            <span className="hidden items-center gap-1.5 rounded-md border border-white/10 bg-slate-900/80 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-slate-300 sm:inline-flex">
              One Step Ahead of Scammers
            </span>
          )}
        </div>

        {!compact && (
          <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span className="truncate">{subtitleText}</span>
            <span className="hidden font-mono text-[10px] tracking-widest text-slate-500 xl:inline">
              UNIT // USHAR-01 // SAIF-READY
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
