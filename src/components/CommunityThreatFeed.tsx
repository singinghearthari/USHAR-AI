"use client";

import { useCallback, useEffect, useState } from "react";
import { Globe, Radio, RefreshCw, ShieldAlert } from "lucide-react";

export interface CommunityThreatItem {
  id: string;
  category: string;
  sanitized_pattern: string;
  indicator_type: string;
  risk_level: string;
  report_count: number;
  updated_at: string;
}

export interface CommunityThreatFeedProps {
  initialThreats: CommunityThreatItem[];
  refreshKey?: number;
}

export function CommunityThreatFeed({
  initialThreats,
  refreshKey = 0,
}: CommunityThreatFeedProps) {
  const [threats, setThreats] =
    useState<CommunityThreatItem[]>(initialThreats);
  const [refreshing, setRefreshing] = useState(false);

  const fetchLatest = useCallback(async () => {
    setRefreshing(true);
    try {
      const res = await fetch("/api/threats?limit=12");
      const data = (await res.json()) as {
        ok: boolean;
        threats?: CommunityThreatItem[];
      };
      if (data.ok && Array.isArray(data.threats)) {
        setThreats(data.threats);
      }
    } catch {
      // Keep cached threats on offline/network glitch
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (refreshKey <= 0) return;
    let cancelled = false;
    fetch("/api/threats?limit=12")
      .then((res) => res.json())
      .then((data: { ok: boolean; threats?: CommunityThreatItem[] }) => {
        if (!cancelled && data.ok && Array.isArray(data.threats)) {
          setThreats(data.threats);
        }
      })
      .catch(() => {
        // Keep cached threats on offline/network glitch
      });
    return () => {
      cancelled = true;
    };
  }, [refreshKey]);

  return (
    <section className="chassis-plate relative overflow-hidden p-5 sm:p-6">
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute top-2.5 right-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute bottom-2.5 left-2.5" />
      <span aria-hidden="true" className="hardware-screw absolute right-2.5 bottom-2.5" />

      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="recessed-well flex h-10 w-10 shrink-0 items-center justify-center text-amber-400">
            <Radio className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-amber-400">
              <span className="led-pip led-pip-amber" aria-hidden="true" />
              UNIT 06 // NATIONAL CROWD THREAT RADAR
            </div>
            <h2 className="text-base font-extrabold tracking-tight text-white">
              Live Community Threat Feed (Anonymized Supabase Intel)
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Real-time PII-redacted scam patterns aggregated across scans in
              India.
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={refreshing}
          onClick={() => void fetchLatest()}
          className="tactile-btn inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-xs font-bold text-slate-200 focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:outline-none"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
          />
          Refresh Feed
        </button>
      </div>

      {threats.length === 0 ? (
        <div className="recessed-well mt-5 border-dashed border-slate-700/80 p-5 text-xs text-slate-400">
          No community threats recorded yet. Run any high-risk preset or scan
          to populate anonymized threat patterns in real time.
        </div>
      ) : (
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {threats.map((item) => {
            const isCritical =
              item.risk_level === "HIGH_RISK_SCAM" ||
              item.risk_level === "CRITICAL_EMERGENCY";
            return (
              <div
                key={item.id}
                className={`recessed-well flex flex-col justify-between border-l-2 p-3.5 text-xs ${
                  isCritical ? "border-l-rose-500" : "border-l-amber-400"
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                        isCritical
                          ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                          : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                      }`}
                    >
                      <span
                        aria-hidden="true"
                        className={`led-pip ${
                          isCritical ? "led-pip-red" : "led-pip-amber"
                        }`}
                      />
                      <ShieldAlert className="h-3 w-3" />
                      {item.indicator_type}
                    </span>
                    <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                      {item.report_count}x reported
                    </span>
                  </div>

                  <div className="mt-2.5 font-bold text-white">
                    {item.category}
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] leading-relaxed text-slate-300">
                    {item.sanitized_pattern}
                  </p>
                </div>

                <div className="mt-3 flex items-center justify-between border-t border-white/10 pt-2 text-[10px] text-slate-400">
                  <span className="inline-flex items-center gap-1">
                    <Globe className="h-3 w-3 text-emerald-400" />
                    Sanitized Pattern
                  </span>
                  <span className="font-mono">
                    {new Date(item.updated_at).toLocaleDateString("en-IN")}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
