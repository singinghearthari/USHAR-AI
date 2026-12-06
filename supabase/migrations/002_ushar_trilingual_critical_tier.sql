-- ============================================================================
-- USHAR AI — Trilingual Explainability & CRITICAL_EMERGENCY Tier Extension
-- Migration: 002_ushar_trilingual_critical_tier.sql
-- ============================================================================

alter table public.scans
  add column if not exists explanation_hi text not null default '';

alter table public.scans
  drop constraint if exists scans_risk_level_check;

alter table public.scans
  add constraint scans_risk_level_check check (
    risk_level in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM', 'CRITICAL_EMERGENCY')
  );

alter table public.retroactive_watches
  drop constraint if exists retroactive_watches_initial_verdict_check;

alter table public.retroactive_watches
  add constraint retroactive_watches_initial_verdict_check check (
    initial_verdict in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM', 'CRITICAL_EMERGENCY')
  );

alter table public.retroactive_watches
  drop constraint if exists retroactive_watches_current_verdict_check;

alter table public.retroactive_watches
  add constraint retroactive_watches_current_verdict_check check (
    current_verdict in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM', 'CRITICAL_EMERGENCY')
  );

alter table public.community_threats
  drop constraint if exists community_threats_risk_level_check;

alter table public.community_threats
  add constraint community_threats_risk_level_check check (
    risk_level in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM', 'CRITICAL_EMERGENCY')
  );
