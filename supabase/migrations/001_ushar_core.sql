-- ============================================================================
-- USHAR AI — Core Database & Row-Level Security Schema
-- Migration: 001_ushar_core.sql
-- ============================================================================

create extension if not exists pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Scans: Multi-modal threat scan history & 4-agent reasoning traces
-- ----------------------------------------------------------------------------
create table if not exists public.scans (
  id uuid primary key default gen_random_uuid(),
  user_id text not null default 'anonymous',
  input_type text not null check (
    input_type in ('text', 'url', 'image', 'qr', 'audio', 'apk', 'pdf')
  ),
  masked_payload text not null,
  risk_level text not null check (
    risk_level in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM')
  ),
  risk_score integer not null check (risk_score >= 0 and risk_score <= 100),
  scam_category text,
  agent_trace_json jsonb not null default '{}'::jsonb,
  red_flags_json jsonb not null default '[]'::jsonb,
  explanation_en text not null default '',
  explanation_ta text not null default '',
  synthid_status text not null default 'NOT_APPLICABLE' check (
    synthid_status in (
      'NOT_APPLICABLE',
      'SYNTHID_DETECTED',
      'C2PA_VERIFIED',
      'NO_WATERMARK_INCONCLUSIVE',
      'CONTEXT_MISMATCH_SYNTHETIC'
    )
  ),
  latency_ms integer not null default 0 check (latency_ms >= 0),
  created_at timestamptz not null default now()
);

create index if not exists idx_scans_user_created
  on public.scans (user_id, created_at desc);

create index if not exists idx_scans_risk_created
  on public.scans (risk_level, created_at desc);

-- ----------------------------------------------------------------------------
-- 2. Retroactive Watches: 48-hour post-scan URL payload swap monitoring
-- ----------------------------------------------------------------------------
create table if not exists public.retroactive_watches (
  id uuid primary key default gen_random_uuid(),
  scan_id uuid not null references public.scans(id) on delete cascade,
  user_id text not null default 'anonymous',
  target_url text not null,
  initial_verdict text not null check (
    initial_verdict in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM')
  ),
  current_verdict text not null check (
    current_verdict in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM')
  ),
  watch_expires_at timestamptz not null,
  last_checked_at timestamptz,
  alert_sent boolean not null default false
);

create index if not exists idx_retroactive_watches_active
  on public.retroactive_watches (watch_expires_at, last_checked_at)
  where alert_sent = false;

create index if not exists idx_retroactive_watches_scan
  on public.retroactive_watches (scan_id);

create index if not exists idx_retroactive_watches_user
  on public.retroactive_watches (user_id, watch_expires_at desc);

-- ----------------------------------------------------------------------------
-- 3. Family Guardians: Trusted contacts for critical-risk FCM/SMS escalation
-- ----------------------------------------------------------------------------
create table if not exists public.family_guardians (
  id uuid primary key default gen_random_uuid(),
  user_id text not null,
  guardian_name text not null,
  guardian_contact text not null,
  fcm_token text,
  alert_threshold integer not null default 80 check (
    alert_threshold >= 0 and alert_threshold <= 100
  )
);

create index if not exists idx_family_guardians_user
  on public.family_guardians (user_id);

-- ----------------------------------------------------------------------------
-- 4. Community Threats: Anonymized & PII-redacted live threat intelligence feed
-- ----------------------------------------------------------------------------
create table if not exists public.community_threats (
  id uuid primary key default gen_random_uuid(),
  category text not null,
  sanitized_pattern text not null,
  indicator_type text not null check (
    indicator_type in (
      'url',
      'domain',
      'upi_vpa',
      'phone',
      'apk_permission',
      'script',
      'other'
    )
  ),
  risk_level text not null check (
    risk_level in ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM')
  ),
  report_count integer not null default 1 check (report_count >= 1),
  updated_at timestamptz not null default now()
);

create unique index if not exists uq_community_threats_indicator_pattern
  on public.community_threats (indicator_type, sanitized_pattern);

create index if not exists idx_community_threats_updated
  on public.community_threats (updated_at desc);

-- Keep updated_at current on community_threats updates
create or replace function public.set_community_threats_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_community_threats_updated_at on public.community_threats;
create trigger trg_community_threats_updated_at
  before update on public.community_threats
  for each row
  execute function public.set_community_threats_updated_at();

-- ----------------------------------------------------------------------------
-- 5. Row-Level Security (RLS) Policies
-- ----------------------------------------------------------------------------
alter table public.scans enable row level security;
alter table public.retroactive_watches enable row level security;
alter table public.family_guardians enable row level security;
alter table public.community_threats enable row level security;

-- Scans: users can read, create, and delete only their own records
drop policy if exists "scans_select_own" on public.scans;
create policy "scans_select_own"
  on public.scans
  for select
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

drop policy if exists "scans_insert_own" on public.scans;
create policy "scans_insert_own"
  on public.scans
  for insert
  to authenticated
  with check (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

drop policy if exists "scans_delete_own" on public.scans;
create policy "scans_delete_own"
  on public.scans
  for delete
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

-- Retroactive watches: users can inspect their own active watches;
-- mutations are performed exclusively by trusted server/service_role workers
drop policy if exists "retroactive_watches_select_own" on public.retroactive_watches;
create policy "retroactive_watches_select_own"
  on public.retroactive_watches
  for select
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

-- Family guardians: users manage their own trusted guardian list
drop policy if exists "family_guardians_select_own" on public.family_guardians;
create policy "family_guardians_select_own"
  on public.family_guardians
  for select
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

drop policy if exists "family_guardians_insert_own" on public.family_guardians;
create policy "family_guardians_insert_own"
  on public.family_guardians
  for insert
  to authenticated
  with check (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

drop policy if exists "family_guardians_update_own" on public.family_guardians;
create policy "family_guardians_update_own"
  on public.family_guardians
  for update
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id)
  with check (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

drop policy if exists "family_guardians_delete_own" on public.family_guardians;
create policy "family_guardians_delete_own"
  on public.family_guardians
  for delete
  to authenticated
  using (coalesce(auth.jwt() ->> 'sub', auth.uid()::text) = user_id);

-- Community threats: publicly readable anonymized feed; writes restricted to service_role
drop policy if exists "community_threats_public_read" on public.community_threats;
create policy "community_threats_public_read"
  on public.community_threats
  for select
  to anon, authenticated
  using (true);
