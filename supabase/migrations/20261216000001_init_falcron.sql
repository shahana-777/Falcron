-- FALCRON Autonomous IoT Security - Supabase Schema & RLS Migration
-- Run in Supabase SQL Editor or push via Supabase GitHub Integration

create extension if not exists pgcrypto;

-- 1. Operator Profiles (linked to Supabase auth.users)
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text unique not null,
  role text not null default 'operator' check (role in ('admin', 'operator')),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Users can view own profile"
  on public.profiles for select
  to authenticated
  using (auth.uid() = id);

-- Automatically create profile row on new auth.users signup
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
begin
  insert into public.profiles (id, username, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'username', split_part(new.email, '@', 1)),
    coalesce(nullif(new.raw_user_meta_data ->> 'role', ''), 'operator')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 2. Threat Alerts (Persisted DPI & WAF Incident Ledger)
create table if not exists public.threat_alerts (
  id text primary key,
  timestamp text not null,
  device_id text not null,
  device_name text not null,
  verdict text not null check (verdict in ('Clean', 'Malicious')),
  severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
  reason text not null,
  payload_snippet text not null,
  hash text not null,
  anomaly_score double precision not null default 0.0,
  source_ip text,
  created_at timestamptz not null default now()
);

alter table public.threat_alerts enable row level security;

create policy "Authenticated operators can read alerts"
  on public.threat_alerts for select
  to authenticated
  using (true);

create policy "Authenticated operators can insert alerts"
  on public.threat_alerts for insert
  to authenticated
  with check (true);

-- 3. Auth Security Audit Log (SQLi, XSS, Bypass & Brute-Force Tracking)
create table if not exists public.auth_audit_log (
  id bigserial primary key,
  timestamp text not null,
  username text not null,
  source_ip text not null default 'browser',
  event_type text not null,
  reason text not null,
  created_at timestamptz not null default now()
);

alter table public.auth_audit_log enable row level security;

-- Only authenticated admins can read audit logs; anon can insert WAF violation logs via RPC or service_role
create policy "Authenticated admins can view auth audit logs"
  on public.auth_audit_log for select
  to authenticated
  using (
    exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'admin'
    )
  );

-- Safe RPC for logging blocked login WAF probes without exposing SELECT to anon
create or replace function public.log_auth_defense_event(
  p_username text,
  p_event_type text,
  p_reason text
)
returns void
language plpgsql
security definer set search_path = public
as $$
begin
  insert into public.auth_audit_log (timestamp, username, source_ip, event_type, reason)
  values (
    to_char(now(), 'YYYY-MM-DD HH24:MI:SS'),
    left(coalesce(p_username, 'unknown'), 64),
    'client-waf',
    left(coalesce(p_event_type, 'WAF_BLOCKED'), 32),
    left(coalesce(p_reason, 'Blocked by FALCRON Auth WAF'), 256)
  );
end;
$$;

grant execute on function public.log_auth_defense_event(text, text, text) to anon, authenticated;

grant usage on schema public to anon, authenticated;
grant select, update on public.profiles to authenticated;
grant select, insert on public.threat_alerts to authenticated;
grant select on public.auth_audit_log to authenticated;

-- Enable Realtime on threat_alerts
alter publication supabase_realtime add table public.threat_alerts;
