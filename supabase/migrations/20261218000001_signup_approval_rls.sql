-- FALCRON Security Hardening Migration: Direct Operator Sign-Up + Anti-Privilege-Escalation + Grants
-- Safe to run on top of 20261216000001_init_falcron.sql in Supabase SQL Editor

-- 0. Ensure schema & table-level Postgres privileges are granted alongside RLS policies
grant usage on schema public to anon, authenticated;
grant select, update on public.profiles to authenticated;
grant select, insert on public.threat_alerts to authenticated;
grant select on public.auth_audit_log to authenticated;

-- 1. Allow 'admin', 'operator', and 'revoked' states in profiles.role (default: 'operator')
alter table public.profiles
  drop constraint if exists profiles_role_check;

alter table public.profiles
  add constraint profiles_role_check
  check (role in ('admin', 'operator', 'revoked'));

alter table public.profiles
  alter column role set default 'operator';

-- Promote any existing 'pending' rows to 'operator' so registered users can sign in directly
update public.profiles
set role = 'operator'
where role = 'pending';

-- 2. Lock down signup trigger: NEVER trust client-supplied raw_user_meta_data->>'role'
-- Always assigns least-privilege 'operator' role (never self-escalates to 'admin')
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
declare
  base_username text;
begin
  base_username := regexp_replace(
    coalesce(nullif(trim(new.raw_user_meta_data ->> 'username'), ''), split_part(new.email, '@', 1)),
    '[^A-Za-z0-9_.-]',
    '',
    'g'
  );
  if length(base_username) < 3 then
    base_username := 'op_' || substr(replace(new.id::text, '-', ''), 1, 8);
  end if;

  insert into public.profiles (id, username, role)
  values (new.id, base_username, 'operator')
  on conflict (id) do nothing;

  return new;
exception
  when unique_violation then
    insert into public.profiles (id, username, role)
    values (new.id, base_username || '_' || substr(replace(new.id::text, '-', ''), 1, 4), 'operator')
    on conflict (id) do nothing;
    return new;
end;
$$;

-- 3. Restrict threat_alerts strictly to active 'admin' or 'operator' roles
drop policy if exists "Authenticated operators can read alerts" on public.threat_alerts;
drop policy if exists "Approved operators can read alerts" on public.threat_alerts;
create policy "Active operators can read alerts"
  on public.threat_alerts for select
  to authenticated
  using (
    exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role in ('admin', 'operator')
    )
  );

drop policy if exists "Authenticated operators can insert alerts" on public.threat_alerts;
drop policy if exists "Approved operators can insert alerts" on public.threat_alerts;
create policy "Active operators can insert alerts"
  on public.threat_alerts for insert
  to authenticated
  with check (
    exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role in ('admin', 'operator')
    )
  );
