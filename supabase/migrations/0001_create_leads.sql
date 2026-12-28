-- Secondread leads table for landing page email capture.
-- Principle of least privilege: anonymous visitors can INSERT valid leads only.
-- Nobody can SELECT, UPDATE, or DELETE rows from the public client.

create table if not exists public.leads (
  id uuid primary key default gen_random_uuid(),
  email text not null
    check (char_length(trim(email)) >= 5 and char_length(email) <= 320)
    check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  source text not null
    check (source in ('nav', 'hero', 'scorecard', 'pricing', 'final_cta')),
  tier text
    check (tier is null or tier in ('Scorecard', 'Full Audit', 'Monitor')),
  created_at timestamptz not null default now()
);

alter table public.leads enable row level security;

revoke all on table public.leads from anon, authenticated, public;
grant insert (email, source, tier) on table public.leads to anon;

drop policy if exists "Allow public anonymous lead inserts" on public.leads;
create policy "Allow public anonymous lead inserts"
  on public.leads
  for insert
  to anon
  with check (
    char_length(trim(email)) >= 5
    and char_length(email) <= 320
    and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'
  );
