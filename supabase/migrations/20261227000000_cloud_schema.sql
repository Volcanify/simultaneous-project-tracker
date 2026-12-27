-- ============================================================================
-- Simultaneous Project Tracker — Supabase cloud-mode schema
-- Run once: Supabase Dashboard -> SQL Editor -> New query -> paste -> Run.
-- Safe to run again (idempotent) after updates.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- Settings (domain restrictions, issued-ID sign-in domain)
-- ---------------------------------------------------------------------------
create table if not exists public.app_settings (
  id boolean primary key default true check (id),
  id_email_domain text not null default 'users.spt.local',
  allowed_email_domains text[] not null default '{}'
);
insert into public.app_settings (id) values (true) on conflict (id) do nothing;

-- ---------------------------------------------------------------------------
-- Profiles (one per auth user)
-- ---------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text not null,
  display_name text not null default '',
  email text not null default '',
  role text not null default 'member' check (role in ('admin', 'member')),
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_username_lower_idx on public.profiles (lower(username));

-- ---------------------------------------------------------------------------
-- Books + membership (owner is books.owner_id; members live in book_members)
-- ---------------------------------------------------------------------------
create table if not exists public.books (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 60),
  state jsonb not null default '{}'::jsonb check (pg_column_size(state) < 6000000),
  owner_id uuid not null,
  version integer not null default 1,
  created_at timestamptz not null default now(),
  created_by uuid,
  created_by_username text not null default '',
  updated_at timestamptz not null default now(),
  updated_by uuid,
  updated_by_username text,
  constraint books_owner_id_fkey foreign key (owner_id) references public.profiles (id) on delete cascade,
  constraint books_created_by_fkey foreign key (created_by) references public.profiles (id) on delete set null,
  constraint books_updated_by_fkey foreign key (updated_by) references public.profiles (id) on delete set null
);
create index if not exists books_updated_at_idx on public.books (updated_at desc);

create table if not exists public.book_members (
  book_id uuid not null,
  user_id uuid not null,
  role text not null check (role in ('editor', 'viewer')),
  added_by uuid,
  created_at timestamptz not null default now(),
  primary key (book_id, user_id),
  constraint book_members_book_id_fkey foreign key (book_id) references public.books (id) on delete cascade,
  constraint book_members_user_id_fkey foreign key (user_id) references public.profiles (id) on delete cascade
);
create index if not exists book_members_user_idx on public.book_members (user_id);

-- ---------------------------------------------------------------------------
-- Auth user -> profile
--   * first account ever becomes admin (so the owner can manage accounts)
--   * issued-ID accounts live on the app_settings.id_email_domain domain and
--     are only created by the admin-users Edge Function (service role)
--   * any other sign-up (Google) must match allowed_email_domains when set
-- ---------------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_settings public.app_settings%rowtype;
  v_id_domain text;
  v_meta jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  v_email text := lower(coalesce(new.email, ''));
  v_domain text := split_part(lower(coalesce(new.email, '')), '@', 2);
  v_base text;
  v_username text;
  v_display text;
  v_n integer := 1;
  v_admin boolean;
begin
  select * into v_settings from public.app_settings where id = true;
  v_id_domain := coalesce(nullif(lower(btrim(v_settings.id_email_domain)), ''), 'users.spt.local');

  if v_domain is distinct from v_id_domain
     and coalesce(array_length(v_settings.allowed_email_domains, 1), 0) > 0
     and not exists (
       select 1 from unnest(v_settings.allowed_email_domains) as d
       where lower(btrim(d)) = v_domain
     ) then
    raise exception 'email_domain_not_allowed' using errcode = 'P0001';
  end if;

  v_username := nullif(btrim(coalesce(v_meta ->> 'username', '')), '');
  if v_username is null or v_username !~ '^[A-Za-z0-9_.-]{3,24}$' then
    v_base := left(regexp_replace(split_part(v_email, '@', 1), '[^A-Za-z0-9_.-]', '', 'g'), 24);
    if length(v_base) < 3 then
      v_base := 'user' || v_base;
    end if;
    v_username := v_base;
  else
    v_base := v_username;
  end if;

  -- Keep usernames unique (case-insensitive).
  while exists (select 1 from public.profiles p where lower(p.username) = lower(v_username)) loop
    v_n := v_n + 1;
    v_username := left(v_base, greatest(1, 24 - length(v_n::text))) || v_n::text;
  end loop;

  v_display := nullif(btrim(coalesce(v_meta ->> 'display_name', v_meta ->> 'full_name', v_meta ->> 'name', '')), '');
  if v_display is null then
    v_display := v_username;
  end if;

  select not exists (select 1 from public.profiles) into v_admin;

  insert into public.profiles (id, username, display_name, email, role)
  values (
    new.id,
    v_username,
    left(v_display, 80),
    v_email,
    case when v_admin then 'admin' else 'member' end
  );
  return new;
end;
$$;

revoke all on function public.handle_new_user() from public, anon, authenticated;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------------------------------------------------------------------------
-- Access helper (caller's role on a book: owner / editor / viewer / null)
-- ---------------------------------------------------------------------------
create or replace function public.book_role(p_book_id uuid)
returns text
language sql
stable
security definer
set search_path = public
as $$
  select case
    when b.owner_id = auth.uid() then 'owner'
    else (
      select m.role
      from public.book_members m
      where m.book_id = b.id and m.user_id = auth.uid()
    )
  end
  from public.books b
  where b.id = p_book_id
$$;

revoke all on function public.book_role(uuid) from public, anon;
grant execute on function public.book_role(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------------
alter table public.app_settings enable row level security;
drop policy if exists "settings are readable" on public.app_settings;
create policy "settings are readable" on public.app_settings
  for select to anon, authenticated using (true);

alter table public.profiles enable row level security;
drop policy if exists "profiles are readable by signed-in users" on public.profiles;
create policy "profiles are readable by signed-in users" on public.profiles
  for select to authenticated using (true);

alter table public.books enable row level security;
drop policy if exists "read books you own or belong to" on public.books;
-- owner_id is checked directly so INSERT ... RETURNING sees the new row immediately
-- (book_role() is STABLE and cannot see rows created by the same statement).
create policy "read books you own or belong to" on public.books
  for select to authenticated
  using (owner_id = auth.uid() or public.book_role(id) is not null);

drop policy if exists "create own books" on public.books;
create policy "create own books" on public.books
  for insert to authenticated
  with check (owner_id = auth.uid() and created_by = auth.uid());

drop policy if exists "delete own books" on public.books;
create policy "delete own books" on public.books
  for delete to authenticated
  using (owner_id = auth.uid());
-- No UPDATE policy or privilege on purpose: all saves go through save_book_state().

alter table public.book_members enable row level security;
drop policy if exists "members are visible to book participants" on public.book_members;
create policy "members are visible to book participants" on public.book_members
  for select to authenticated
  using (public.book_role(book_id) is not null);
-- No direct INSERT/UPDATE/DELETE: sharing goes through share_book()/unshare_book().

-- Table privileges (start clean, then grant the minimum).
revoke all on public.app_settings from anon, authenticated;
grant select on public.app_settings to anon, authenticated;

revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;

revoke all on public.books from anon, authenticated;
grant select, insert, delete on public.books to authenticated;

revoke all on public.book_members from anon, authenticated;
grant select on public.book_members to authenticated;

-- ---------------------------------------------------------------------------
-- Save a book's state with optimistic concurrency (version check).
-- Owner + editors may save; viewers are refused. Only JSON state + audit
-- fields can change; name/owner stay untouched.
-- ---------------------------------------------------------------------------
create or replace function public.save_book_state(p_book_id uuid, p_base_version integer, p_state jsonb)
returns table (version integer, updated_at timestamptz)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_role text;
  v_username text;
  v_projects jsonb;
  v_log jsonb;
  v_now timestamptz := now();
  v_version integer;
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = 'P0001';
  end if;

  v_role := public.book_role(p_book_id);
  if v_role is null or v_role not in ('owner', 'editor') then
    raise exception 'not_allowed' using errcode = 'P0001';
  end if;

  if p_state is null or jsonb_typeof(p_state) <> 'object' or jsonb_typeof(p_state -> 'projects') is distinct from 'array' then
    raise exception 'invalid_state' using errcode = 'P0001';
  end if;
  if jsonb_array_length(p_state -> 'projects') > 200 then
    raise exception 'too_many_projects' using errcode = 'P0001';
  end if;

  v_projects := p_state -> 'projects';
  if jsonb_typeof(p_state -> 'removalLog') = 'array' then
    select coalesce(jsonb_agg(e), '[]'::jsonb)
      into v_log
      from (select e from jsonb_array_elements(p_state -> 'removalLog') as e limit 1000) as s;
  else
    v_log := '[]'::jsonb;
  end if;

  if octet_length(v_projects::text) + octet_length(v_log::text) > 5000000 then
    raise exception 'book_too_large' using errcode = 'P0001';
  end if;

  select p.username into v_username from public.profiles p where p.id = v_uid;

  update public.books b
     set state = jsonb_build_object('version', 1, 'projects', v_projects, 'removalLog', v_log),
         version = b.version + 1,
         updated_at = v_now,
         updated_by = v_uid,
         updated_by_username = v_username
   where b.id = p_book_id
     and b.version = p_base_version
   returning b.version into v_version;

  if v_version is null then
    raise exception 'version_conflict' using errcode = 'P0001';
  end if;

  return query select v_version, v_now;
end;
$$;

revoke all on function public.save_book_state(uuid, integer, jsonb) from public, anon;
grant execute on function public.save_book_state(uuid, integer, jsonb) to authenticated;

-- ---------------------------------------------------------------------------
-- Sharing (owner only). Identifier can be a username or email.
-- ---------------------------------------------------------------------------
create or replace function public.share_book(p_book_id uuid, p_identifier text, p_role text)
returns table (user_id uuid, username text, display_name text, email text, role text)
language plpgsql
security definer
set search_path = public
as $$
#variable_conflict use_column
declare
  v_uid uuid := auth.uid();
  v_ident text := lower(btrim(coalesce(p_identifier, '')));
  v_target public.profiles%rowtype;
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = 'P0001';
  end if;
  if public.book_role(p_book_id) is distinct from 'owner' then
    raise exception 'not_allowed' using errcode = 'P0001';
  end if;
  if p_role not in ('editor', 'viewer') then
    raise exception 'invalid_role' using errcode = 'P0001';
  end if;
  if v_ident = '' then
    raise exception 'user_not_found' using errcode = 'P0001';
  end if;

  select * into v_target
    from public.profiles p
   where lower(p.username) = v_ident or lower(p.email) = v_ident
   order by (lower(p.username) = v_ident) desc
   limit 1;
  if not found then
    raise exception 'user_not_found' using errcode = 'P0001';
  end if;
  if v_target.id = v_uid then
    raise exception 'cannot_share_with_owner' using errcode = 'P0001';
  end if;

  insert into public.book_members (book_id, user_id, role, added_by)
  values (p_book_id, v_target.id, p_role, v_uid)
  on conflict (book_id, user_id) do update
    set role = excluded.role,
        added_by = excluded.added_by;

  return query select v_target.id, v_target.username, v_target.display_name, v_target.email, p_role;
end;
$$;

revoke all on function public.share_book(uuid, text, text) from public, anon;
grant execute on function public.share_book(uuid, text, text) to authenticated;

create or replace function public.unshare_book(p_book_id uuid, p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = 'P0001';
  end if;
  -- The owner can remove anyone; a member can remove themselves (leave a book).
  if public.book_role(p_book_id) is distinct from 'owner' and p_user_id is distinct from v_uid then
    raise exception 'not_allowed' using errcode = 'P0001';
  end if;
  delete from public.book_members
   where book_id = p_book_id and user_id = p_user_id;
end;
$$;

revoke all on function public.unshare_book(uuid, uuid) from public, anon;
grant execute on function public.unshare_book(uuid, uuid) to authenticated;

-- Refresh PostgREST's schema cache so the new tables/functions are usable immediately.
notify pgrst, 'reload schema';

-- ============================================================================
-- OPTIONAL SETTINGS — uncomment and edit, then run
-- ============================================================================
-- 1) Restrict Google sign-ins to your institution's domain(s):
--    update public.app_settings set allowed_email_domains = array['your-institution.edu'] where id = true;
--
-- 2) Change the reserved domain used for issued ID accounts (must match
--    public/config.js idEmailDomain if you rely on the fallback):
--    update public.app_settings set id_email_domain = 'users.yourdomain.org' where id = true;
--
-- 3) Promote / demote an admin (the first account is admin automatically):
--    update public.profiles set role = 'admin' where lower(username) = 'sajid';
