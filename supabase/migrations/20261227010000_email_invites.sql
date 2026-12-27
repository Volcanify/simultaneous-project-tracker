-- ============================================================================
-- Simultaneous Project Tracker — pending email invitations
-- Lets a book owner share with an email address that has no account yet.
-- The invite is redeemed automatically by handle_new_user() when that email
-- signs in for the first time.
-- Safe to run again (idempotent).
-- ============================================================================

create table if not exists public.book_invites (
  id uuid primary key default gen_random_uuid(),
  book_id uuid not null,
  email text not null,
  role text not null check (role in ('editor', 'viewer')),
  invited_by uuid,
  created_at timestamptz not null default now(),
  unique (book_id, email),
  constraint book_invites_book_id_fkey foreign key (book_id) references public.books (id) on delete cascade
);
create index if not exists book_invites_email_idx on public.book_invites (lower(email));

alter table public.book_invites enable row level security;
drop policy if exists "invites are visible to book participants" on public.book_invites;
create policy "invites are visible to book participants" on public.book_invites
  for select to authenticated
  using (public.book_role(book_id) is not null);

revoke all on public.book_invites from anon, authenticated;
grant select on public.book_invites to authenticated;

-- ---------------------------------------------------------------------------
-- share_book(): username OR email. Unknown email -> pending invite.
-- Return shape gains a `pending` flag, so the function is recreated.
-- ---------------------------------------------------------------------------
drop function if exists public.share_book(uuid, text, text);
create function public.share_book(p_book_id uuid, p_identifier text, p_role text)
returns table (user_id uuid, username text, display_name text, email text, role text, pending boolean)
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

  if found then
    if v_target.id = v_uid then
      raise exception 'cannot_share_with_owner' using errcode = 'P0001';
    end if;
    insert into public.book_members (book_id, user_id, role, added_by)
    values (p_book_id, v_target.id, p_role, v_uid)
    on conflict (book_id, user_id) do update
      set role = excluded.role,
          added_by = excluded.added_by;
    delete from public.book_invites i
     where i.book_id = p_book_id and lower(i.email) = lower(v_target.email);
    return query select v_target.id, v_target.username, v_target.display_name, v_target.email, p_role, false;
    return;
  end if;

  -- No account yet: only store an invite when it looks like an email address.
  if v_ident !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    raise exception 'user_not_found' using errcode = 'P0001';
  end if;

  insert into public.book_invites (book_id, email, role, invited_by)
  values (p_book_id, v_ident, p_role, v_uid)
  on conflict (book_id, email) do update
    set role = excluded.role,
        invited_by = excluded.invited_by;

  return query select null::uuid, null::text, null::text, v_ident, p_role, true;
end;
$$;

revoke all on function public.share_book(uuid, text, text) from public, anon;
grant execute on function public.share_book(uuid, text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- unshare_book_invite(): owner cancels a pending email invite.
-- ---------------------------------------------------------------------------
create or replace function public.unshare_book_invite(p_book_id uuid, p_email text)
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
  if public.book_role(p_book_id) is distinct from 'owner' then
    raise exception 'not_allowed' using errcode = 'P0001';
  end if;
  delete from public.book_invites i
   where i.book_id = p_book_id and lower(i.email) = lower(btrim(coalesce(p_email, '')));
end;
$$;

revoke all on function public.unshare_book_invite(uuid, text) from public, anon;
grant execute on function public.unshare_book_invite(uuid, text) to authenticated;

-- ---------------------------------------------------------------------------
-- handle_new_user(): after creating the profile, redeem pending invites that
-- match the new account's email.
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

  -- Redeem any book invitations addressed to this email.
  insert into public.book_members (book_id, user_id, role, added_by)
  select i.book_id, new.id, i.role, i.invited_by
    from public.book_invites i
   where lower(i.email) = v_email
  on conflict (book_id, user_id) do nothing;

  delete from public.book_invites i where lower(i.email) = v_email;

  return new;
end;
$$;

revoke all on function public.handle_new_user() from public, anon, authenticated;

notify pgrst, 'reload schema';
