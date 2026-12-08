-- Documentation-only commit, no live DB change (bodies pulled verbatim from
-- production via `supabase db query --linked` on 2026-12-08).
--
-- The 2026-12-08 daily audit flagged mj_admin_approve_member/reject_member/
-- set_category/set_initial_points/set_slot_balance, mj_self_adjust_slot_balance,
-- and mj_members_by_club/by_id as "unverified from source" — no committed
-- migration ever defined them, so there was no way to confirm from the repo
-- alone that they're actually guarded.
--
-- They are. Every one of them (plus mj_members_by_id's player-side case)
-- checks mj_current_club_id()/sp_current_member_id() against the row being
-- touched. Those two helper functions are real server-side session checks —
-- they read a client-supplied X-Club-Session-Token / X-Session-Token request
-- header, look it up in mj_club_sessions / sp_member_sessions, and return
-- null unless a matching, non-expired row exists. A caller with no valid
-- session, or a valid session for a different club/player, gets RAISE
-- EXCEPTION 'Admin access required' / 'Unauthorized', or a filtered-to-empty
-- result — never another club's/player's data. This is a different (but
-- equally real) auth pattern from the super-admin panel's p_admin_password
-- convention (admin/index.html, see sportbook_khursilo_security_fixes_2026-07-31
-- memory) — club-admin.html's own session system, unrelated to that panel.

create or replace function public.mj_current_club_id()
returns uuid
language plpgsql stable security definer
set search_path to 'public'
as $function$
declare
  v_token text;
  v_club_id uuid;
begin
  v_token := current_setting('request.headers', true)::json ->> 'x-club-session-token';
  if v_token is null or v_token = '' then
    return null;
  end if;

  select club_id into v_club_id
  from mj_club_sessions
  where token = v_token::uuid and expires_at > now();

  return v_club_id;
exception when others then
  return null;
end;
$function$;

create or replace function public.sp_current_member_id()
returns uuid
language plpgsql stable security definer
set search_path to 'public'
as $function$
declare
  v_token text;
  v_member_id uuid;
begin
  v_token := current_setting('request.headers', true)::json ->> 'x-session-token';
  if v_token is null or v_token = '' then
    return null;
  end if;

  select member_id into v_member_id
  from sp_member_sessions
  where token = v_token::uuid and expires_at > now();

  return v_member_id;
exception when others then
  return null;
end;
$function$;

create or replace function public.mj_admin_approve_member(p_id uuid)
returns text
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_club_id uuid; v_prefix text; v_next_num int; v_code text; v_attempts int := 0;
begin
  select club_id into v_club_id from public.mj_members where id = p_id;
  if v_club_id is null then return null; end if;
  if mj_current_club_id() is null or mj_current_club_id() <> v_club_id then
    raise exception 'Admin access required';
  end if;

  select coalesce(code_prefix, 'GM') into v_prefix from public.mj_clubs where id = v_club_id;

  loop
    select coalesce(max(nullif(regexp_replace(member_code, '^' || v_prefix, ''), '')::int), 0) + 1
      into v_next_num
      from public.mj_members
      where club_id = v_club_id and member_code is not null;
    v_code := v_prefix || lpad(v_next_num::text, 3, '0');
    begin
      update public.mj_members set status = 'approved', member_code = v_code where id = p_id;
      exit;
    exception when unique_violation then
      v_attempts := v_attempts + 1;
      if v_attempts >= 5 then raise; end if;
    end;
  end loop;

  return v_code;
end;
$function$;

create or replace function public.mj_admin_reject_member(p_id uuid)
returns boolean
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_club_id uuid;
begin
  select club_id into v_club_id from public.mj_members where id = p_id;
  if v_club_id is null then return false; end if;
  if mj_current_club_id() is null or mj_current_club_id() <> v_club_id then
    raise exception 'Admin access required';
  end if;
  update public.mj_members set status = 'rejected' where id = p_id;
  return found;
end;
$function$;

create or replace function public.mj_admin_set_category(p_id uuid, p_category text)
returns boolean
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_club_id uuid;
begin
  if p_category not in ('beginner','intermediate','advanced','traditional','taiwanese') then
    raise exception 'invalid category';
  end if;
  select club_id into v_club_id from public.mj_members where id = p_id;
  if v_club_id is null then return false; end if;
  if mj_current_club_id() is null or mj_current_club_id() <> v_club_id then
    raise exception 'Admin access required';
  end if;
  update public.mj_members set category = p_category where id = p_id;
  return found;
end;
$function$;

create or replace function public.mj_admin_set_initial_points(p_id uuid, p_category text, p_points integer)
returns boolean
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_current int; v_club_id uuid;
begin
  if p_category not in ('traditional','taiwanese') then raise exception 'invalid category'; end if;
  if p_points < 0 then raise exception 'points cannot be negative'; end if;
  select club_id into v_club_id from public.mj_members where id = p_id;
  if v_club_id is null then return false; end if;
  if mj_current_club_id() is null or mj_current_club_id() <> v_club_id then
    raise exception 'Admin access required';
  end if;
  if p_category = 'taiwanese' then
    select initial_points_taiwanese into v_current from public.mj_members where id = p_id;
    if v_current > 0 then raise exception 'initial points already set and cannot be changed'; end if;
    update public.mj_members set initial_points_taiwanese = p_points where id = p_id;
  else
    select initial_points into v_current from public.mj_members where id = p_id;
    if v_current > 0 then raise exception 'initial points already set and cannot be changed'; end if;
    update public.mj_members set initial_points = p_points where id = p_id;
  end if;
  return true;
end;
$function$;

create or replace function public.mj_admin_set_slot_balance(p_id uuid, p_balance integer)
returns boolean
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_club_id uuid;
begin
  if p_balance < 0 then raise exception 'balance cannot be negative'; end if;
  select club_id into v_club_id from public.mj_members where id = p_id;
  if v_club_id is null then return false; end if;
  if mj_current_club_id() is null or mj_current_club_id() <> v_club_id then
    raise exception 'Admin access required';
  end if;
  update public.mj_members set slot_balance = p_balance where id = p_id;
  return found;
end;
$function$;

create or replace function public.mj_self_adjust_slot_balance(p_player_id uuid, p_club_id uuid, p_delta integer)
returns boolean
language plpgsql security definer
set search_path to 'public'
as $function$
declare v_bal int;
begin
  if p_delta not in (-1, 1) then raise exception 'delta must be -1 or 1'; end if;
  if sp_current_member_id() is null or sp_current_member_id() <> p_player_id then
    raise exception 'Unauthorized';
  end if;
  select slot_balance into v_bal from public.mj_members where player_id = p_player_id and club_id = p_club_id;
  if v_bal is null then return false; end if;
  if p_delta = -1 and v_bal <= 0 then return false; end if;
  update public.mj_members set slot_balance = v_bal + p_delta where player_id = p_player_id and club_id = p_club_id;
  return true;
end;
$function$;

create or replace function public.mj_members_by_club(p_club_id uuid, p_status text default null)
returns table(id uuid, club_id uuid, player_id uuid, status text, joined_at timestamp without time zone,
  slot_balance integer, cancellation_policy text, category text, initial_points integer,
  member_code text, initial_points_taiwanese integer, telegram_id text)
language sql security definer
set search_path to 'public'
as $function$
  select mm.id, mm.club_id, mm.player_id, mm.status, mm.joined_at,
         mm.slot_balance, mm.cancellation_policy, mm.category,
         mm.initial_points, mm.member_code, mm.initial_points_taiwanese,
         mm.telegram_id
  from mj_members mm
  where mm.club_id = p_club_id
    and (p_status is null or mm.status = p_status)
    and mj_current_club_id() is not null
    and mj_current_club_id() = p_club_id;
$function$;

create or replace function public.mj_members_by_id(p_id uuid)
returns table(id uuid, telegram_id text)
language sql security definer
set search_path to 'public'
as $function$
  select mm.id, mm.telegram_id from mj_members mm
  where mm.id = p_id
    and (
      (mj_current_club_id() is not null and mm.club_id = mj_current_club_id())
      or (sp_current_member_id() is not null and mm.player_id = sp_current_member_id())
    );
$function$;
