-- CRITICAL fix, found by the 2026-12-08 daily audit: mj_create_manual_fill_alert
-- took p_club_id directly from the caller and only checked that the club
-- exists/is active + that the table number and players-needed count are in
-- range -- it never checked that the CALLER actually belongs to that club
-- (every sibling club-admin RPC checks mj_current_club_id() <> p_club_id,
-- see supabase_club_admin_rpcs_session_gate.sql from the same day). Anyone
-- with the public anon key and no valid club session could insert a
-- mj_fill_alerts row for ANY active club with any table/date/category,
-- which club-admin.html's sendManualFillAlert() then relays to that real
-- club's Telegram bot -- a false "N more players needed" alert sent to a
-- real club's group with zero legitimate relationship to that club.

create or replace function public.mj_create_manual_fill_alert(
  p_club_id uuid, p_slot_id uuid, p_table_number integer, p_booking_date date,
  p_playing_category text, p_players_needed integer
)
returns uuid
language plpgsql
security definer
set search_path to 'public'
as $$
declare
  v_id uuid;
  v_total_tables int;
begin
  if mj_current_club_id() is null or mj_current_club_id() <> p_club_id then
    raise exception 'Admin access required';
  end if;

  select total_tables into v_total_tables
  from mj_clubs
  where id = p_club_id and status = 'active';

  if v_total_tables is null then
    raise exception 'Club not found or not active';
  end if;

  if p_table_number < 1 or p_table_number > v_total_tables then
    raise exception 'Invalid table number';
  end if;

  if p_players_needed < 1 or p_players_needed > 4 then
    raise exception 'Invalid players needed count';
  end if;

  insert into mj_fill_alerts (club_id, slot_id, table_number, booking_date, playing_category, players_needed, status)
  values (p_club_id, p_slot_id, p_table_number, p_booking_date, p_playing_category, p_players_needed, 'pending')
  returning id into v_id;

  return v_id;
end;
$$;
