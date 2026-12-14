-- =====================================================================
--  AotDub — database setup for Supabase
--  Paste this whole file into Supabase → SQL Editor → New query → Run.
--
--  BEFORE YOU RUN IT: change the admin password on the line marked
--  >>> CHANGE THIS <<< near the bottom. That password unlocks the Admin
--  page on the site (adding, editing and deleting albums).
--
--  Safe to run again later: it won't delete albums or reviews.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Tables ----------------------------------------------------

create table if not exists public.members (
  key       text primary key,
  name      text not null,
  avatar    text           -- small JPEG stored as a data: URL
);

create table if not exists public.albums (
  id          uuid primary key default gen_random_uuid(),
  title       text not null check (char_length(title)  between 1 and 200),
  artist      text not null check (char_length(artist) between 1 and 200),
  year        int  check (year between 1900 and 2100),
  week_of     date not null default current_date,
  picked_by   text references public.members(key),
  cover       text,          -- full-size cover (data: URL)
  thumb       text,          -- small cover for lists (data: URL)
  created_at  timestamptz not null default now()
);

create table if not exists public.reviews (
  album_id    uuid not null references public.albums(id) on delete cascade,
  member      text not null references public.members(key),
  score       numeric(3,1) not null
              check (score >= 0 and score <= 10 and score * 2 = floor(score * 2)),
  song        text check (char_length(song)   <= 200),
  review      text check (char_length(review) <= 4000),
  updated_at  timestamptz not null default now(),
  primary key (album_id, member)
);

create table if not exists public.secrets (
  name  text primary key,
  hash  text not null
);

-- ---------- The seven of you -------------------------------------------

insert into public.members (key, name) values
  ('luca','Luca'), ('antonio','Antonio'), ('nate','Nate'), ('henry','Henry'),
  ('dhruv','Dhruv'), ('scarps','Scarps'), ('max','Max')
on conflict (key) do nothing;

-- ---------- Who can do what --------------------------------------------
-- Everyone with the link can READ albums, reviews, names and photos.
-- Nobody can WRITE directly. Every change goes through the functions
-- below. Albums need the admin password; ratings and photos don't.

alter table public.members enable row level security;
alter table public.albums  enable row level security;
alter table public.reviews enable row level security;
alter table public.secrets enable row level security;

drop policy if exists "public read" on public.members;
drop policy if exists "public read" on public.albums;
drop policy if exists "public read" on public.reviews;
create policy "public read" on public.members for select to anon, authenticated using (true);
create policy "public read" on public.albums  for select to anon, authenticated using (true);
create policy "public read" on public.reviews for select to anon, authenticated using (true);

revoke all on public.secrets from anon, authenticated;
revoke insert, update, delete, truncate on public.members, public.albums, public.reviews from anon, authenticated;
revoke select on public.members from anon, authenticated;
grant  select (key, name, avatar) on public.members to anon, authenticated;
grant  select on public.albums, public.reviews to anon, authenticated;

-- ---------- Functions the site calls -----------------------------------

create or replace function public._is_admin(p_pass text)
returns boolean language sql security definer
set search_path = public, extensions as $$
  select exists (select 1 from public.secrets
                 where name = 'admin' and hash = crypt(coalesce(p_pass, ''), hash));
$$;
revoke execute on function public._is_admin(text) from public, anon, authenticated;

create or replace function public.admin_login(p_pass text)
returns boolean language sql security definer
set search_path = public, extensions as $$
  select public._is_admin(p_pass);
$$;

-- Post or update a rating (no PINs: tapping your name is enough)
create or replace function public.save_review(
  p_member text, p_album uuid, p_score numeric, p_song text, p_review text)
returns void language plpgsql security definer
set search_path = public, extensions as $$
begin
  insert into public.reviews (album_id, member, score, song, review, updated_at)
  values (p_album, p_member, p_score,
          nullif(trim(coalesce(p_song, '')), ''),
          nullif(trim(coalesce(p_review, '')), ''), now())
  on conflict (album_id, member) do update
    set score = excluded.score, song = excluded.song,
        review = excluded.review, updated_at = now();
end $$;

-- Set or remove a profile picture
create or replace function public.set_avatar(p_member text, p_avatar text)
returns void language plpgsql security definer
set search_path = public, extensions as $$
begin
  if p_avatar is not null and (p_avatar not like 'data:image/%' or length(p_avatar) > 400000) then
    raise exception 'bad image';
  end if;
  update public.members set avatar = p_avatar where key = p_member;
end $$;

-- Admin: add or edit an album (pass null cover/thumb to keep the current image)
create or replace function public.admin_save_album(
  p_pass text, p_id uuid, p_title text, p_artist text, p_year int,
  p_week_of date, p_picked_by text, p_cover text, p_thumb text)
returns uuid language plpgsql security definer
set search_path = public, extensions as $$
declare v_id uuid;
begin
  if not public._is_admin(p_pass) then raise exception 'not admin'; end if;
  if p_cover is not null and (p_cover not like 'data:image/%' or length(p_cover) > 2500000) then
    raise exception 'bad image';
  end if;
  if p_thumb is not null and (p_thumb not like 'data:image/%' or length(p_thumb) > 300000) then
    raise exception 'bad image';
  end if;
  if p_id is null then
    insert into public.albums (title, artist, year, week_of, picked_by, cover, thumb)
    values (trim(p_title), trim(p_artist), p_year, coalesce(p_week_of, current_date),
            nullif(p_picked_by, ''), p_cover, p_thumb)
    returning id into v_id;
  else
    update public.albums
       set title = trim(p_title), artist = trim(p_artist), year = p_year,
           week_of = coalesce(p_week_of, week_of), picked_by = nullif(p_picked_by, ''),
           cover = coalesce(p_cover, cover), thumb = coalesce(p_thumb, thumb)
     where id = p_id
    returning id into v_id;
    if v_id is null then raise exception 'not found'; end if;
  end if;
  return v_id;
end $$;

create or replace function public.admin_delete_album(p_pass text, p_id uuid)
returns void language plpgsql security definer
set search_path = public, extensions as $$
begin
  if not public._is_admin(p_pass) then raise exception 'not admin'; end if;
  delete from public.albums where id = p_id;
end $$;

create or replace function public.admin_change_password(p_pass text, p_new text)
returns void language plpgsql security definer
set search_path = public, extensions as $$
begin
  if not public._is_admin(p_pass) then raise exception 'not admin'; end if;
  if char_length(coalesce(p_new, '')) < 6 then raise exception 'password too short'; end if;
  update public.secrets set hash = crypt(p_new, gen_salt('bf')) where name = 'admin';
end $$;

grant execute on function
  public.admin_login(text),
  public.save_review(text, uuid, numeric, text, text),
  public.set_avatar(text, text),
  public.admin_save_album(text, uuid, text, text, int, date, text, text, text),
  public.admin_delete_album(text, uuid),
  public.admin_change_password(text, text)
to anon, authenticated;

-- ---------- Admin password ---------------------------------------------
-- >>> CHANGE THIS <<<  Put your own password between the quotes.
-- (Only sets it the first time. Later, change it from the Admin page.)

insert into public.secrets (name, hash)
values ('admin', extensions.crypt('change-me-please', extensions.gen_salt('bf')))
on conflict (name) do nothing;

notify pgrst, 'reload schema';
