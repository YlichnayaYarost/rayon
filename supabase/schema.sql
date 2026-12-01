-- Район: схема бази (запустити один раз у Supabase → SQL Editor → Run)

-- 1. Публічна картка гравця (бачать усі: для боїв, топу, учнів)
create table if not exists public.players (
  id          uuid primary key references auth.users on delete cascade,
  name        text not null default 'Новачок' check (char_length(name) between 2 and 24),
  lvl         int  not null default 1 check (lvl between 1 and 200),
  wins        int  not null default 0,
  losses      int  not null default 0,
  pub         jsonb not null default '{}'::jsonb,   -- одяг, хата, характеристики для боїв
  ref_code    text unique default substr(md5(random()::text), 1, 6),
  referrer    uuid references public.players(id) on delete set null,
  tg_id       bigint unique,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- 2. Приватне збереження (бачить тільки власник)
create table if not exists public.saves (
  id          uuid primary key references auth.users on delete cascade,
  data        jsonb not null default '{}'::jsonb,
  updated_at  timestamptz not null default now()
);

-- 3. Журнал PvP-боїв
create table if not exists public.fights (
  id          bigint generated always as identity primary key,
  attacker    uuid not null references public.players(id) on delete cascade,
  defender    uuid not null references public.players(id) on delete cascade,
  attacker_won boolean not null,
  created_at  timestamptz not null default now(),
  check (attacker <> defender)
);
create index if not exists fights_def_idx on public.fights(defender, created_at desc);
create index if not exists players_lvl_idx on public.players(lvl desc, wins desc);

alter table public.players enable row level security;
alter table public.saves   enable row level security;
alter table public.fights  enable row level security;

-- players: читати можуть усі залогінені, писати тільки свій рядок
drop policy if exists p_read on public.players;
create policy p_read on public.players for select to authenticated using (true);
drop policy if exists p_ins on public.players;
create policy p_ins on public.players for insert to authenticated with check (id = auth.uid());
drop policy if exists p_upd on public.players;
create policy p_upd on public.players for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- wins/losses/referrer/tg_id/ref_code клієнт сам міняти не може
revoke insert, update on public.players from authenticated, anon;
grant  insert (id, name, lvl, pub, updated_at) on public.players to authenticated;
grant  update (name, lvl, pub, updated_at) on public.players to authenticated;

-- saves: тільки своє
drop policy if exists s_all on public.saves;
create policy s_all on public.saves for all to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- fights: бачу бої, де я брав участь; записувати можу тільки як нападник
drop policy if exists f_read on public.fights;
create policy f_read on public.fights for select to authenticated using (auth.uid() in (attacker, defender));
drop policy if exists f_ins on public.fights;
create policy f_ins on public.fights for insert to authenticated with check (attacker = auth.uid());

-- лічильники перемог/поразок рахує сервер
create or replace function public.on_fight() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from fights where attacker = new.attacker and created_at > now() - interval '1 minute') > 20 then
    raise exception 'Забагато боїв, відпочинь';
  end if;
  if new.attacker_won then
    update players set wins = wins + 1 where id = new.attacker;
    update players set losses = losses + 1 where id = new.defender;
  else
    update players set losses = losses + 1 where id = new.attacker;
    update players set wins = wins + 1 where id = new.defender;
  end if;
  return new;
end $$;
drop trigger if exists trg_fight on public.fights;
create trigger trg_fight after insert on public.fights for each row execute function public.on_fight();

-- стати учнем гравця за його кодом (один раз)
create or replace function public.set_referrer(code text) returns text
language plpgsql security definer set search_path = public as $$
declare t uuid;
begin
  select id into t from players where ref_code = lower(code);
  if t is null then return 'not_found'; end if;
  if t = auth.uid() then return 'self'; end if;
  update players set referrer = t where id = auth.uid() and referrer is null;
  return case when found then 'ok' else 'already' end;
end $$;
revoke all on function public.set_referrer(text) from public, anon;
grant execute on function public.set_referrer(text) to authenticated;

-- права доступу (у нових проєктах Supabase їх треба видавати явно; RLS вище все одно обмежує рядки)
grant usage on schema public to authenticated;
grant select on public.players to authenticated;
grant select, insert, update on public.saves to authenticated;
grant select, insert on public.fights to authenticated;
grant usage, select on all sequences in schema public to authenticated;
