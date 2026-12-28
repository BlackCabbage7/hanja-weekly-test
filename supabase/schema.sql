-- 한자집중반 주간 시험: Supabase SQL Editor에서 한 번 실행합니다.
-- 표는 app 스키마에 숨기고, 아래 함수로만 읽고 씁니다.
-- 답안(items)은 본인과 관리자에게만, 응시 여부와 점수는 로그인한 사람에게 보입니다.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists app;
revoke all on schema app from public;

create table if not exists app.settings(id int primary key check(id=1), join_code text not null, admin_key text);
create table if not exists app.users(
  id uuid primary key default gen_random_uuid(), name text not null, name_key text not null unique,
  pin_hash text not null, is_admin boolean not null default false,
  fails int not null default 0, locked_until timestamptz, created_at timestamptz not null default now());
create table if not exists app.sessions(
  token_hash text primary key, user_id uuid not null references app.users on delete cascade,
  expires_at timestamptz not null default now()+interval '60 days');
create table if not exists app.results(
  user_id uuid not null references app.users on delete cascade, week int not null,
  tries int not null, best int not null, history jsonb not null, last jsonb not null,
  primary key(user_id,week));
alter table app.settings enable row level security;
alter table app.users enable row level security;
alter table app.sessions enable row level security;
alter table app.results enable row level security;
-- 가입 코드는 무작위로 만들어집니다. 확인: select join_code from app.settings;
-- 이 아이디로 처음 가입하는 사람이 관리자가 됩니다: update app.settings set admin_key='아이디';
insert into app.settings(id,join_code) values(1, substr(encode(extensions.gen_random_bytes(8),'hex'),1,8)) on conflict do nothing;

create or replace function app.err(m text) returns void language plpgsql set search_path='' as $$
begin raise exception '%', m using errcode='P0001'; end $$;

create or replace function app.who(t text) returns app.users language plpgsql security definer set search_path='' as $$
declare u app.users;
begin
  select x.* into u from app.sessions s join app.users x on x.id=s.user_id
   where s.token_hash=encode(extensions.digest(coalesce(t,''),'sha256'),'hex') and s.expires_at>now();
  if u.id is null then perform app.err('session'); end if;
  return u;
end $$;

create or replace function app.admin(t text) returns app.users language plpgsql security definer set search_path='' as $$
declare u app.users;
begin u:=app.who(t); if not u.is_admin then perform app.err('forbidden'); end if; return u; end $$;

create or replace function app.open(u app.users) returns jsonb language plpgsql security definer set search_path='' as $$
declare t text:=encode(extensions.gen_random_bytes(24),'hex');
begin
  delete from app.sessions where expires_at<now();
  insert into app.sessions(token_hash,user_id) values(encode(extensions.digest(t,'sha256'),'hex'),u.id);
  return jsonb_build_object('token',t);
end $$;

create or replace function public.signup(p_name text,p_pin text,p_code text) returns jsonb language plpgsql security definer set search_path='' as $$
declare n text:=btrim(normalize(coalesce(p_name,''),NFC)); u app.users;
begin
  if not exists(select 1 from app.settings where join_code=lower(btrim(p_code))) then perform pg_sleep(1); perform app.err('code'); end if;
  if char_length(n) not between 2 and 12 then perform app.err('name'); end if;
  if coalesce(p_pin,'') !~ '^[0-9]{4}$' then perform app.err('pinfmt'); end if;
  if (select count(*) from app.users)>=200 then perform app.err('full'); end if;
  insert into app.users(name,name_key,pin_hash,is_admin) values(n,lower(n),extensions.crypt(p_pin,extensions.gen_salt('bf',10)),
    exists(select 1 from app.settings where admin_key=lower(n)))
    on conflict do nothing returning * into u;
  if u.id is null then perform app.err('taken'); end if;
  return app.open(u);
end $$;

-- 틀린 횟수를 저장해야 하므로 실패도 예외가 아니라 값으로 돌려줍니다.
create or replace function public.login(p_name text,p_pin text) returns jsonb language plpgsql security definer set search_path='' as $$
declare u app.users;
begin
  select * into u from app.users where name_key=lower(btrim(normalize(coalesce(p_name,''),NFC))) for update;
  if u.id is null then return jsonb_build_object('error','noid'); end if;
  if u.locked_until>now() then return jsonb_build_object('error','locked'); end if;
  if extensions.crypt(coalesce(p_pin,''),u.pin_hash)<>u.pin_hash then
    update app.users set fails=case when fails+1>=5 then 0 else fails+1 end,
      locked_until=case when fails+1>=5 then now()+interval '10 minutes' end where id=u.id;
    return jsonb_build_object('error',case when u.fails+1>=5 then 'locked' else 'pin' end);
  end if;
  update app.users set fails=0,locked_until=null where id=u.id;
  return app.open(u);
end $$;

create or replace function public.logout(p_token text) returns void language sql security definer set search_path='' as
$$ delete from app.sessions where token_hash=encode(extensions.digest(coalesce(p_token,''),'sha256'),'hex') $$;

create or replace function public.board(p_token text) returns jsonb language plpgsql security definer set search_path='' as $$
declare u app.users:=app.who(p_token);
begin return jsonb_build_object('me',u.id,'admin',u.is_admin,
  'users',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) order by name),'[]') from app.users),
  'results',(select coalesce(jsonb_agg(jsonb_build_object('uid',user_id,'week',week,'count',tries,'best',best,
     'last',jsonb_build_object('at',last->'at','score',last->'score'))),'[]') from app.results));
end $$;

create or replace function public.answers(p_token text,p_week int,p_user uuid default null) returns jsonb language plpgsql security definer set search_path='' as $$
declare u app.users:=app.who(p_token); r app.results;
begin
  if p_user is not null and p_user<>u.id and not u.is_admin then perform app.err('forbidden'); end if;
  select * into r from app.results where user_id=coalesce(p_user,u.id) and week=p_week;
  if r.user_id is null then return null; end if;
  return jsonb_build_object('uid',r.user_id,'week',r.week,'count',r.tries,'best',r.best,'history',r.history,'last',r.last);
end $$;

create or replace function public.submit(p_token text,p_week int,p_items jsonb) returns void language plpgsql security definer set search_path='' as $$
declare u app.users:=app.who(p_token); n int; k int; s int; a bigint:=floor(extract(epoch from now())*1000); l jsonb; h jsonb;
begin
  if p_week not between 1 and 500 or jsonb_typeof(p_items) is distinct from 'array' or pg_column_size(p_items)>100000 then perform app.err('bad'); end if;
  n:=jsonb_array_length(p_items); if n not between 1 and 300 then perform app.err('bad'); end if;
  select count(*) into k from jsonb_array_elements(p_items) x where x->'ok'='true'::jsonb;
  s:=k*100/n; h:=jsonb_build_array(jsonb_build_object('at',a,'s',s));
  l:=jsonb_build_object('at',a,'score',s,'ok',k,'total',n,'items',p_items);
  insert into app.results as r values(u.id,p_week,1,s,h,l)
  on conflict(user_id,week) do update set tries=r.tries+1,best=greatest(r.best,s),last=l,
    history=(case when jsonb_array_length(r.history)>=30 then r.history-0 else r.history end)||h;
end $$;

create or replace function public.admin_mark(p_token text,p_user uuid,p_week int,p_index int,p_ok boolean) returns void language plpgsql security definer set search_path='' as $$
declare r app.results; k int; s int; l jsonb; h jsonb;
begin
  perform app.admin(p_token);
  select * into r from app.results where user_id=p_user and week=p_week for update;
  if r.user_id is null or p_index not between 0 and jsonb_array_length(r.last->'items')-1 then perform app.err('bad'); end if;
  l:=jsonb_set(r.last,array['items',p_index::text],(r.last->'items'->p_index)||jsonb_build_object('ok',p_ok,'fix',p_ok));
  select count(*) into k from jsonb_array_elements(l->'items') x where x->'ok'='true'::jsonb;
  s:=k*100/(l->>'total')::int; l:=l||jsonb_build_object('ok',k,'score',s);
  h:=jsonb_set(r.history,array[(jsonb_array_length(r.history)-1)::text,'s'],to_jsonb(s));
  update app.results set last=l,history=h,best=(select max((x->>'s')::int) from jsonb_array_elements(h) x) where user_id=p_user and week=p_week;
end $$;

create or replace function public.admin_reset(p_token text,p_user uuid) returns text language plpgsql security definer set search_path='' as $$
declare b bytea:=extensions.gen_random_bytes(4); p text;
begin
  perform app.admin(p_token);
  p:=lpad((((get_byte(b,0)<<16)+(get_byte(b,1)<<8)+get_byte(b,2))%10000)::text,4,'0');
  update app.users set pin_hash=extensions.crypt(p,extensions.gen_salt('bf',10)),fails=0,locked_until=null where id=p_user;
  delete from app.sessions where user_id=p_user;
  return p;
end $$;

create or replace function public.change_pin(p_token text,p_old text,p_new text) returns jsonb language plpgsql security definer set search_path='' as $$
declare u app.users:=app.who(p_token); r jsonb;
begin
  if coalesce(p_new,'') !~ '^[0-9]{4}$' then return jsonb_build_object('error','pinfmt'); end if;
  r:=public.login(u.name,p_old); if r?'error' then return r; end if;
  update app.users set pin_hash=extensions.crypt(p_new,extensions.gen_salt('bf',10)) where id=u.id;
  delete from app.sessions where user_id=u.id;
  return app.open(u);
end $$;

create or replace function public.admin_delete(p_token text,p_user uuid) returns void language plpgsql security definer set search_path='' as $$
declare u app.users:=app.admin(p_token);
begin if u.id=p_user then perform app.err('self'); end if; delete from app.users where id=p_user; end $$;

create or replace function public.ping() returns int language sql security definer set search_path='' as $$ select count(*)::int*0+1 from app.settings $$;

revoke all on all functions in schema app from public;
do $$ declare f text; begin
  foreach f in array array['signup(text,text,text)','login(text,text)','logout(text)','board(text)','answers(text,int,uuid)','submit(text,int,jsonb)','admin_mark(text,uuid,int,int,boolean)','admin_reset(text,uuid)','change_pin(text,text,text)','admin_delete(text,uuid)','ping()'] loop
    execute 'revoke all on function public.'||f||' from public'; execute 'grant execute on function public.'||f||' to anon';
  end loop; end $$;
