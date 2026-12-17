
-- Run once in Supabase SQL Editor. Replace owner UUID at the bottom.
begin;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists noir_private;
revoke all on schema noir_private from public, anon, authenticated;
create table if not exists noir_private.owners (id uuid primary key references auth.users(id) on delete cascade);
create table if not exists noir_private.licenses (
 id uuid primary key default gen_random_uuid(), label text not null,
 code_hash text not null unique, expires_at timestamptz, enabled boolean not null default true,
 max_devices integer not null check(max_devices between 1 and 20),
 role text not null check(role in ('developer','tester')), created_at timestamptz not null default now()
);
create table if not exists noir_private.devices (
 license_id uuid references noir_private.licenses(id) on delete cascade,
 device_id uuid not null, token_hash text not null unique, last_seen timestamptz not null default now(),
 primary key(license_id,device_id)
);
revoke all on all tables in schema noir_private from public, anon, authenticated;
create or replace function noir_private.hash(v text) returns text language sql immutable strict
set search_path = '' as $$ select encode(extensions.digest(v,'sha256'),'hex') $$;
create or replace function noir_private.require_owner() returns void language plpgsql security definer
set search_path = '' as $$ begin
 if not exists(select 1 from noir_private.owners where id=auth.uid()) then raise exception 'Not authorized'; end if;
end $$;
create or replace function public.noir_create(p_label text,p_days integer,p_max integer,p_role text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare c text; r noir_private.licenses;
begin
 perform noir_private.require_owner();
 if length(trim(p_label)) not between 1 and 80 or p_days is null or p_days not between 0 and 3650 then raise exception 'Invalid label or duration'; end if;
 c:='DEV-'||encode(extensions.gen_random_bytes(24),'hex');
 insert into noir_private.licenses(label,code_hash,expires_at,max_devices,role)
 values(trim(p_label),noir_private.hash(c),case when p_days=0 then null else now()+make_interval(days=>p_days) end,p_max,p_role) returning * into r;
 return jsonb_build_object('id',r.id,'code',c);
end $$;
create or replace function public.noir_list() returns jsonb language plpgsql security definer set search_path = '' as $$
begin
 perform noir_private.require_owner();
 return coalesce((select jsonb_agg(to_jsonb(t) order by t.created_at desc) from
 (select l.id,l.label,l.role,l.enabled,l.expires_at,l.max_devices,l.created_at,
 (select count(*) from noir_private.devices d where d.license_id=l.id) as devices,
 (select max(last_seen) from noir_private.devices d where d.license_id=l.id) as last_seen
 from noir_private.licenses l) t),'[]'::jsonb);
end $$;
create or replace function public.noir_manage(p_id uuid,p_action text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare c text;
begin
 perform noir_private.require_owner();
 perform 1 from noir_private.licenses where id=p_id for update;
 if not found then raise exception 'Unknown license'; end if;
 if p_action='disable' then update noir_private.licenses set enabled=false where id=p_id;
 elsif p_action='enable' then update noir_private.licenses set enabled=true where id=p_id;
 elsif p_action='reset' then
 c:='DEV-'||encode(extensions.gen_random_bytes(24),'hex');
 update noir_private.licenses set code_hash=noir_private.hash(c) where id=p_id;
 elsif p_action<>'clear_devices' then raise exception 'Unknown action'; end if;
 if p_action in ('disable','reset','clear_devices') then delete from noir_private.devices where license_id=p_id; end if;
 return jsonb_build_object('ok',true,'code',c);
end $$;
create or replace function public.noir_activate(p_code text,p_device uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare l noir_private.licenses; t text;
begin
 if p_code is null or length(p_code)<>52 or p_device is null then raise exception 'Invalid authorization'; end if;
 select * into l from noir_private.licenses where code_hash=noir_private.hash(trim(p_code)) for update;
 if not found or not l.enabled or (l.expires_at is not null and l.expires_at<=now()) then raise exception 'Invalid or expired authorization'; end if;
 if not exists(select 1 from noir_private.devices where license_id=l.id and device_id=p_device)
 and (select count(*) from noir_private.devices where license_id=l.id)>=l.max_devices then raise exception 'Device limit reached'; end if;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into noir_private.devices(license_id,device_id,token_hash) values(l.id,p_device,noir_private.hash(t))
 on conflict(license_id,device_id) do update set token_hash=excluded.token_hash,last_seen=now();
 return jsonb_build_object('token',t,'label',l.label,'role',l.role,'expires_at',l.expires_at);
end $$;
create or replace function public.noir_verify(p_token text,p_device uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare l noir_private.licenses;
begin
 if p_token is null or length(p_token)<>64 then raise exception 'Invalid session'; end if;
 select a.* into l from noir_private.licenses a join noir_private.devices d on a.id=d.license_id
 where d.token_hash=noir_private.hash(p_token) and d.device_id=p_device and a.enabled
 and (a.expires_at is null or a.expires_at>now());
 if not found then raise exception 'Invalid or expired session'; end if;
 update noir_private.devices set last_seen=now() where license_id=l.id and device_id=p_device and token_hash=noir_private.hash(p_token);
 return jsonb_build_object('label',l.label,'role',l.role,'expires_at',l.expires_at);
end $$;
revoke all on function public.noir_create(text,integer,integer,text),public.noir_list(),public.noir_manage(uuid,text),public.noir_activate(text,uuid),public.noir_verify(text,uuid) from public,anon,authenticated;
grant execute on function public.noir_create(text,integer,integer,text),public.noir_list(),public.noir_manage(uuid,text) to authenticated;
grant execute on function public.noir_activate(text,uuid),public.noir_verify(text,uuid) to anon,authenticated;
commit;
-- Create your owner user in Authentication > Users first, then run separately:
-- insert into noir_private.owners(id) values ('YOUR-AUTH-USER-UUID');
