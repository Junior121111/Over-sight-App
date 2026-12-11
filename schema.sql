-- SafeVoice SA: run once in the Supabase SQL Editor.
-- Tables are closed to everyone; all access goes through the functions below.
create table staff(user_id uuid primary key references auth.users, role text not null check(role in('officer','oversight')));

create table reports(
  id bigint generated always as identity primary key,
  code_hash text unique not null,
  kind text not null check(length(kind)<=40),
  place text not null check(length(place) between 3 and 200),
  details text not null check(length(details) between 10 and 3000),
  photo text check(photo like 'data:image/jpeg;base64,%' and length(photo)<600000),
  status text not null default 'Received' check(status in('Received','Under review','Referred','Closed')),
  reply text not null default '',
  followup text not null default '',
  created timestamptz not null default now());

create table appeals(
  id bigint generated always as identity primary key,
  title text not null check(length(title) between 3 and 150),
  source text not null check(source ~ '^https://([a-z0-9-]+\.)*saps\.gov\.za/'),
  photo text not null check(photo like 'data:image/jpeg;base64,%' and length(photo)<600000),
  ends date not null,
  added_by uuid not null,
  approved_by uuid);

create table audit(id bigint generated always as identity primary key, who uuid, action text, at timestamptz default now());

alter table staff enable row level security;
alter table reports enable row level security;
alter table appeals enable row level security;
alter table audit enable row level security;

create function sha(t text) returns text language sql immutable set search_path='' as
$$ select encode(sha256(convert_to(upper(trim(t)),'UTF8')),'hex') $$;

create function my_role() returns text language sql stable security definer set search_path='' as
$$ select role from public.staff where user_id=auth.uid() $$;

create function submit_report(p_kind text,p_place text,p_details text,p_photo text) returns text
language plpgsql security definer set search_path='' as $$
declare c text := upper(substr(replace(gen_random_uuid()::text,'-',''),1,16));
begin
  -- Flood limit that needs no IP address
  if (select count(*) from public.reports where created>now()-interval '10 minutes')>=30 then
    raise exception 'Busy. Try again later.'; end if;
  insert into public.reports(code_hash,kind,place,details,photo) values(public.sha(c),p_kind,p_place,p_details,p_photo);
  return c;
end $$;

create function check_report(p_code text) returns table(status text,reply text)
language sql security definer set search_path='' as
$$ select status,reply from public.reports where code_hash=public.sha(p_code) $$;

create function add_followup(p_code text,p_text text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
  update public.reports set followup=right(followup||E'\n'||left(p_text,1000),3000) where code_hash=public.sha(p_code);
  return found;
end $$;

-- Police misconduct goes only to oversight staff
create function desk_reports() returns setof public.reports
language plpgsql security definer set search_path='' as $$
declare r text := public.my_role();
begin
  if r is null then raise exception 'Not authorised'; end if;
  insert into public.audit(who,action) values(auth.uid(),'viewed reports');
  return query select * from public.reports
    where (kind='Police misconduct')=(r='oversight') order by created desc limit 50;
end $$;

create function update_report(p_id bigint,p_status text,p_reply text) returns void
language plpgsql security definer set search_path='' as $$
declare r text := public.my_role();
begin
  if r is null then raise exception 'Not authorised'; end if;
  update public.reports set status=p_status,reply=left(p_reply,1000)
    where id=p_id and (kind='Police misconduct')=(r='oversight');
  if not found then raise exception 'Not authorised'; end if;
  insert into public.audit(who,action) values(auth.uid(),'updated report '||p_id);
end $$;

create function add_appeal(p_title text,p_source text,p_photo text,p_ends date) returns void
language plpgsql security definer set search_path='' as $$
begin
  if public.my_role() is distinct from 'officer' then raise exception 'Not authorised'; end if;
  insert into public.appeals(title,source,photo,ends,added_by) values(p_title,p_source,p_photo,p_ends,auth.uid());
  insert into public.audit(who,action) values(auth.uid(),'added appeal '||p_title);
end $$;

create function list_appeals() returns setof public.appeals
language sql security definer set search_path='' as $$
  select id,title,source,photo,ends,null::uuid,null::uuid from public.appeals
  where approved_by is not null and ends>=current_date order by id desc limit 30 $$;

create function pending_appeals() returns setof public.appeals
language sql security definer set search_path='' as $$
  select * from public.appeals where public.my_role()='officer' and ends>=current_date order by id desc $$;

-- A second officer must approve; any officer can withdraw
create function decide_appeal(p_id bigint,p_approve boolean) returns void
language plpgsql security definer set search_path='' as $$
begin
  if public.my_role() is distinct from 'officer' then raise exception 'Not authorised'; end if;
  if p_approve then
    update public.appeals set approved_by=auth.uid() where id=p_id and added_by<>auth.uid();
    if not found then raise exception 'A different officer must approve'; end if;
  else delete from public.appeals where id=p_id; end if;
  insert into public.audit(who,action) values(auth.uid(),case when p_approve then 'approved' else 'withdrew' end||' appeal '||p_id);
end $$;