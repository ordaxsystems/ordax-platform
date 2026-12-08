begin;

-- Collapse two separately deployed metadata extensions into one canonical
-- signature for each RPC. No data is deleted: instance and Desktop-session
-- columns remain in ordax_device_presence. Trailing defaults preserve old
-- Runtime/Worker positional calls, while one unique signature removes
-- PostgreSQL function-resolution ambiguity (SQLSTATE 42725).
-- Exact preflight; no CASCADE and no device/token/grant/presence-row changes.

do $preflight$
declare v_count integer;
begin
 select count(*) into v_count from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
 where n.nspname='public' and p.proname in ('ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2');
 if v_count<>8 then raise exception 'product-heartbeat-rpc-signature-set-unexpected' using errcode='55000'; end if;
 if pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,boolean,boolean,text,timestamptz)') is null
 or pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text)') is null
 or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz)') is null
 or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text)') is null
 or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz)') is null
 or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text)') is null
 or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz)') is null
 or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text)') is null then
   raise exception 'product-heartbeat-rpc-overload-preflight-failed' using errcode='55000';
 end if;
end;
$preflight$;

drop function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,boolean,boolean,text,timestamptz);
drop function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text);
drop function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz);
drop function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text);
drop function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz);
drop function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text);
drop function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz);
drop function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text);

create or replace function public.ordax_record_product_presence_v1(
  p_device_id uuid,
  p_online boolean,
  p_runtime_kind text,
  p_agent_version text,
  p_capability_digest text,
  p_force boolean default false,
  p_instance_id uuid default null,
  p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_current public.ordax_device_presence%rowtype;
begin
  if p_device_id is null
     or p_online is null
     or (
       p_runtime_kind is not null
       and p_runtime_kind not in ('ordax-os','desktop-agent','mobile-client','other')
     )
     or (p_agent_version is not null and char_length(p_agent_version) not between 1 and 80)
     or (
       p_capability_digest is not null
       and p_capability_digest !~ '^[0-9a-f]{64}$'
     )
     or ((p_instance_id is null) <> (p_catalog_digest is null))
     or (p_catalog_digest is not null and p_catalog_digest !~ '^[0-9a-f]{64}$')
  then
    return false;
  end if;

  -- A malformed or stale Desktop login attestation never breaks presence:
  -- it is stored as unknown (all NULL) instead of rejecting the heartbeat.
  -- Logout is a valid attestation (account_authenticated false with a fresh
  -- attested_at) and is stored as-is; only garbage or age is nulled.
  if (p_desktop_session_subject_fingerprint is not null
      and p_desktop_session_subject_fingerprint !~ '^[0-9a-f]{64}$')
     or (p_desktop_session_attested_at is not null
         and (p_desktop_session_attested_at > v_now + interval '5 minutes'
              or p_desktop_session_attested_at < v_now - interval '60 minutes'))
  then
    p_desktop_session_account_authenticated := null;
    p_desktop_session_pin_unlocked := null;
    p_desktop_session_subject_fingerprint := null;
    p_desktop_session_attested_at := null;
  end if;

  select *
    into v_current
    from public.ordax_device_presence
   where device_id = p_device_id
   for update;

  if not found then
    insert into public.ordax_device_presence(
      device_id, online, runtime_kind, agent_version, capability_digest,
      instance_id, catalog_digest,
      desktop_session_account_authenticated, desktop_session_pin_unlocked,
      desktop_session_subject_fingerprint, desktop_session_attested_at,
      last_seen_at, observed_at
    ) values (
      p_device_id, p_online, p_runtime_kind, p_agent_version, p_capability_digest,
      p_instance_id, p_catalog_digest,
      p_desktop_session_account_authenticated, p_desktop_session_pin_unlocked,
      p_desktop_session_subject_fingerprint, p_desktop_session_attested_at,
      case when p_online then v_now else null end,
      v_now
    );
    return true;
  end if;

  if not p_force
     and v_current.online = p_online
     and v_current.runtime_kind is not distinct from p_runtime_kind
     and v_current.agent_version is not distinct from p_agent_version
     and v_current.capability_digest is not distinct from p_capability_digest
     and v_current.instance_id is not distinct from p_instance_id
     and v_current.catalog_digest is not distinct from p_catalog_digest
     and v_current.desktop_session_account_authenticated is not distinct from p_desktop_session_account_authenticated
     and v_current.desktop_session_pin_unlocked is not distinct from p_desktop_session_pin_unlocked
     and v_current.desktop_session_subject_fingerprint is not distinct from p_desktop_session_subject_fingerprint
     and v_current.desktop_session_attested_at is not distinct from p_desktop_session_attested_at
     and v_current.observed_at > v_now - interval '5 minutes'
  then
    return false;
  end if;

  update public.ordax_device_presence
     set online = p_online,
         runtime_kind = p_runtime_kind,
         agent_version = p_agent_version,
         capability_digest = p_capability_digest,
         instance_id = p_instance_id,
         catalog_digest = p_catalog_digest,
         desktop_session_account_authenticated = p_desktop_session_account_authenticated,
         desktop_session_pin_unlocked = p_desktop_session_pin_unlocked,
         desktop_session_subject_fingerprint = p_desktop_session_subject_fingerprint,
         desktop_session_attested_at = p_desktop_session_attested_at,
         last_seen_at = case when p_online then v_now else last_seen_at end,
         observed_at = v_now
   where device_id = p_device_id;
  return true;
end;
$$;

create or replace function public.ordax_record_product_heartbeat_v1(
  p_device_id uuid,
  p_online boolean,
  p_runtime_kind text,
  p_agent_version text,
  p_capability_digest text,
  p_force boolean,
  p_max_concurrent_jobs integer,
  p_instance_id uuid default null,
  p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
)
returns jsonb
language plpgsql
security definer
set search_path to ''
as $function$
declare
  v_recorded boolean;
  v_capacity_recorded boolean;
begin
  -- Worker validation is not a grant. Recheck the bounded Device contract
  -- before either write, including explicit capacity for old four-worker Agents.
  if p_device_id is null or p_online is null or p_force is null
     or p_runtime_kind not in ('ordax-os','desktop-agent','mobile-client','other')
     or p_runtime_kind is null
     or p_agent_version is null or char_length(p_agent_version) not between 1 and 80
     or p_capability_digest is null or p_capability_digest !~ '^[0-9a-f]{64}$'
     or p_max_concurrent_jobs is null or p_max_concurrent_jobs not between 1 and 32
     or ((p_instance_id is null) <> (p_catalog_digest is null))
     or (p_catalog_digest is not null and p_catalog_digest !~ '^[0-9a-f]{64}$')
  then
    return pg_catalog.jsonb_build_object(
      'ok', false, 'error', 'product_capacity_unavailable');
  end if;

  begin
    v_recorded := public.ordax_record_product_presence_v1(
      p_device_id => p_device_id, p_online => p_online,
      p_runtime_kind => p_runtime_kind, p_agent_version => p_agent_version,
      p_capability_digest => p_capability_digest, p_force => p_force,
      p_instance_id => p_instance_id, p_catalog_digest => p_catalog_digest,
      p_desktop_session_account_authenticated => p_desktop_session_account_authenticated,
      p_desktop_session_pin_unlocked => p_desktop_session_pin_unlocked,
      p_desktop_session_subject_fingerprint => p_desktop_session_subject_fingerprint,
      p_desktop_session_attested_at => p_desktop_session_attested_at
    );
    if p_online then
      v_capacity_recorded := public.ordax_record_product_capacity_v1(
        p_device_id, p_max_concurrent_jobs
      );
      if not coalesce(v_capacity_recorded, false) then
        -- A failed online capacity write rolls back the presence change.
        raise exception 'atomic device capacity unavailable' using errcode='P4102';
      end if;
    elsif p_force and not coalesce(v_recorded, false) then
      -- Forced offline reports must not silently claim success.
      raise exception 'atomic offline presence unavailable' using errcode='P4102';
    end if;
    return pg_catalog.jsonb_build_object('ok', true, 'recorded', v_recorded);
  exception when sqlstate 'P4102' then
    return pg_catalog.jsonb_build_object(
      'ok', false, 'error', 'product_capacity_unavailable');
  end;
end;
$function$;

create or replace function public.ordax_authenticated_product_heartbeat_v1(
  p_device_id uuid,
  p_token_sha256 text,
  p_online boolean,
  p_runtime_kind text,
  p_agent_version text,
  p_capability_digest text,
  p_force boolean,
  p_max_concurrent_jobs integer,
  p_instance_id uuid default null,
  p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns jsonb
language plpgsql security definer set search_path to ''
as $function$
begin
  if p_device_id is null or p_token_sha256 is null
     or p_token_sha256 !~ '^[0-9a-f]{64}$'
     or not coalesce(public.ordax_authenticate_product_device_v1(
       p_device_id, p_token_sha256),false)
  then
    return pg_catalog.jsonb_build_object('ok',false,'error','invalid_device_token');
  end if;

  return public.ordax_record_product_heartbeat_v1(
    p_device_id => p_device_id, p_online => p_online,
    p_runtime_kind => p_runtime_kind, p_agent_version => p_agent_version,
    p_capability_digest => p_capability_digest, p_force => p_force,
    p_max_concurrent_jobs => p_max_concurrent_jobs,
    p_instance_id => p_instance_id, p_catalog_digest => p_catalog_digest,
    p_desktop_session_account_authenticated => p_desktop_session_account_authenticated,
    p_desktop_session_pin_unlocked => p_desktop_session_pin_unlocked,
    p_desktop_session_subject_fingerprint => p_desktop_session_subject_fingerprint,
    p_desktop_session_attested_at => p_desktop_session_attested_at);
end;
$function$;

create function public.ordax_authenticated_product_heartbeat_v2(
  p_device_id uuid,
  p_token_sha256 text,
  p_online boolean,
  p_runtime_kind text,
  p_agent_version text,
  p_capability_digest text,
  p_force boolean,
  p_max_concurrent_jobs integer,
  p_actions text[],
  p_instance_id uuid default null,
  p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare
  v_result jsonb;
begin
  if p_device_id is null or p_token_sha256 is null
     or p_token_sha256 !~ '^[0-9a-f]{64}$'
     or not coalesce(public.ordax_authenticate_product_device_v1(
       p_device_id, p_token_sha256), false)
  then
    return pg_catalog.jsonb_build_object('ok',false,'error','invalid_device_token');
  end if;

  -- Runtime has no authority to nominate devices, clients, grants or projects.
  -- The Worker independently checks SHA256(JSON UTF-8 canonical action names).
  if p_capability_digest is null or p_capability_digest !~ '^[0-9a-f]{64}$'
    or p_actions is null or pg_catalog.cardinality(p_actions) not between 1 and 1024
    or exists (
      select 1 from pg_catalog.unnest(p_actions) as item(name)
      where item.name is null or pg_catalog.char_length(item.name) not between 1 and 160
        or item.name !~ '^[a-z][a-z0-9._-]*$'
    )
    or p_actions is distinct from array(
      select distinct_names.name
      from (select distinct item.name from pg_catalog.unnest(p_actions) as item(name))
        as distinct_names
      order by distinct_names.name collate "C"
    )
  then
    return pg_catalog.jsonb_build_object('ok',false,'error','product_capability_manifest_invalid');
  end if;

  v_result := public.ordax_record_product_heartbeat_v1(
    p_device_id => p_device_id, p_online => p_online,
    p_runtime_kind => p_runtime_kind, p_agent_version => p_agent_version,
    p_capability_digest => p_capability_digest, p_force => p_force,
    p_max_concurrent_jobs => p_max_concurrent_jobs,
    p_instance_id => p_instance_id, p_catalog_digest => p_catalog_digest,
    p_desktop_session_account_authenticated => p_desktop_session_account_authenticated,
    p_desktop_session_pin_unlocked => p_desktop_session_pin_unlocked,
    p_desktop_session_subject_fingerprint => p_desktop_session_subject_fingerprint,
    p_desktop_session_attested_at => p_desktop_session_attested_at
  );
  if v_result->>'ok' is distinct from 'true' then return v_result; end if;

  -- Stale/offline or another process's digest must never overwrite the active
  -- Runtime's reported capabilities, even on a valid Owner-enrolled device.
  update public.ordax_device_presence p
     set capability_manifest = p_actions,
         capability_manifest_digest = p_capability_digest
   where p.device_id = p_device_id and p.online = true
     and p.capability_digest = p_capability_digest
     and p.last_seen_at > pg_catalog.statement_timestamp() - interval '6 minutes';
  if not found then
    raise exception 'Runtime manifest state changed during heartbeat'
      using errcode='P4121';
  end if;
  return v_result;
end;
$function$;

revoke all on function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz) from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz) to service_role;
revoke all on function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) to ordax_edge_executor;
revoke all on function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) to ordax_edge_executor;
revoke all on function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz) from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz) to ordax_edge_executor;

comment on function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz) is 'Canonical Device presence writer. One unique superset signature preserves instance identity and optional Desktop session metadata without overload ambiguity.';
comment on function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) is 'Atomic Device heartbeat: presence and capacity commit or roll back together, using the canonical single presence signature.';
comment on function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz) is 'Authenticated Device heartbeat with token verification and canonical superset metadata. One unique signature; legacy positional calls remain supported by trailing defaults.';
comment on function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz) is 'Authenticated Device heartbeat with canonical capability manifest and canonical superset metadata. One unique signature; legacy positional calls remain supported by trailing defaults.';

do $postflight$
declare v_count integer;
begin
 select count(*) into v_count from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
 where n.nspname='public' and p.proname in ('ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2');
 if v_count<>4
   or pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)') is null
   or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
   or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
   or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)') is null
   or (select pronargdefaults from pg_catalog.pg_proc where oid=pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)'))<>7
   or (select pronargdefaults from pg_catalog.pg_proc where oid=pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)'))<>6
   or (select pronargdefaults from pg_catalog.pg_proc where oid=pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)'))<>6
   or (select pronargdefaults from pg_catalog.pg_proc where oid=pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)'))<>6
   or not has_function_privilege('service_role','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or not has_function_privilege('ordax_edge_executor','public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or not has_function_privilege('ordax_edge_executor','public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or not has_function_privilege('ordax_edge_executor','public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or has_function_privilege('anon','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or has_function_privilege('authenticated','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or has_function_privilege('service_role','public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or has_function_privilege('service_role','public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
   or has_function_privilege('service_role','public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
 then raise exception 'product-heartbeat-rpc-canonical-postflight-failed' using errcode='55000'; end if;
end;
$postflight$;

commit;
