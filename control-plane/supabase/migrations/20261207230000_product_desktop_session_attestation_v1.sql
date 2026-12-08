begin;

-- D2: Desktop login attestation (ordax.desktop-session/1) on the device
-- presence row. The Desktop is the only producer (account session + local
-- PIN session, subject as a SHA-256 fingerprint, no PII, no credential);
-- the Runtime forwards the block in its heartbeat/presence; this migration
-- only stores it and projects it on the canonical target list. Nothing here
-- grants or revokes anything: enforcement lives behind the Worker flag
-- PRODUCT_DESKTOP_LOGIN_REQUIRED (off by default) in the attested-action
-- handler. A malformed or stale session block is stored as unknown (NULL),
-- never as a login, and never breaks presence.

alter table public.ordax_device_presence
  add column desktop_session_account_authenticated boolean,
  add column desktop_session_pin_unlocked boolean,
  add column desktop_session_subject_fingerprint text,
  add column desktop_session_attested_at timestamptz;
alter table public.ordax_device_presence
  add constraint ordax_device_presence_desktop_session_fingerprint_check
  check (desktop_session_subject_fingerprint is null
         or desktop_session_subject_fingerprint ~ '^[0-9a-f]{64}$');

-- The four heartbeat/presence functions gain the same four optional
-- parameters (DEFAULT NULL, so every existing caller keeps working) and
-- forward them. The old signatures are dropped first: CREATE OR REPLACE
-- with a different signature would leave a stale overload behind, and the
-- positional heartbeat calls would keep resolving to it.
drop function if exists public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean);
drop function if exists public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer);
drop function if exists public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer);
drop function if exists public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[]);

create or replace function public.ordax_record_product_presence_v1(
  p_device_id uuid,
  p_online boolean,
  p_runtime_kind text,
  p_agent_version text,
  p_capability_digest text,
  p_force boolean default false,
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
      desktop_session_account_authenticated, desktop_session_pin_unlocked,
      desktop_session_subject_fingerprint, desktop_session_attested_at,
      last_seen_at, observed_at
    ) values (
      p_device_id, p_online, p_runtime_kind, p_agent_version, p_capability_digest,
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
  then
    return pg_catalog.jsonb_build_object(
      'ok', false, 'error', 'product_capacity_unavailable');
  end if;

  begin
    v_recorded := public.ordax_record_product_presence_v1(
      p_device_id => p_device_id, p_online => p_online,
      p_runtime_kind => p_runtime_kind, p_agent_version => p_agent_version,
      p_capability_digest => p_capability_digest, p_force => p_force,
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

create or replace function public.ordax_list_product_targets_v1(
  p_owner_user_id uuid,p_client_kind text,p_client_id text
)
returns jsonb
language sql volatile security definer set search_path = ''
as $function$
  select case
    when not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)
      then pg_catalog.jsonb_build_object('ok',false,'error','product_owner_auth_ineligible')
    else (
      with connected as (
        select p_client_kind='product-mcp' and exists (
          select 1 from auth.oauth_consents c
          join auth.oauth_clients client on client.id=c.client_id and client.deleted_at is null
          where c.user_id=p_owner_user_id and c.client_id::text=p_client_id and c.revoked_at is null
        ) as active
      ),
      auto_connected as materialized (
        select d.device_id,
          private.ordax_resolve_product_remote_grant_v1(
            p_owner_user_id,null,null,d.device_id,p_client_kind,p_client_id,
            'product.target.read','read'
          ) as marker_grant_id
        from public.ordax_product_devices d
        cross join connected c
        where c.active and d.owner_user_id=p_owner_user_id and d.state='active'
      ),
      active as materialized (
        select g.grant_group_id,g.profile_key,g.device_id,g.space_id,g.project_id,
          g.capability,g.access_mode,g.valid_until
        from public.ordax_remote_capability_grants g
        cross join (select pg_catalog.count(*) from auto_connected) ensured
        join public.ordax_product_devices d on d.device_id=g.device_id and d.state='active'
        where g.owner_user_id=p_owner_user_id and g.client_kind=p_client_kind
          and g.client_id is not distinct from p_client_id and g.state='active'
          and (g.valid_until is null or g.valid_until>pg_catalog.statement_timestamp())
      ),
      grant_groups as (
        select a.device_id,a.grant_group_id,a.profile_key,a.space_id,a.project_id,
          max(a.valid_until) as valid_until,
          pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'capability',a.capability,'access_mode',a.access_mode
          ) order by a.capability) as capabilities
        from active a
        group by a.device_id,a.grant_group_id,a.profile_key,a.space_id,a.project_id
      ),
      eligible_devices as (
        select d.* from public.ordax_product_devices d
        cross join connected c
        where d.owner_user_id=p_owner_user_id and d.state='active'
          and (
            exists(select 1 from grant_groups gg where gg.device_id=d.device_id)
            or (
              c.active and not exists(
                select 1 from public.ordax_remote_capability_grants revoked
                 where revoked.owner_user_id=p_owner_user_id
                   and revoked.device_id=d.device_id
                   and revoked.client_kind=p_client_kind
                   and revoked.client_id is not distinct from p_client_id
                   and revoked.scope_kind='device' and revoked.space_id is null and revoked.project_id is null
                   and revoked.state='revoked'
              )
            )
          )
      ),
      targets as (
        select d.device_id,d.display_name,d.device_kind,d.channel,
          p.runtime_kind,p.agent_version,
          case when p.desktop_session_account_authenticated is null
              and p.desktop_session_pin_unlocked is null
              and p.desktop_session_subject_fingerprint is null
              and p.desktop_session_attested_at is null
            then null
            else pg_catalog.jsonb_build_object(
              'account_authenticated',p.desktop_session_account_authenticated,
              'pin_unlocked',p.desktop_session_pin_unlocked,
              'subject_fingerprint',p.desktop_session_subject_fingerprint,
              'attested_at',p.desktop_session_attested_at
            ) end as desktop_session,
          private.ordax_product_presence_online_v1(p.online,p.last_seen_at,pg_catalog.statement_timestamp()) as online,
          p.last_seen_at,
          case when private.ordax_product_presence_online_v1(
              p.online,p.last_seen_at,pg_catalog.statement_timestamp())
              and p.capability_manifest_digest=p.capability_digest
            then p.capability_manifest else null end as runtime_capabilities,
          (c.active and (exists(select 1 from grant_groups connected_grants where connected_grants.device_id=d.device_id) or not exists(select 1 from public.ordax_remote_capability_grants revoked where revoked.owner_user_id=p_owner_user_id and revoked.device_id=d.device_id and revoked.client_kind=p_client_kind and revoked.client_id is not distinct from p_client_id and revoked.scope_kind='device'
                   and revoked.space_id is null and revoked.project_id is null and revoked.scope_kind='device' and revoked.space_id is null and revoked.project_id is null
                   and revoked.state='revoked'))) as client_connected,
          coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'grant_group_id',gg.grant_group_id,'profile_key',gg.profile_key,
            'space_id',gg.space_id,'project_id',gg.project_id,
            'valid_until',gg.valid_until,'capabilities',gg.capabilities
          ) order by gg.profile_key,gg.grant_group_id)
            filter(where gg.grant_group_id is not null),'[]'::jsonb) as grant_groups
        from eligible_devices d
        cross join connected c
        left join public.ordax_device_presence p on p.device_id=d.device_id
        left join grant_groups gg on gg.device_id=d.device_id
        group by d.device_id,d.display_name,d.device_kind,d.channel,
          p.online,p.last_seen_at,p.capability_manifest,p.capability_manifest_digest,
          p.capability_digest,p.runtime_kind,p.agent_version,c.active,
          p.desktop_session_account_authenticated,p.desktop_session_pin_unlocked,
          p.desktop_session_subject_fingerprint,p.desktop_session_attested_at
      )
      select pg_catalog.jsonb_build_object(
        'ok',true,'targets',coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
          'device_id',t.device_id,'device_name',t.display_name,'device_kind',t.device_kind,
          'channel',t.channel,'runtime_kind',t.runtime_kind,'agent_version',t.agent_version,'desktop_session',t.desktop_session,'online',t.online,'last_seen_at',t.last_seen_at,
          'grant_groups',t.grant_groups,'runtime_capabilities',t.runtime_capabilities,
          'client_connected',t.client_connected
        ) order by t.display_name,t.device_id),'[]'::jsonb)
      ) from targets t
    )
  end;
$function$;

revoke all on function public.ordax_record_product_presence_v1(
  uuid, boolean, text, text, text, boolean, boolean, boolean, text, timestamptz
) from public, anon, authenticated;
grant execute on function public.ordax_record_product_presence_v1(
  uuid, boolean, text, text, text, boolean, boolean, boolean, text, timestamptz
) to service_role;

revoke all on function public.ordax_record_product_heartbeat_v1(
  uuid, boolean, text, text, text, boolean, integer, boolean, boolean, text, timestamptz
) from public, anon, authenticated, service_role, ordax_edge_executor;
grant execute on function public.ordax_record_product_heartbeat_v1(
  uuid, boolean, text, text, text, boolean, integer, boolean, boolean, text, timestamptz
) to ordax_edge_executor;
comment on function public.ordax_record_product_heartbeat_v1(
  uuid, boolean, text, text, text, boolean, integer, boolean, boolean, text, timestamptz
) is 'Atomic Device presence and attested capacity heartbeat; one SQL call after unchanged device authentication.';

revoke all on function public.ordax_authenticated_product_heartbeat_v1(
  uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz
) from public,anon,authenticated,service_role,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v1(
  uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz
) to ordax_edge_executor;
comment on function public.ordax_authenticated_product_heartbeat_v1(
  uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz
) is 'Single SQL authenticated heartbeat delegates to the canonical atomic presence and capacity function; no cached credentials.';

revoke all on function public.ordax_authenticated_product_heartbeat_v2(
  uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz
) from public,anon,authenticated,service_role,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v2(
  uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz
) to ordax_edge_executor;
comment on function public.ordax_authenticated_product_heartbeat_v2(
  uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz
) is 'One device-authenticated statement for presence, capacity and Runtime ActionRegistry availability; not grants.';

revoke all on function public.ordax_list_product_targets_v1(uuid,text,text)
  from public,anon,authenticated,service_role;
grant execute on function public.ordax_list_product_targets_v1(uuid,text,text)
  to ordax_edge_executor;

commit;
