begin;

-- OAuth-connected MCP clients receive device-level access automatically.
-- A revoked app group is a tombstone and is never silently recreated.
create or replace function private.ordax_resolve_product_remote_grant_v1(
  p_owner_user_id uuid,p_space_id uuid,p_project_id uuid,p_device_id uuid,
  p_client_kind text,p_client_id text,p_capability text,p_access_mode text
)
returns uuid
language plpgsql volatile security definer set search_path = ''
as $function$
declare
  v_grant_id uuid;
  v_group_id uuid;
  v_scope_kind text;
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_device public.ordax_product_devices%rowtype;
begin
  if p_owner_user_id is null or p_device_id is null
      or p_client_kind is null or p_client_id is null
      or p_capability is null or p_access_mode is null or p_access_mode not in ('read','write') then
    return null;
  end if;

  select g.grant_id into v_grant_id
    from public.ordax_remote_capability_grants g
    join public.ordax_product_devices d
      on d.device_id=g.device_id and d.state='active'
    left join public.ordax_space_devices sd
      on sd.space_id=g.space_id and sd.device_id=g.device_id
    left join public.ordax_projects p
      on p.project_id=g.project_id and p.space_id=g.space_id
    left join public.ordax_device_project_bindings b
      on b.project_id=g.project_id and b.device_id=g.device_id
   where g.owner_user_id=p_owner_user_id and g.device_id=p_device_id
     and g.client_kind=p_client_kind and g.client_id is not distinct from p_client_id
     and g.capability=p_capability and g.access_mode=p_access_mode
     and g.state='active' and (g.valid_until is null or g.valid_until>v_now)
     and g.space_id is not distinct from p_space_id
     and (
       (g.scope_kind='device' and g.project_id is null and p_project_id is null
         and d.owner_user_id=p_owner_user_id)
       or
       (g.scope_kind='project' and p_space_id is not null
         and g.project_id=p_project_id and p.project_id is not null
         and sd.state='active' and sd.access_mode='execute'
         and b.state='active' and p_capability=any(b.allowed_capabilities))
     )
   order by g.valid_until desc nulls first,g.created_at desc limit 1;
  if v_grant_id is not null then return v_grant_id; end if;

  if p_client_kind<>'product-mcp'
      or not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)
      or not private.ordax_product_capability_name_valid(p_capability) then
    return null;
  end if;

  select * into v_device from public.ordax_product_devices
   where device_id=p_device_id and owner_user_id=p_owner_user_id and state='active'
   for share;
  if not found then return null; end if;

  -- Device access follows the connected OAuth app. Project access additionally
  -- requires this exact active Owner-created binding and its capability ceiling.
  if p_space_id is null and p_project_id is null then
    v_scope_kind := 'device';
  elsif p_space_id is not null and p_project_id is not null then
    if not exists (
      select 1
        from public.ordax_projects p
        join public.ordax_space_devices sd
          on sd.space_id=p.space_id and sd.device_id=p_device_id
         and sd.state='active' and sd.access_mode='execute'
        join public.ordax_device_project_bindings b
          on b.project_id=p.project_id and b.device_id=p_device_id
         and b.state='active'
       where p.project_id=p_project_id and p.space_id=p_space_id
         and p.state='active' and p_capability=any(b.allowed_capabilities)
    ) then return null; end if;
    v_scope_kind := 'project';
  else
    return null;
  end if;

  if not exists (
    select 1 from auth.oauth_consents c
    join auth.oauth_clients client on client.id=c.client_id and client.deleted_at is null
    where c.user_id=p_owner_user_id and c.client_id::text=p_client_id and c.revoked_at is null
  ) then return null; end if;

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      p_owner_user_id::text||':'||p_device_id::text||':'||p_client_id||':'||
      v_scope_kind||':'||coalesce(p_space_id::text,'')||':'||coalesce(p_project_id::text,''),0
    )
  );

  select g.grant_group_id into v_group_id
    from public.ordax_remote_capability_grants g
   where g.owner_user_id=p_owner_user_id and g.device_id=p_device_id
     and g.client_kind='product-mcp' and g.client_id=p_client_id
     and g.profile_key='mcp-connected-app' and g.scope_kind=v_scope_kind
     and g.space_id is not distinct from p_space_id
     and g.project_id is not distinct from p_project_id
     and g.state='active' and (g.valid_until is null or g.valid_until>v_now)
   order by g.created_at desc limit 1;

  if v_group_id is null and exists (
    select 1 from public.ordax_remote_capability_grants g
     where g.owner_user_id=p_owner_user_id and g.device_id=p_device_id
       and g.client_kind='product-mcp' and g.client_id=p_client_id
       and g.profile_key='mcp-connected-app' and g.scope_kind=v_scope_kind
       and g.space_id is not distinct from p_space_id
       and g.project_id is not distinct from p_project_id
       and g.state='revoked'
  ) then return null; end if;

  if v_group_id is null then
    v_group_id:=extensions.gen_random_uuid();
  elsif exists (
    select 1 from public.ordax_remote_capability_grants g
     where g.grant_group_id=v_group_id and g.capability=p_capability
  ) then return null;
  end if;

  v_grant_id:=extensions.gen_random_uuid();
  insert into public.ordax_remote_capability_grants(
    grant_id,grant_group_id,profile_key,owner_user_id,space_id,project_id,
    device_id,client_kind,client_id,capability,access_mode,state,
    approved_by_user_id,valid_until,scope_kind,created_at,updated_at
  ) values (
    v_grant_id,v_group_id,'mcp-connected-app',p_owner_user_id,p_space_id,p_project_id,
    p_device_id,'product-mcp',p_client_id,p_capability,p_access_mode,'active',
    p_owner_user_id,null,v_scope_kind,v_now,v_now
  );
  return v_grant_id;
end;
$function$;

revoke all on function private.ordax_resolve_product_remote_grant_v1(
  uuid,uuid,uuid,uuid,text,text,text,text
) from public,anon,authenticated,service_role,ordax_edge_executor;

-- Keep the same canonical target source, but expose a connected OAuth app's
-- owner's active computers even before its first capability is materialized.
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
          p.capability_digest,c.active
      )
      select pg_catalog.jsonb_build_object(
        'ok',true,'targets',coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
          'device_id',t.device_id,'device_name',t.display_name,'device_kind',t.device_kind,
          'channel',t.channel,'online',t.online,'last_seen_at',t.last_seen_at,
          'grant_groups',t.grant_groups,'runtime_capabilities',t.runtime_capabilities,
          'client_connected',t.client_connected
        ) order by t.display_name,t.device_id),'[]'::jsonb)
      ) from targets t
    )
  end;
$function$;

revoke all on function public.ordax_list_product_targets_v1(uuid,text,text)
  from public,anon,authenticated,service_role;
grant execute on function public.ordax_list_product_targets_v1(uuid,text,text)
  to ordax_edge_executor;

commit;
