begin;

-- Expose the Runtime identity the device heartbeat already stores in
-- ordax_device_presence (runtime_kind, agent_version) on the canonical
-- target list. No new column, no new authority, no grant change: the
-- presence writer (ordax_record_product_presence_v1) is the single source
-- of truth and this function only projects two of its columns.
-- boot_id / agent_instance_id are intentionally NOT projected here: they
-- are per-action-execution identity on the action-jobs table, not
-- per-device state, so there is no device-level value to project.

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
          p.capability_digest,p.runtime_kind,p.agent_version,c.active
      )
      select pg_catalog.jsonb_build_object(
        'ok',true,'targets',coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
          'device_id',t.device_id,'device_name',t.display_name,'device_kind',t.device_kind,
          'channel',t.channel,'runtime_kind',t.runtime_kind,'agent_version',t.agent_version,'online',t.online,'last_seen_at',t.last_seen_at,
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