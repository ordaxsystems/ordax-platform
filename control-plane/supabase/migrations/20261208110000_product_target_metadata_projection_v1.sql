begin;

-- Repair the target projection lost when the Desktop-instance migration
-- replaced the earlier Desktop-session projection. Keep both fields sourced
-- from the same canonical ordax_device_presence row. These values are
-- observational metadata only; grants and authorization are unchanged.

do $preflight$
declare
  v_signature oid := pg_catalog.to_regprocedure('public.ordax_list_product_targets_v1(uuid,text,text)');
begin
  if v_signature is null then
    raise exception 'product_targets_projection_function_missing' using errcode='55000';
  end if;
  if not (select p.prosecdef and 'search_path=""'=any(p.proconfig)
            from pg_catalog.pg_proc p where p.oid=v_signature) then
    raise exception 'product_targets_projection_security_contract_mismatch' using errcode='55000';
  end if;
end;
$preflight$;

create or replace function public.ordax_list_product_targets_v1(p_owner_user_id uuid, p_client_kind text, p_client_id text)
 RETURNS jsonb
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
          p.runtime_kind,p.agent_version,p.instance_id,p.catalog_digest,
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
          p.capability_digest,p.runtime_kind,p.agent_version,p.instance_id,p.catalog_digest,
          p.desktop_session_account_authenticated,p.desktop_session_pin_unlocked,
          p.desktop_session_subject_fingerprint,p.desktop_session_attested_at,c.active
      )
      select pg_catalog.jsonb_build_object(
        'ok',true,'targets',coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
          'device_id',t.device_id,'device_name',t.display_name,'device_kind',t.device_kind,
          'channel',t.channel,'runtime_kind',t.runtime_kind,'agent_version',t.agent_version,
          'instance_id',t.instance_id,'catalog_digest',t.catalog_digest,
          'desktop_session',t.desktop_session,'online',t.online,'last_seen_at',t.last_seen_at,
          'grant_groups',t.grant_groups,'runtime_capabilities',t.runtime_capabilities,
          'client_connected',t.client_connected
        ) order by t.display_name,t.device_id),'[]'::jsonb)
      ) from targets t
    )
  end;
$function$;

do $postflight$
declare
  v_signature oid := pg_catalog.to_regprocedure('public.ordax_list_product_targets_v1(uuid,text,text)');
  v_definition text;
begin
  if v_signature is null
     or not (select p.prosecdef and 'search_path=""'=any(p.proconfig)
               from pg_catalog.pg_proc p where p.oid=v_signature) then
    raise exception 'product_targets_projection_postflight_failed' using errcode='55000';
  end if;
  v_definition := pg_catalog.pg_get_functiondef(v_signature);
  if position('desktop_session' in v_definition)=0
     or position('instance_id' in v_definition)=0
     or position('catalog_digest' in v_definition)=0 then
    raise exception 'product_targets_projection_metadata_incomplete' using errcode='55000';
  end if;
  if not has_function_privilege('ordax_edge_executor',v_signature,'EXECUTE') then
    raise exception 'product_targets_projection_grant_missing' using errcode='55000';
  end if;
end;
$postflight$;

commit;
