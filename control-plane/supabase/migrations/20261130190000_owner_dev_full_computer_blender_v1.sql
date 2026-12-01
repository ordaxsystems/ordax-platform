-- DEV-only Blender capability inheritance for the existing full-computer-control grant.
-- Production devices retain the dedicated device-blender-control profile.
begin;

do $preflight$
begin
  if to_regclass('public.ordax_product_devices') is null
     or to_regclass('public.ordax_remote_capability_grants') is null
     or to_regprocedure('public.ordax_replace_owner_mcp_grant_group_v1(uuid,uuid,uuid,uuid,text,text,text[],text[],timestamptz)') is null
     or not exists (select 1 from pg_roles where rolname='ordax_edge_executor')
  then
    raise exception 'owner_dev_blender_grant_preflight_failed';
  end if;
end;
$preflight$;

create or replace function public.ordax_replace_owner_mcp_grant_group_v1(
  p_owner_user_id uuid,
  p_space_id uuid,
  p_project_id uuid,
  p_device_id uuid,
  p_client_id text,
  p_profile_key text,
  p_capabilities text[],
  p_access_modes text[],
  p_valid_until timestamptz
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_channel text;
  v_capabilities text[];
  v_access_modes text[];
begin
  if p_owner_user_id is null or p_client_id is null
     or p_client_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  then
    return jsonb_build_object('ok', false, 'error', 'owner_mcp_client_invalid');
  end if;
  if not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id) then
    return jsonb_build_object('ok', false, 'error', 'product_owner_auth_ineligible');
  end if;
  if not exists (
    select 1
    from auth.oauth_consents consent
    join auth.oauth_clients client on client.id=consent.client_id and client.deleted_at is null
    where consent.user_id=p_owner_user_id
      and consent.client_id=p_client_id::uuid
      and consent.revoked_at is null
  ) then
    return jsonb_build_object('ok', false, 'error', 'product_mcp_oauth_consent_required');
  end if;

  if p_profile_key = 'full-computer-control'
     and p_space_id is null and p_project_id is null
  then
    select d.channel into v_channel
    from public.ordax_product_devices d
    where d.device_id=p_device_id
      and d.owner_user_id=p_owner_user_id
      and d.state='active';

    if not found then
      return jsonb_build_object('ok', false, 'error', 'device_not_owned');
    end if;

    -- A full-computer profile submitted by the application contains the
    -- Blender action names. Materialize those rows only for canonical DEV.
    -- On production, remove them before the generic grant writer sees them.
    select
      coalesce(array_agg(c.capability order by c.capability), '{}'::text[]),
      coalesce(array_agg(
        case
          when c.capability in (
            'computer.blender_start',
            'computer.blender_object_transform',
            'computer.blender_create_primitive',
            'computer.blender_rig_create',
            'computer.blender_material_apply',
            'computer.blender_save'
          ) then 'write'
          else c.access_mode
        end
        order by c.capability
      ), '{}'::text[])
    into v_capabilities, v_access_modes
    from (
      select item.capability, item.access_mode
      from (
        select p_capabilities[i] as capability, p_access_modes[i] as access_mode
        from generate_subscripts(p_capabilities, 1) as subscripts(i)
        where v_channel='development'
           or p_capabilities[i] not in (
             'computer.blender_status',
             'computer.blender_scene_snapshot',
             'computer.blender_object_inspect',
             'computer.blender_modeling_schema',
             'computer.blender_start',
             'computer.blender_object_transform',
             'computer.blender_create_primitive',
             'computer.blender_rig_create',
             'computer.blender_material_apply',
             'computer.blender_save'
           )
      ) item
      order by item.capability
    ) c;
  else
    v_capabilities := p_capabilities;
    v_access_modes := p_access_modes;
  end if;

  return public.ordax_replace_remote_grant_group_v1(
    p_owner_user_id,p_space_id,p_project_id,p_device_id,'product-mcp',p_client_id,
    p_profile_key,v_capabilities,v_access_modes,p_valid_until
  );
end;
$$;

revoke all on function public.ordax_replace_owner_mcp_grant_group_v1(
  uuid,uuid,uuid,uuid,text,text,text[],text[],timestamptz
) from public,anon,authenticated,service_role;
grant execute on function public.ordax_replace_owner_mcp_grant_group_v1(
  uuid,uuid,uuid,uuid,text,text,text[],text[],timestamptz
) to ordax_edge_executor;

commit;
