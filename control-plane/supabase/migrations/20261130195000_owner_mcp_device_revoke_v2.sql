-- Owner device revocation is immediate and independent of presence or DEV channel.
-- The same transaction invalidates the device credential and every app grant.
begin;

do $guard$
begin
  if to_regclass('public.ordax_product_devices') is null
     or to_regclass('public.ordax_remote_capability_grants') is null
     or to_regclass('private.ordax_product_device_credentials') is null
     or to_regprocedure('private.ordax_trusted_actor_auth_eligible_v1(uuid)') is null
     or not exists (select 1 from pg_roles where rolname='ordax_edge_executor')
  then raise exception 'owner_mcp_device_revoke_preflight_failed'; end if;
end;
$guard$;

create or replace function public.ordax_revoke_owner_product_device_v1(
  p_owner_user_id uuid,
  p_device_id uuid
) returns jsonb
language plpgsql security definer set search_path = ''
as $function$
declare
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_device public.ordax_product_devices%rowtype;
  v_grants integer := 0;
begin
  if p_owner_user_id is null or p_device_id is null
      or not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id) then
    return pg_catalog.jsonb_build_object('ok',false,'error','owner_auth_ineligible');
  end if;

  select * into v_device from public.ordax_product_devices
    where device_id=p_device_id and owner_user_id=p_owner_user_id
    for update;
  if not found then
    return pg_catalog.jsonb_build_object('ok',false,'error','owner_device_not_found');
  end if;
  if v_device.state='revoked' then
    return pg_catalog.jsonb_build_object('ok',true,'revoked',true,
      'already_revoked',true,'device_id',p_device_id);
  end if;
  if v_device.state<>'active' then
    return pg_catalog.jsonb_build_object('ok',false,'error','owner_device_not_active');
  end if;

  update public.ordax_remote_capability_grants
    set state='revoked',updated_at=v_now
    where device_id=p_device_id and owner_user_id=p_owner_user_id
      and state='active';
  get diagnostics v_grants = row_count;

  update private.ordax_product_device_credentials
    set revoked_at=v_now where device_id=p_device_id and revoked_at is null;

  update public.ordax_product_devices
    set state='revoked',updated_at=v_now
    where device_id=p_device_id and owner_user_id=p_owner_user_id;

  update public.ordax_device_presence
    set online=false,observed_at=v_now where device_id=p_device_id;

  return pg_catalog.jsonb_build_object(
    'ok',true,'revoked',true,'already_revoked',false,
    'device_id',p_device_id,'grants_revoked',v_grants
  );
end;
$function$;

revoke all on function public.ordax_revoke_owner_product_device_v1(uuid,uuid)
  from public,anon,authenticated,service_role;
grant execute on function public.ordax_revoke_owner_product_device_v1(uuid,uuid)
  to ordax_edge_executor;

drop function if exists public.ordax_retire_owner_product_device_v1(uuid,uuid);

commit;
