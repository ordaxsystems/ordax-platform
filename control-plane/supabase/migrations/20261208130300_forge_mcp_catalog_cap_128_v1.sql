-- Forge MCP catalog budget 64 -> 128 (SQL layer).
--
-- Incident 2026-12-08: the Forge Host publishes a 65-tool remote catalog
-- (61 tools + schedule_create/list/delete from Forge #108 and
-- work_plan_claim from Forge #109), digest 1bcb352b.... The Cloudflare
-- adapter (FORGE_REMOTE_CATALOG_MAX_TOOLS) and the Forge client
-- (FORGE_REMOTE_MCP_MAX_TOOLS) were both raised 96 -> 128, but the
-- Supabase layer still capped the catalog at 64 in three places, so every
-- register failed with forge_instance_registration_invalid and every
-- presence heartbeat failed with forge_presence_invalid, leaving the
-- instance offline at the gateway while the Host itself was healthy.
-- This migration raises the cap to 128 in all three places so the three
-- layers agree again: adapter 128, Forge client 128, Supabase 128.
--
-- No signature changes: both functions keep their argument lists, so the
-- ordax_forge_http_rpc_v1 dispatcher needs no update and existing grants
-- are preserved by CREATE OR REPLACE FUNCTION.

begin;

-- The table CHECK would reject the same 65..128-tool catalogs the
-- functions now accept, so raise it first. Existing rows hold at most 64
-- tools, so the new (looser) constraint validates cleanly.
alter table if exists private.ordax_forge_instances
  drop constraint if exists ordax_forge_instance_catalog_chk;
alter table if exists private.ordax_forge_instances
  add constraint ordax_forge_instance_catalog_chk check (
    jsonb_typeof(catalog) = 'array' and jsonb_array_length(catalog) between 1 and 128
  );

create or replace function public.ordax_register_forge_instance_v1(
  p_owner_user_id uuid,
  p_instance_id uuid,
  p_display_name text,
  p_app_version text,
  p_catalog jsonb,
  p_catalog_digest text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_existing private.ordax_forge_instances%rowtype;
  v_now timestamptz := pg_catalog.clock_timestamp();
begin
  if not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)
     or p_instance_id is null
     or p_display_name is null or char_length(p_display_name) not between 1 and 160
     or p_display_name <> btrim(p_display_name)
     or p_app_version is null or char_length(p_app_version) not between 1 and 80
     or p_app_version <> btrim(p_app_version)
     or p_catalog is null or jsonb_typeof(p_catalog) <> 'array'
     or jsonb_array_length(p_catalog) not between 1 and 128
     or p_catalog_digest !~ '^[0-9a-f]{64}$'
  then
    return jsonb_build_object('ok',false,'error','forge_instance_registration_invalid');
  end if;

  select * into v_existing
  from private.ordax_forge_instances
  where instance_id = p_instance_id
  for update;

  if found then
    if v_existing.owner_user_id <> p_owner_user_id then
      return jsonb_build_object('ok',false,'error','forge_instance_owner_mismatch');
    end if;
    if v_existing.revoked_at is not null then
      return jsonb_build_object('ok',false,'error','forge_instance_revoked');
    end if;
    update private.ordax_forge_instances
    set display_name=p_display_name, app_version=p_app_version,
        catalog=p_catalog, catalog_digest=p_catalog_digest,
        reported_online=true, last_seen_at=v_now, updated_at=v_now
    where instance_id=p_instance_id;
  else
    insert into private.ordax_forge_instances(
      instance_id,owner_user_id,display_name,app_version,catalog,catalog_digest,
      reported_online,last_seen_at,created_at,updated_at
    ) values(
      p_instance_id,p_owner_user_id,p_display_name,p_app_version,p_catalog,p_catalog_digest,
      true,v_now,v_now,v_now
    );
  end if;

  return jsonb_build_object(
    'ok',true,'instance_id',p_instance_id,'registered',true,'last_seen_at',v_now
  );
end;
$$;

create or replace function public.ordax_update_forge_presence_v1(
  p_owner_user_id uuid,
  p_instance_id uuid,
  p_online boolean,
  p_app_version text,
  p_catalog jsonb,
  p_catalog_digest text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_updated integer;
begin
  if not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)
     or p_instance_id is null
     or p_online is null
     or p_app_version is null or char_length(p_app_version) not between 1 and 80
     or p_app_version <> btrim(p_app_version)
     or p_catalog is null or jsonb_typeof(p_catalog) <> 'array'
     or jsonb_array_length(p_catalog) not between 1 and 128
     or p_catalog_digest !~ '^[0-9a-f]{64}$'
  then
    return jsonb_build_object('ok',false,'error','forge_presence_invalid');
  end if;

  update private.ordax_forge_instances
  set reported_online=p_online, app_version=p_app_version,
      catalog=p_catalog, catalog_digest=p_catalog_digest,
      last_seen_at=v_now, updated_at=v_now
  where instance_id=p_instance_id
    and owner_user_id=p_owner_user_id
    and revoked_at is null;

  get diagnostics v_updated = row_count;
  if v_updated <> 1 then
    return jsonb_build_object('ok',false,'error','forge_instance_not_found');
  end if;

  return jsonb_build_object('ok',true,'instance_id',p_instance_id,
    'online',p_online,'last_seen_at',v_now);
end;
$$;

commit;
