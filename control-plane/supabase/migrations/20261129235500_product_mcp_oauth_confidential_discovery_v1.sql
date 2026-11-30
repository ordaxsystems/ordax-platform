-- OAuth consent, not the OAuth client storage class, authorizes Product MCP
-- discovery. Supabase DCR may legitimately register Claude as confidential
-- when it uses client_secret_post. Keep the same-owner active-consent check,
-- non-deleted-client check, Owner eligibility check, exact read-only grant,
-- advisory lock and executor-only ACL unchanged.
begin;

create or replace function public.ordax_authorize_product_mcp_target_discovery_v1(
  p_owner_user_id uuid,
  p_device_id uuid,
  p_oauth_client_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_client_id text;
  v_result jsonb;
begin
  if p_owner_user_id is null
     or p_device_id is null
     or p_oauth_client_id is null
  then
    return pg_catalog.jsonb_build_object(
      'ok', false,
      'error', 'product_mcp_target_grant_invalid'
    );
  end if;

  -- The Worker proves the owner bearer token. This RPC independently proves
  -- that the delegated MCP OAuth client is real, not deleted and was
  -- explicitly consented by the same owner before any Product authority is
  -- mutated.
  select c.id::text
    into v_client_id
    from auth.oauth_clients c
    join auth.oauth_consents consent
      on consent.client_id = c.id
     and consent.user_id = p_owner_user_id
     and consent.revoked_at is null
   where c.id = p_oauth_client_id
     and c.deleted_at is null
     and c.client_type::text in ('public', 'confidential')
   limit 1;

  if v_client_id is null then
    return pg_catalog.jsonb_build_object(
      'ok', false,
      'error', 'product_mcp_oauth_consent_required'
    );
  end if;

  v_result := public.ordax_replace_remote_grant_group_v1(
    p_owner_user_id,
    null,
    null,
    p_device_id,
    'product-mcp',
    v_client_id,
    'mcp-discovery',
    array['product.target.read']::text[],
    array['read']::text[],
    null
  );

  if coalesce((v_result->>'ok')::boolean, false) is not true then
    return v_result;
  end if;

  return v_result || pg_catalog.jsonb_build_object(
    'client_kind', 'product-mcp',
    'client_id', v_client_id,
    'profile_key', 'mcp-discovery',
    'capability', 'product.target.read',
    'access_mode', 'read'
  );
end;
$function$;

revoke all on function public.ordax_authorize_product_mcp_target_discovery_v1(uuid, uuid, uuid)
  from public, anon, authenticated, service_role;
grant execute on function public.ordax_authorize_product_mcp_target_discovery_v1(uuid, uuid, uuid)
  to ordax_edge_executor;

create or replace function public.ordax_ensure_product_mcp_target_discovery_v1(
  p_owner_user_id uuid,
  p_oauth_client_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_client_id text;
  v_device record;
  v_result jsonb;
  v_granted integer := 0;
  v_active_count bigint;
  v_exact_count bigint;
begin
  if p_owner_user_id is null or p_oauth_client_id is null then
    return pg_catalog.jsonb_build_object('ok', false, 'error', 'product_mcp_target_grant_invalid');
  end if;

  -- Serialize *auto-discovery* for one owner/client. Concurrent GETs must not
  -- all observe an absent grant and repeatedly rotate the same grant group.
  -- The lower-level replace RPC still owns its existing device-grant lock.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(
    'ordax-mcp-discovery-v1|' || p_owner_user_id::text || '|' || p_oauth_client_id::text
  ));

  -- Consent is checked by the SQL authority on EVERY discovery read; no
  -- cached owner/client grant survives revoked OAuth consent.
  select c.id::text
    into v_client_id
    from auth.oauth_clients c
    join auth.oauth_consents consent
      on consent.client_id = c.id
     and consent.user_id = p_owner_user_id
     and consent.revoked_at is null
   where c.id = p_oauth_client_id
     and c.deleted_at is null
     and c.client_type::text in ('public', 'confidential')
   limit 1;

  if v_client_id is null then
    return pg_catalog.jsonb_build_object('ok', false, 'error', 'product_mcp_oauth_consent_required');
  end if;

  -- The prior discovery writer called replace_remote_grant_group_v1 for
  -- every device, which checked current account eligibility on every read.
  -- Reusing a persisted read-only grant must NEVER bypass that guard when
  -- an Owner account is disabled, banned, deleted or otherwise ineligible.
  if not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id) then
    return pg_catalog.jsonb_build_object(
      'ok', false, 'error', 'product_owner_auth_ineligible'
    );
  end if;

  for v_device in
    select d.device_id
      from public.ordax_product_devices d
     where d.owner_user_id = p_owner_user_id
       and d.state = 'active'
     order by d.device_id
  loop
    -- Skip only when the WHOLE active group is exactly the canonical
    -- owner-approved, unbounded, device-scoped read grant. A mismatched,
    -- expired or extra active capability must be reconciled, never silently
    -- treated as an acceptable discovery grant.
    select count(*),
           count(*) filter (where
             g.capability = 'product.target.read'
             and g.access_mode = 'read'
             and g.scope_kind = 'device'
             and g.space_id is null
             and g.project_id is null
             and g.valid_until is null
             and g.approved_by_user_id = p_owner_user_id
           )
      into v_active_count, v_exact_count
      from public.ordax_remote_capability_grants g
     where g.owner_user_id = p_owner_user_id
       and g.device_id = v_device.device_id
       and g.client_kind = 'product-mcp'
       and g.client_id = v_client_id
       and g.profile_key = 'mcp-discovery'
       and g.space_id is null
       and g.project_id is null
       and g.state = 'active';

    if v_active_count <> 1 or v_exact_count <> 1 then
      -- Reuse the sole audited/owner-checked grant replacement RPC; NEVER
      -- hand-write grants or remove a revoked Owner/consent check.
      v_result := public.ordax_authorize_product_mcp_target_discovery_v1(
        p_owner_user_id,
        v_device.device_id,
        p_oauth_client_id
      );
      if coalesce((v_result->>'ok')::boolean, false) is not true then
        return v_result;
      end if;
    end if;

    v_granted := v_granted + 1;
  end loop;

  return pg_catalog.jsonb_build_object(
    'ok', true,
    'client_kind', 'product-mcp',
    'client_id', v_client_id,
    'capability', 'product.target.read',
    'access_mode', 'read',
    'devices_granted', v_granted
  );
end;
$function$;

revoke all on function public.ordax_ensure_product_mcp_target_discovery_v1(uuid, uuid)
  from public, anon, authenticated, service_role;
grant execute on function public.ordax_ensure_product_mcp_target_discovery_v1(uuid, uuid)
  to ordax_edge_executor;

commit;
