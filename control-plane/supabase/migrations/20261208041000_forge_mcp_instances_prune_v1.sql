begin;

-- Pruning only ever removes stale registrations of the authenticated
-- account. A bound instance, a live instance and one with pending
-- actions for this exact OAuth client are never pruned. Removal is a
-- soft revoke: the row stays for audit and the UUID never reappears
-- in forge_instances_list. Only the account owner reaches this
-- function: the caller identity comes from the JWT, never from input.
create or replace function public.ordax_prune_forge_mcp_instances_v1(
  p_owner_user_id uuid,
  p_client_id text,
  p_instance_id uuid,
  p_older_than_seconds integer
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_bound uuid;
  v_now timestamptz := pg_catalog.clock_timestamp();
  v_total integer := 0;
  v_pruned uuid[] := '{}';
  v_skipped jsonb := '[]'::jsonb;
  v_target record;
begin
  if p_owner_user_id is null or p_client_id is null
     or p_client_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     or not private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)
     or not private.ordax_forge_oauth_client_authorized_v1(p_owner_user_id,p_client_id)
  then
    return jsonb_build_object('ok',false,'error','forge_mcp_authorization_required');
  end if;
  -- Exactly one mode: a single instance, or every instance last seen
  -- longer than the given age ago. The age floor (1h) keeps a recent
  -- heartbeat (75s online window) far outside any prune batch.
  if (p_instance_id is null) = (p_older_than_seconds is null)
     or (p_older_than_seconds is not null
         and (p_older_than_seconds < 3600 or p_older_than_seconds > 31536000))
  then
    return jsonb_build_object('ok',false,'error','forge_instance_prune_invalid');
  end if;

  select b.instance_id into v_bound
  from private.ordax_forge_mcp_bindings b
  where b.owner_user_id=p_owner_user_id and b.client_id=p_client_id
    and b.revoked_at is null;

  if p_instance_id is not null then
    select i.instance_id,i.reported_online,i.last_seen_at into v_target
    from private.ordax_forge_instances i
    where i.instance_id=p_instance_id
      and i.owner_user_id=p_owner_user_id and i.revoked_at is null;
    if v_target is null then
      return jsonb_build_object('ok',false,'error','forge_instance_prune_not_found');
    end if;
    if v_target.instance_id is not distinct from v_bound then
      return jsonb_build_object('ok',false,'error','forge_instance_prune_bound');
    end if;
    if v_target.reported_online
       and v_target.last_seen_at is not null
       and v_target.last_seen_at >= v_now - interval '75 seconds'
       and v_target.last_seen_at <= v_now + interval '15 seconds'
    then
      return jsonb_build_object('ok',false,'error','forge_instance_prune_online');
    end if;
    if exists (
      select 1 from private.ordax_forge_action_requests a
      where a.owner_user_id=p_owner_user_id and a.client_id=p_client_id
        and a.instance_id=p_instance_id
        and a.status in ('queued','leased','running')
        and a.expires_at>v_now
    ) then
      return jsonb_build_object('ok',false,'error','forge_instance_prune_pending_actions');
    end if;
    update private.ordax_forge_instances
       set revoked_at=v_now
     where instance_id=p_instance_id
       and owner_user_id=p_owner_user_id and revoked_at is null;
    return jsonb_build_object('ok',true,'bound_instance_id',v_bound,
      'pruned',jsonb_build_array(p_instance_id),'skipped','[]'::jsonb,
      'pruned_count',1,'truncated',false);
  end if;

  -- Bulk mode: oldest first, at most 32 candidates per call, like the
  -- list cap, so one call can never wipe an unbounded registration set.
  select count(*)::integer into v_total
  from private.ordax_forge_instances i
  where i.owner_user_id=p_owner_user_id and i.revoked_at is null
    and (i.last_seen_at is null
         or i.last_seen_at < v_now - p_older_than_seconds * interval '1 second');

  for v_target in
    select i.instance_id
    from private.ordax_forge_instances i
    where i.owner_user_id=p_owner_user_id and i.revoked_at is null
      and (i.last_seen_at is null
           or i.last_seen_at < v_now - p_older_than_seconds * interval '1 second')
    order by i.last_seen_at asc nulls first,i.instance_id
    limit 32
  loop
    if v_target.instance_id is not distinct from v_bound then
      v_skipped := v_skipped || jsonb_build_object(
        'instance_id',v_target.instance_id,'reason','bound');
    elsif exists (
      select 1 from private.ordax_forge_action_requests a
      where a.owner_user_id=p_owner_user_id and a.client_id=p_client_id
        and a.instance_id=v_target.instance_id
        and a.status in ('queued','leased','running')
        and a.expires_at>v_now
    ) then
      v_skipped := v_skipped || jsonb_build_object(
        'instance_id',v_target.instance_id,'reason','pending_actions');
    else
      update private.ordax_forge_instances
         set revoked_at=v_now
       where instance_id=v_target.instance_id
         and owner_user_id=p_owner_user_id and revoked_at is null;
      v_pruned := v_pruned || v_target.instance_id;
    end if;
  end loop;

  return jsonb_build_object('ok',true,'bound_instance_id',v_bound,
    'pruned',to_jsonb(v_pruned),'skipped',v_skipped,
    'pruned_count',coalesce(array_length(v_pruned,1),0),
    'truncated',v_total>32);
end;
$$;

revoke all on function public.ordax_prune_forge_mcp_instances_v1(uuid,text,uuid,integer)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;

-- Same dispatcher as 20261123100000, plus the mcp_instances_prune
-- operation. No other operation changes.
create or replace function public.ordax_forge_http_rpc_v1(
  p_operation text,
  p_payload jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_native boolean;
  v_identity jsonb;
  v_owner uuid;
  v_client text;
  v_started boolean;
  v_renewed timestamptz;
begin
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    return jsonb_build_object('ok',false,'error','forge_http_payload_invalid');
  end if;

  v_native := p_operation in (
    'native_register','native_presence','native_claim',
    'native_start','native_renew','native_report'
  );
  if p_operation not in (
    'mcp_resolve','mcp_instances_list','mcp_instance_select','mcp_instances_prune','mcp_enqueue','mcp_get',
    'native_register','native_presence','native_claim',
    'native_start','native_renew','native_report'
  ) then
    return jsonb_build_object('ok',false,'error','forge_http_operation_invalid');
  end if;

  v_identity := private.ordax_forge_http_identity_v1(v_native);
  if coalesce((v_identity->>'ok')::boolean,false) is not true then
    return v_identity;
  end if;
  v_owner := (v_identity->>'owner_user_id')::uuid;
  v_client := v_identity->>'client_id';

  if p_operation='mcp_resolve' then
    return public.ordax_resolve_forge_mcp_instance_v1(v_owner,v_client);
  elsif p_operation='mcp_instances_list' then
    if p_payload <> '{}'::jsonb then
      return jsonb_build_object('ok',false,'error','forge_http_payload_invalid');
    end if;
    return public.ordax_list_forge_mcp_instances_v1(v_owner,v_client);
  elsif p_operation='mcp_instance_select' then
    if p_payload is null
       or jsonb_typeof(p_payload) <> 'object'
       or (select count(*) from jsonb_object_keys(p_payload)) <> 2
       or not p_payload ? 'target_instance_id'
       or not p_payload ? 'expected_instance_id'
    then
      return jsonb_build_object('ok',false,'error','forge_http_payload_invalid');
    end if;
    return public.ordax_select_forge_mcp_instance_v1(
      v_owner,v_client,
      (p_payload->>'target_instance_id')::uuid,
      (p_payload->>'expected_instance_id')::uuid
    );
  elsif p_operation='mcp_instances_prune' then
    if p_payload is null
       or jsonb_typeof(p_payload) <> 'object'
       or (select count(*) from jsonb_object_keys(p_payload)) < 1
       or (select count(*) from jsonb_object_keys(p_payload)) > 2
       or (select bool_or(k not in ('instance_id','older_than_seconds'))
           from jsonb_object_keys(p_payload) k)
       or (p_payload ? 'instance_id' and p_payload ? 'older_than_seconds')
    then
      return jsonb_build_object('ok',false,'error','forge_http_payload_invalid');
    end if;
    return public.ordax_prune_forge_mcp_instances_v1(
      v_owner,v_client,
      (p_payload->>'instance_id')::uuid,
      (p_payload->>'older_than_seconds')::integer
    );
  elsif p_operation='mcp_enqueue' then
    return public.ordax_enqueue_forge_action_v1(
      v_owner,v_client,
      (p_payload->>'instance_id')::uuid,
      p_payload->>'tool_name',
      p_payload->>'access_mode',
      p_payload->'arguments',
      p_payload->>'idempotency_key',
      (p_payload->>'expires_at')::timestamptz
    );
  elsif p_operation='mcp_get' then
    return public.ordax_get_forge_action_v1(
      v_owner,v_client,(p_payload->>'request_id')::uuid
    );
  elsif p_operation='native_register' then
    return public.ordax_register_forge_instance_v1(
      v_owner,
      (p_payload->>'instance_id')::uuid,
      p_payload->>'display_name',
      p_payload->>'app_version',
      p_payload->'catalog',
      p_payload->>'catalog_digest'
    );
  elsif p_operation='native_presence' then
    return public.ordax_update_forge_presence_v1(
      v_owner,
      (p_payload->>'instance_id')::uuid,
      (p_payload->>'online')::boolean,
      p_payload->>'app_version',
      p_payload->'catalog',
      p_payload->>'catalog_digest'
    );
  elsif p_operation='native_claim' then
    return public.ordax_claim_forge_action_v1(
      v_owner,
      (p_payload->>'instance_id')::uuid,
      (p_payload->>'agent_instance_id')::uuid,
      p_payload->>'boot_id'
    );
  elsif p_operation='native_start' then
    v_started := public.ordax_start_forge_action_v1(
      v_owner,
      (p_payload->>'instance_id')::uuid,
      (p_payload->>'request_id')::uuid,
      (p_payload->>'attempt_id')::uuid,
      (p_payload->>'lease_id')::uuid,
      (p_payload->>'agent_instance_id')::uuid,
      p_payload->>'boot_id'
    );
    return jsonb_build_object('ok',v_started);
  elsif p_operation='native_renew' then
    v_renewed := public.ordax_renew_forge_action_v1(
      v_owner,
      (p_payload->>'instance_id')::uuid,
      (p_payload->>'request_id')::uuid,
      (p_payload->>'attempt_id')::uuid,
      (p_payload->>'lease_id')::uuid,
      (p_payload->>'agent_instance_id')::uuid,
      p_payload->>'boot_id'
    );
    return jsonb_build_object(
      'ok',v_renewed is not null,
      'lease_expires_at',v_renewed
    );
  end if;

  return public.ordax_report_forge_action_v1(
    v_owner,
    (p_payload->>'instance_id')::uuid,
    (p_payload->>'request_id')::uuid,
    (p_payload->>'attempt_id')::uuid,
    (p_payload->>'lease_id')::uuid,
    (p_payload->>'agent_instance_id')::uuid,
    p_payload->>'boot_id',
    (p_payload->>'succeeded')::boolean,
    p_payload->'result',
    nullif(p_payload->>'error_code','')
  );
exception
  when invalid_text_representation or datetime_field_overflow or numeric_value_out_of_range then
    return jsonb_build_object('ok',false,'error','forge_http_payload_invalid');
end;
$$;

revoke all on function public.ordax_forge_http_rpc_v1(text,jsonb)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_forge_http_rpc_v1(text,jsonb)
  to authenticated;

commit;
