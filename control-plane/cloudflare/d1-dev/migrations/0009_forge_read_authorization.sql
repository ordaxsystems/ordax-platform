-- DEV D1 projection indexes for the canonical, fully fenced Forge read authorization.
-- The RPC is read-only: it resolves authority exclusively from the active action
-- row and existing Product grant/consent projections; no client-supplied identity
-- or new grant ledger is introduced.
CREATE INDEX product_action_forge_read_fence_idx
  ON product_action_requests(
    request_id,device_id,effect_id,attempt_id,lease_id,execution_epoch,
    agent_instance_id,boot_id,status
  )
  WHERE capability='forge.app_read' AND access_mode='read';

CREATE INDEX product_grants_forge_read_lookup_idx
  ON product_remote_grant_groups(
    owner_user_id,device_id,client_kind,client_id,profile_key,state,valid_until_ms
  )
  WHERE profile_key='forge-app-read';
