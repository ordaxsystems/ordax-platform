-- Add exact Space-scoped grants without widening device or Project grants.
-- Rebuild the FK dependency chain atomically and preserve all persisted rows.
-- DEV migration; production cutover remains gated by the canonical release issue.

CREATE TABLE product_remote_grant_groups_v2 (
  grant_group_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  space_id TEXT REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT REFERENCES product_projects(project_id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
  client_kind TEXT NOT NULL CHECK(client_kind IN ('ordax-web','ordax-mobile','product-mcp')),
  client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 8 AND 160),
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('device','space','project')),
  profile_key TEXT NOT NULL CHECK(length(profile_key) BETWEEN 1 AND 96),
  state TEXT NOT NULL CHECK(state IN ('active','revoked')),
  approved_by_user_id TEXT NOT NULL,
  valid_until_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  github_revocation_delivery_id TEXT,
  CHECK(
    (scope_kind='device' AND space_id IS NULL AND project_id IS NULL)
    OR (scope_kind='space' AND space_id IS NOT NULL AND project_id IS NULL)
    OR (scope_kind='project' AND space_id IS NOT NULL AND project_id IS NOT NULL)
  )
);

INSERT INTO product_remote_grant_groups_v2(
  grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,
  scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,
  updated_at_ms,github_revocation_delivery_id
)
SELECT
  grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,
  scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,
  updated_at_ms,github_revocation_delivery_id
FROM product_remote_grant_groups;

CREATE TABLE product_remote_grant_capabilities_v2 (
  grant_id TEXT PRIMARY KEY,
  grant_group_id TEXT NOT NULL REFERENCES product_remote_grant_groups_v2(grant_group_id) ON DELETE CASCADE,
  capability TEXT NOT NULL CHECK(length(capability) BETWEEN 2 AND 120),
  access_mode TEXT NOT NULL CHECK(access_mode IN ('read','write')),
  UNIQUE(grant_group_id,capability,access_mode)
);

INSERT INTO product_remote_grant_capabilities_v2(grant_id,grant_group_id,capability,access_mode)
SELECT grant_id,grant_group_id,capability,access_mode
FROM product_remote_grant_capabilities;

CREATE TABLE product_action_requests_v2 (
  request_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  space_id TEXT REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT REFERENCES product_projects(project_id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
  grant_id TEXT REFERENCES product_remote_grant_capabilities_v2(grant_id) ON DELETE SET NULL,
  client_kind TEXT NOT NULL CHECK(client_kind IN ('ordax-web','ordax-mobile','product-mcp')),
  client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 8 AND 160),
  capability TEXT NOT NULL CHECK(length(capability) BETWEEN 2 AND 120),
  access_mode TEXT NOT NULL CHECK(access_mode IN ('read','write')),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND json_type(payload_json)='object'),
  payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
  idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 8 AND 128),
  effect_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK(status IN ('queued','leased','running','succeeded','failed','cancelled','expired')),
  attempt_id TEXT,
  lease_id TEXT,
  execution_epoch INTEGER NOT NULL DEFAULT 0 CHECK(execution_epoch>=0),
  agent_instance_id TEXT,
  boot_id TEXT,
  lease_expires_at_ms INTEGER,
  expires_at_ms INTEGER NOT NULL,
  report_id TEXT UNIQUE,
  result_json TEXT CHECK(result_json IS NULL OR json_valid(result_json)),
  result_sha256 TEXT CHECK(result_sha256 IS NULL OR length(result_sha256)=64),
  error_code TEXT,
  execution_runtime_kind TEXT,
  execution_agent_version TEXT,
  created_at_ms INTEGER NOT NULL,
  started_at_ms INTEGER,
  finished_at_ms INTEGER,
  result_expires_at_ms INTEGER,
  github_revocation_delivery_id TEXT,
  UNIQUE(owner_user_id,idempotency_key)
);

INSERT INTO product_action_requests_v2(
  request_id,owner_user_id,space_id,project_id,device_id,grant_id,client_kind,client_id,
  capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,
  attempt_id,lease_id,execution_epoch,agent_instance_id,boot_id,lease_expires_at_ms,
  expires_at_ms,report_id,result_json,result_sha256,error_code,execution_runtime_kind,
  execution_agent_version,created_at_ms,started_at_ms,finished_at_ms,result_expires_at_ms,
  github_revocation_delivery_id
)
SELECT
  request_id,owner_user_id,space_id,project_id,device_id,grant_id,client_kind,client_id,
  capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,
  attempt_id,lease_id,execution_epoch,agent_instance_id,boot_id,lease_expires_at_ms,
  expires_at_ms,report_id,result_json,result_sha256,error_code,execution_runtime_kind,
  execution_agent_version,created_at_ms,started_at_ms,finished_at_ms,result_expires_at_ms,
  github_revocation_delivery_id
FROM product_action_requests;

CREATE TABLE product_action_events_v2 (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES product_action_requests_v2(request_id) ON DELETE CASCADE,
  stage TEXT NOT NULL CHECK(length(stage) BETWEEN 1 AND 96),
  message TEXT CHECK(message IS NULL OR length(message)<=512),
  progress_percent INTEGER CHECK(progress_percent IS NULL OR progress_percent BETWEEN 0 AND 100),
  created_at_ms INTEGER NOT NULL
);

INSERT INTO product_action_events_v2(event_id,request_id,stage,message,progress_percent,created_at_ms)
SELECT event_id,request_id,stage,message,progress_percent,created_at_ms
FROM product_action_events;

-- This workspace table has a RESTRICT FK to grant capabilities. Rebuild it
-- in the same migration so the authority reference remains valid and intact.
CREATE TABLE ordax_workspace_resource_bindings_v2 (
  resource_id TEXT PRIMARY KEY
    CHECK(length(resource_id) BETWEEN 17 AND 169 AND resource_id GLOB 'resource_*' AND resource_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  lab_binding_id TEXT NOT NULL REFERENCES ordax_lab_project_authorities(binding_id) ON DELETE RESTRICT,
  grant_id TEXT NOT NULL REFERENCES product_remote_grant_capabilities_v2(grant_id) ON DELETE RESTRICT,
  actor_id TEXT NOT NULL
    CHECK(length(actor_id)=36 AND actor_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  workspace_session_id TEXT NOT NULL
    CHECK(length(workspace_session_id) BETWEEN 1 AND 180 AND workspace_session_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE RESTRICT
    CHECK(length(device_id)=36 AND device_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  issued_by TEXT NOT NULL DEFAULT 'trusted-runtime-picker' CHECK(issued_by='trusted-runtime-picker'),
  issued_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  CHECK(expires_at_ms > issued_at_ms AND expires_at_ms <= issued_at_ms + 86400000)
);

INSERT INTO ordax_workspace_resource_bindings_v2(
  resource_id,lab_binding_id,grant_id,actor_id,workspace_session_id,device_id,
  issued_by,issued_at_ms,expires_at_ms,revoked_at_ms
)
SELECT
  resource_id,lab_binding_id,grant_id,actor_id,workspace_session_id,device_id,
  issued_by,issued_at_ms,expires_at_ms,revoked_at_ms
FROM ordax_workspace_resource_bindings;

-- Drop dependents before their referenced tables.
DROP TABLE product_action_events;
DROP TABLE ordax_workspace_resource_bindings;
DROP TABLE product_action_requests;
DROP TABLE product_remote_grant_capabilities;
DROP TABLE product_remote_grant_groups;

ALTER TABLE product_remote_grant_groups_v2 RENAME TO product_remote_grant_groups;
ALTER TABLE product_remote_grant_capabilities_v2 RENAME TO product_remote_grant_capabilities;
ALTER TABLE product_action_requests_v2 RENAME TO product_action_requests;
ALTER TABLE product_action_events_v2 RENAME TO product_action_events;
ALTER TABLE ordax_workspace_resource_bindings_v2 RENAME TO ordax_workspace_resource_bindings;

CREATE INDEX product_remote_grants_target_idx
  ON product_remote_grant_groups(owner_user_id,client_kind,client_id,device_id,state,valid_until_ms);
CREATE INDEX product_grant_owner_profile_scope_idx
  ON product_remote_grant_groups(owner_user_id,device_id,client_kind,client_id,profile_key,space_id,project_id,state);
CREATE INDEX product_grants_forge_read_lookup_idx
  ON product_remote_grant_groups(
    owner_user_id,device_id,client_kind,client_id,profile_key,state,valid_until_ms
  )
  WHERE profile_key='forge-app-read';
CREATE INDEX product_action_forge_read_fence_idx
  ON product_action_requests(
    request_id,device_id,effect_id,attempt_id,lease_id,execution_epoch,
    agent_instance_id,boot_id,status
  )
  WHERE capability='forge.app_read' AND access_mode='read';
CREATE INDEX product_action_events_request_idx
  ON product_action_events(request_id,event_id);
CREATE INDEX product_actions_device_queue_idx
  ON product_action_requests(device_id,status,created_at_ms);
CREATE INDEX product_actions_lease_idx
  ON product_action_requests(device_id,lease_expires_at_ms)
  WHERE status IN ('leased','running');
CREATE INDEX product_actions_owner_history_idx
  ON product_action_requests(owner_user_id,client_id,device_id,created_at_ms DESC);
CREATE INDEX product_actions_result_ttl_idx
  ON product_action_requests(status,result_expires_at_ms)
  WHERE result_json IS NOT NULL;
CREATE INDEX product_action_idempotency_idx
  ON product_action_requests(owner_user_id,idempotency_key);
CREATE INDEX ordax_workspace_resource_bindings_device_idx
  ON ordax_workspace_resource_bindings(device_id,expires_at_ms);
CREATE INDEX ordax_workspace_resource_bindings_lab_idx
  ON ordax_workspace_resource_bindings(lab_binding_id,expires_at_ms);
