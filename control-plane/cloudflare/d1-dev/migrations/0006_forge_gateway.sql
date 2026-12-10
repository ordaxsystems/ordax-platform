-- DEV-only D1 port of the Forge MCP gateway.
-- Identity remains Supabase Auth; this schema stores only operational state,
-- registered-client projections, and explicit consent/grant state.
CREATE TABLE product_forge_instances (
  instance_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 160 AND display_name=trim(display_name)),
  app_version TEXT NOT NULL CHECK(length(app_version) BETWEEN 1 AND 80 AND app_version=trim(app_version)),
  catalog_json TEXT NOT NULL CHECK(json_valid(catalog_json) AND json_type(catalog_json)='array' AND json_array_length(catalog_json) BETWEEN 1 AND 128),
  catalog_digest TEXT NOT NULL CHECK(length(catalog_digest)=64 AND catalog_digest NOT GLOB '*[^0-9a-f]*'),
  reported_online INTEGER NOT NULL DEFAULT 0 CHECK(reported_online IN (0,1)),
  last_seen_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
);
CREATE INDEX product_forge_instances_owner_idx ON product_forge_instances(owner_user_id,created_at_ms);
CREATE INDEX product_forge_instances_live_idx ON product_forge_instances(owner_user_id,last_seen_at_ms) WHERE revoked_at_ms IS NULL;

CREATE TABLE product_forge_mcp_bindings (
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  instance_id TEXT NOT NULL REFERENCES product_forge_instances(instance_id) ON DELETE CASCADE,
  bound_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  PRIMARY KEY(owner_user_id,client_id),
  CHECK(length(client_id)=36 AND client_id=lower(client_id))
);
CREATE INDEX product_forge_bindings_instance_idx ON product_forge_mcp_bindings(instance_id) WHERE revoked_at_ms IS NULL;

CREATE TABLE product_forge_action_requests (
  request_id TEXT PRIMARY KEY,
  effect_id TEXT NOT NULL UNIQUE,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  instance_id TEXT NOT NULL REFERENCES product_forge_instances(instance_id) ON DELETE CASCADE,
  tool_name TEXT NOT NULL CHECK(length(tool_name) BETWEEN 1 AND 120 AND tool_name GLOB 'forge_[a-z0-9_]*'),
  access_mode TEXT NOT NULL CHECK(access_mode IN ('read','write')),
  arguments_json TEXT NOT NULL CHECK(json_valid(arguments_json) AND json_type(arguments_json)='object'),
  idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 16 AND 180),
  status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','leased','running','succeeded','failed','cancelled','expired')),
  attempt_id TEXT,
  lease_id TEXT,
  agent_instance_id TEXT,
  boot_id TEXT,
  lease_expires_at_ms INTEGER,
  expires_at_ms INTEGER NOT NULL,
  result_json TEXT CHECK(result_json IS NULL OR json_valid(result_json)),
  error_code TEXT,
  created_at_ms INTEGER NOT NULL,
  started_at_ms INTEGER,
  finished_at_ms INTEGER,
  UNIQUE(owner_user_id,client_id,idempotency_key)
);
CREATE INDEX product_forge_action_claim_idx ON product_forge_action_requests(instance_id,status,created_at_ms) WHERE status IN ('queued','leased','running');
CREATE INDEX product_forge_action_owner_idx ON product_forge_action_requests(owner_user_id,client_id,created_at_ms DESC);
