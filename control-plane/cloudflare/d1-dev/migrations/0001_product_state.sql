-- D1-only development schema baseline exported from ordax-product-state.
-- This baseline is isolated from the canonical production MCP release.
-- Apply only to a fresh development D1 database.

CREATE TABLE product_owners (
 owner_user_id TEXT PRIMARY KEY,
 issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 8 AND 512),
 subject_id TEXT NOT NULL CHECK(length(subject_id) BETWEEN 1 AND 200),
 state TEXT NOT NULL CHECK(state IN ('active','suspended','revoked')),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 UNIQUE(issuer,subject_id)
);

CREATE TABLE product_devices (
 device_id TEXT PRIMARY KEY,
 owner_user_id TEXT REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 160),
 device_kind TEXT NOT NULL CHECK(device_kind IN ('desktop','laptop','mobile','server','other')),
 channel TEXT NOT NULL CHECK(channel IN ('stable','development')),
 state TEXT NOT NULL CHECK(state IN ('pending_owner','active','revoked','retired')),
 token_sha256 TEXT NOT NULL CHECK(length(token_sha256)=64 AND token_sha256 NOT GLOB '*[^0-9a-f]*'),
 machine_binding_sha256 TEXT CHECK(machine_binding_sha256 IS NULL OR (length(machine_binding_sha256)=64 AND machine_binding_sha256 NOT GLOB '*[^0-9a-f]*')),
 instance_id TEXT,
 catalog_digest TEXT,
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 CHECK((state='pending_owner' AND owner_user_id IS NULL) OR (state<>'pending_owner' AND owner_user_id IS NOT NULL))
);

CREATE TABLE product_spaces (
 space_id TEXT PRIMARY KEY,
 owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 160),
 state TEXT NOT NULL CHECK(state IN ('active','suspended','archived')),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL
);

CREATE TABLE product_projects (
 project_id TEXT PRIMARY KEY,
 space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
 owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 180),
 state TEXT NOT NULL CHECK(state IN ('active','suspended','archived')),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL
);

CREATE TABLE product_remote_grant_groups (
 grant_group_id TEXT PRIMARY KEY,
 owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 space_id TEXT REFERENCES product_spaces(space_id) ON DELETE CASCADE,
 project_id TEXT REFERENCES product_projects(project_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
 client_kind TEXT NOT NULL CHECK(client_kind IN ('ordax-web','ordax-mobile','product-mcp')),
 client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 8 AND 160),
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('device','project')),
 profile_key TEXT NOT NULL CHECK(length(profile_key) BETWEEN 1 AND 96),
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 approved_by_user_id TEXT NOT NULL,
 valid_until_ms INTEGER,
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 CHECK((scope_kind='device' AND space_id IS NULL AND project_id IS NULL) OR (scope_kind='project' AND space_id IS NOT NULL AND project_id IS NOT NULL))
);

CREATE TABLE product_remote_grant_capabilities (
 grant_id TEXT PRIMARY KEY,
 grant_group_id TEXT NOT NULL REFERENCES product_remote_grant_groups(grant_group_id) ON DELETE CASCADE,
 capability TEXT NOT NULL CHECK(length(capability) BETWEEN 2 AND 120),
 access_mode TEXT NOT NULL CHECK(access_mode IN ('read','write')),
 UNIQUE(grant_group_id,capability,access_mode)
);

CREATE TABLE product_client_consents (
 owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 client_kind TEXT NOT NULL CHECK(client_kind IN ('ordax-web','ordax-mobile','product-mcp')),
 client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 8 AND 160),
 consent_state TEXT NOT NULL CHECK(consent_state IN ('active','revoked')),
 granted_at_ms INTEGER NOT NULL,
 revoked_at_ms INTEGER,
 PRIMARY KEY(owner_user_id,client_kind,client_id)
);

CREATE TABLE product_space_devices (
 space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 access_mode TEXT NOT NULL CHECK(access_mode IN ('observe','execute')),
 created_at_ms INTEGER NOT NULL,
 PRIMARY KEY(space_id,device_id)
);

CREATE TABLE product_project_device_bindings (
 project_id TEXT NOT NULL REFERENCES product_projects(project_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 allowed_capabilities_json TEXT NOT NULL CHECK(json_valid(allowed_capabilities_json)),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 PRIMARY KEY(project_id,device_id)
);

CREATE TABLE product_device_presence (
 device_id TEXT PRIMARY KEY REFERENCES product_devices(device_id) ON DELETE CASCADE,
 online INTEGER NOT NULL DEFAULT 0 CHECK(online IN (0,1)),
 last_seen_at_ms INTEGER,
 runtime_kind TEXT,
 agent_version TEXT,
 capability_digest TEXT,
 capabilities_json TEXT CHECK(capabilities_json IS NULL OR json_valid(capabilities_json)),
 max_concurrent_jobs INTEGER NOT NULL DEFAULT 1 CHECK(max_concurrent_jobs BETWEEN 1 AND 64),
 instance_id TEXT,
 catalog_digest TEXT,
 desktop_session_json TEXT CHECK(desktop_session_json IS NULL OR json_valid(desktop_session_json)),
 updated_at_ms INTEGER NOT NULL
);

CREATE TABLE product_device_rebind_challenges (
 challenge_id TEXT PRIMARY KEY,
 device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
 code_sha256 TEXT NOT NULL CHECK(length(code_sha256)=64),
 requested_at_ms INTEGER NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 used_at_ms INTEGER,
 confirmed_by_user_id TEXT REFERENCES product_owners(owner_user_id) ON DELETE CASCADE
);

CREATE TABLE product_action_requests (
 request_id TEXT PRIMARY KEY,
 owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
 space_id TEXT REFERENCES product_spaces(space_id) ON DELETE CASCADE,
 project_id TEXT REFERENCES product_projects(project_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
 grant_id TEXT REFERENCES product_remote_grant_capabilities(grant_id) ON DELETE SET NULL,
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
 UNIQUE(owner_user_id,idempotency_key)
);

CREATE TABLE product_action_events (
 event_id INTEGER PRIMARY KEY AUTOINCREMENT,
 request_id TEXT NOT NULL REFERENCES product_action_requests(request_id) ON DELETE CASCADE,
 stage TEXT NOT NULL CHECK(length(stage) BETWEEN 1 AND 96),
 message TEXT CHECK(message IS NULL OR length(message)<=512),
 progress_percent INTEGER CHECK(progress_percent IS NULL OR progress_percent BETWEEN 0 AND 100),
 created_at_ms INTEGER NOT NULL
);

CREATE TABLE product_action_audit (
 audit_id TEXT PRIMARY KEY,
 request_id TEXT,
 owner_user_id TEXT,
 space_id TEXT,
 project_id TEXT,
 device_id TEXT,
 grant_id TEXT,
 client_kind TEXT,
 client_id TEXT,
 capability TEXT,
 access_mode TEXT,
 phase TEXT NOT NULL CHECK(phase IN ('decision','result')),
 decision TEXT NOT NULL CHECK(decision IN ('allow','deny')),
 reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 160),
 result_ok INTEGER CHECK(result_ok IS NULL OR result_ok IN (0,1)),
 created_at_ms INTEGER NOT NULL
);

CREATE INDEX product_action_audit_owner_idx
 ON product_action_audit(owner_user_id,created_at_ms DESC);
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
CREATE INDEX product_device_rebind_pending_idx
 ON product_device_rebind_challenges(device_id,expires_at_ms)
 WHERE used_at_ms IS NULL;
CREATE UNIQUE INDEX product_devices_token_sha256_uq
 ON product_devices(token_sha256);
CREATE INDEX product_remote_grants_target_idx
 ON product_remote_grant_groups(owner_user_id,client_kind,client_id,device_id,state,valid_until_ms);
