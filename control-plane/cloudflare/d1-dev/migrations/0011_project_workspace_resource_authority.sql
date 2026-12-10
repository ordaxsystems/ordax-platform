-- DEV-only D1 port of the project workspace resource authority (store #12-#15).
-- Source: control-plane/supabase/proposals/project_workspace_resource_authority_v1.sql
-- (proposal only; it was never a Supabase migration). Identity remains Supabase
-- Auth; this schema stores only the lab authority, the Owner intents and the
-- resource bindings. Times are epoch milliseconds.
--
-- D1 mappings (the proposal's Postgres tables have no D1 counterpart yet):
-- * The parent grant is the already-ported projection from migration 0001:
--   product_remote_grant_groups (scope_kind='project',
--   profile_key='project-workspace-read', state='active') joined to
--   product_remote_grant_capabilities (capability='workspace.project_snapshot',
--   access_mode='read'). The grant id is product_remote_grant_capabilities.grant_id.
-- * The proposal's grant FK becomes a FK to
--   product_remote_grant_capabilities(grant_id) ON DELETE RESTRICT.
-- * The proposal's ordax_accounts / ordax_projects FKs become the D1
--   product_owners / product_spaces / product_projects FKs used by migration 0008.
-- * The live PostgreSQL check could not be run (Supabase :5432 ECONNREFUSED);
--   nothing here is inferred from the live database.

CREATE TABLE ordax_lab_project_authorities (
  binding_id TEXT PRIMARY KEY
    CHECK(length(binding_id)=36 AND binding_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    CHECK(length(client_id)=36 AND client_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  lab_project_id TEXT NOT NULL
    CHECK(length(lab_project_id) BETWEEN 1 AND 180 AND lab_project_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES product_projects(project_id) ON DELETE CASCADE,
  created_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  UNIQUE(owner_user_id, client_id, lab_project_id)
);

CREATE TABLE ordax_workspace_resource_bindings (
  resource_id TEXT PRIMARY KEY
    CHECK(length(resource_id) BETWEEN 17 AND 169 AND resource_id GLOB 'resource_*' AND resource_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  lab_binding_id TEXT NOT NULL REFERENCES ordax_lab_project_authorities(binding_id) ON DELETE RESTRICT,
  grant_id TEXT NOT NULL REFERENCES product_remote_grant_capabilities(grant_id) ON DELETE RESTRICT,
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

CREATE INDEX ordax_workspace_resource_bindings_lab_idx
  ON ordax_workspace_resource_bindings(lab_binding_id, expires_at_ms);
CREATE INDEX ordax_workspace_resource_bindings_device_idx
  ON ordax_workspace_resource_bindings(device_id, expires_at_ms);

CREATE TABLE ordax_workspace_owner_intents (
  intent_id TEXT PRIMARY KEY
    CHECK(length(intent_id)=36 AND intent_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    CHECK(length(client_id)=36 AND client_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  lab_project_id TEXT NOT NULL
    CHECK(length(lab_project_id) BETWEEN 1 AND 180 AND lab_project_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES product_projects(project_id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL
    CHECK(length(actor_id)=36 AND actor_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  workspace_session_id TEXT NOT NULL
    CHECK(length(workspace_session_id) BETWEEN 1 AND 180 AND workspace_session_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE RESTRICT
    CHECK(length(device_id)=36 AND device_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  resource_id TEXT NOT NULL UNIQUE
    CHECK(length(resource_id) BETWEEN 17 AND 169 AND resource_id GLOB 'resource_*' AND resource_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  approved_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  revoked_at_ms INTEGER,
  CHECK(expires_at_ms > approved_at_ms AND expires_at_ms <= approved_at_ms + 300000)
);

CREATE INDEX ordax_workspace_owner_intents_resource_idx
  ON ordax_workspace_owner_intents(resource_id);
CREATE INDEX ordax_workspace_owner_intents_device_idx
  ON ordax_workspace_owner_intents(device_id, approved_at_ms);
