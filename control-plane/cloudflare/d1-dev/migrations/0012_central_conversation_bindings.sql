-- DEV-only D1 port of the central durable conversation binding (store #34-#36).
-- Source: control-plane/supabase/migrations/20261007213500_central_durable_conversation_binding_v1.sql
-- Identity remains Supabase Auth; this schema stores only the durable
-- request-to-ChatGPT-conversation binding. Only the SHA-256 of the provider
-- correlation marker is stored, never the marker itself. Times are epoch
-- milliseconds.

CREATE TABLE IF NOT EXISTS product_central_conversation_bindings (
  request_id TEXT PRIMARY KEY
    CHECK (length(request_id) = 36 AND request_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    CHECK (length(client_id) BETWEEN 8 AND 160
      AND substr(client_id, 1, 1) GLOB '[A-Za-z0-9]'
      AND client_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
  space_id TEXT REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT REFERENCES product_projects(project_id) ON DELETE CASCADE,
  conversation_id TEXT NOT NULL
    CHECK (length(conversation_id) BETWEEN 8 AND 128
      AND conversation_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  session_sha256 TEXT NOT NULL
    CHECK (length(session_sha256) = 64 AND session_sha256 NOT GLOB '*[^0-9a-f]*'),
  state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
  expires_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  CHECK ((space_id IS NULL AND project_id IS NULL) OR (space_id IS NOT NULL AND project_id IS NOT NULL)),
  CHECK ((state = 'active' AND revoked_at_ms IS NULL) OR (state = 'revoked' AND revoked_at_ms IS NOT NULL)),
  UNIQUE (owner_user_id, client_id, session_sha256),
  UNIQUE (owner_user_id, client_id, conversation_id)
);

CREATE INDEX IF NOT EXISTS product_central_binding_expiry_idx
  ON product_central_conversation_bindings(expires_at_ms) WHERE state = 'active';
