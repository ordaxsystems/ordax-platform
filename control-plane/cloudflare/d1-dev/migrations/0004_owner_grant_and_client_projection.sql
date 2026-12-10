-- Owner grant administration needs the same canonical Space membership
-- boundary as the existing Product grant resolver, plus the OAuth metadata
-- fields projected by the Owner MCP authority read.
ALTER TABLE product_oauth_clients ADD COLUMN client_name TEXT;
ALTER TABLE product_oauth_clients ADD COLUMN client_uri TEXT;
ALTER TABLE product_client_consents
  ADD COLUMN scopes_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(scopes_json));

CREATE TABLE product_space_members (
  space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('owner','admin','member','viewer')),
  state TEXT NOT NULL CHECK(state IN ('active','suspended')),
  PRIMARY KEY(space_id,user_id)
);

CREATE INDEX product_space_members_admin_idx
  ON product_space_members(space_id,user_id,state,role);
CREATE INDEX product_grant_owner_profile_scope_idx
  ON product_remote_grant_groups(owner_user_id,device_id,client_kind,client_id,profile_key,space_id,project_id,state);
CREATE INDEX product_action_idempotency_idx
  ON product_action_requests(owner_user_id,idempotency_key);
