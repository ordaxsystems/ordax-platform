-- DEV-only D1 port of the canonical GitHub App authorization and revocation authority.
-- OAuth/provider verification remains server-side in product_owner_github_authorization.ts;
-- webhook HMAC verification remains server-side in product_github_webhook.ts.
-- This migration stores only verified provider identities and operational authority.
ALTER TABLE product_project_connections ADD COLUMN external_account_id TEXT;
ALTER TABLE product_project_connections ADD COLUMN installation_id INTEGER;
ALTER TABLE product_project_connections ADD COLUMN default_branch TEXT;
ALTER TABLE product_project_connections ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'read'
  CHECK(access_mode IN ('read'));
ALTER TABLE product_project_connections ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'
  CHECK(json_valid(metadata_json) AND json_type(metadata_json)='object');
ALTER TABLE product_project_connections ADD COLUMN updated_at_ms INTEGER NOT NULL DEFAULT 0;
UPDATE product_project_connections SET updated_at_ms=created_at_ms WHERE updated_at_ms=0;

-- Match the canonical PostgreSQL preflight: never fabricate GitHub user
-- identity for an already-active connection. An explicit verified-authority
-- backfill is required before this migration can proceed on such data.
CREATE TABLE product_github_authority_migration_guard (
  ok INTEGER NOT NULL CHECK(ok=1)
);
INSERT INTO product_github_authority_migration_guard(ok)
SELECT CASE WHEN EXISTS(
  SELECT 1 FROM product_project_connections c
  WHERE c.provider='github' AND c.state='active'
    AND (COALESCE(json_type(c.metadata_json,'$.verified_at'),'null')<>'text'
      OR COALESCE(json_type(c.metadata_json,'$.verified_github_user_id'),'null')<>'text'
      OR COALESCE(json_extract(c.metadata_json,'$.verified_github_user_id'),'') NOT GLOB '[1-9]*'
      OR COALESCE(json_extract(c.metadata_json,'$.verified_github_user_id'),'') GLOB '*[^0-9]*')
) THEN 0 ELSE 1 END;
DROP TABLE product_github_authority_migration_guard;
CREATE UNIQUE INDEX product_project_connections_one_active_github_uq
  ON product_project_connections(project_id) WHERE provider='github' AND state='active';
CREATE INDEX product_project_connections_github_installation_idx
  ON product_project_connections(installation_id,repository_id,state) WHERE provider='github';

CREATE TABLE product_owner_github_authorization_challenges (
  challenge_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  project_id TEXT NOT NULL,
  space_id TEXT NOT NULL,
  state_sha256 TEXT NOT NULL CHECK(length(state_sha256)=64 AND state_sha256 NOT GLOB '*[^0-9a-f]*'),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','verifying','verified','selected')),
  github_user_id INTEGER CHECK(github_user_id IS NULL OR github_user_id>0),
  github_user_login TEXT CHECK(github_user_login IS NULL OR
    (length(github_user_login) BETWEEN 1 AND 100 AND github_user_login NOT GLOB '*[^A-Za-z0-9-]*')),
  expires_at_ms INTEGER NOT NULL,
  verified_at_ms INTEGER,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  FOREIGN KEY(project_id,space_id) REFERENCES product_projects(project_id,space_id) ON DELETE CASCADE,
  CHECK((github_user_id IS NULL AND github_user_login IS NULL) OR
        (github_user_id IS NOT NULL AND github_user_login IS NOT NULL))
);
CREATE UNIQUE INDEX product_owner_github_challenge_state_uq
  ON product_owner_github_authorization_challenges(state_sha256);
CREATE INDEX product_owner_github_challenge_owner_state_idx
  ON product_owner_github_authorization_challenges(owner_user_id,status,expires_at_ms);

CREATE TABLE product_owner_github_repository_candidates (
  challenge_id TEXT NOT NULL REFERENCES product_owner_github_authorization_challenges(challenge_id) ON DELETE CASCADE,
  installation_id INTEGER NOT NULL CHECK(installation_id>0),
  installation_account_id INTEGER NOT NULL CHECK(installation_account_id>0),
  installation_account_login TEXT NOT NULL CHECK(length(installation_account_login) BETWEEN 1 AND 100
    AND installation_account_login NOT GLOB '*[^A-Za-z0-9-]*'),
  repository_id INTEGER NOT NULL CHECK(repository_id>0),
  repository_full_name TEXT NOT NULL CHECK(length(repository_full_name) BETWEEN 3 AND 200
    AND instr(repository_full_name,'/')>1
    AND instr(substr(repository_full_name,instr(repository_full_name,'/')+1),'/')=0
    AND repository_full_name NOT GLOB '* *'
    AND instr(repository_full_name,char(9))=0
    AND instr(repository_full_name,char(10))=0
    AND instr(repository_full_name,char(13))=0),
  default_branch TEXT,
  expires_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY(challenge_id,repository_id),
  CHECK(default_branch IS NULL OR (length(default_branch) BETWEEN 1 AND 255
    AND instr(default_branch,char(0))=0
    AND default_branch NOT GLOB '*[' || char(1) || '-' || char(31) || ']*'))
);
CREATE INDEX product_owner_github_candidate_challenge_idx
  ON product_owner_github_repository_candidates(challenge_id,repository_full_name);

CREATE TABLE product_github_webhook_deliveries (
  delivery_id TEXT PRIMARY KEY,
  event TEXT NOT NULL CHECK(event IN ('github_app_authorization','installation','installation_repositories','repository')),
  action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 80),
  installation_id INTEGER,
  github_user_id INTEGER,
  repository_ids_json TEXT NOT NULL CHECK(json_valid(repository_ids_json) AND json_type(repository_ids_json)='array'),
  payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
  connection_count INTEGER NOT NULL DEFAULT 0 CHECK(connection_count>=0),
  binding_count INTEGER NOT NULL DEFAULT 0 CHECK(binding_count>=0),
  grant_count INTEGER NOT NULL DEFAULT 0 CHECK(grant_count>=0),
  action_count INTEGER NOT NULL DEFAULT 0 CHECK(action_count>=0),
  intent_count INTEGER NOT NULL DEFAULT 0 CHECK(intent_count>=0),
  processed_at_ms INTEGER,
  CHECK(
    (event='github_app_authorization' AND action='revoked' AND installation_id IS NULL
      AND github_user_id IS NOT NULL AND github_user_id>0 AND json_array_length(repository_ids_json)=0)
    OR
    (event<>'github_app_authorization' AND installation_id IS NOT NULL AND installation_id>0
      AND github_user_id IS NULL)
  )
);

CREATE TABLE product_github_authority_revocations (
  marker_id TEXT PRIMARY KEY,
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('user','installation','repository')),
  installation_id INTEGER,
  repository_id INTEGER,
  github_user_id INTEGER,
  delivery_id TEXT NOT NULL REFERENCES product_github_webhook_deliveries(delivery_id) ON DELETE RESTRICT,
  event TEXT NOT NULL,
  action TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
  revoked_at_ms INTEGER NOT NULL,
  CHECK(
    (scope_kind='user' AND github_user_id IS NOT NULL AND github_user_id>0
      AND installation_id IS NULL AND repository_id IS NULL)
    OR
    (scope_kind='installation' AND github_user_id IS NULL
      AND installation_id IS NOT NULL AND installation_id>0 AND repository_id IS NULL)
    OR
    (scope_kind='repository' AND github_user_id IS NULL
      AND installation_id IS NOT NULL AND installation_id>0
      AND repository_id IS NOT NULL AND repository_id>0)
  )
);
CREATE UNIQUE INDEX product_github_revocation_user_uq
  ON product_github_authority_revocations(github_user_id) WHERE scope_kind='user';
CREATE UNIQUE INDEX product_github_revocation_installation_uq
  ON product_github_authority_revocations(installation_id) WHERE scope_kind='installation';
CREATE UNIQUE INDEX product_github_revocation_repository_uq
  ON product_github_authority_revocations(installation_id,repository_id) WHERE scope_kind='repository';
CREATE INDEX product_github_revocation_delivery_idx
  ON product_github_authority_revocations(delivery_id);

-- Keep the signed delivery that caused each cascade so its aggregate receipt
-- can be finalized atomically and exact replays cannot erase or recount work.
ALTER TABLE product_project_device_bindings ADD COLUMN github_revocation_delivery_id TEXT;
ALTER TABLE product_remote_grant_groups ADD COLUMN github_revocation_delivery_id TEXT;
ALTER TABLE product_project_device_binding_intents ADD COLUMN github_revocation_delivery_id TEXT;
ALTER TABLE product_action_requests ADD COLUMN github_revocation_delivery_id TEXT;
