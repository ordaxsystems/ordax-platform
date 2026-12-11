-- DEV-only D1 projection for the canonical Owner onboarding/project RPC slice.
-- Supabase Auth remains the identity authority; eligibility is mirrored and
-- required fail-closed until the complete Product eligibility port is proven.
ALTER TABLE product_spaces
  ADD COLUMN kind TEXT NOT NULL DEFAULT 'personal'
    CHECK(kind IN ('personal','work','professional'));

CREATE TABLE product_project_details (
  project_id TEXT PRIMARY KEY
    REFERENCES product_projects(project_id) ON DELETE CASCADE,
  created_by_user_id TEXT NOT NULL
    REFERENCES product_owners(owner_user_id) ON DELETE RESTRICT,
  kind TEXT NOT NULL
    CHECK(kind IN ('general','development','creative','legal','business','research')),
  metadata_json TEXT NOT NULL DEFAULT '{}'
    CHECK(json_valid(metadata_json) AND json_type(metadata_json)='object'
      AND length(CAST(metadata_json AS BLOB))<=65536),
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE product_project_connections (
  connection_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES product_projects(project_id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK(provider='github'),
  state TEXT NOT NULL CHECK(state IN ('active','revoked')),
  repository_id INTEGER,
  repository_full_name TEXT,
  created_at_ms INTEGER NOT NULL,
  CHECK(repository_full_name IS NULL OR
    (length(repository_full_name) BETWEEN 3 AND 200 AND
     repository_full_name=lower(repository_full_name))),
  CHECK((repository_id IS NULL)=(repository_full_name IS NULL))
);
CREATE INDEX product_project_connections_scope_idx
  ON product_project_connections(project_id,space_id,state,provider);
CREATE INDEX product_project_connections_owner_idx
  ON product_project_connections(owner_user_id,project_id,state);
CREATE INDEX product_projects_onboarding_idx
  ON product_projects(owner_user_id,space_id,state,created_at_ms);
