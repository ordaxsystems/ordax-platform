from __future__ import annotations

import json
import re
import sqlite3
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "control-plane/cloudflare/dev/forge-mcp-d1-dev.mjs"
CONFIG = ROOT / "control-plane/cloudflare/wrangler.d1-dev.toml"
MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0001_product_state.sql"
CAPACITY_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0002_product_action_capacity_attestation.sql"
OWNER_AUTH_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0003_product_owner_auth_eligibility.sql"
OWNER_GRANT_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0004_owner_grant_and_client_projection.sql"
DEPLOY_WORKFLOW = ROOT / ".github/workflows/forge-mcp-d1-dev-deploy.yml"
TARGET_PROJECTION_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0005_product_target_discovery_projection.sql"
FORGE_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0006_forge_gateway.sql"
PROJECT_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0007_project_onboarding.sql"
PROJECT_STORE = ROOT / "control-plane/cloudflare/dev/project_onboarding_d1_store.ts"
BINDING_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0008_project_device_binding.sql"
BINDING_STORE = ROOT / "control-plane/cloudflare/dev/project_device_binding_d1_store.ts"
FORGE_READ_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0009_forge_read_authorization.sql"
FORGE_READ_STORE = ROOT / "control-plane/cloudflare/dev/forge_read_authorization_d1_store.ts"
GITHUB_AUTH_MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0010_github_authority.sql"
GITHUB_AUTH_STORE = ROOT / "control-plane/cloudflare/dev/github_authority_d1_store.ts"
GITHUB_AUTH_ROUTES = ROOT / "control-plane/cloudflare/dev/github_authority_d1_routes.ts"


class CloudflareD1DevelopmentMcpContractTests(unittest.TestCase):

    def test_d1_development_deploy_workflow_cannot_target_production(self) -> None:
        workflow = DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("forge-mcp-d1-dev", workflow)
        self.assertTrue(workflow.startswith("name: Deploy Forge MCP D1 Development"))
        self.assertEqual(sum(line.startswith("name:") for line in workflow.splitlines()), 1)
        self.assertNotIn("OrdaX MCP", workflow)
        self.assertNotIn("ordax-mcp", workflow)
        self.assertIn("wrangler.d1-dev.toml", workflow)
        self.assertIn("cloudflare-v3", workflow)
        self.assertIn("CLOUDFLARE_API_TOKEN", workflow)
        self.assertIn('CLOUDFLARE_ACCOUNT_ID: "42586bf13b61436219d21def299833e4"', workflow)
        self.assertIn("workers.dev", workflow)
        self.assertIn("d1 migrations list ordax-product-state", workflow)
        self.assertIn("tools/list", workflow)
        self.assertIn('assert "HTTP 401" in str(error)', workflow)
        for route in (
            "/v3/device/transport/heartbeat",
            "/v3/device/transport/claim",
            "/v3/device/transport/start",
            "/v3/device/transport/lease",
            "/v3/device/transport/progress",
            "/v3/device/transport/report",
        ):
            self.assertIn(route, workflow)
        self.assertNotIn("mcp.ordax.com.br", workflow)
        self.assertNotIn("computer_terminal_exec", workflow)

    def test_development_worker_uses_only_the_existing_d1_binding(self) -> None:
        config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(config["name"], "forge-mcp-d1-dev")
        self.assertEqual(config["main"], "dev/forge-mcp-d1-dev.mjs")
        source = WORKER.read_text(encoding="utf-8")
        self.assertIn('serverInfo: { name: "Forge MCP"', source)
        self.assertTrue(config["workers_dev"])
        bindings = config["d1_databases"]
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["binding"], "DB")
        self.assertEqual(bindings[0]["database_name"], "ordax-product-state")
        self.assertEqual(
            bindings[0]["database_id"],
            "2225c711-1a0d-49a4-8dcb-fc7e92367d79",
        )
        self.assertEqual(bindings[0]["migrations_dir"], "d1-dev/migrations")
        self.assertFalse(any("hyperdrive" in key.lower() for key in config))

    def test_development_worker_has_no_postgres_or_supabase_rpc_dependency(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
        self.assertNotRegex(
            source,
            r"(?i)\bimport\s+.*(?:from\s+)?['\"](?:pg|postgres|@supabase/)",
        )
        self.assertNotRegex(
            source,
            r"(?i)\b(?:env\s*\??\.\s*POSTGRES|FORGE_SUPABASE|ordax_forge_http_rpc_v1|/rest/v1/rpc)\b",
        )
        self.assertIn("authenticateProductMcpClientRequest", source)
        self.assertIn("PRODUCT_AUTH_ISSUER", source)
        self.assertIn("PRODUCT_AUTH_JWKS_URL", config["vars"])
        self.assertEqual(config["vars"]["PRODUCT_AUTH_AUDIENCE"], "authenticated")
        self.assertFalse(any("hyperdrive" in key.lower() for key in config))
        self.assertFalse(any(
            isinstance(value, str) and "supabase.co" in value.lower()
            for key, value in config.items()
            if key != "vars"
        ))
        self.assertNotIn("FORGE_SUPABASE_PUBLISHABLE_KEY", config["vars"])

    def test_d1_reads_and_token_bound_heartbeat_write(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        statements = re.findall(
            r"\.prepare\(\s*(['\"])(.*?)\1",
            source,
            flags=re.DOTALL,
        )
        selects = [
            statement for _quote, statement in statements
            if statement.lstrip().upper().startswith("SELECT")
        ]
        self.assertGreaterEqual(len(selects), 5)

        insert_start = source.index("INSERT INTO product_device_presence")
        insert_end = source.index(").bind(", insert_start)
        heartbeat_sql = source[insert_start:insert_end].upper()
        self.assertIn("FROM PRODUCT_DEVICES D", heartbeat_sql)
        self.assertIn("D.TOKEN_SHA256=?", heartbeat_sql)
        self.assertIn("D.STATE IN ('PENDING_OWNER','ACTIVE')", heartbeat_sql)
        self.assertEqual(source.count("INSERT INTO product_device_presence"), 1)
        self.assertNotRegex(
            source,
            r"(?i)\b(?:DELETE\s+FROM|REPLACE\s+INTO|DROP\s+TABLE|ALTER\s+TABLE)\b",
        )

    def test_development_tools_do_not_dispatch_device_actions(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        self.assertNotIn("product_d1_action_store", source)
        self.assertNotIn("claimProductActionD1", source)
        self.assertNotIn("startProductActionD1", source)
        self.assertNotIn("reportProductActionD1", source)
        for tool in (
            "forge_dev_status",
            "forge_dev_targets",
            "forge_dev_recent_actions",
            "forge_dev_schema",
        ):
            self.assertIn(f'name: "{tool}"', source)
        self.assertNotIn("computer_terminal_exec", source)
        self.assertNotIn("computer_click", source)
        self.assertIn("handleProductD1DeviceTransport", source)
        self.assertIn("url.pathname.startsWith(PRODUCT_D1_DEVICE_TRANSPORT_PREFIX", source)
        self.assertIn("PRODUCT_DEVICE_HEARTBEAT_PATH", source)
        self.assertNotIn("device transport dispatch", source.lower())
        self.assertNotIn("SELECT d.device_id, d.display_name", source)
        self.assertNotIn("SELECT request_id, device_id, capability", source)

    def test_d1_baseline_is_checked_in(self) -> None:
        sql = MIGRATION.read_text(encoding="utf-8")
        for table in (
            "product_owners",
            "product_devices",
            "product_device_presence",
            "product_spaces",
            "product_projects",
            "product_remote_grant_groups",
            "product_remote_grant_capabilities",
            "product_action_requests",
            "product_action_events",
            "product_action_audit",
        ):
            self.assertIn(f"CREATE TABLE {table}", sql)
        self.assertNotIn("_cf_KV", sql)
        self.assertNotIn("CREATE TABLE auth.", sql)


    def test_d1_heartbeat_matches_the_runtime_contract(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        self.assertIn(
            'from "../src/product_device_presence_contract.ts"',
            source,
        )
        self.assertIn(
            'from "../src/product_desktop_session.ts"',
            source,
        )
        self.assertIn(
            'from "../src/product_remote_grant_contract.ts"',
            source,
        )
        self.assertIn(
            'from "../src/request_json.ts"',
            source,
        )
        self.assertIn(
            'PRODUCT_DEVICE_HEARTBEAT_PATH = "/v3/device/transport/heartbeat"',
            source,
        )
        for field in (
            "capabilities_json",
            "max_concurrent_jobs",
            "remote_capacity_reported_at_ms",
            "instance_id",
            "catalog_digest",
            "desktop_session_json",
        ):
            self.assertIn(field, source)
        self.assertIn("canonicalDeviceHeartbeatDigest(body)", source)
        self.assertIn("canonicalHeartbeatCapabilities(body.capabilities)", source)
        self.assertIn("parseDesktopInstance(body)", source)
        self.assertIn("canonicalDesktopSession(body.desktop_session)", source)
        self.assertIn("readBoundedJsonObject(request, maxBytes)", source)
        self.assertIn("authenticatedHeartbeatError(db, deviceId, tokenSha256", source)
        self.assertIn("D.TOKEN_SHA256=?", source.upper())
        self.assertIn("D.STATE IN ('PENDING_OWNER','ACTIVE')", source.upper())
        self.assertIn("UPDATE PRODUCT_DEVICE_PRESENCE SET CAPABILITIES_JSON=?,CAPABILITY_MANIFEST_DIGEST=?", source.upper())
        self.assertIn("UPDATE PRODUCT_DEVICE_PRESENCE SET MAX_CONCURRENT_JOBS=?,REMOTE_CAPACITY_REPORTED_AT_MS=?", source.upper())
        self.assertIn("ELSE LAST_SEEN_AT_MS END", source.upper())
        self.assertIn("/v3/device/transport/heartbeat", source)
        self.assertNotIn("/v3/product/device/presence", source)


    def test_d1_capacity_attestation_has_a_separate_six_minute_clock(self) -> None:
        migration = CAPACITY_MIGRATION.read_text(encoding="utf-8")
        self.assertIn("ALTER TABLE product_device_presence", migration)
        self.assertIn("remote_capacity_reported_at_ms INTEGER", migration)
        source = WORKER.read_text(encoding="utf-8")
        self.assertIn("remote_capacity_reported_at_ms=?", source)
        self.assertIn("last_seen_at_ms>? ", source)
        self.assertIn("now - 300000", source)
        self.assertIn("now - 360000", source)
        self.assertIn("ELSE last_seen_at_ms END", source)

    def test_d1_target_projection_schema_is_versioned(self) -> None:
        migration = TARGET_PROJECTION_MIGRATION.read_text(encoding="utf-8")
        self.assertIn("capability_manifest_digest TEXT", migration)
        self.assertIn("client_type TEXT NOT NULL DEFAULT 'unknown'", migration)
        self.assertIn("client_type IN ('public','confidential','unknown')", migration)

    def test_d1_owner_grant_projection_schema_is_versioned(self) -> None:
        migration = OWNER_GRANT_MIGRATION.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE product_space_members", migration)
        self.assertIn("role IN ('owner','admin','member','viewer')", migration)
        self.assertIn("ALTER TABLE product_oauth_clients ADD COLUMN client_name", migration)
        self.assertIn("ALTER TABLE product_client_consents", migration)
        self.assertIn("scopes_json TEXT NOT NULL DEFAULT '[]'", migration)

    def test_d1_owner_and_oauth_eligibility_schema_is_versioned(self) -> None:
        migration = OWNER_AUTH_MIGRATION.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE product_owner_auth_eligibility", migration)
        self.assertIn("deleted_at_ms INTEGER", migration)
        self.assertIn("is_anonymous INTEGER NOT NULL", migration)
        self.assertIn("confirmed_at_ms INTEGER", migration)
        self.assertIn("banned_until_ms INTEGER", migration)
        self.assertIn("account_exists INTEGER NOT NULL", migration)
        self.assertIn("CREATE TABLE product_oauth_clients", migration)
        self.assertIn("client_id TEXT PRIMARY KEY", migration)
        self.assertIn("deleted_at_ms INTEGER", migration)


    def test_forge_d1_schema_enforces_catalog_bound_and_idempotency(self) -> None:
        db = sqlite3.connect(":memory:")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("CREATE TABLE product_owners(owner_user_id TEXT PRIMARY KEY)")
        db.executescript(FORGE_MIGRATION.read_text(encoding="utf-8"))
        owner = "123e4567-e89b-12d3-a456-426614174000"
        instance = "123e4567-e89b-12d3-a456-426614174001"
        client = "123e4567-e89b-12d3-a456-426614174002"
        db.execute("INSERT INTO product_owners VALUES(?)", (owner,))
        catalog = json.dumps([{"name": f"forge_tool_{i}"} for i in range(128)])
        db.execute(
            "INSERT INTO product_forge_instances(instance_id,owner_user_id,display_name,app_version,"
            "catalog_json,catalog_digest,reported_online,created_at_ms,updated_at_ms) "
            "VALUES(?,?,?,?,?,?,1,1,1)",
            (instance, owner, "DEV Forge", "1.0.0", catalog, "a" * 64),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO product_forge_instances(instance_id,owner_user_id,display_name,app_version,"
                "catalog_json,catalog_digest,reported_online,created_at_ms,updated_at_ms) "
                "VALUES(?,?,?,?,?,?,1,1,1)",
                ("123e4567-e89b-12d3-a456-426614174003", owner, "DEV Forge", "1.0.0",
                 json.dumps([{} for _ in range(129)]), "b" * 64),
            )
        db.execute(
            "INSERT INTO product_forge_mcp_bindings(owner_user_id,client_id,instance_id,bound_at_ms) "
            "VALUES(?,?,?,1)",
            (owner, client, instance),
        )
        action = (
            "123e4567-e89b-12d3-a456-426614174004",
            "123e4567-e89b-12d3-a456-426614174005",
            owner, client, instance, "forge_ping", "read", "{}", "idempotency-key-0001",
            "queued", 1000, 1,
        )
        db.execute(
            "INSERT INTO product_forge_action_requests(request_id,effect_id,owner_user_id,client_id,"
            "instance_id,tool_name,access_mode,arguments_json,idempotency_key,status,expires_at_ms,created_at_ms) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            action,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO product_forge_action_requests(request_id,effect_id,owner_user_id,client_id,"
                "instance_id,tool_name,access_mode,arguments_json,idempotency_key,status,expires_at_ms,created_at_ms) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("123e4567-e89b-12d3-a456-426614174006",
                 "123e4567-e89b-12d3-a456-426614174007", owner, client, instance,
                 "forge_ping", "read", "{}", "idempotency-key-0001", "queued", 1000, 2),
            )
        db.close()



    def test_project_onboarding_migration_preserves_owner_space_and_project_constraints(self) -> None:
        db = sqlite3.connect(":memory:")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(MIGRATION.read_text(encoding="utf-8"))
        db.executescript(OWNER_AUTH_MIGRATION.read_text(encoding="utf-8"))
        db.executescript(OWNER_GRANT_MIGRATION.read_text(encoding="utf-8"))
        db.executescript(PROJECT_MIGRATION.read_text(encoding="utf-8"))
        owner = "123e4567-e89b-12d3-a456-426614174000"
        space = "123e4567-e89b-12d3-a456-426614174001"
        project = "123e4567-e89b-12d3-a456-426614174002"
        db.execute("INSERT INTO product_owners VALUES(?,?,?,?,?,?)",
                   (owner, "https://issuer.example/auth/v1", owner, "active", 1, 1))
        db.execute(
            "INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms,kind) "
            "VALUES(?,?,?,'active',1,1,'work')", (space, owner, "Workspace"))
        db.execute(
            "INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) "
            "VALUES(?,?,?,?,'active',1,1)", (project, space, owner, "Project"))
        db.execute(
            "INSERT INTO product_project_details(project_id,created_by_user_id,kind,metadata_json,created_at_ms) "
            "VALUES(?,?,?,'{}',1)", (project, owner, "development"))
        self.assertEqual(
            db.execute("SELECT kind FROM product_project_details WHERE project_id=?", (project,)).fetchone()[0],
            "development")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO product_project_details(project_id,created_by_user_id,kind,metadata_json,created_at_ms) "
                "VALUES(?,?,?,'{}',1)", (project, owner, "invalid"))
        db.close()

    def test_project_onboarding_store_fails_closed_and_repeats_authority_at_write(self) -> None:
        source = PROJECT_STORE.read_text(encoding="utf-8")
        self.assertIn("ON CONFLICT(issuer,subject_id) DO NOTHING", source)
        self.assertIn("product_owner_auth_eligibility", source)
        self.assertIn("account_exists=1", source)
        self.assertIn("trusted_actor_auth_ineligible", source)
        self.assertIn("s.owner_user_id", source)
        self.assertIn("INSERT INTO product_projects", source)
        self.assertIn("env.DB.batch([", source)
        self.assertIn("WHERE s.space_id=? AND s.state='active'", source)
        self.assertIn("m.role='admin'", source)
        worker = WORKER.read_text(encoding="utf-8")
        self.assertIn("authenticateProductRequest", worker)
        self.assertIn("authorizeProductOwnerIdentity", worker)
        self.assertIn('"/v3/owner/projects"', worker)
        self.assertIn('"/v3/owner/projects/onboarding"', worker)
        self.assertNotIn("payload.owner_user_id", worker)



    def test_project_device_binding_migration_preserves_rows_and_adds_canonical_authority(self) -> None:
        db = sqlite3.connect(":memory:")
        db.execute("PRAGMA foreign_keys=ON")
        for migration in (MIGRATION, OWNER_AUTH_MIGRATION, OWNER_GRANT_MIGRATION, PROJECT_MIGRATION):
            db.executescript(migration.read_text(encoding="utf-8"))
        owner = "123e4567-e89b-12d3-a456-426614174000"
        device = "123e4567-e89b-12d3-a456-426614174001"
        space = "123e4567-e89b-12d3-a456-426614174002"
        project = "123e4567-e89b-12d3-a456-426614174003"
        db.execute("INSERT INTO product_owners VALUES(?,?,?,?,?,?)",
                   (owner, "https://issuer.example/auth/v1", owner, "active", 1, 1))
        db.execute("INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state,token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,?,?,?,?,?,?)",
                   (device, owner, "DEV", "desktop", "development", "active", "a" * 64, 1, 1))
        db.execute("INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',1,1)",
                   (space, owner, "Space"))
        db.execute("INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) VALUES(?,?,?,?,'active',1,1)",
                   (project, space, owner, "Project"))
        db.execute("INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms) VALUES(?,?,'active','execute',1)",
                   (space, device))
        db.execute("INSERT INTO product_project_device_bindings(project_id,device_id,state,allowed_capabilities_json,created_at_ms,updated_at_ms) VALUES(?,?,'active','[]',1,1)",
                   (project, device))
        db.executescript(BINDING_MIGRATION.read_text(encoding="utf-8"))
        columns = {row[1] for row in db.execute("PRAGMA table_info(product_project_device_bindings)")}
        self.assertTrue({"binding_id", "local_project_ref", "allowed_capabilities"} <= columns)
        binding = db.execute("SELECT binding_id,local_project_ref,state,allowed_capabilities FROM product_project_device_bindings").fetchone()
        self.assertTrue(binding[0])
        self.assertIsNone(binding[1])
        self.assertEqual(binding[2:], ("active", "[]"))
        space_columns = {row[1] for row in db.execute("PRAGMA table_info(product_space_devices)")}
        self.assertTrue({"granted_by_user_id", "updated_at_ms"} <= space_columns)
        granted = db.execute("SELECT granted_by_user_id,updated_at_ms FROM product_space_devices").fetchone()
        self.assertEqual(granted, (None, 1))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) VALUES(?,?,?,?,'active','[]',2,2)",
                       ("123e4567-e89b-12d3-a456-426614174004", project, device, "project-2"))
        db.close()

    def test_project_device_binding_store_and_routes_preserve_two_party_authority(self) -> None:
        source = BINDING_STORE.read_text(encoding="utf-8")
        worker = WORKER.read_text(encoding="utf-8")
        migration = BINDING_MIGRATION.read_text(encoding="utf-8")
        for rpc in ("createProjectDeviceBindingIntentD1", "readProjectDeviceBindingIntentsD1",
                    "confirmProjectDeviceBindingD1"):
            self.assertIn(rpc, source)
        for invariant in ("product_owner_auth_eligibility", "confirmed_at_ms IS NOT NULL",
                          "is_anonymous=0", "banned_until_ms<=?", "product_project_connections",
                          "project_device_binding_authority_changed", "ready_without_grants",
                          "updated_at_ms=updated_at_ms", "expires_at_ms>?", "300000"):
            self.assertIn(invariant, source)
        self.assertIn("product_project_device_binding_intents_pending_uq", migration)
        self.assertIn("product_project_device_bindings_one_active_uq", migration)
        self.assertIn("local_project_ref", migration)
        self.assertIn("allowed_capabilities", migration)
        self.assertIn("granted_by_user_id", migration)
        self.assertIn('"/v3/owner/projects/device-binding-intents"', worker)
        self.assertIn('"/v3/device/transport/project-binding-intents"', worker)
        self.assertIn('"/v3/device/transport/project-binding-confirm"', worker)
        self.assertIn("authenticateProductRequest", worker)
        self.assertIn("x-ordax-device-token", worker)
        self.assertNotIn("supabase.rpc", source)
        self.assertNotIn("INSERT INTO product_remote_grant_groups", source)



    def test_github_authority_reuses_server_oauth_pkce_and_signed_webhook_verifiers(self) -> None:
        migration = GITHUB_AUTH_MIGRATION.read_text(encoding="utf-8")
        db = sqlite3.connect(":memory:")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(MIGRATION.read_text(encoding="utf-8"))
        db.executescript(PROJECT_MIGRATION.read_text(encoding="utf-8"))
        db.executescript(BINDING_MIGRATION.read_text(encoding="utf-8"))
        db.executescript(migration)
        for table in (
            "product_owner_github_authorization_challenges",
            "product_owner_github_repository_candidates",
            "product_github_webhook_deliveries",
            "product_github_authority_revocations",
        ):
            self.assertIsNotNone(db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone())
        store = GITHUB_AUTH_STORE.read_text(encoding="utf-8")
        for invariant in (
            "PRODUCT_AUTH_ISSUER", "product_owner_auth_eligibility",
            "product_owner_github_authorization_challenges", "status='verifying'",
            "product_owner_github_repository_candidates", "verified_github_user_id",
            "product_github_authority_revocations", "github_revocation_delivery_id",
            "processed_at_ms IS NULL", "github_webhook_delivery_conflict",
        ):
            self.assertIn(invariant, store)
        routes = GITHUB_AUTH_ROUTES.read_text(encoding="utf-8")
        self.assertIn("createOwnerGithubAuthorizationHandler", routes)
        self.assertIn("createProductGithubWebhookHandler", routes)
        self.assertIn("createOwnerGithubAuthorizationChallengeD1", routes)
        self.assertIn("applyGithubAuthorityRevocationD1", routes)
        self.assertNotIn("product_github_postgres_adapter", routes)
        owner_server = (ROOT / "control-plane/cloudflare/src/product_owner_github_authorization.ts").read_text(encoding="utf-8")
        webhook_server = (ROOT / "control-plane/cloudflare/src/product_github_webhook.ts").read_text(encoding="utf-8")
        for shared_server in (owner_server, webhook_server):
            self.assertNotRegex(shared_server, r"(?m)^import\s+(?!type\s).+product_postgres_store")
        postgres_adapter = (ROOT / "control-plane/cloudflare/src/product_github_postgres_adapter.ts").read_text(encoding="utf-8")
        canonical_entry = (ROOT / "control-plane/cloudflare/src/product_mcp_entry.ts").read_text(encoding="utf-8")
        self.assertIn("productGithubAuthorizationPostgresDependencies", postgres_adapter)
        self.assertIn("productGithubWebhookPostgresDependencies", postgres_adapter)
        self.assertIn("product_github_postgres_adapter.ts", canonical_entry)
        self.assertIn("exchangeGithubAuthorizationCode", owner_server)
        self.assertIn("collectVerifiedGithubRepositories", owner_server)
        self.assertIn("GITHUB_TOKEN_URL", owner_server)
        self.assertIn("code_challenge_method", owner_server)
        self.assertIn("verifyGithubWebhookSignature", webhook_server)
        self.assertIn("crypto.subtle.verify", webhook_server)
        worker = WORKER.read_text(encoding="utf-8")
        for symbol in (
            "PRODUCT_OWNER_GITHUB_AUTHORIZATION_CHALLENGES_PATH",
            "PRODUCT_OWNER_GITHUB_AUTHORIZATION_COMPLETIONS_PATH",
            "PRODUCT_OWNER_GITHUB_REPOSITORY_CANDIDATES_PATH",
            "PRODUCT_OWNER_GITHUB_REPOSITORY_SELECTIONS_PATH",
            "PRODUCT_GITHUB_WEBHOOK_PATH",
            "handleOwnerGithubAuthorizationD1",
            "handleProductGithubWebhookD1",
        ):
            self.assertIn(symbol, worker)
        for route in (
            "/v3/owner/github/authorization-challenges",
            "/v3/owner/github/authorization-completions",
            "/v3/owner/github/repository-candidates",
            "/v3/owner/github/repository-selections",
        ):
            self.assertIn(route, owner_server)
        self.assertIn("/v3/github/webhook", webhook_server)
        self.assertIn("product_github_authority_migration_guard", migration)
        self.assertIn("COALESCE(json_type(c.metadata_json,'$.verified_at'),'null')", migration)
        self.assertIn("github_revocation_delivery_id", migration)
        db.close()

    def test_forge_read_authorization_is_fenced_and_uses_only_d1_authority(self) -> None:
        db = sqlite3.connect(":memory:")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(MIGRATION.read_text(encoding="utf-8"))
        migration = FORGE_READ_MIGRATION.read_text(encoding="utf-8")
        db.executescript(migration)
        indexes = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        )}
        self.assertIn("product_action_forge_read_fence_idx", indexes)
        self.assertIn("product_grants_forge_read_lookup_idx", indexes)
        store = FORGE_READ_STORE.read_text(encoding="utf-8")
        for invariant in (
            "r.request_id=?", "r.effect_id=?", "r.attempt_id=?", "r.lease_id=?",
            "r.execution_epoch=?", "r.agent_instance_id=?", "r.boot_id=?",
            "r.status='running'", "r.capability='forge.app_read'",
            "g.profile_key='forge-app-read'", "g.approved_by_user_id=r.owner_user_id",
            "product_owner_auth_eligibility", "product_client_consents",
            "product_oauth_clients", "d.token_sha256=?", "d.state='active'",
            "now + 300000", "ordax.forge-read-authorization/1",
        ):
            self.assertIn(invariant, store)
        self.assertNotIn("input.ownerUserId", store)
        self.assertNotIn("input.clientId", store)
        worker = WORKER.read_text(encoding="utf-8")
        self.assertIn('"/v3/device/transport/forge-read-authorization"', worker)
        self.assertIn("forgeReadAuthorizationD1", worker)
        self.assertIn("x-ordax-device-token", worker)
        db.close()

if __name__ == "__main__":
    unittest.main()
