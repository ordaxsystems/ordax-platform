import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const root = new URL("../cloudflare/", import.meta.url);
const store = fs.readFileSync(new URL("dev/project_onboarding_d1_store.ts", root), "utf8");
const migration = fs.readFileSync(new URL("d1-dev/migrations/0007_project_onboarding.sql", root), "utf8");
const worker = fs.readFileSync(new URL("dev/ordax-mcp-d1-dev.mjs", root), "utf8");

test("project onboarding D1 slice implements both source RPC contracts", () => {
  assert.match(store, /export async function createOwnerProjectD1\(/);
  assert.match(store, /export async function readOwnerProjectOnboardingStateD1\(/);
  for (const field of ["github_connection_count","repository_full_name","space_device_execute",
    "project_device_bound","needs_github_installation","needs_repository_selection",
    "needs_device_binding","ready_without_grants"]) assert.ok(store.includes(field), field);
});

test("project writes retain Owner eligibility and repeat Space admin authorization in the transaction", () => {
  assert.ok(store.includes("product_owner_auth_eligibility"));
  assert.ok(store.includes("trusted_actor_auth_ineligible"));
  assert.ok(store.includes("space_not_found"));
  assert.ok(store.includes("space_inactive"));
  assert.ok(store.includes("project_detail_write_invariant_failed"));
  assert.ok(store.includes("confirmed_at_ms IS NOT NULL"));
  assert.ok(store.includes("is_anonymous=0"));
  assert.ok(store.includes("banned_until_ms IS NULL OR banned_until_ms<=?"));
  assert.ok(store.includes("ON CONFLICT(issuer,subject_id) DO NOTHING"));
  assert.ok(store.includes("INSERT INTO product_projects"));
  assert.ok(store.includes("INSERT INTO product_project_details"));
  assert.ok(store.includes("SELECT ?,s.space_id,s.owner_user_id,?"));
  assert.ok(store.includes("WHERE project_id=? AND space_id=?"));
  assert.ok(store.includes("FROM product_space_members"));
  assert.ok(store.includes("m.role='admin'"));
  assert.ok(store.includes("env.DB.batch(["));
  assert.ok(!store.includes("supabase.rpc"));
});

test("migration adds canonical Project details and GitHub connection projection without identity tables", () => {
  assert.ok(migration.includes("ALTER TABLE product_spaces"));
  assert.ok(migration.includes("CREATE TABLE product_project_details"));
  assert.ok(migration.includes("CREATE TABLE product_project_connections"));
  assert.ok(migration.includes("REFERENCES product_owners(owner_user_id)"));
  assert.ok(migration.includes("json_valid(metadata_json)"));
  assert.ok(!migration.includes("CREATE TABLE product_owner_auth_eligibility"));
  assert.ok(!migration.includes("CREATE TABLE auth."));
});

test("DEV Owner routes verify Supabase JWT and derive subject only from verified claims", () => {
  assert.ok(worker.includes("authenticateProductRequest"));
  assert.ok(worker.includes("authorizeProductOwnerIdentity"));
  assert.ok(worker.includes('"/v3/owner/projects"'));
  assert.ok(worker.includes('"/v3/owner/projects/onboarding"'));
  assert.ok(worker.includes("authorizeProductOwnerIdentity(identity, env)"));
  assert.ok(worker.includes("ownerUserId: owner.ownerUserId"));
  assert.ok(!worker.includes("payload.owner_user_id"));
});
