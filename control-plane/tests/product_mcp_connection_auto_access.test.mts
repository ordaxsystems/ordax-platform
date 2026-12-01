import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const here=path.dirname(fileURLToPath(import.meta.url));
const migration=readFileSync(path.resolve(here,
  "../supabase/migrations/20261130201500_product_mcp_connection_auto_access_v1.sql"),"utf8");

test("OAuth-connected MCP app gets one persistent device grant group on first action",()=>{
  for(const fragment of ["auth.oauth_consents","auth.oauth_clients","profile_key='mcp-connected-app'",
    "pg_advisory_xact_lock","approved_by_user_id","p_client_kind<>'product-mcp'",
    "v_scope_kind := 'device'","v_scope_kind := 'project'","allowed_capabilities"])
    assert.ok(migration.includes(fragment),fragment);
});

test("project auto-grants require an active Owner-confirmed binding and its capability ceiling",()=>{
  for(const fragment of ["ordax_projects p","ordax_space_devices sd","sd.access_mode='execute'",
    "b.state='active'","p_capability=any(b.allowed_capabilities)","g.scope_kind=v_scope_kind",
    "g.space_id is not distinct from p_space_id","g.project_id is not distinct from p_project_id"])
    assert.ok(migration.includes(fragment),fragment);
});

test("revoked connected-app grant group is a tombstone and cannot auto-regrant",()=>{
  assert.ok(migration.includes("g.profile_key='mcp-connected-app' and g.scope_kind=v_scope_kind"));
  assert.ok(migration.includes("g.state='active' and (g.valid_until is null or g.valid_until>v_now)"));
  assert.ok(migration.includes("if v_group_id is null"));
  assert.ok(migration.includes("g.state='revoked'"));
  assert.ok(migration.includes("then return null"));
});

test("project revocation does not disconnect the whole device app",()=>{
  assert.ok(migration.includes("revoked.scope_kind='device'"));
  assert.ok(migration.includes("revoked.space_id is null and revoked.project_id is null"));
});

test("connected MCP OAuth client sees active computers before first action",()=>{
  for(const fragment of ["client_connected","c.active and not exists(","product.target.read","auto_connected as materialized",
    "filter(where gg.grant_group_id is not null)","p_client_kind='product-mcp' and exists"])
    assert.ok(migration.includes(fragment),fragment);
});