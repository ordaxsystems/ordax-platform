import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261130201500_product_mcp_connection_auto_access_v1.sql",
  import.meta.url,
), "utf8");

test("OAuth app consent provisions persistent device and bound-project grants exactly once", async () => {
  const db = new PGlite();
  const owner = randomUUID(), client = randomUUID(), device = randomUUID();
  const space = randomUUID(), project = randomUUID();
  try {
    await db.exec(`
      create schema auth; create schema private; create schema extensions;
      create role anon; create role authenticated; create role service_role;
      create role ordax_edge_executor;
      create table auth.oauth_clients(id uuid primary key, deleted_at timestamptz);
      create table auth.oauth_consents(client_id uuid, user_id uuid, revoked_at timestamptz);
      create table public.ordax_product_devices(
        device_id uuid primary key, owner_user_id uuid, state text,
        display_name text, device_kind text, channel text
      );
      create table public.ordax_remote_capability_grants(
        grant_id uuid primary key, grant_group_id uuid, profile_key text,
        owner_user_id uuid, space_id uuid, project_id uuid, device_id uuid,
        client_kind text, client_id text, capability text, access_mode text,
        state text, approved_by_user_id uuid, valid_until timestamptz,
        scope_kind text, created_at timestamptz, updated_at timestamptz
      );
      create table public.ordax_space_devices(
        space_id uuid, device_id uuid, state text, access_mode text
      );
      create table public.ordax_projects(project_id uuid, space_id uuid, state text);
      create table public.ordax_device_project_bindings(
        project_id uuid, device_id uuid, state text, allowed_capabilities text[]
      );
      create table public.ordax_device_presence(
        device_id uuid, online boolean, last_seen_at timestamptz,
        capability_manifest_digest text, capability_digest text,
        capability_manifest json
      );
      create or replace function extensions.gen_random_uuid()
        returns uuid language sql volatile as $$ select gen_random_uuid() $$;
      create or replace function private.ordax_trusted_actor_auth_eligible_v1(uuid)
        returns boolean language sql stable as $$ select true $$;
      create or replace function private.ordax_product_capability_name_valid(text)
        returns boolean language sql immutable as $$ select $1 ~ '^[a-z][a-z0-9._-]+$' $$;
      create or replace function private.ordax_product_presence_online_v1(boolean,timestamptz,timestamptz)
        returns boolean language sql stable as $$ select coalesce($1,false) $$;
    `);
    const resolverStart = migration.indexOf("create or replace function private.ordax_resolve_product_remote_grant_v1(");
    const resolverEnd = migration.indexOf("revoke all on function private.ordax_resolve_product_remote_grant_v1(", resolverStart);
    assert.ok(resolverStart >= 0 && resolverEnd > resolverStart);
    await db.exec(migration.slice(resolverStart, resolverEnd));
    await db.query("insert into auth.oauth_clients values($1,null)", [client]);
    await db.query("insert into auth.oauth_consents values($1,$2,null)", [client, owner]);
    await db.query(
      "insert into public.ordax_product_devices values($1,$2,'active','DEV PC','desktop','development')",
      [device, owner],
    );
    await db.query("insert into public.ordax_projects values($1,$2,'active')", [project, space]);
    await db.query("insert into public.ordax_space_devices values($1,$2,'active','execute')", [space, device]);
    await db.query(
      "insert into public.ordax_device_project_bindings values($1,$2,'active',$3::text[])",
      [project, device, ["browser.list", "browser.tabs", "terminal.exec", "process.start", "process.status"]],
    );

    const resolve = async (scopeSpace, scopeProject, capability, mode) =>
      (await db.query(
        "select private.ordax_resolve_product_remote_grant_v1($1,$2,$3,$4,'product-mcp',$5,$6,$7) as id",
        [owner, scopeSpace, scopeProject, device, client, capability, mode],
      )).rows[0].id;

    const targetMarker = await resolve(null, null, "product.target.read", "read");
    assert.ok(targetMarker);
    const deviceGrant = await resolve(null, null, "computer.terminal_exec", "write");
    assert.ok(deviceGrant);
    assert.equal(await resolve(null, null, "computer.terminal_exec", "write"), deviceGrant);

    const projectGrant = await resolve(space, project, "browser.list", "read");
    assert.ok(projectGrant);
    assert.notEqual(projectGrant, deviceGrant);
    assert.equal(await resolve(space, project, "browser.list", "read"), projectGrant);
    assert.ok(await resolve(space, project, "terminal.exec", "write"));

    assert.equal(await resolve(space, project, "artifact.preview", "read"), null,
      "project binding capability ceiling remains authoritative");
    assert.equal(await resolve(randomUUID(), project, "browser.list", "read"), null,
      "foreign Space cannot inherit project authority");

    const groups = await db.query(
      "select scope_kind,space_id,project_id,count(*)::int as n from public.ordax_remote_capability_grants group by scope_kind,space_id,project_id order by scope_kind",
    );
    assert.equal(groups.rows.length, 2);
    assert.equal(groups.rows.find((r) => r.scope_kind === "device").n, 2,
      "device target marker and device action share one persistent group");
    assert.equal(groups.rows.find((r) => r.scope_kind === "project").n, 2,
      "project actions share one persistent project group");

    await db.query(
      "update public.ordax_remote_capability_grants set state='revoked' where grant_id=$1",
      [projectGrant],
    );
    assert.equal(await resolve(space, project, "browser.list", "read"), null,
      "revoked project capability is never silently recreated");
  } finally {
    await db.close();
  }
});
