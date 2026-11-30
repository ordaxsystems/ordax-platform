import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261129235500_product_mcp_oauth_confidential_discovery_v1.sql",
  import.meta.url,
), "utf8");

test("OAuth-consented confidential MCP clients receive only canonical read-only discovery grants", async () => {
  const db = new PGlite();
  const owner = randomUUID();
  const publicClient = randomUUID();
  const confidentialClient = randomUUID();
  const device1 = randomUUID();
  const device2 = randomUUID();

  try {
    await db.exec(`
      create schema auth;
      create schema private;
      create role anon;
      create role authenticated;
      create role service_role;
      create role ordax_edge_executor;

      create table auth.oauth_clients(
        id uuid primary key,
        deleted_at timestamptz,
        client_type text not null
      );
      create table auth.oauth_consents(
        client_id uuid not null,
        user_id uuid not null,
        revoked_at timestamptz
      );
      create table public.ordax_product_devices(
        device_id uuid primary key,
        owner_user_id uuid not null,
        state text not null
      );
      create table public.ordax_remote_capability_grants(
        grant_id uuid primary key default gen_random_uuid(),
        owner_user_id uuid not null,
        device_id uuid not null,
        client_kind text not null,
        client_id text not null,
        profile_key text not null,
        space_id uuid,
        project_id uuid,
        state text not null,
        scope_kind text not null,
        capability text not null,
        access_mode text not null,
        valid_until timestamptz,
        approved_by_user_id uuid
      );

      create or replace function private.ordax_trusted_actor_auth_eligible_v1(
        p_owner_user_id uuid
      ) returns boolean language sql stable security definer set search_path = ''
      as $owner$ select true; $owner$;

      create or replace function public.ordax_replace_remote_grant_group_v1(
        p_owner_user_id uuid,
        p_space_id uuid,
        p_project_id uuid,
        p_device_id uuid,
        p_client_kind text,
        p_client_id text,
        p_profile_key text,
        p_capabilities text[],
        p_access_modes text[],
        p_valid_until timestamptz
      ) returns jsonb
      language plpgsql
      as $writer$
      begin
        update public.ordax_remote_capability_grants
           set state = 'revoked'
         where owner_user_id = p_owner_user_id
           and device_id = p_device_id
           and client_kind = p_client_kind
           and client_id = p_client_id
           and profile_key = p_profile_key
           and state = 'active';
        insert into public.ordax_remote_capability_grants(
          owner_user_id, device_id, client_kind, client_id, profile_key,
          space_id, project_id, state, scope_kind, capability, access_mode,
          valid_until, approved_by_user_id
        ) values (
          p_owner_user_id, p_device_id, p_client_kind, p_client_id, p_profile_key,
          p_space_id, p_project_id, 'active', 'device',
          p_capabilities[1], p_access_modes[1], p_valid_until, p_owner_user_id
        );
        return jsonb_build_object('ok', true);
      end;
      $writer$;
    `);

    await db.exec(migration);

    await db.query(
      "insert into auth.oauth_clients(id, deleted_at, client_type) values($1,null,'public'),($2,null,'confidential')",
      [publicClient, confidentialClient],
    );
    await db.query(
      "insert into auth.oauth_consents(client_id,user_id,revoked_at) values($1,$3,null),($2,$3,null)",
      [publicClient, confidentialClient, owner],
    );
    for (const deviceId of [device1, device2]) {
      await db.query(
        "insert into public.ordax_product_devices values($1,$2,'active')",
        [deviceId, owner],
      );
    }

    const ensure = async (clientId: string) => (await db.query(
      "select public.ordax_ensure_product_mcp_target_discovery_v1($1,$2) as result",
      [owner, clientId],
    )).rows[0].result;

    const confidential = await ensure(confidentialClient);
    assert.equal(confidential.ok, true);
    assert.equal(confidential.devices_granted, 2);
    const confidentialGrants = (await db.query(
      "select capability, access_mode, state from public.ordax_remote_capability_grants where client_id=$1",
      [confidentialClient],
    )).rows;
    assert.equal(confidentialGrants.length, 2);
    assert.equal(confidentialGrants.every((grant: any) =>
      grant.capability === "product.target.read" &&
      grant.access_mode === "read" &&
      grant.state === "active"
    ), true);

    const publicResult = await ensure(publicClient);
    assert.equal(publicResult.ok, true);
    assert.equal(publicResult.devices_granted, 2);

    await db.query(
      "update auth.oauth_consents set revoked_at=now() where user_id=$1 and client_id=$2",
      [owner, confidentialClient],
    );
    const revoked = await ensure(confidentialClient);
    assert.equal(revoked.ok, false);
    assert.equal(revoked.error, "product_mcp_oauth_consent_required");
    const countAfterRevoke = Number((await db.query(
      "select count(*)::integer as n from public.ordax_remote_capability_grants where client_id=$1 and state='active'",
      [confidentialClient],
    )).rows[0].n);
    assert.equal(countAfterRevoke, 2, "revoked consent cannot create or rotate grants");

    await db.query(
      "update auth.oauth_consents set revoked_at=null where user_id=$1 and client_id=$2",
      [owner, confidentialClient],
    );
    await db.query(
      "update auth.oauth_clients set deleted_at=now() where id=$1",
      [confidentialClient],
    );
    const deleted = await ensure(confidentialClient);
    assert.equal(deleted.ok, false);
    assert.equal(deleted.error, "product_mcp_oauth_consent_required");
  } finally {
    await db.close();
  }
});

test("migration preserves same-owner consent, deleted-client, eligibility and executor-only guards", () => {
  for (const expected of [
    "consent.user_id = p_owner_user_id",
    "consent.revoked_at is null",
    "c.deleted_at is null",
    "c.client_type::text in ('public', 'confidential')",
    "private.ordax_trusted_actor_auth_eligible_v1(p_owner_user_id)",
    "array['product.target.read']::text[]",
    "array['read']::text[]",
    "to ordax_edge_executor",
  ]) assert.ok(migration.includes(expected), expected);
  assert.equal(migration.includes("create table"), false);
  assert.equal(migration.includes("drop table"), false);
});
