import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261207230000_product_desktop_session_attestation_v1.sql",
  import.meta.url,
), "utf8");

const FINGERPRINT = "c".repeat(64);

async function setup(db: any) {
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
    create table public.ordax_device_presence(
      device_id uuid, online boolean, last_seen_at timestamptz,
      observed_at timestamptz,
      runtime_kind text, agent_version text,
      capability_manifest_digest text, capability_digest text,
      capability_manifest jsonb
    );
    create or replace function private.ordax_trusted_actor_auth_eligible_v1(uuid)
      returns boolean language sql stable as $$ select true $$;
    create or replace function private.ordax_product_presence_online_v1(boolean,timestamptz,timestamptz)
      returns boolean language sql stable as $$ select coalesce($1,false) $$;
    create or replace function private.ordax_resolve_product_remote_grant_v1(uuid,uuid,uuid,uuid,text,text,text,text)
      returns uuid language sql volatile as $$ select null::uuid $$;
    create or replace function public.ordax_authenticate_product_device_v1(uuid,text)
      returns boolean language sql stable as $$ select true $$;
    create or replace function public.ordax_record_product_capacity_v1(uuid,integer)
      returns boolean language sql stable as $$ select true $$;
  `);
  await db.exec(migration);
}

async function presenceRow(db: any, deviceId: string) {
  const { rows } = await db.query(
    "select desktop_session_account_authenticated as account_authenticated,"
    + " desktop_session_pin_unlocked as pin_unlocked,"
    + " desktop_session_subject_fingerprint as subject_fingerprint,"
    + " desktop_session_attested_at as attested_at"
    + " from public.ordax_device_presence where device_id = $1", [deviceId]);
  return rows[0];
}

async function listTargets(db: any, owner: string, client: string) {
  const { rows } = await db.query(
    "select public.ordax_list_product_targets_v1($1,'product-mcp',$2)", [owner, client]);
  const raw = rows[0].ordax_list_product_targets_v1;
  return typeof raw === "string" ? JSON.parse(raw) : raw;
}

test("presence stores a valid Desktop login attestation and targets projects it", async () => {
  const db = new PGlite();
  const owner = randomUUID(), client = randomUUID();
  const device = randomUUID();
  const group = randomUUID();
  try {
    await setup(db);
    await db.query("insert into auth.oauth_clients values($1,null)", [client]);
    await db.query("insert into auth.oauth_consents values($1,$2,null)", [client, owner]);
    await db.query(
      "insert into public.ordax_product_devices values($1,$2,'active','Alpha','desktop','development')",
      [device, owner],
    );
    await db.query(
      "insert into public.ordax_remote_capability_grants values"
      + "($1,$2,'mcp-discovery',$3,null,null,$4,'product-mcp',$5,'product.target.read','read','active',$3,null,'device',now(),now())",
      [randomUUID(), group, owner, device, client],
    );
    const recorded = await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false,true,false,$2,now())",
      [device, FINGERPRINT],
    );
    assert.equal(recorded.rows[0].ordax_record_product_presence_v1, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.pin_unlocked, false);
    assert.equal(row.subject_fingerprint, FINGERPRINT);
    assert.ok(row.attested_at !== null);
    const payload = await listTargets(db, owner, client);
    assert.equal(payload.ok, true);
    assert.equal(payload.targets.length, 1);
    // The same instant renders in the session timezone (timestamptz):
    // compare instants, not strings.
    assert.equal(payload.targets[0].desktop_session.account_authenticated, true);
    assert.equal(payload.targets[0].desktop_session.pin_unlocked, false);
    assert.equal(payload.targets[0].desktop_session.subject_fingerprint, FINGERPRINT);
    assert.equal(
      new Date(payload.targets[0].desktop_session.attested_at).toISOString(),
      new Date(row.attested_at).toISOString(),
    );
  } finally {
    await db.close();
  }
});

test("a Desktop logout is stored as-is and a missing attestation stays unknown", async () => {
  const db = new PGlite();
  const owner = randomUUID(), client = randomUUID();
  const loggedOut = randomUUID(), neverSeen = randomUUID();
  try {
    await setup(db);
    await db.query("insert into auth.oauth_clients values($1,null)", [client]);
    await db.query("insert into auth.oauth_consents values($1,$2,null)", [client, owner]);
    await db.query(
      "insert into public.ordax_product_devices values"
      + "($1,$2,'active','LoggedOut','desktop','development'),"
      + "($3,$2,'active','NeverSeen','desktop','development')",
      [loggedOut, owner, neverSeen],
    );
    await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false,false,true,null,now())",
      [loggedOut],
    );
    await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false)",
      [neverSeen],
    );
    const row = await presenceRow(db, loggedOut);
    assert.equal(row.account_authenticated, false);
    assert.equal(row.pin_unlocked, true);
    assert.equal(row.subject_fingerprint, null);
    assert.ok(row.attested_at !== null);
    const empty = await presenceRow(db, neverSeen);
    assert.equal(empty.account_authenticated, null);
    assert.equal(empty.pin_unlocked, null);
    assert.equal(empty.subject_fingerprint, null);
    assert.equal(empty.attested_at, null);
    const payload = await listTargets(db, owner, client);
    const byId = new Map(payload.targets.map((t: any) => [t.device_id, t]));
    assert.equal(byId.get(loggedOut).desktop_session.account_authenticated, false);
    assert.equal(byId.get(neverSeen).desktop_session, null);
  } finally {
    await db.close();
  }
});

test("a malformed or stale attestation is stored as unknown and never breaks presence", async () => {
  const db = new PGlite();
  const device = randomUUID();
  try {
    await setup(db);
    // Bad fingerprint: the write still succeeds, the session is nulled.
    const bad = await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false,true,false,'not-a-fingerprint',now())",
      [device],
    );
    assert.equal(bad.rows[0].ordax_record_product_presence_v1, true);
    let row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, null);
    assert.equal(row.subject_fingerprint, null);
    assert.equal(row.attested_at, null);
    // Stale attestation (2 hours old): same treatment.
    const stale = await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,true,true,false,$2,now() - interval '2 hours')",
      [device, FINGERPRINT],
    );
    assert.equal(stale.rows[0].ordax_record_product_presence_v1, true);
    row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, null);
    assert.equal(row.subject_fingerprint, null);
    assert.equal(row.attested_at, null);
  } finally {
    await db.close();
  }
});

test("the authenticated heartbeat chain forwards the Desktop attestation to presence", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const token = "a".repeat(64);
  const digest = "b".repeat(64);
  try {
    await setup(db);
    const result = await db.query(
      "select public.ordax_authenticated_product_heartbeat_v1($1,$2,true,'desktop-agent','1.31.0',$3,false,4,true,false,$4,now())",
      [device, token, digest, FINGERPRINT],
    );
    const payload = result.rows[0].ordax_authenticated_product_heartbeat_v1;
    assert.equal(payload.ok, true);
    assert.equal(payload.recorded, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.subject_fingerprint, FINGERPRINT);
  } finally {
    await db.close();
  }
});
