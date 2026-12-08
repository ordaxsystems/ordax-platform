import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";

const require=createRequire(new URL("../cloudflare/package.json",import.meta.url));
const {PGlite}=require("@electric-sql/pglite");
const folder=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"../supabase/migrations");
const migration=fs.readFileSync(path.join(folder,
  "20261208041000_forge_mcp_instances_prune_v1.sql"),"utf8");
const original=fs.readFileSync(path.join(folder,
  "20261114210500_forge_https_rpc_transport_v1.sql"),"utf8");
const OWNER="11111111-1111-4111-8111-111111111111";
const OTHER="99999999-9999-4999-8999-999999999999";
const CLIENT="22222222-2222-4222-8222-222222222222";
const BOUND="33333333-3333-4333-8333-333333333333";
const LIVE="77777777-7777-4777-8777-777777777777";
const STALE="66666666-6666-4666-8666-666666666666";
const STALE_BUSY="55555555-5555-4555-8555-555555555555";
const FOREIGN="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const MISSING="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const REQUEST="44444444-4444-4444-8444-444444444444";

test("PostgreSQL prunes only stale, unbound, idle instances of the owner",async t=>{
  const db=new PGlite();
  t.after(()=>db.close());
  await db.exec([
    "create schema auth; create schema private;",
    "create role anon;create role authenticated;create role service_role;",
    "create role ordax_edge_runtime;create role ordax_edge_executor;",
    "create table auth.users(id uuid primary key);",
    "create table private.ordax_forge_instances(instance_id uuid primary key,owner_user_id uuid not null,display_name text not null,app_version text not null,reported_online boolean not null,last_seen_at timestamptz,revoked_at timestamptz);",
    "create table private.ordax_forge_mcp_bindings(owner_user_id uuid not null,client_id text not null,instance_id uuid not null,bound_at timestamptz default now(),revoked_at timestamptz,primary key(owner_user_id,client_id));",
    "create table private.ordax_forge_action_requests(request_id uuid primary key,owner_user_id uuid not null,client_id text not null,instance_id uuid not null,status text not null,expires_at timestamptz not null);",
    "create function private.ordax_trusted_actor_auth_eligible_v1(p_owner uuid) returns boolean language sql stable as $$ select p_owner='"+OWNER+"'::uuid; $$;",
    "create function private.ordax_forge_oauth_client_authorized_v1(p_owner uuid,p_client text) returns boolean language sql stable as $$ select p_owner='"+OWNER+"'::uuid and p_client='"+CLIENT+"'::text; $$;",
  ].join("\n"));
  const start=migration.indexOf("create or replace function public.ordax_prune_forge_mcp_instances_v1(");
  const helperEnd=migration.indexOf("create or replace function public.ordax_forge_http_rpc_v1(");
  assert.ok(start>0&&helperEnd>start);
  await db.exec(migration.slice(start,helperEnd));
  const prune=async(instanceId:string|null,olderThan:number|null,owner=OWNER,client=CLIENT)=>{
    const result=await db.query("select public.ordax_prune_forge_mcp_instances_v1($1::uuid,$2::text,$3::uuid,$4::integer) as result",
      [owner,client,instanceId,olderThan]);
    return (result.rows[0] as any).result;
  };
  const revoked=async(id:string)=>{
    const row=await db.query("select revoked_at is not null as revoked from private.ordax_forge_instances where instance_id=$1::uuid",[id]);
    return (row.rows[0] as any).revoked;
  };
  await db.query("insert into auth.users(id) values ($1::uuid),($2::uuid)",[OWNER,OTHER]);
  await db.query("insert into private.ordax_forge_instances(instance_id,owner_user_id,display_name,app_version,reported_online,last_seen_at) values ($1::uuid,$4::uuid,'Bound stale','v1',false,now()-interval '2 days'),($2::uuid,$4::uuid,'Live','v1',true,now()),($3::uuid,$4::uuid,'Stale idle','v1',false,now()-interval '2 days'),($5::uuid,$4::uuid,'Stale busy','v1',false,now()-interval '2 days'),($6::uuid,$7::uuid,'Outra conta','v1',false,now()-interval '2 days')",
    [BOUND,LIVE,STALE,OWNER,STALE_BUSY,FOREIGN,OTHER]);
  await db.query("insert into private.ordax_forge_mcp_bindings(owner_user_id,client_id,instance_id) values ($1::uuid,$2::text,$3::uuid)",[OWNER,CLIENT,BOUND]);
  await db.query("insert into private.ordax_forge_action_requests(request_id,owner_user_id,client_id,instance_id,status,expires_at) values ($1::uuid,$2::uuid,$3::text,$4::uuid,'leased',now()+interval '2 minutes')",
    [REQUEST,OWNER,CLIENT,STALE_BUSY]);

  // Single mode: validation and fail-closed guards.
  assert.equal((await prune(null,null)).error,"forge_instance_prune_invalid");
  assert.equal((await prune(STALE,3600)).error,"forge_instance_prune_invalid");
  assert.equal((await prune(null,3599)).error,"forge_instance_prune_invalid");
  assert.equal((await prune(null,31536001)).error,"forge_instance_prune_invalid");
  assert.equal((await prune(MISSING,null)).error,"forge_instance_prune_not_found");
  assert.equal((await prune(FOREIGN,null)).error,"forge_instance_prune_not_found");
  assert.equal((await prune(BOUND,null)).error,"forge_instance_prune_bound");
  assert.equal((await prune(LIVE,null)).error,"forge_instance_prune_online");
  assert.equal((await prune(STALE_BUSY,null)).error,"forge_instance_prune_pending_actions");
  assert.equal((await prune(STALE,null,OTHER,CLIENT)).error,"forge_mcp_authorization_required");
  assert.equal((await prune(STALE,null,OWNER,"88888888-8888-4888-8888-888888888888")).error,"forge_mcp_authorization_required");
  assert.equal(await revoked(STALE),false);

  // Single mode: a stale, unbound, idle instance is soft-revoked.
  assert.deepEqual(await prune(STALE,null),{
    ok:true,bound_instance_id:BOUND,pruned:[STALE],skipped:[],
    pruned_count:1,truncated:false});
  assert.equal(await revoked(STALE),true);
  assert.equal((await prune(STALE,null)).error,"forge_instance_prune_not_found");

  // Bulk mode: bound is skipped, busy is skipped, live is untouched.
  const bulk=await prune(null,3600);
  assert.equal(bulk.ok,true);
  assert.deepEqual(bulk.pruned,[]);
  assert.deepEqual(bulk.skipped,[
    {instance_id:BOUND,reason:"bound"},
    {instance_id:STALE_BUSY,reason:"pending_actions"},
  ]);
  assert.equal(bulk.pruned_count,0);
  assert.equal(bulk.truncated,false);
  assert.equal(await revoked(BOUND),false);
  assert.equal(await revoked(LIVE),false);

  // Bulk mode prunes a fresh stale instance; a second call finds none.
  const fresh="cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  await db.query("insert into private.ordax_forge_instances(instance_id,owner_user_id,display_name,app_version,reported_online,last_seen_at) values ($1::uuid,$2::uuid,'Fresh stale','v1',false,now()-interval '3 hours')",
    [fresh,OWNER]);
  const second=await prune(null,3600);
  assert.deepEqual(second.pruned,[fresh]);
  assert.equal(second.pruned_count,1);
  assert.equal(await revoked(fresh),true);
  const empty=await prune(null,3600);
  assert.deepEqual(empty.pruned,[]);
  assert.equal(empty.skipped.length,2);

  // The versioned HTTPS RPC dispatch exposes mcp_instances_prune and
  // still rejects unknown operations.
  const identityStart=original.indexOf("create or replace function private.ordax_forge_native_oauth_client_id_v1()");
  const wrapperStart=original.indexOf("create or replace function public.ordax_forge_http_rpc_v1(");
  assert.ok(identityStart>0&&wrapperStart>identityStart);
  await db.exec(original.slice(identityStart,wrapperStart));
  const end=migration.lastIndexOf("commit;");
  await db.exec(migration.slice(helperEnd,end));
  await db.query("select set_config('request.jwt.claims',$1,false)",[
    JSON.stringify({sub:OWNER,client_id:CLIENT,role:"authenticated"})]);
  const http=await db.query("select public.ordax_forge_http_rpc_v1('mcp_instances_prune',$1::jsonb) as result",
    [JSON.stringify({older_than_seconds:3600})]);
  assert.equal((http.rows[0] as any).result.ok,true);
  const badPayload=await db.query("select public.ordax_forge_http_rpc_v1('mcp_instances_prune',$1::jsonb) as result",
    [JSON.stringify({instance_id:STALE_BUSY,older_than_seconds:3600})]);
  assert.equal((badPayload.rows[0] as any).result.error,"forge_http_payload_invalid");
  const unknown=await db.query("select public.ordax_forge_http_rpc_v1('mcp_instances_delete','{}'::jsonb) as result");
  assert.equal((unknown.rows[0] as any).result.error,"forge_http_operation_invalid");
});
