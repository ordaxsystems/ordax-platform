import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import test from "node:test";
import { handleProductOwnerGrantAdmin } from "../cloudflare/src/product_owner_grant_admin.ts";
import { isProductTrustedClientPath } from "../cloudflare/src/product_mcp_entry.ts";
import { env, token, withIssuer } from "./product_mcp_test_fixtures.mts";

const here = path.dirname(fileURLToPath(import.meta.url));
const endpoint = "https://mcp.ordax.com.br/v3/owner/devices";
const device = "11111111-1111-4111-8111-111111111111";
const valid = {
  ok: true, schema: "ordax.owner-mcp-devices/1", count: 1,
  devices: [{device_id:device,name:"DESKTOP-TEST",kind:"desktop",
    channel:"development",state:"active",online:true,
    runtime_ready:true,last_seen_at:"2026-11-03T18:00:00Z"}],
};
const auth = (value:string, method="GET", url=endpoint) =>
  new Request(url,{method,headers:{authorization:"Bearer "+value}});

test("every canonical PostgreSQL RPC call has a registry spec, including Owner device inventory", () => {
  // The real ownerDevices handler is dependency-injected in the route tests.
  // Production previously returned HTTP 503 because the SQL RPC was present
  // but its local cast/key spec was missing; mock-based route tests missed it.
  const source = readFileSync(path.resolve(here,
    "../cloudflare/src/product_postgres_store.ts"), "utf8");
  const start = source.indexOf("const RPC_SPECS = {");
  const end = source.indexOf("} as const;", start);
  assert.ok(start >= 0 && end > start, "canonical SQL registry must exist");
  const registry = source.slice(start, end);
  const registered = new Set([...registry.matchAll(/^\s+(ordax_[a-z0-9_]+):\s*\{/gm)]
    .map(match => match[1]));
  const called = [...source.matchAll(/callRpc(?:<[^>]+>)?\(\s*env,\s*"([^"]+)"/g)]
    .map(match => match[1]);
  assert.ok(called.length > 35, "verify all real typed RPC callsites");
  assert.deepEqual([...new Set(called.filter(name => !registered.has(name)))], [],
    "no RPC callsite may lack canonical SQL parameter types");
  assert.match(registry,
    /ordax_owner_mcp_devices_v1:\s*\{\s*keys:\s*\["p_owner_user_id"\],\s*casts:\s*\["uuid"\],\s*\}/);
});

test("MCP Owner inventory is routed through the canonical trusted ingress", () => {
  assert.equal(isProductTrustedClientPath("/v3/owner/devices"),true);
  assert.equal(isProductTrustedClientPath("/v3/owner/devices/other"),false);
  const src = readFileSync(path.resolve(here,"../cloudflare/src/product_mcp_entry.ts"),"utf8");
  assert.match(src,/url\.pathname === PRODUCT_OWNER_MCP_DEVICES_PATH/);
});

test("Owner inventory rejects unauthenticated and delegated clients before PostgreSQL", async () => {
  let called=0;
  const deps={listDevices:async () => {called++;return valid;}} as any;
  const untrusted=await handleProductOwnerGrantAdmin(new Request(endpoint),env,deps);
  assert.equal(untrusted.status,401);
  await withIssuer(async () => {
    const signedDelegated=await token();
    const response=await handleProductOwnerGrantAdmin(auth(signedDelegated),{
      ...env, PRODUCT_OWNER_OAUTH_CLIENT_ID:"202fd3e1-b058-4531-8750-82c57e4b6ca0",
    } as any,deps);
    assert.equal(response.status,403);
    assert.deepEqual(await response.json(),{ok:false,error:"owner_primary_session_required"});
  });
  assert.equal(called,0);
});

test("A signed primary Owner reads bounded device status, never caller-supplied owner id", async () => {
  await withIssuer(async () => {
    const signed=await token({client_id:null});
    const ids:string[]=[];
    const deps={listDevices:async (_:unknown,owner:string)=>{ids.push(owner);return valid;}} as any;
    const success=await handleProductOwnerGrantAdmin(auth(signed),env,deps);
    assert.equal(success.status,200);
    assert.deepEqual(await success.json(),valid);
    assert.deepEqual(ids,["11111111-1111-4111-8111-111111111111"]);
    for(const suffix of ["?owner_user_id="+device,"?device_id="+device,
                         "?limit=100","?foo=bar","?"]) {
      if(suffix==="?") continue;
      const result=await handleProductOwnerGrantAdmin(auth(signed,"GET",endpoint+suffix),env,deps);
      assert.equal(result.status,400,suffix);
      assert.deepEqual(await result.json(),{ok:false,error:"owner_devices_invalid"});
    }
    assert.equal(ids.length,1);
    for(const method of ["POST","DELETE","PUT"]) {
      const denied=await handleProductOwnerGrantAdmin(auth(signed,method),env,deps);
      assert.equal(denied.status,405,method);
    }
    assert.equal(ids.length,1);
  });
});

test("Malformed owner inventory fails closed rather than displaying another user's devices", async () => {
  await withIssuer(async () => {
    const signed=await token({client_id:null});
    const bad=[
      {...valid,count:2},
      {...valid,schema:"unknown"},
      {...valid,devices:[valid.devices[0],valid.devices[0]],count:2},
      {...valid,devices:[{...valid.devices[0],device_id:"not-a-device"}]},
      {...valid,devices:[{...valid.devices[0],online:"true"}]},
      {...valid,devices:[{...valid.devices[0],last_seen_at:"invalid"}]},
    ];
    for(const record of bad) {
      const response=await handleProductOwnerGrantAdmin(auth(signed),env,{
        listDevices:async()=>record,
      } as any);
      assert.equal(response.status,502);
      assert.deepEqual(await response.json(),{ok:false,error:"owner_devices_response_invalid"});
    }
  });
});

test("Owner inventory source uses only existing identity and presence, no shadow authority", () => {
  const filename=path.resolve(here,"../supabase/migrations/20261104005500_owner_mcp_device_inventory_v1.sql");
  const sql=readFileSync(filename,"utf8").toLowerCase();
  assert.match(sql,/create function public\.ordax_owner_mcp_devices_v1/);
  assert.match(sql,/d\.owner_user_id=p_owner_user_id/g);
  assert.match(sql,/private\.ordax_trusted_actor_auth_eligible_v1/);
  assert.match(sql,/public\.ordax_device_presence/);
  assert.match(sql,/to ordax_edge_executor/);
  for(const role of ["public","anon","authenticated","service_role"])
    assert.match(sql,new RegExp("revoke all on function[\\s\\S]*?from[\\s\\S]*?"+role));
  assert.doesNotMatch(sql,/create table|alter table|grant execute[^;]+to service_role/);
});

test("Owner can revoke an exact active device while online and without DEV rollout flags", async () => {
  const revokeUrl=endpoint+"/"+device;
  assert.equal(isProductTrustedClientPath(revokeUrl.replace("https://mcp.ordax.com.br","")),true);
  let calls=0;
  const deps={revokeDevice:async (_env:unknown,ownerId:string,deviceId:string)=>{
    calls++;
    assert.equal(ownerId,"11111111-1111-4111-8111-111111111111");
    assert.equal(deviceId,device);
    return {ok:true,revoked:true,device_id:device,already_revoked:false,grants_revoked:3};
  }} as any;
  const noAuth=await handleProductOwnerGrantAdmin(new Request(revokeUrl,{method:"DELETE"}),env as any,deps);
  assert.equal(noAuth.status,401);
  assert.equal(calls,0);
  await withIssuer(async()=>{
    const signed=await token({client_id:null});
    const signedDelegated=await token();
    const req=(url:string,method="DELETE",bearer=signed)=>new Request(url,{
      method,headers:{authorization:"Bearer "+bearer},
    });
    const delegated=await handleProductOwnerGrantAdmin(req(revokeUrl,"DELETE",signedDelegated),env as any,deps);
    assert.equal(delegated.status,403);
    const noMutationGet=await handleProductOwnerGrantAdmin(req(revokeUrl,"GET"),env as any,deps);
    assert.equal(noMutationGet.status,405);
    for(const invalid of [
      endpoint+"/"+device+"?confirm="+device,
      endpoint+"/other",
      endpoint+"/not-a-uuid",
    ]){
      const rejected=await handleProductOwnerGrantAdmin(req(invalid),env as any,deps);
      assert.equal(rejected.status,400,invalid);
    }
    assert.equal(calls,0);
    const success=await handleProductOwnerGrantAdmin(req(revokeUrl),env as any,deps);
    assert.equal(success.status,200);
    assert.equal((await success.json()).device_id,device);
    assert.equal(calls,1);
  });
});

test("Owner device revocation SQL is channel- and presence-independent and revokes credentials plus every app grant",()=>{
  const sql=readFileSync(path.resolve(here,
    "../supabase/migrations/20261130195000_owner_mcp_device_revoke_v2.sql"),"utf8");
  for(const fragment of [
    "private.ordax_trusted_actor_auth_eligible_v1",
    "v_device.state<>'active'",
    "update private.ordax_product_device_credentials",
    "update public.ordax_remote_capability_grants",
    "set state='revoked'",
    "set online=false",
    "to ordax_edge_executor",
  ]) assert.ok(sql.includes(fragment),fragment);
  for(const forbidden of ["v_device.channel","presence_online","still_online","active_actions",
    "delete from public.ordax_product_devices"])
    assert.equal(sql.toLowerCase().includes(forbidden),false,forbidden);
});
