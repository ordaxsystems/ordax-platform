import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomUUID } from "node:crypto";
import { forgeReadAuthorizationD1 } from "../cloudflare/dev/forge_read_authorization_d1_store.ts";

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"../cloudflare/d1-dev/migrations");
class Statement {
  db:DatabaseSync;sql:string;values:any[]=[];
  constructor(db:DatabaseSync,sql:string){this.db=db;this.sql=sql;}
  bind(...values:any[]){this.values=values;return this;}
  async first(){return this.db.prepare(this.sql).get(...this.values)??null;}
}
class D1 {
  constructor(){
    this.db=new DatabaseSync(":memory:");
    this.db.exec("PRAGMA foreign_keys=ON");
    for(const name of ["0001_product_state.sql","0002_product_action_capacity_attestation.sql",
      "0003_product_owner_auth_eligibility.sql","0004_owner_grant_and_client_projection.sql",
      "0005_product_target_discovery_projection.sql","0006_forge_gateway.sql",
      "0007_project_onboarding.sql","0008_project_device_binding.sql","0009_forge_read_authorization.sql"])
      this.db.exec(fs.readFileSync(path.join(root,name),"utf8"));
  }
  prepare(sql){return new Statement(this.db,sql);}
  close(){this.db.close();}
}
const digest=(s:string)=>createHash("sha256").update(s).digest("hex");
function fixture(){
  const d1=new D1(),db=d1.db,now=Date.now();
  const owner=randomUUID(),device=randomUUID(),client=randomUUID(),group=randomUUID(),grant=randomUUID();
  const request=randomUUID(),effect=randomUUID(),attempt=randomUUID(),lease=randomUUID(),agent=randomUUID();
  const token="device-token-credential-0123456789abcdef",tokenSha=digest(token);
  db.prepare("INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',?,?)")
    .run(owner,"https://issuer.example/auth/v1",owner,now,now);
  db.prepare("INSERT INTO product_owner_auth_eligibility(owner_user_id,deleted_at_ms,is_anonymous,confirmed_at_ms,banned_until_ms,account_exists,verified_at_ms) VALUES(?,NULL,0,?,NULL,1,?)")
    .run(owner,now,now);
  db.prepare("INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state,token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)")
    .run(device,owner,"DEV",tokenSha,now,now);
  db.prepare("INSERT INTO product_oauth_clients(client_id,deleted_at_ms,created_at_ms,updated_at_ms) VALUES(?,NULL,?,?)")
    .run(client,now,now);
  db.prepare("INSERT INTO product_client_consents(owner_user_id,client_kind,client_id,consent_state,granted_at_ms) VALUES(?,'product-mcp',?,'active',?)")
    .run(owner,client,now);
  db.prepare("INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) VALUES(?,?,NULL,NULL,?,'product-mcp',?,'device','forge-app-read','active',?,?,?,?)")
    .run(group,owner,device,client,owner,now+600000,now,now);
  db.prepare("INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) VALUES(?,?, 'forge.app_read','read')")
    .run(grant,group);
  db.prepare("INSERT INTO product_action_requests(request_id,owner_user_id,device_id,grant_id,client_kind,client_id,capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,attempt_id,lease_id,execution_epoch,agent_instance_id,boot_id,lease_expires_at_ms,expires_at_ms,created_at_ms,started_at_ms) VALUES(?,?,?,?,? ,?,'forge.app_read','read','{}',? ,?,?,'running',?,?,1,?,?,?, ?,?,?)")
    .run(request,owner,device,grant,"product-mcp",client,digest("{}"),"forge-read-idempotency-001",effect,attempt,lease,agent,"desktop-boot-0001",now+180000,now+240000,now,now);
  return {d1,owner,device,client,group,grant,request,effect,attempt,lease,agent,tokenSha,now};
}
function input(f,overrides={}){return {deviceId:f.device,tokenSha256:f.tokenSha,requestId:f.request,effectId:f.effect,attemptId:f.attempt,leaseId:f.lease,executionEpoch:1,agentInstanceId:f.agent,bootId:"desktop-boot-0001",...overrides};}

test("Forge read authorization is derived only from the active fenced action and D1 Product authority",async()=>{
  const f=fixture();
  try{
    const result=await forgeReadAuthorizationD1({DB:f.d1},input(f));
    assert.equal(result.ok,true);
    assert.equal(result.authorization.subject_id,f.owner);
    assert.equal(result.authorization.client_id,f.client);
    assert.equal(result.authorization.device_id,f.device);
    assert.equal(result.authorization.grant_id,f.grant);
    assert.equal(result.authorization.capability,"forge.app_read");
    assert.ok(result.authorization.expires_at_ms<=f.now+180000);
    assert.ok(result.authorization.expires_at_ms<=f.now+300000);
  }finally{f.d1.close();}
});

test("Forge read authorization rejects client-supplied identity, stale fence, revoked consent, and revoked grant",async()=>{
  const f=fixture();
  try{
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f,{tokenSha256:"0".repeat(64)}))).ok,false);
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f,{executionEpoch:2}))).ok,false);
    f.d1.db.prepare("UPDATE product_client_consents SET consent_state='revoked',revoked_at_ms=? WHERE owner_user_id=? AND client_id=?").run(Date.now(),f.owner,f.client);
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f))).ok,false);
    f.d1.db.prepare("UPDATE product_client_consents SET consent_state='active',revoked_at_ms=NULL WHERE owner_user_id=? AND client_id=?").run(f.owner,f.client);
    f.d1.db.prepare("UPDATE product_remote_grant_groups SET state='revoked' WHERE grant_group_id=?").run(f.group);
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f))).ok,false);
  }finally{f.d1.close();}
});

test("Forge read authorization denies expired lease and ineligible Owner",async()=>{
  const f=fixture();
  try{
    f.d1.db.prepare("UPDATE product_action_requests SET lease_expires_at_ms=? WHERE request_id=?").run(Date.now()-1,f.request);
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f))).ok,false);
    f.d1.db.prepare("UPDATE product_action_requests SET lease_expires_at_ms=? WHERE request_id=?").run(Date.now()+60000,f.request);
    f.d1.db.prepare("UPDATE product_owner_auth_eligibility SET is_anonymous=1 WHERE owner_user_id=?").run(f.owner);
    assert.equal((await forgeReadAuthorizationD1({DB:f.d1},input(f))).ok,false);
  }finally{f.d1.close();}
});
