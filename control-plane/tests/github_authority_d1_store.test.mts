import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {createHash,randomUUID} from "node:crypto";
import {
  createOwnerGithubAuthorizationChallengeD1,beginOwnerGithubAuthorizationCompletionD1,
  completeOwnerGithubAuthorizationD1,readOwnerGithubRepositoryCandidatesD1,
  selectOwnerGithubRepositoryD1,applyGithubAuthorityRevocationD1,
} from "../cloudflare/dev/github_authority_d1_store.ts";

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"../cloudflare/d1-dev/migrations");
class Statement{
  db:DatabaseSync;sql:string;values:any[]=[];
  constructor(db:DatabaseSync,sql:string){this.db=db;this.sql=sql;}
  bind(...v:any[]){this.values=v;return this;}
  async first(){return this.db.prepare(this.sql).get(...this.values)??null;}
  async all(){return {results:this.db.prepare(this.sql).all(...this.values)};}
  async run(){
    const q=this.db.prepare(this.sql);
    if(q.columns().length)return {results:q.all(...this.values)};
    return {meta:{changes:Number(q.run(...this.values).changes)}};
  }
}
class D1{
  constructor(){
    this.db=new DatabaseSync(":memory:");this.db.exec("PRAGMA foreign_keys=ON");
    for(const file of ["0001_product_state.sql","0002_product_action_capacity_attestation.sql",
      "0003_product_owner_auth_eligibility.sql","0004_owner_grant_and_client_projection.sql",
      "0005_product_target_discovery_projection.sql","0006_forge_gateway.sql",
      "0007_project_onboarding.sql","0008_project_device_binding.sql",
      "0009_forge_read_authorization.sql","0010_github_authority.sql"])
      this.db.exec(fs.readFileSync(path.join(root,file),"utf8"));
  }
  prepare(sql){return new Statement(this.db,sql);}
  async batch(items){
    this.db.exec("BEGIN");
    try{const out=[];for(const item of items)out.push(await item.run());this.db.exec("COMMIT");return out;}
    catch(e){this.db.exec("ROLLBACK");throw e;}
  }
  close(){this.db.close();}
}
const hash=(s:string)=>createHash("sha256").update(s).digest("hex");
function fixture(){
  const d1=new D1(),db=d1.db,now=Date.now(),owner=randomUUID(),device=randomUUID(),space=randomUUID(),project=randomUUID();
  const issuer="https://issuer.example/auth/v1";
  db.prepare("INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',?,?)").run(owner,issuer,owner,now,now);
  db.prepare("INSERT INTO product_owner_auth_eligibility(owner_user_id,deleted_at_ms,is_anonymous,confirmed_at_ms,banned_until_ms,account_exists,verified_at_ms) VALUES(?,NULL,0,?,NULL,1,?)").run(owner,now,now);
  db.prepare("INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state,token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)").run(device,owner,"DEV","a".repeat(64),now,now);
  db.prepare("INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms,kind) VALUES(?,?,?,'active',?,?,'work')").run(space,owner,"Space",now,now);
  db.prepare("INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) VALUES(?,?,?,?,'active',?,?)").run(project,space,owner,"Project",now,now);
  return {d1,db,now,owner,device,space,project,issuer};
}
const candidate={installation_id:"501",installation_account_id:"601",installation_account_login:"ordaxsystems",
  repository_id:"701",repository_full_name:"ordaxsystems/ordax-platform",default_branch:"main"};
async function authorize(f:ReturnType<typeof fixture>){
  const challengeId=randomUUID(),stateSha=hash("state-token");
  const created=await createOwnerGithubAuthorizationChallengeD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{
    ownerUserId:f.owner,projectId:f.project,challengeId,stateSha256:stateSha,
    expiresAt:new Date(Date.now()+600000).toISOString(),
  });
  assert.equal(created.ok,true);
  const begun=await beginOwnerGithubAuthorizationCompletionD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{
    ownerUserId:f.owner,challengeId,stateSha256:stateSha,
  });
  assert.equal(begun.ok,true);
  const completed=await completeOwnerGithubAuthorizationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{
    ownerUserId:f.owner,challengeId,githubUserId:"999",githubUserLogin:"ordax-owner",candidates:[candidate],
  });
  assert.equal(completed.ok,true,JSON.stringify(completed));
  return challengeId;
}
test("GitHub OAuth challenge, server-verified candidate read and explicit repository selection port to D1",async()=>{
  const f=fixture();
  try{
    const challenge=await authorize(f);
    const listed=await readOwnerGithubRepositoryCandidatesD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:challenge});
    assert.equal(listed.ok,true);
    assert.equal(listed.repositories.length,1);
    assert.equal(listed.repositories[0].repository_id,"701");
    const selected=await selectOwnerGithubRepositoryD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:challenge,repositoryId:"701"});
    assert.equal(selected.ok,true);
    assert.equal(selected.next_state,"needs_device_binding");
    const row=f.db.prepare("SELECT owner_user_id,installation_id,repository_id,repository_full_name,state,metadata_json FROM product_project_connections WHERE project_id=?").get(f.project);
    assert.equal(row.owner_user_id,f.owner);
    assert.equal(row.installation_id,501);
    assert.equal(row.repository_id,701);
    assert.equal(row.state,"active");
    assert.equal(JSON.parse(row.metadata_json).verified_github_user_id,"999");
    const replay=await selectOwnerGithubRepositoryD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:challenge,repositoryId:"701"});
    assert.equal(replay.ok,false);
  }finally{f.d1.close();}
});
test("GitHub completion rejects client-shaped/unverified candidates and fails closed on Owner eligibility",async()=>{
  const f=fixture();
  try{
    const challenge=await authorize(f);
    const second=randomUUID();
    const state=hash("other-state");
    await createOwnerGithubAuthorizationChallengeD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,projectId:f.project,challengeId:second,stateSha256:state,expiresAt:new Date(Date.now()+600000).toISOString()});
    await beginOwnerGithubAuthorizationCompletionD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:second,stateSha256:state});
    const invalid=await completeOwnerGithubAuthorizationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:second,githubUserId:"999",githubUserLogin:"owner",candidates:[{...candidate,untrusted:true}]});
    assert.equal(invalid.error,"github_repository_candidates_invalid");
    f.db.prepare("UPDATE product_owner_auth_eligibility SET is_anonymous=1 WHERE owner_user_id=?").run(f.owner);
    const denied=await createOwnerGithubAuthorizationChallengeD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,projectId:f.project,challengeId:randomUUID(),stateSha256:hash("denied"),expiresAt:new Date(Date.now()+600000).toISOString()});
    assert.equal(denied.error,"product_owner_auth_ineligible");
  }finally{f.d1.close();}
});
test("A user-level revocation after OAuth verification blocks repository selection",async()=>{
  const f=fixture();
  try{
    const challenge=await authorize(f);
    const revoked=await applyGithubAuthorityRevocationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{
      deliveryId:randomUUID(),event:"github_app_authorization",action:"revoked",
      installationId:null,githubUserId:"999",repositoryIds:[],payloadSha256:hash("signed-revocation"),
    });
    assert.equal(revoked.ok,true);
    const selection=await selectOwnerGithubRepositoryD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{
      ownerUserId:f.owner,challengeId:challenge,repositoryId:"701",
    });
    assert.equal(selection.ok,false);
    assert.equal(selection.error,"github_repository_authority_revoked");
    assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM product_project_connections WHERE project_id=? AND state='active'").get(f.project).n,0);
  }finally{f.d1.close();}
});
test("Signed GitHub user revocation cascades atomically and exact delivery replay is idempotent",async()=>{
  const f=fixture();
  try{
    const challenge=await authorize(f);
    const selected=await selectOwnerGithubRepositoryD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{ownerUserId:f.owner,challengeId:challenge,repositoryId:"701"});
    assert.equal(selected.ok,true);
    const connection=selected.connection_id,grantGroup=randomUUID(),binding=randomUUID(),intent=randomUUID(),request=randomUUID();
    f.db.prepare("INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,granted_by_user_id,updated_at_ms) VALUES(?,?,'active','execute',?,?,?)").run(f.space,f.device,f.owner,f.now,f.now);
    f.db.prepare("INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) VALUES(?,?,?,?,'active','[]',?,?)").run(binding,f.project,f.device,"project-1",f.now,f.now);
    f.db.prepare("INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) VALUES(?,?,?,?,?,'product-mcp','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','project','project-workspace-read','active',?,?,?,?)")
      .run(grantGroup,f.owner,f.space,f.project,f.device,f.owner,f.now+600000,f.now,f.now);
    f.db.prepare("INSERT INTO product_project_device_binding_intents(intent_id,owner_user_id,space_id,project_id,device_id,connection_id,repository_id,repository_full_name,expires_at_ms,created_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?)")
      .run(intent,f.owner,f.space,f.project,f.device,connection,701,"ordaxsystems/ordax-platform",f.now+300000,f.now);
    f.db.prepare("INSERT INTO product_action_requests(request_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,expires_at_ms,created_at_ms) VALUES(?,?,?,?,?,'product-mcp','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','workspace.project_snapshot','read','{}',?,'github-revoke-idem-01',?,'queued',?,?)")
      .run(request,f.owner,f.space,f.project,f.device,hash("{}"),randomUUID(),f.now+300000,f.now);
    const input={deliveryId:randomUUID(),event:"github_app_authorization" as const,action:"revoked",installationId:null,githubUserId:"999",repositoryIds:[],payloadSha256:hash("signed-raw-body")};
    const first=await applyGithubAuthorityRevocationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},input);
    assert.equal(first.ok,true);
    assert.equal(first.connection_count,1);
    assert.equal(first.binding_count,1);
    assert.equal(first.grant_count,1);
    assert.equal(first.intent_count,1);
    assert.equal(first.action_count,1);
    assert.equal(f.db.prepare("SELECT state FROM product_project_connections WHERE connection_id=?").get(connection).state,"revoked");
    assert.equal(f.db.prepare("SELECT state FROM product_project_device_bindings WHERE binding_id=?").get(binding).state,"revoked");
    assert.equal(f.db.prepare("SELECT state FROM product_remote_grant_groups WHERE grant_group_id=?").get(grantGroup).state,"revoked");
    assert.equal(f.db.prepare("SELECT status,error_code FROM product_action_requests WHERE request_id=?").get(request).status,"cancelled");
    assert.ok(f.db.prepare("SELECT consumed_at_ms FROM product_project_device_binding_intents WHERE intent_id=?").get(intent).consumed_at_ms);
    const replay=await applyGithubAuthorityRevocationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},input);
    assert.equal(replay.ok,true);assert.equal(replay.replayed,true);
    assert.equal(replay.action_count,1);
    const conflict=await applyGithubAuthorityRevocationD1({DB:f.d1,PRODUCT_AUTH_ISSUER:f.issuer},{...input,payloadSha256:hash("different")});
    assert.equal(conflict.ok,false);assert.equal(conflict.error,"github_webhook_delivery_conflict");
  }finally{f.d1.close();}
});
