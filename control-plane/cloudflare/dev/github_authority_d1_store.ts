/**
 * DEV D1 authority for the six canonical GitHub authorization/revocation RPCs.
 * OAuth code exchange, PKCE, GitHub API verification and raw-body webhook HMAC
 * remain in the existing server handlers. This store accepts only their
 * verified server outputs; HTTP clients never submit provider identities.
 */
export type GithubD1Statement = {
  bind(...values: unknown[]): GithubD1Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{results?:T[]}>;
  run(): Promise<{meta?:{changes?:number}}>;
};
export type GithubD1DB = {
  prepare(sql:string):GithubD1Statement;
  batch(statements:GithubD1Statement[]):Promise<Array<{meta?:{changes?:number}}>>;
};
export type GithubD1Env = {DB:GithubD1DB;PRODUCT_AUTH_ISSUER:string};
type Json=Record<string,unknown>;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64=/^[0-9a-f]{64}$/;
const LOGIN=/^[A-Za-z0-9-]{1,100}$/;
const REPOSITORY=/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
const DECIMAL=/^[1-9][0-9]{0,15}$/;
const changed=(r:{meta?:{changes?:number}}|undefined)=>Number(r?.meta?.changes??0);
const fail=(error:string):Json=>({ok:false,error});
const stamp=()=>Date.now();
function safeProviderId(value:unknown):number|null {
  if(typeof value!=="string"||!DECIMAL.test(value))return null;
  const n=Number(value);return Number.isSafeInteger(n)&&n>0?n:null;
}
function repositoryName(value:unknown):string|null {
  if(typeof value!=="string"||value!==value.trim()||value.length<3||value.length>140||!REPOSITORY.test(value))return null;
  return value;
}
async function ownerEligible(db:GithubD1DB,issuer:string,owner:string):Promise<boolean>{
  if(!UUID.test(owner)||typeof issuer!=="string"||issuer.length<8||issuer.length>512)return false;
  const t=stamp();
  await db.prepare("INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',?,?) ON CONFLICT(issuer,subject_id) DO NOTHING")
    .bind(owner,issuer,owner,t,t).run();
  const identity=await db.prepare("SELECT 1 FROM product_owners WHERE owner_user_id=? AND issuer=? AND subject_id=? AND state='active'")
    .bind(owner,issuer,owner).first();
  if(!identity)return false;
  return !!await db.prepare("SELECT 1 FROM product_owner_auth_eligibility WHERE owner_user_id=? AND deleted_at_ms IS NULL AND is_anonymous=0 AND confirmed_at_ms IS NOT NULL AND (banned_until_ms IS NULL OR banned_until_ms<=?) AND account_exists=1")
    .bind(owner,t).first();
}
const adminSql="(s.owner_user_id=? OR EXISTS(SELECT 1 FROM product_space_members m WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin'))";
async function projectAuthority(db:GithubD1DB,owner:string,projectId:string){
  return db.prepare("SELECT p.project_id,p.space_id FROM product_projects p JOIN product_spaces s ON s.space_id=p.space_id WHERE p.project_id=? AND p.state='active' AND s.state='active' AND "+adminSql)
    .bind(projectId,owner,owner).first<{project_id:string;space_id:string}>();
}
export async function createOwnerGithubAuthorizationChallengeD1(env:GithubD1Env,input:{
  ownerUserId:string;projectId:string;challengeId:string;stateSha256:string;expiresAt:string;
}):Promise<Json>{
  if(!UUID.test(input.ownerUserId)||!UUID.test(input.projectId)||!UUID.test(input.challengeId)||!HEX64.test(input.stateSha256))return fail("github_authorization_challenge_invalid");
  const now=stamp(),expires=Date.parse(input.expiresAt);
  if(!Number.isFinite(expires)||expires<=now+120000||expires>now+1200000)return fail("github_authorization_challenge_invalid");
  if(!await ownerEligible(env.DB,env.PRODUCT_AUTH_ISSUER,input.ownerUserId))return fail("product_owner_auth_ineligible");
  const project=await projectAuthority(env.DB,input.ownerUserId,input.projectId);
  if(!project)return fail("space_admin_required");
  const active=await env.DB.prepare("SELECT 1 FROM product_project_connections WHERE project_id=? AND provider='github' AND state='active' LIMIT 1").bind(input.projectId).first();
  if(active)return fail("project_github_connection_exists");
  const result=await env.DB.batch([
    env.DB.prepare("DELETE FROM product_owner_github_authorization_challenges WHERE owner_user_id=? AND expires_at_ms<=?").bind(input.ownerUserId,now),
    env.DB.prepare("INSERT INTO product_owner_github_authorization_challenges(challenge_id,owner_user_id,project_id,space_id,state_sha256,status,expires_at_ms,created_at_ms,updated_at_ms) SELECT ?,?,?,?,?,'pending',?,?,? WHERE EXISTS(SELECT 1 FROM product_projects p JOIN product_spaces s ON s.space_id=p.space_id WHERE p.project_id=? AND p.space_id=? AND p.state='active' AND s.state='active' AND "+adminSql+") AND EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1) AND NOT EXISTS(SELECT 1 FROM product_project_connections c WHERE c.project_id=? AND c.provider='github' AND c.state='active')")
      .bind(input.challengeId,input.ownerUserId,input.projectId,project.space_id,input.stateSha256,expires,now,now,input.projectId,project.space_id,input.ownerUserId,input.ownerUserId,input.ownerUserId,now,input.projectId)
  ]);
  if(changed(result[1])!==1)return fail("github_authorization_challenge_invalid");
  return {ok:true,challenge_id:input.challengeId,project_id:input.projectId,expires_at:new Date(expires).toISOString()};
}
export async function beginOwnerGithubAuthorizationCompletionD1(env:GithubD1Env,input:{
  ownerUserId:string;challengeId:string;stateSha256:string;
}):Promise<Json>{
  if(!UUID.test(input.ownerUserId)||!UUID.test(input.challengeId)||!HEX64.test(input.stateSha256))return fail("github_authorization_completion_invalid");
  if(!await ownerEligible(env.DB,env.PRODUCT_AUTH_ISSUER,input.ownerUserId))return fail("product_owner_auth_ineligible");
  const now=stamp();
  const row=await env.DB.prepare("UPDATE product_owner_github_authorization_challenges SET status='verifying',updated_at_ms=? WHERE challenge_id=? AND owner_user_id=? AND state_sha256=? AND status='pending' AND expires_at_ms>? AND EXISTS(SELECT 1 FROM product_projects p JOIN product_spaces s ON s.space_id=p.space_id WHERE p.project_id=product_owner_github_authorization_challenges.project_id AND p.space_id=product_owner_github_authorization_challenges.space_id AND p.state='active' AND s.state='active' AND "+adminSql+") AND EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1) RETURNING project_id,expires_at_ms")
    .bind(now,input.challengeId,input.ownerUserId,input.stateSha256,now,input.ownerUserId,input.ownerUserId,input.ownerUserId,now)
    .first<{project_id:string;expires_at_ms:number}>();
  if(!row)return fail("github_authorization_challenge_invalid");
  return {ok:true,challenge_id:input.challengeId,project_id:row.project_id,expires_at:new Date(row.expires_at_ms).toISOString()};
}
export async function completeOwnerGithubAuthorizationD1(env:GithubD1Env,input:{
  ownerUserId:string;challengeId:string;githubUserId:string;githubUserLogin:string;candidates:readonly Record<string,unknown>[];
}):Promise<Json>{
  const githubUserId=safeProviderId(input.githubUserId);
  if(!UUID.test(input.ownerUserId)||!UUID.test(input.challengeId)||githubUserId===null||!LOGIN.test(input.githubUserLogin)||!Array.isArray(input.candidates)||input.candidates.length>500)
    return fail("github_authorization_result_invalid");
  const ids=new Set<number>();
  const normalized:Json[]=[];
  for(const raw of input.candidates){
    if(!raw||typeof raw!=="object"||Array.isArray(raw))return fail("github_repository_candidates_invalid");
    const keys=Object.keys(raw).sort().join(",");
    if(keys!=="default_branch,installation_account_id,installation_account_login,installation_id,repository_full_name,repository_id")return fail("github_repository_candidates_invalid");
    const installationId=safeProviderId(raw.installation_id),accountId=safeProviderId(raw.installation_account_id),repositoryId=safeProviderId(raw.repository_id);
    const account=raw.installation_account_login,fullName=repositoryName(raw.repository_full_name),branch=raw.default_branch;
    if(installationId===null||accountId===null||repositoryId===null||typeof account!=="string"||!LOGIN.test(account)||!fullName||
      fullName.slice(0,fullName.indexOf("/")).toLowerCase()!==account.toLowerCase()||
      !(branch===null||(typeof branch==="string"&&branch.length>=1&&branch.length<=255&&!/[\x00-\x1f\x7f]/.test(branch))))
      return fail("github_repository_candidates_invalid");
    if(ids.has(repositoryId))return fail("github_repository_candidates_duplicate");
    ids.add(repositoryId);
    normalized.push({installation_id:installationId,installation_account_id:accountId,installation_account_login:account,repository_id:repositoryId,repository_full_name:fullName,default_branch:branch});
  }
  if(!await ownerEligible(env.DB,env.PRODUCT_AUTH_ISSUER,input.ownerUserId))return fail("product_owner_auth_ineligible");
  const now=stamp();
  const challenge=await env.DB.prepare("SELECT c.project_id,c.space_id,c.expires_at_ms FROM product_owner_github_authorization_challenges c JOIN product_projects p ON p.project_id=c.project_id AND p.space_id=c.space_id AND p.state='active' JOIN product_spaces s ON s.space_id=c.space_id AND s.state='active' WHERE c.challenge_id=? AND c.owner_user_id=? AND c.status='verifying' AND c.expires_at_ms>? AND "+adminSql)
    .bind(input.challengeId,input.ownerUserId,now,input.ownerUserId,input.ownerUserId).first<{project_id:string;space_id:string;expires_at_ms:number}>();
  if(!challenge)return fail("github_authorization_challenge_invalid");
  const json=JSON.stringify(normalized);
  const results=await env.DB.batch([
    env.DB.prepare("UPDATE product_projects SET updated_at_ms=updated_at_ms WHERE project_id=? AND space_id=? AND state='active'").bind(challenge.project_id,challenge.space_id),
    env.DB.prepare("DELETE FROM product_owner_github_repository_candidates WHERE challenge_id=?").bind(input.challengeId),
    env.DB.prepare("INSERT INTO product_owner_github_repository_candidates(challenge_id,installation_id,installation_account_id,installation_account_login,repository_id,repository_full_name,default_branch,expires_at_ms,created_at_ms) SELECT ?,CAST(json_extract(j.value,'$.installation_id') AS INTEGER),CAST(json_extract(j.value,'$.installation_account_id') AS INTEGER),json_extract(j.value,'$.installation_account_login'),CAST(json_extract(j.value,'$.repository_id') AS INTEGER),json_extract(j.value,'$.repository_full_name'),json_extract(j.value,'$.default_branch'),?,? FROM json_each(?) j WHERE EXISTS(SELECT 1 FROM product_owner_github_authorization_challenges c JOIN product_projects p ON p.project_id=c.project_id AND p.space_id=c.space_id AND p.state='active' JOIN product_spaces s ON s.space_id=c.space_id AND s.state='active' WHERE c.challenge_id=? AND c.owner_user_id=? AND c.status='verifying' AND c.expires_at_ms>? AND "+adminSql+")")
      .bind(input.challengeId,challenge.expires_at_ms,now,json,input.challengeId,input.ownerUserId,now,input.ownerUserId,input.ownerUserId),
    env.DB.prepare("UPDATE product_owner_github_authorization_challenges SET status='verified',github_user_id=?,github_user_login=?,verified_at_ms=?,updated_at_ms=? WHERE challenge_id=? AND owner_user_id=? AND status='verifying' AND expires_at_ms>? AND EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1)")
      .bind(githubUserId,input.githubUserLogin,now,now,input.challengeId,input.ownerUserId,now,input.ownerUserId,now)
  ]);
  if(changed(results[0])!==1||changed(results[2])!==normalized.length||changed(results[3])!==1)return fail("github_authorization_challenge_invalid");
  return {ok:true,challenge_id:input.challengeId,project_id:challenge.project_id,candidate_count:normalized.length,expires_at:new Date(challenge.expires_at_ms).toISOString()};
}
export async function readOwnerGithubRepositoryCandidatesD1(env:GithubD1Env,input:{
  ownerUserId:string;challengeId:string;
}):Promise<Json>{
  if(!UUID.test(input.ownerUserId)||!UUID.test(input.challengeId))return fail("github_repository_candidates_unavailable");
  const now=stamp();
  const challenge=await env.DB.prepare("SELECT c.project_id,c.expires_at_ms FROM product_owner_github_authorization_challenges c JOIN product_projects p ON p.project_id=c.project_id AND p.space_id=c.space_id AND p.state='active' JOIN product_spaces s ON s.space_id=c.space_id AND s.state='active' WHERE c.challenge_id=? AND c.owner_user_id=? AND c.status='verified' AND c.expires_at_ms>? AND "+adminSql)
    .bind(input.challengeId,input.ownerUserId,now,input.ownerUserId,input.ownerUserId).first<{project_id:string;expires_at_ms:number}>();
  if(!challenge)return fail("github_repository_candidates_unavailable");
  const candidates=await env.DB.prepare("SELECT repository_id,repository_full_name,default_branch,installation_account_login FROM product_owner_github_repository_candidates WHERE challenge_id=? AND expires_at_ms>? ORDER BY lower(repository_full_name),repository_id")
    .bind(input.challengeId,now).all<Record<string,unknown>>();
  return {ok:true,challenge_id:input.challengeId,project_id:challenge.project_id,
    repositories:(candidates.results??[]).map(row=>({...row,repository_id:String(row.repository_id)})),
    expires_at:new Date(challenge.expires_at_ms).toISOString()};
}
export async function selectOwnerGithubRepositoryD1(env:GithubD1Env,input:{
  ownerUserId:string;challengeId:string;repositoryId:string;
}):Promise<Json>{
  const repositoryId=safeProviderId(input.repositoryId);
  if(!UUID.test(input.ownerUserId)||!UUID.test(input.challengeId)||repositoryId===null)return fail("github_repository_selection_invalid");
  if(!await ownerEligible(env.DB,env.PRODUCT_AUTH_ISSUER,input.ownerUserId))return fail("product_owner_auth_ineligible");
  const now=stamp();
  const challenge=await env.DB.prepare("SELECT c.project_id,c.space_id,c.verified_at_ms,c.github_user_id FROM product_owner_github_authorization_challenges c JOIN product_projects p ON p.project_id=c.project_id AND p.space_id=c.space_id AND p.state='active' JOIN product_spaces s ON s.space_id=c.space_id AND s.state='active' WHERE c.challenge_id=? AND c.owner_user_id=? AND c.status='verified' AND c.expires_at_ms>? AND "+adminSql)
    .bind(input.challengeId,input.ownerUserId,now,input.ownerUserId,input.ownerUserId).first<{project_id:string;space_id:string;verified_at_ms:number|null;github_user_id:number|null}>();
  if(!challenge||challenge.verified_at_ms===null||challenge.github_user_id===null)return fail("github_authorization_challenge_invalid");
  const candidate=await env.DB.prepare("SELECT installation_id,installation_account_id,repository_id,repository_full_name,default_branch FROM product_owner_github_repository_candidates WHERE challenge_id=? AND repository_id=? AND expires_at_ms>?")
    .bind(input.challengeId,repositoryId,now).first<{installation_id:number;installation_account_id:number;repository_id:number;repository_full_name:string;default_branch:string|null}>();
  if(!candidate)return fail("github_repository_not_verified");
  const active=await env.DB.prepare("SELECT 1 FROM product_project_connections WHERE project_id=? AND provider='github' AND state='active'").bind(challenge.project_id).first();
  if(active)return fail("project_github_connection_exists");
  const revoked=await env.DB.prepare("SELECT 1 FROM product_github_authority_revocations WHERE revoked_at_ms>=? AND ((scope_kind='user' AND github_user_id=?) OR (scope_kind='installation' AND installation_id=?) OR (scope_kind='repository' AND installation_id=? AND repository_id=?)) LIMIT 1")
    .bind(challenge.verified_at_ms,challenge.github_user_id,candidate.installation_id,candidate.installation_id,candidate.repository_id).first();
  if(revoked)return fail("github_repository_authority_revoked");
  const existing=await env.DB.prepare("SELECT connection_id,state FROM product_project_connections WHERE project_id=? AND provider='github' AND repository_id=? ORDER BY created_at_ms DESC LIMIT 1")
    .bind(challenge.project_id,candidate.repository_id).first<{connection_id:string;state:string}>();
  const connectionId=existing?.connection_id??crypto.randomUUID(),metadata=JSON.stringify({authority:"github_app_user_authorization_v1",verified_at:new Date(challenge.verified_at_ms).toISOString(),verified_github_user_id:String(challenge.github_user_id)});
  const finalAuthority=
    "EXISTS(SELECT 1 FROM product_owner_github_authorization_challenges c " +
    "JOIN product_projects p ON p.project_id=c.project_id AND p.space_id=c.space_id " +
    "JOIN product_spaces s ON s.space_id=c.space_id " +
    "WHERE c.challenge_id=? AND c.owner_user_id=? AND c.status='verified' AND c.expires_at_ms>? " +
    "AND c.verified_at_ms=? AND c.github_user_id=? AND p.project_id=? AND p.space_id=? " +
    "AND p.state='active' AND s.state='active' AND "+adminSql+") " +
    "AND EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? " +
    "AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL " +
    "AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1) " +
    "AND NOT EXISTS(SELECT 1 FROM product_github_authority_revocations r WHERE r.revoked_at_ms>=? " +
    "AND ((r.scope_kind='user' AND r.github_user_id=?) " +
    "OR (r.scope_kind='installation' AND r.installation_id=?) " +
    "OR (r.scope_kind='repository' AND r.installation_id=? AND r.repository_id=?))) " +
    "AND EXISTS(SELECT 1 FROM product_owner_github_repository_candidates x WHERE x.challenge_id=? " +
    "AND x.repository_id=? AND x.installation_id=? AND x.repository_full_name=? AND x.expires_at_ms>?)";
  const authorityValues=[input.challengeId,input.ownerUserId,now,challenge.verified_at_ms,challenge.github_user_id,
    challenge.project_id,challenge.space_id,input.ownerUserId,input.ownerUserId,input.ownerUserId,now,
    challenge.verified_at_ms,challenge.github_user_id,candidate.installation_id,candidate.installation_id,
    candidate.repository_id,input.challengeId,candidate.repository_id,candidate.installation_id,
    candidate.repository_full_name,now];
  const connectionWrite=existing
    ? env.DB.prepare("UPDATE product_project_connections SET space_id=?,owner_user_id=?,external_account_id=?,installation_id=?,repository_full_name=?,default_branch=?,access_mode='read',state='active',metadata_json=?,updated_at_ms=? WHERE connection_id=? AND state='revoked' AND NOT EXISTS(SELECT 1 FROM product_project_connections x WHERE x.project_id=? AND x.provider='github' AND x.state='active') AND "+finalAuthority)
      .bind(challenge.space_id,input.ownerUserId,String(candidate.installation_account_id),candidate.installation_id,candidate.repository_full_name,candidate.default_branch,metadata,now,connectionId,challenge.project_id,...authorityValues)
    : env.DB.prepare("INSERT INTO product_project_connections(connection_id,project_id,space_id,owner_user_id,provider,state,repository_id,repository_full_name,created_at_ms,external_account_id,installation_id,default_branch,access_mode,metadata_json,updated_at_ms) SELECT ?,?,?,?,?, 'active',?,?,?,?,?,?,'read',?,? WHERE NOT EXISTS(SELECT 1 FROM product_project_connections x WHERE x.project_id=? AND x.provider='github' AND x.state='active') AND "+finalAuthority)
      .bind(connectionId,challenge.project_id,challenge.space_id,input.ownerUserId,"github",candidate.repository_id,candidate.repository_full_name,now,String(candidate.installation_account_id),candidate.installation_id,candidate.default_branch,metadata,now,challenge.project_id,...authorityValues);
  const results=await env.DB.batch([
    env.DB.prepare("UPDATE product_projects SET updated_at_ms=updated_at_ms WHERE project_id=? AND space_id=? AND state='active'").bind(challenge.project_id,challenge.space_id),
    connectionWrite,
    env.DB.prepare("UPDATE product_owner_github_authorization_challenges SET status='selected',consumed_at_ms=?,updated_at_ms=? WHERE challenge_id=? AND owner_user_id=? AND status='verified' AND expires_at_ms>? AND EXISTS(SELECT 1 FROM product_project_connections c WHERE c.connection_id=? AND c.project_id=? AND c.provider='github' AND c.state='active')")
      .bind(now,now,input.challengeId,input.ownerUserId,now,connectionId,challenge.project_id),
    env.DB.prepare("DELETE FROM product_owner_github_repository_candidates WHERE challenge_id=? AND EXISTS(SELECT 1 FROM product_owner_github_authorization_challenges c WHERE c.challenge_id=? AND c.status='selected' AND c.consumed_at_ms=?)").bind(input.challengeId,input.challengeId,now)
  ]);
  if(changed(results[0])!==1||changed(results[1])!==1||changed(results[2])!==1)return fail("github_repository_authority_revoked");
  return {ok:true,connection_id:connectionId,project_id:challenge.project_id,repository_id:String(candidate.repository_id),repository_full_name:candidate.repository_full_name,default_branch:candidate.default_branch,state:"active",next_state:"needs_device_binding"};
}
export async function applyGithubAuthorityRevocationD1(env:GithubD1Env,input:{
  deliveryId:string;event:"github_app_authorization"|"installation"|"installation_repositories"|"repository";
  action:string;installationId:string|null;githubUserId:string|null;repositoryIds:readonly string[];payloadSha256:string;
}):Promise<{ok:boolean;replayed?:boolean;delivery_id?:string;connection_count?:number;binding_count?:number;grant_count?:number;action_count?:number;intent_count?:number;error?:string}>{
  const ids=[...new Set(input.repositoryIds.map(safeProviderId).filter((v):v is number=>v!==null))].sort((a,b)=>a-b);
  const installation=input.installationId===null?null:safeProviderId(input.installationId);
  const user=input.githubUserId===null?null:safeProviderId(input.githubUserId);
  if(!UUID.test(input.deliveryId)||!HEX64.test(input.payloadSha256)||input.action.length<1||input.action.length>80||/[\x00-\x1f\x7f]/.test(input.action)||ids.length>500||
    input.repositoryIds.length!==ids.length||
    (input.event==="github_app_authorization"&&(input.action!=="revoked"||installation!==null||user===null||ids.length!==0))||
    (input.event==="installation"&&(!["deleted","suspend"].includes(input.action)||installation===null||user!==null||ids.length!==0))||
    (input.event==="installation_repositories"&&(!["added","removed"].includes(input.action)||installation===null||user!==null||ids.length===0))||
    (input.event==="repository"&&(!["archived","deleted","renamed","transferred"].includes(input.action)||installation===null||user!==null||ids.length!==1)))return {ok:false,error:"github_webhook_revocation_invalid"};
  const now=stamp(),idsJson=JSON.stringify(ids);
  const old=await env.DB.prepare("SELECT event,action,installation_id,github_user_id,repository_ids_json,payload_sha256,connection_count,binding_count,grant_count,action_count,intent_count FROM product_github_webhook_deliveries WHERE delivery_id=?")
    .bind(input.deliveryId).first<Record<string,unknown>>();
  if(old){
    if(old.event===input.event&&old.action===input.action&&old.installation_id===installation&&old.github_user_id===user&&old.repository_ids_json===idsJson&&old.payload_sha256===input.payloadSha256)
      return {ok:true,replayed:true,delivery_id:input.deliveryId,connection_count:Number(old.connection_count),binding_count:Number(old.binding_count),grant_count:Number(old.grant_count),action_count:Number(old.action_count),intent_count:Number(old.intent_count)};
    return {ok:false,error:"github_webhook_delivery_conflict"};
  }
  const predicate=input.event==="github_app_authorization"
    ? "json_extract(metadata_json,'$.verified_github_user_id')=?"
    : input.event==="installation"
      ? "installation_id=?"
      : "repository_id IN ("+ids.map(()=>"?").join(",")+") AND installation_id=?";
  const matchValues=input.event==="github_app_authorization"?[String(user)]:
    input.event==="installation"?[installation]:[...ids,installation];
  const deliveryGuard="EXISTS(SELECT 1 FROM product_github_webhook_deliveries d WHERE d.delivery_id=? AND d.processed_at_ms IS NULL AND d.payload_sha256=? AND d.event=? AND d.action=? AND d.installation_id IS ? AND d.github_user_id IS ? AND d.repository_ids_json=?)";
  const deliveryGuardValues=[input.deliveryId,input.payloadSha256,input.event,input.action,installation,user,idsJson];
  const connectionMatches="provider='github' AND state='active' AND "+predicate;
  const projects="project_id IN (SELECT project_id FROM product_project_connections WHERE provider='github' AND json_extract(metadata_json,'$.github_authority_revocation.delivery_id')=?)";
  const markerWrites:GithubD1Statement[]=[];
  const marker=(scope:string,installationId:number|null,repositoryId:number|null,githubUserId:number|null,event:string,action:string)=>{
    markerWrites.push(env.DB.prepare("DELETE FROM product_github_authority_revocations WHERE "+(scope==="user"?"scope_kind='user' AND github_user_id=?":scope==="installation"?"scope_kind='installation' AND installation_id=?":"scope_kind='repository' AND installation_id=? AND repository_id=?")+" AND "+deliveryGuard)
      .bind(...(scope==="user"?[githubUserId]:scope==="installation"?[installationId]:[installationId,repositoryId]),...deliveryGuardValues));
    markerWrites.push(env.DB.prepare("INSERT INTO product_github_authority_revocations(marker_id,scope_kind,installation_id,repository_id,github_user_id,delivery_id,event,action,payload_sha256,revoked_at_ms) SELECT ?,?,?,?,?,?,?,?,?,? WHERE "+deliveryGuard)
      .bind(crypto.randomUUID(),scope,installationId,repositoryId,githubUserId,input.deliveryId,event,action,input.payloadSha256,now,...deliveryGuardValues));
  };
  if(input.event==="github_app_authorization")marker("user",null,null,user,input.event,input.action);
  else if(input.event==="installation")marker("installation",installation,null,null,input.event,input.action);
  else for(const id of ids)marker("repository",installation,id,null,input.event,input.action);
  const batch=[
    env.DB.prepare("INSERT OR IGNORE INTO product_github_webhook_deliveries(delivery_id,event,action,installation_id,github_user_id,repository_ids_json,payload_sha256,processed_at_ms) VALUES(?,?,?,?,?,?,?,NULL)")
      .bind(input.deliveryId,input.event,input.action,installation,user,idsJson,input.payloadSha256),
    ...markerWrites,
    env.DB.prepare("UPDATE product_project_connections SET state='revoked',metadata_json=json_set(COALESCE(metadata_json,'{}'),'$.github_authority_revocation',json(?)),updated_at_ms=? WHERE "+connectionMatches+" AND "+deliveryGuard)
      .bind(JSON.stringify({delivery_id:input.deliveryId,event:input.event,action:input.action,revoked_at:new Date(now).toISOString()}),now,...matchValues,...deliveryGuardValues),
    env.DB.prepare("UPDATE product_project_device_bindings SET state='revoked',updated_at_ms=?,github_revocation_delivery_id=? WHERE state='active' AND "+projects+" AND "+deliveryGuard)
      .bind(now,input.deliveryId,input.deliveryId,...deliveryGuardValues),
    env.DB.prepare("UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=?,github_revocation_delivery_id=? WHERE state='active' AND "+projects+" AND "+deliveryGuard)
      .bind(now,input.deliveryId,input.deliveryId,...deliveryGuardValues),
    env.DB.prepare("UPDATE product_project_device_binding_intents SET consumed_at_ms=?,github_revocation_delivery_id=? WHERE consumed_at_ms IS NULL AND "+projects+" AND "+deliveryGuard)
      .bind(now,input.deliveryId,input.deliveryId,...deliveryGuardValues),
    env.DB.prepare("UPDATE product_action_requests SET status='cancelled',lease_expires_at_ms=NULL,finished_at_ms=?,error_code='github_authority_revoked',github_revocation_delivery_id=? WHERE status IN ('queued','leased','running') AND "+projects+" AND "+deliveryGuard)
      .bind(now,input.deliveryId,input.deliveryId,...deliveryGuardValues),
    env.DB.prepare("UPDATE product_github_webhook_deliveries SET " +
      "connection_count=(SELECT COUNT(*) FROM product_project_connections WHERE provider='github' AND json_extract(metadata_json,'$.github_authority_revocation.delivery_id')=?)," +
      "binding_count=(SELECT COUNT(*) FROM product_project_device_bindings WHERE github_revocation_delivery_id=?)," +
      "grant_count=(SELECT COUNT(*) FROM product_remote_grant_groups WHERE github_revocation_delivery_id=?)," +
      "intent_count=(SELECT COUNT(*) FROM product_project_device_binding_intents WHERE github_revocation_delivery_id=?)," +
      "action_count=(SELECT COUNT(*) FROM product_action_requests WHERE github_revocation_delivery_id=?)," +
      "processed_at_ms=? WHERE delivery_id=? AND processed_at_ms IS NULL AND " + deliveryGuard)
      .bind(input.deliveryId,input.deliveryId,input.deliveryId,input.deliveryId,input.deliveryId,now,input.deliveryId,...deliveryGuardValues)
  ];
  const results=await env.DB.batch(batch);
  if(changed(results[0])!==1){
    const replay=await env.DB.prepare("SELECT event,action,installation_id,github_user_id,repository_ids_json,payload_sha256,connection_count,binding_count,grant_count,action_count,intent_count FROM product_github_webhook_deliveries WHERE delivery_id=?")
      .bind(input.deliveryId).first<Record<string,unknown>>();
    if(replay&&replay.event===input.event&&replay.action===input.action&&replay.installation_id===installation&&replay.github_user_id===user&&replay.repository_ids_json===idsJson&&replay.payload_sha256===input.payloadSha256)
      return {ok:true,replayed:true,delivery_id:input.deliveryId,connection_count:Number(replay.connection_count),binding_count:Number(replay.binding_count),grant_count:Number(replay.grant_count),action_count:Number(replay.action_count),intent_count:Number(replay.intent_count)};
    return {ok:false,error:"github_webhook_delivery_conflict"};
  }
  const connectionCount=changed(results[1+markerWrites.length]);
  const bindingCount=changed(results[2+markerWrites.length]);
  const grantCount=changed(results[3+markerWrites.length]);
  const intentCount=changed(results[4+markerWrites.length]);
  const actionCount=changed(results[5+markerWrites.length]);
  return {ok:true,replayed:false,delivery_id:input.deliveryId,connection_count:connectionCount,binding_count:bindingCount,grant_count:grantCount,action_count:actionCount,intent_count:intentCount};
}
