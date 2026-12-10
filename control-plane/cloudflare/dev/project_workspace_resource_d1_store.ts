/**
 * DEV D1 port of ordax_verify_project_workspace_resource_v1 (#12),
 * ordax_approve_project_workspace_resource_v1 (#13),
 * ordax_commit_project_workspace_resource_v1 (#14) and
 * ordax_revoke_project_workspace_resource_v1 (#15).
 * Source: control-plane/supabase/proposals/project_workspace_resource_authority_v1.sql
 * (proposal only; it was never a Supabase migration).
 *
 * Identity is always the verified Supabase JWT: the owner id comes from the
 * authenticated Owner caller and the device id from the authenticated Device
 * token. The legacy product_owner_auth_eligibility projection (migration 0003)
 * stays fail-closed: every scope check below requires it.
 *
 * D1 mappings:
 * * The parent grant is product_remote_grant_groups (scope_kind='project',
 *   profile_key='project-workspace-read', state='active') joined to
 *   product_remote_grant_capabilities (capability='workspace.project_snapshot',
 *   access_mode='read'); the grant id is product_remote_grant_capabilities.grant_id.
 * * The proposal's "project access" (ordax_subject_can_access_project_v1) is
 *   applied as space admin/owner (product_space_members, role 'admin' or
 *   'owner', state='active') AND an active project row (project_id + space_id,
 *   state='active', owner_user_id = owner). There is no
 *   product_project_members projection in D1 yet; if one is ever added, the
 *   admin check below is its extension point.
 * * The verify grant answers with grant_id (the canonical device transport
 *   contract requires it), not the proposal's 'id' key.
 */
export type WorkspaceResourceStatement={bind(...v:unknown[]):WorkspaceResourceStatement;first<T=Record<string,unknown>>():Promise<T|null>;all<T=Record<string,unknown>>():Promise<{results?:T[]}>;run():Promise<{meta?:{changes?:number}} >};
export type WorkspaceResourceDB={prepare(sql:string):WorkspaceResourceStatement;batch(s:WorkspaceResourceStatement[]):Promise<Array<{meta?:{changes?:number}}>>};
export type WorkspaceResourceEnv={DB:WorkspaceResourceDB};
type Json=Record<string,unknown>;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const LAB_ID=/^[A-Za-z0-9_-]{1,180}$/;
const SESSION_ID=/^[A-Za-z0-9_-]{1,180}$/;
const RESOURCE_ID=/^resource_[A-Za-z0-9_-]{8,160}$/;
const INTENT_TTL_MS=300000;
const BINDING_TTL_MS=3600000;
const changed=(r:{meta?:{changes?:number}}|undefined)=>Number(r?.meta?.changes??0);
const now=()=>Date.now();
const deny=():Json=>({ok:false,error:"workspace_authorization_required"});
const isUuid=(v:unknown):v is string=>typeof v==="string"&&UUID.test(v);
const isLabId=(v:unknown):v is string=>typeof v==="string"&&LAB_ID.test(v);
const isSessionId=(v:unknown):v is string=>typeof v==="string"&&SESSION_ID.test(v);
const isResourceId=(v:unknown):v is string=>typeof v==="string"&&RESOURCE_ID.test(v);
type ParentGrantScope={ownerUserId:string;actorId:string;clientId:string;spaceId:string;projectId:string;deviceId:string;nowMs:number};
type VerifyRow={resource_id:string;lab_binding_id:string;grant_id:string;actor_id:string;workspace_session_id:string;device_id:string;issued_by:string;issued_at_ms:number;expires_at_ms:number;revoked_at_ms:number|null;owner_user_id:string;client_id:string;lab_project_id:string;space_id:string;project_id:string};
type IntentRow={intent_id:string;owner_user_id:string;client_id:string;lab_project_id:string;space_id:string;project_id:string;actor_id:string;workspace_session_id:string;device_id:string;resource_id:string};
async function findEligibleParentGrant(env:WorkspaceResourceEnv,s:ParentGrantScope):Promise<{grantId:string;validUntilMs:number}|null>{
  const row=await env.DB.prepare(
    "SELECT gc.grant_id AS grant_id, g.valid_until_ms AS valid_until_ms "+
    "FROM product_remote_grant_groups g "+
    "JOIN product_remote_grant_capabilities gc ON gc.grant_group_id=g.grant_group_id "+
    "JOIN product_owners o ON o.owner_user_id=g.owner_user_id "+
    "JOIN product_owner_auth_eligibility e ON e.owner_user_id=g.owner_user_id "+
    "JOIN product_client_consents c ON c.owner_user_id=g.owner_user_id AND c.client_kind='product-mcp' AND c.client_id=g.client_id "+
    "JOIN product_oauth_clients oc ON oc.client_id=g.client_id "+
    "JOIN product_devices d ON d.device_id=g.device_id "+
    "JOIN product_spaces sp ON sp.space_id=g.space_id "+
    "JOIN product_projects p ON p.project_id=g.project_id "+
    "JOIN product_space_devices sd ON sd.space_id=g.space_id AND sd.device_id=g.device_id "+
    "JOIN product_project_device_bindings b ON b.project_id=g.project_id AND b.device_id=g.device_id "+
    "JOIN product_space_members m ON m.space_id=g.space_id AND m.user_id=? "+
    "WHERE g.owner_user_id=? AND g.client_kind='product-mcp' AND g.client_id=? "+
    "AND g.scope_kind='project' AND g.profile_key='project-workspace-read' "+
    "AND g.state='active' AND g.valid_until_ms IS NOT NULL AND g.valid_until_ms>? "+
    "AND g.space_id=? AND g.project_id=? AND g.device_id=? "+
    "AND g.approved_by_user_id=g.owner_user_id "+
    "AND gc.capability='workspace.project_snapshot' AND gc.access_mode='read' "+
    "AND o.state='active' "+
    "AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL "+
    "AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1 "+
    "AND c.consent_state='active' AND c.revoked_at_ms IS NULL "+
    "AND oc.deleted_at_ms IS NULL "+
    "AND d.owner_user_id=g.owner_user_id AND d.state='active' "+
    "AND sp.owner_user_id=g.owner_user_id AND sp.state='active' "+
    "AND p.owner_user_id=g.owner_user_id AND p.space_id=g.space_id AND p.state='active' "+
    "AND sd.state='active' AND sd.access_mode='execute' "+
    "AND b.state='active' AND b.allowed_capabilities_json LIKE '%workspace.project_snapshot%' "+
    "AND m.role IN ('owner','admin') AND m.state='active' "+
    "LIMIT 1"
  ).bind(s.actorId,s.ownerUserId,s.clientId,s.nowMs,s.spaceId,s.projectId,s.deviceId,s.nowMs).first<{grant_id:string;valid_until_ms:number}>();
  if(!row||typeof row.grant_id!=="string"||typeof row.valid_until_ms!=="number")return null;
  return {grantId:row.grant_id,validUntilMs:row.valid_until_ms};
}
export type WorkspaceResourceVerifyInput={ownerUserId:string;actorId:string;clientId:string;labProjectId:string;workspaceSessionId:string;deviceId:string;resourceId:string};
export async function verifyProjectWorkspaceResourceD1(env:WorkspaceResourceEnv,input:WorkspaceResourceVerifyInput):Promise<Json>{
  if(!isUuid(input.ownerUserId)||!isUuid(input.actorId)||!isUuid(input.clientId)||!isLabId(input.labProjectId)||!isSessionId(input.workspaceSessionId)||!isUuid(input.deviceId)||!isResourceId(input.resourceId))return deny();
  const nowMs=now();
  const row=await env.DB.prepare(
    "SELECT b.resource_id AS resource_id, b.lab_binding_id AS lab_binding_id, "+
    "b.grant_id AS grant_id, b.actor_id AS actor_id, "+
    "b.workspace_session_id AS workspace_session_id, b.device_id AS device_id, "+
    "b.issued_by AS issued_by, b.issued_at_ms AS issued_at_ms, "+
    "b.expires_at_ms AS expires_at_ms, b.revoked_at_ms AS revoked_at_ms, "+
    "a.owner_user_id AS owner_user_id, a.client_id AS client_id, a.lab_project_id AS lab_project_id, "+
    "a.space_id AS space_id, a.project_id AS project_id "+
    "FROM ordax_workspace_resource_bindings b "+
    "JOIN ordax_lab_project_authorities a ON a.binding_id=b.lab_binding_id "+
    "JOIN product_remote_grant_capabilities gc ON gc.grant_id=b.grant_id "+
    "JOIN product_remote_grant_groups g ON g.grant_group_id=gc.grant_group_id "+
    "JOIN product_owners o ON o.owner_user_id=a.owner_user_id "+
    "JOIN product_owner_auth_eligibility e ON e.owner_user_id=a.owner_user_id "+
    "JOIN product_client_consents c ON c.owner_user_id=a.owner_user_id AND c.client_kind='product-mcp' AND c.client_id=a.client_id "+
    "JOIN product_oauth_clients oc ON oc.client_id=a.client_id "+
    "JOIN product_devices d ON d.device_id=b.device_id "+
    "JOIN product_spaces sp ON sp.space_id=a.space_id "+
    "JOIN product_projects p ON p.project_id=a.project_id "+
    "JOIN product_space_devices sd ON sd.space_id=a.space_id AND sd.device_id=b.device_id "+
    "JOIN product_project_device_bindings pb ON pb.project_id=a.project_id AND pb.device_id=b.device_id "+
    "JOIN product_space_members m ON m.space_id=a.space_id AND m.user_id=b.actor_id "+
    "WHERE b.resource_id=? "+
    "AND a.owner_user_id=? AND a.client_id=? AND a.lab_project_id=? "+
    "AND b.actor_id=? AND b.workspace_session_id=? AND b.device_id=? "+
    "AND b.revoked_at_ms IS NULL AND a.revoked_at_ms IS NULL "+
    "AND b.issued_at_ms<=? AND b.expires_at_ms>? "+
    "AND b.issued_by='trusted-runtime-picker' "+
    "AND g.owner_user_id=a.owner_user_id AND g.client_kind='product-mcp' AND g.client_id=a.client_id "+
    "AND g.scope_kind='project' AND g.profile_key='project-workspace-read' "+
    "AND g.state='active' AND g.valid_until_ms IS NOT NULL AND g.valid_until_ms>=b.expires_at_ms "+
    "AND g.space_id=a.space_id AND g.project_id=a.project_id AND g.device_id=b.device_id "+
    "AND g.approved_by_user_id=a.owner_user_id "+
    "AND gc.capability='workspace.project_snapshot' AND gc.access_mode='read' "+
    "AND o.state='active' "+
    "AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL "+
    "AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1 "+
    "AND c.consent_state='active' AND c.revoked_at_ms IS NULL "+
    "AND oc.deleted_at_ms IS NULL "+
    "AND d.owner_user_id=a.owner_user_id AND d.state='active' "+
    "AND sp.owner_user_id=a.owner_user_id AND sp.state='active' "+
    "AND p.owner_user_id=a.owner_user_id AND p.space_id=a.space_id AND p.state='active' "+
    "AND sd.state='active' AND sd.access_mode='execute' "+
    "AND pb.state='active' AND pb.allowed_capabilities_json LIKE '%workspace.project_snapshot%' "+
    "AND m.role IN ('owner','admin') AND m.state='active' "+
    "LIMIT 1"
  ).bind(input.resourceId,input.ownerUserId,input.clientId,input.labProjectId,input.actorId,input.workspaceSessionId,input.deviceId,nowMs,nowMs,nowMs).first<VerifyRow>();
  if(!row||typeof row.issued_at_ms!=="number"||typeof row.expires_at_ms!=="number")return deny();
  return {
    ok:true,
    schema:"ordax.project-workspace-resource/1",
    grant:{
      grant_id:row.grant_id,
      owner_user_id:row.owner_user_id,
      space_id:row.space_id,
      project_id:row.project_id,
      lab_project_id:row.lab_project_id,
      actor_id:row.actor_id,
      client_id:row.client_id,
      workspace_session_id:row.workspace_session_id,
      device_id:row.device_id,
      resource_id:row.resource_id,
      allowed_actions:["read"],
      issued_by:row.issued_by,
      issued_at:new Date(row.issued_at_ms).toISOString(),
      valid_until:new Date(row.expires_at_ms).toISOString(),
      revoked_at:null,
      active:true,
    },
  };
}
export type WorkspaceResourceApproveInput={ownerUserId:string;actorId:string;clientId:string;labProjectId:string;workspaceSessionId:string;deviceId:string;intentId:string;spaceId:string;projectId:string;resourceId:string};
export async function approveProjectWorkspaceResourceD1(env:WorkspaceResourceEnv,input:WorkspaceResourceApproveInput):Promise<boolean>{
  if(!isUuid(input.ownerUserId)||!isUuid(input.actorId)||!isUuid(input.clientId)||!isLabId(input.labProjectId)||!isSessionId(input.workspaceSessionId)||!isUuid(input.deviceId)||!isUuid(input.intentId)||!isUuid(input.spaceId)||!isUuid(input.projectId)||!isResourceId(input.resourceId))return false;
  const nowMs=now();
  const grant=await findEligibleParentGrant(env,{ownerUserId:input.ownerUserId,actorId:input.actorId,clientId:input.clientId,spaceId:input.spaceId,projectId:input.projectId,deviceId:input.deviceId,nowMs});
  if(!grant)return false;
  await env.DB.prepare(
    "INSERT OR IGNORE INTO ordax_lab_project_authorities(binding_id,owner_user_id,client_id,lab_project_id,space_id,project_id,created_at_ms,revoked_at_ms) VALUES(?,?,?,?,?,?,?,NULL)"
  ).bind(input.intentId,input.ownerUserId,input.clientId,input.labProjectId,input.spaceId,input.projectId,nowMs).run();
  const authority=await env.DB.prepare(
    "SELECT binding_id AS binding_id FROM ordax_lab_project_authorities WHERE owner_user_id=? AND client_id=? AND lab_project_id=? AND space_id=? AND project_id=? AND revoked_at_ms IS NULL LIMIT 1"
  ).bind(input.ownerUserId,input.clientId,input.labProjectId,input.spaceId,input.projectId).first<{binding_id:string}>();
  if(!authority||typeof authority.binding_id!=="string")return false;
  const inserted=await env.DB.prepare(
    "INSERT OR IGNORE INTO ordax_workspace_owner_intents(intent_id,owner_user_id,client_id,lab_project_id,space_id,project_id,actor_id,workspace_session_id,device_id,resource_id,approved_at_ms,expires_at_ms,consumed_at_ms,revoked_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)"
  ).bind(input.intentId,input.ownerUserId,input.clientId,input.labProjectId,input.spaceId,input.projectId,input.actorId,input.workspaceSessionId,input.deviceId,input.resourceId,nowMs,nowMs+INTENT_TTL_MS).run();
  return changed(inserted)>0;
}
export type WorkspaceResourceCommitInput={deviceId:string;intentId:string;actorId:string;clientId:string;workspaceSessionId:string;resourceId:string};
export async function commitProjectWorkspaceResourceD1(env:WorkspaceResourceEnv,input:WorkspaceResourceCommitInput):Promise<boolean>{
  if(!isUuid(input.deviceId)||!isUuid(input.intentId)||!isUuid(input.actorId)||!isUuid(input.clientId)||!isSessionId(input.workspaceSessionId)||!isResourceId(input.resourceId))return false;
  const nowMs=now();
  const intent=await env.DB.prepare(
    "SELECT intent_id AS intent_id, owner_user_id AS owner_user_id, client_id AS client_id, lab_project_id AS lab_project_id, space_id AS space_id, project_id AS project_id, actor_id AS actor_id, workspace_session_id AS workspace_session_id, device_id AS device_id, resource_id AS resource_id FROM ordax_workspace_owner_intents WHERE device_id=? AND intent_id=? AND actor_id=? AND client_id=? AND workspace_session_id=? AND resource_id=? AND consumed_at_ms IS NULL AND revoked_at_ms IS NULL AND approved_at_ms<=? AND expires_at_ms>? LIMIT 1"
  ).bind(input.deviceId,input.intentId,input.actorId,input.clientId,input.workspaceSessionId,input.resourceId,nowMs,nowMs).first<IntentRow>();
  if(!intent)return false;
  const authority=await env.DB.prepare(
    "SELECT binding_id AS binding_id FROM ordax_lab_project_authorities WHERE owner_user_id=? AND client_id=? AND lab_project_id=? AND space_id=? AND project_id=? AND revoked_at_ms IS NULL LIMIT 1"
  ).bind(intent.owner_user_id,intent.client_id,intent.lab_project_id,intent.space_id,intent.project_id).first<{binding_id:string}>();
  if(!authority||typeof authority.binding_id!=="string")return false;
  const grant=await findEligibleParentGrant(env,{ownerUserId:intent.owner_user_id,actorId:intent.actor_id,clientId:intent.client_id,spaceId:intent.space_id,projectId:intent.project_id,deviceId:intent.device_id,nowMs});
  if(!grant)return false;
  const expiresAtMs=Math.min(nowMs+BINDING_TTL_MS,grant.validUntilMs);
  const results=await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO ordax_workspace_resource_bindings(resource_id,lab_binding_id,grant_id,actor_id,workspace_session_id,device_id,issued_by,issued_at_ms,expires_at_ms,revoked_at_ms) VALUES(?,?,?,?,?,?,'trusted-runtime-picker',?,?,NULL)"
    ).bind(input.resourceId,authority.binding_id,grant.grantId,input.actorId,input.workspaceSessionId,input.deviceId,nowMs,expiresAtMs),
    env.DB.prepare(
      "UPDATE ordax_workspace_owner_intents SET consumed_at_ms=? WHERE intent_id=? AND consumed_at_ms IS NULL AND EXISTS(SELECT 1 FROM ordax_workspace_resource_bindings WHERE resource_id=? AND issued_at_ms=?)"
    ).bind(nowMs,input.intentId,input.resourceId,nowMs),
  ]);
  return changed(results[0])>0;
}
export type WorkspaceResourceRevokeInput={ownerUserId:string;clientId:string;resourceId:string};
export async function revokeProjectWorkspaceResourceD1(env:WorkspaceResourceEnv,input:WorkspaceResourceRevokeInput):Promise<boolean>{
  if(!isUuid(input.ownerUserId)||!isUuid(input.clientId)||!isResourceId(input.resourceId))return false;
  const nowMs=now();
  const results=await env.DB.batch([
    env.DB.prepare(
      "UPDATE ordax_workspace_owner_intents SET revoked_at_ms=? WHERE owner_user_id=? AND client_id=? AND resource_id=? AND revoked_at_ms IS NULL"
    ).bind(nowMs,input.ownerUserId,input.clientId,input.resourceId),
    env.DB.prepare(
      "UPDATE ordax_workspace_resource_bindings SET revoked_at_ms=? WHERE resource_id=? AND revoked_at_ms IS NULL AND EXISTS(SELECT 1 FROM ordax_lab_project_authorities a WHERE a.binding_id=ordax_workspace_resource_bindings.lab_binding_id AND a.owner_user_id=? AND a.client_id=?)"
    ).bind(nowMs,input.resourceId,input.ownerUserId,input.clientId),
  ]);
  return changed(results[0])+changed(results[1])>0;
}
