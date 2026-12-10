/**
 * DEV D1 port of the canonical Project↔Device two-party binding RPCs.
 * Supabase Auth verifies Owner identity; Runtime calls require the enrolled
 * Device token. Binding never creates a Product grant.
 */
export type BindingStatement={bind(...v:unknown[]):BindingStatement;first<T=Record<string,unknown>>():Promise<T|null>;all<T=Record<string,unknown>>():Promise<{results?:T[]}>;run():Promise<{meta?:{changes?:number}} >};
export type BindingDB={prepare(sql:string):BindingStatement;batch(s:BindingStatement[]):Promise<Array<{meta?:{changes?:number}}>>};
export type BindingEnv={DB:BindingDB};
export type BindingOwner={issuer:string;ownerUserId:string};
type Json=Record<string,unknown>;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const LOCAL=/^project-[1-9][0-9]*$/;
const CAPABILITIES=[
"artifact.local_service_preview","artifact.preview","artifacts.list","agent.project_briefing","agent.project_health",
"blender.live_create_primitive","blender.live_material_apply","blender.live_modeling_schema","blender.live_object_inspect",
"blender.live_object_transform","blender.live_rig_create","blender.live_save","blender.live_scene_snapshot","blender.live_start","blender.live_status",
"browser.click","browser.list","browser.navigate","browser.screenshot","browser.snapshot","browser.start","browser.tab_open","browser.tabs","browser.status","browser.stop","browser.type",
"continuity.get","continuity.update","git.command","git.diff","git.status","handoff.create","handoff.get",
"process.list","process.logs","process.start","process.status","process.stop","process.write_stdin",
"project.inventory","project.preview_status","project.search_text","project.text_patch","project.text_read","project.text_read_batch","project.text_write",
"terminal.exec","workspace.directory_create","workspace.directory_list","workspace.file_stat","workspace.path_move","workspace.path_remove","workspace.project_snapshot","workspace.text_patch","workspace.text_read","workspace.text_write"
] as const;
const changed=(r:{meta?:{changes?:number}}|undefined)=>Number(r?.meta?.changes??0);
const bad=(error:string):Json=>({ok:false,error});
const now=()=>Date.now();
async function ownerEligible(db:BindingDB,p:BindingOwner):Promise<boolean>{
 if(!UUID.test(p.ownerUserId)||typeof p.issuer!=="string"||p.issuer.length<8||p.issuer.length>512)return false;
 const t=now();
 await db.prepare("INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',?,?) ON CONFLICT(issuer,subject_id) DO NOTHING").bind(p.ownerUserId,p.issuer,p.ownerUserId,t,t).run();
 const owner=await db.prepare("SELECT 1 FROM product_owners WHERE owner_user_id=? AND issuer=? AND subject_id=? AND state='active'").bind(p.ownerUserId,p.issuer,p.ownerUserId).first();
 if(!owner)return false;
 const eligible=await db.prepare("SELECT 1 FROM product_owner_auth_eligibility WHERE owner_user_id=? AND deleted_at_ms IS NULL AND is_anonymous=0 AND confirmed_at_ms IS NOT NULL AND (banned_until_ms IS NULL OR banned_until_ms<=?) AND account_exists=1").bind(p.ownerUserId,t).first();
 return !!eligible;
}
const adminPredicate="(s.owner_user_id=? OR EXISTS(SELECT 1 FROM product_space_members m WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin'))";
export async function createProjectDeviceBindingIntentD1(env:BindingEnv,p:BindingOwner,input:{projectId:string;deviceId:string}):Promise<Json>{
 if(!UUID.test(input.projectId)||!UUID.test(input.deviceId))return bad("project_device_binding_intent_invalid");
 if(!await ownerEligible(env.DB,p))return bad("product_owner_auth_ineligible");
 const device=await env.DB.prepare("SELECT 1 FROM product_devices WHERE device_id=? AND owner_user_id=? AND state='active'").bind(input.deviceId,p.ownerUserId).first();
 if(!device)return bad("device_not_owned");
 const project=await env.DB.prepare("SELECT p.space_id,p.state FROM product_projects p WHERE p.project_id=?").bind(input.projectId).first<{space_id:string;state:string}>();
 if(!project||project.state!=="active")return bad("project_not_found");
 const space=await env.DB.prepare("SELECT s.state FROM product_spaces s WHERE s.space_id=? AND "+adminPredicate).bind(project.space_id,p.ownerUserId,p.ownerUserId).first<{state:string}>();
 if(!space)return bad("space_admin_required");
 if(space.state!=="active")return bad("space_inactive");
 const connections=await env.DB.prepare("SELECT connection_id,repository_id,repository_full_name FROM product_project_connections WHERE project_id=? AND space_id=? AND owner_user_id=? AND provider='github' AND state='active' AND repository_id IS NOT NULL AND repository_full_name IS NOT NULL").bind(input.projectId,project.space_id,p.ownerUserId).all<Record<string,unknown>>();
 const rows=connections.results??[];
 if(rows.length===0)return bad("github_repository_required");
 if(rows.length!==1)return bad("github_repository_ambiguous");
 const activeBinding=await env.DB.prepare("SELECT 1 FROM product_project_device_bindings WHERE project_id=? AND device_id=? AND state='active'").bind(input.projectId,input.deviceId).first();
 if(activeBinding)return bad("project_device_already_bound");
 const c=rows[0],t=now(),expires=t+300000,intentId=crypto.randomUUID();
 const result=await env.DB.batch([
  env.DB.prepare("UPDATE product_projects SET updated_at_ms=updated_at_ms WHERE project_id=? AND state='active'").bind(input.projectId),
  env.DB.prepare("UPDATE product_project_device_binding_intents SET consumed_at_ms=? WHERE project_id=? AND device_id=? AND consumed_at_ms IS NULL").bind(t,input.projectId,input.deviceId),
  env.DB.prepare("INSERT INTO product_project_device_binding_intents(intent_id,owner_user_id,space_id,project_id,device_id,connection_id,repository_id,repository_full_name,expires_at_ms,created_at_ms) SELECT ?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM product_projects p JOIN product_spaces s ON s.space_id=p.space_id JOIN product_devices d ON d.device_id=? JOIN product_project_connections c ON c.connection_id=? WHERE p.project_id=? AND p.space_id=? AND p.state='active' AND s.state='active' AND d.owner_user_id=? AND d.state='active' AND c.project_id=p.project_id AND c.space_id=p.space_id AND c.owner_user_id=? AND c.provider='github' AND c.state='active' AND c.repository_id=? AND lower(c.repository_full_name)=?) AND EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1) AND EXISTS(SELECT 1 FROM product_owners o WHERE o.owner_user_id=? AND o.issuer=? AND o.subject_id=? AND o.state='active') AND (s.owner_user_id=? OR EXISTS(SELECT 1 FROM product_space_members m WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin')) AND NOT EXISTS(SELECT 1 FROM product_project_device_bindings b WHERE b.project_id=? AND b.device_id=? AND b.state='active') AND (SELECT COUNT(*) FROM product_project_connections x WHERE x.project_id=? AND x.space_id=? AND x.owner_user_id=? AND x.provider='github' AND x.state='active' AND x.repository_id IS NOT NULL AND x.repository_full_name IS NOT NULL)=1")
   .bind(intentId,p.ownerUserId,project.space_id,input.projectId,input.deviceId,String(c.connection_id),Number(c.repository_id),String(c.repository_full_name).toLowerCase(),expires,t,input.deviceId,String(c.connection_id),input.projectId,project.space_id,p.ownerUserId,p.ownerUserId,Number(c.repository_id),String(c.repository_full_name).toLowerCase(),p.ownerUserId,t,p.ownerUserId,p.issuer,p.ownerUserId,p.ownerUserId,p.ownerUserId,input.projectId,input.deviceId,input.projectId,project.space_id,p.ownerUserId)
 ]);
 if(changed(result[0])!==1||changed(result[2])!==1)return bad("project_device_binding_authority_changed");
 return {ok:true,intent_id:intentId,project_id:input.projectId,device_id:input.deviceId,expires_at:new Date(expires).toISOString(),next_state:"awaiting_device_confirmation"};
}
export async function readProjectDeviceBindingIntentsD1(env:BindingEnv,input:{deviceId:string;tokenSha256:string}):Promise<Json>{
 if(!UUID.test(input.deviceId)||!/^[0-9a-f]{64}$/.test(input.tokenSha256))return bad("device_not_active");
 const device=await env.DB.prepare("SELECT 1 FROM product_devices WHERE device_id=? AND token_sha256=? AND state='active'").bind(input.deviceId,input.tokenSha256).first();
 if(!device)return bad("device_not_active");
 const rows=await env.DB.prepare("SELECT i.intent_id,i.project_id,i.space_id,i.repository_full_name,i.expires_at_ms FROM product_project_device_binding_intents i JOIN product_projects p ON p.project_id=i.project_id AND p.space_id=i.space_id AND p.state='active' JOIN product_project_connections c ON c.connection_id=i.connection_id AND c.project_id=i.project_id AND c.space_id=i.space_id AND c.owner_user_id=i.owner_user_id AND c.provider='github' AND c.state='active' AND c.repository_id=i.repository_id AND lower(c.repository_full_name)=i.repository_full_name WHERE i.device_id=? AND i.consumed_at_ms IS NULL AND i.expires_at_ms>? ORDER BY i.created_at_ms,i.intent_id").bind(input.deviceId,now()).all<Record<string,unknown>>();
 return {ok:true,device_id:input.deviceId,intents:(rows.results??[]).map(r=>({intent_id:r.intent_id,project_id:r.project_id,space_id:r.space_id,repository_full_name:r.repository_full_name,expires_at:new Date(Number(r.expires_at_ms)).toISOString()}))};
}
export async function confirmProjectDeviceBindingD1(env:BindingEnv,input:{deviceId:string;tokenSha256:string;intentId:string;localProjectRef:string}):Promise<Json>{
 if(!UUID.test(input.deviceId)||!/^[0-9a-f]{64}$/.test(input.tokenSha256)||!UUID.test(input.intentId)||typeof input.localProjectRef!=="string"||input.localProjectRef.length<9||input.localProjectRef.length>160||!LOCAL.test(input.localProjectRef))return bad("project_device_binding_confirmation_invalid");
 const t=now();
 const intent=await env.DB.prepare("SELECT * FROM product_project_device_binding_intents WHERE intent_id=? AND device_id=? AND consumed_at_ms IS NULL AND expires_at_ms>?").bind(input.intentId,input.deviceId,t).first<Record<string,unknown>>();
 if(!intent)return bad("project_device_binding_intent_not_active");
 const owner=String(intent.owner_user_id),space=String(intent.space_id),project=String(intent.project_id),connection=String(intent.connection_id);
 const existing=await env.DB.prepare("SELECT binding_id,local_project_ref FROM product_project_device_bindings WHERE project_id=? AND device_id=? AND state='active'").bind(project,input.deviceId).first<{binding_id:string;local_project_ref:string|null}>();
 if(existing&&existing.local_project_ref!==null&&existing.local_project_ref!==input.localProjectRef)return bad("project_device_binding_conflict");
 const bindingId=existing?.binding_id??crypto.randomUUID(),caps=JSON.stringify(CAPABILITIES);
 const auth="EXISTS(SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.owner_user_id=? AND d.token_sha256=? AND d.state='active')";
 const eligible="EXISTS(SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1)";
 const ownerRow="EXISTS(SELECT 1 FROM product_owners o WHERE o.owner_user_id=? AND o.state='active')";
 const authority="EXISTS(SELECT 1 FROM product_spaces s WHERE s.space_id=? AND s.state='active' AND (s.owner_user_id=? OR EXISTS(SELECT 1 FROM product_space_members m WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin')))";
 const repo="EXISTS(SELECT 1 FROM product_project_connections c WHERE c.connection_id=? AND c.project_id=? AND c.space_id=? AND c.owner_user_id=? AND c.provider='github' AND c.state='active' AND c.repository_id=? AND lower(c.repository_full_name)=?)";
 const intentActive="EXISTS(SELECT 1 FROM product_project_device_binding_intents i WHERE i.intent_id=? AND i.device_id=? AND i.owner_user_id=? AND i.consumed_at_ms IS NULL AND i.expires_at_ms>?)";
 const checks=[input.deviceId,owner,input.tokenSha256,owner,t,owner,project,space,space,owner,owner,connection,project,space,owner,Number(intent.repository_id),String(intent.repository_full_name),input.intentId,input.deviceId,owner,t];
 const lock=env.DB.prepare("UPDATE product_projects SET updated_at_ms=updated_at_ms WHERE project_id=? AND space_id=? AND state='active'").bind(project,space);
 const spaceUpsert=env.DB.prepare("INSERT INTO product_space_devices(space_id,device_id,access_mode,state,granted_by_user_id,created_at_ms,updated_at_ms) SELECT ?,?,'execute','active',?,?,? WHERE "+auth+" AND "+eligible+" AND "+ownerRow+" AND EXISTS(SELECT 1 FROM product_projects p WHERE p.project_id=? AND p.space_id=? AND p.state='active') AND "+authority+" AND "+repo+" AND "+intentActive+" ON CONFLICT(space_id,device_id) DO UPDATE SET access_mode='execute',state='active',granted_by_user_id=excluded.granted_by_user_id,updated_at_ms=excluded.updated_at_ms")
  .bind(space,input.deviceId,owner,t,t,...checks);
 const bindingSql=existing
  ? "UPDATE product_project_device_bindings SET local_project_ref=?,allowed_capabilities=?,updated_at_ms=? WHERE binding_id=? AND project_id=? AND device_id=? AND state='active' AND (local_project_ref IS NULL OR local_project_ref=?) AND "+auth+" AND "+eligible+" AND "+ownerRow+" AND EXISTS(SELECT 1 FROM product_projects p WHERE p.project_id=? AND p.space_id=? AND p.state='active') AND "+authority+" AND "+repo+" AND "+intentActive
  : "INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) SELECT ?,?,?,?,'active',?,?,? WHERE "+auth+" AND "+eligible+" AND "+ownerRow+" AND EXISTS(SELECT 1 FROM product_projects p WHERE p.project_id=? AND p.space_id=? AND p.state='active') AND "+authority+" AND "+repo+" AND "+intentActive;
 const bindingValues=existing
  ? [input.localProjectRef,caps,t,bindingId,project,input.deviceId,input.localProjectRef,...checks]
  : [bindingId,project,input.deviceId,input.localProjectRef,caps,t,t,...checks];
 const results=await env.DB.batch([
  lock,
  spaceUpsert,
  env.DB.prepare(bindingSql).bind(...bindingValues),
  env.DB.prepare("UPDATE product_project_device_binding_intents SET consumed_at_ms=? WHERE intent_id=? AND device_id=? AND owner_user_id=? AND consumed_at_ms IS NULL AND expires_at_ms>?").bind(t,input.intentId,input.deviceId,owner,t)
 ]);
 if(changed(results[0])!==1)return bad("project_device_binding_intent_not_active");
 if(changed(results[1])!==1)return bad("project_device_binding_authority_changed");
 if(changed(results[2])!==1)return bad("project_device_binding_authority_changed");
 if(changed(results[3])!==1)return bad("project_device_binding_intent_not_active");
 return {ok:true,binding_id:bindingId,project_id:project,space_id:space,device_id:input.deviceId,state:"active",next_state:"ready_without_grants"};
}
