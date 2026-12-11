import {
  canonicalDeviceHeartbeatDigest,
  canonicalHeartbeatCapabilities,
  parseDesktopInstance,
} from "../src/product_device_presence_contract.ts";
import { canonicalDesktopSession } from "../src/product_desktop_session.ts";
import { isCanonicalUuid } from "../src/product_remote_grant_contract.ts";
import { readBoundedJsonObject } from "../src/request_json.ts";
import { authenticateProductMcpClientRequest, authenticateProductRequest, authorizeProductOwnerIdentity } from "../src/product_auth.ts";
import { createOwnerProjectD1, readOwnerProjectOnboardingStateD1 } from "./project_onboarding_d1_store.ts";
import { createProjectDeviceBindingIntentD1, readProjectDeviceBindingIntentsD1, confirmProjectDeviceBindingD1 } from "./project_device_binding_d1_store.ts";
import { forgeReadAuthorizationD1 } from "./forge_read_authorization_d1_store.ts";
import {
  handleOwnerGithubAuthorizationD1, handleProductGithubWebhookD1,
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_CHALLENGES_PATH,
  PRODUCT_OWNER_GITHUB_AUTHORIZATION_COMPLETIONS_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_CANDIDATES_PATH,
  PRODUCT_OWNER_GITHUB_REPOSITORY_SELECTIONS_PATH,
  PRODUCT_GITHUB_WEBHOOK_PATH,
} from "./github_authority_d1_routes.ts";
import { handleProjectWorkspaceResourceD1Routes } from "./project_workspace_resource_d1_routes.ts";
import {
  registerForgeInstance, updateForgePresence, resolveForgeMcpInstance,
  listForgeMcpInstances, selectForgeMcpInstance, pruneForgeMcpInstances,
  enqueueForgeAction, claimForgeAction, startForgeAction, renewForgeAction,
  reportForgeAction, getForgeAction,
} from "./forge_d1_store.ts";
import {
  handleProductD1DeviceTransport,
  PRODUCT_D1_DEVICE_TRANSPORT_PREFIX,
} from "./product_d1_device_transport.ts";
import { handleProductOwnerGrantAdminD1, isProductOwnerGrantAdminD1Path } from "./owner_grant_admin_d1_routes.ts";
import { handleProductD1McpActionRoutes } from "./product_d1_mcp_action_routes.ts";
import { handleProductMcpUsageD1Routes } from "./product_d1_mcp_usage_routes.ts";
import { handleProductDeviceSetupD1Routes } from "./product_d1_device_setup_routes.ts";
import { handleProductOwnerActionD1Routes } from "./product_action_d1_routes.ts";

const PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 64 * 1024;

function json(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function rpc(id, result) {
  return json({ jsonrpc: "2.0", id, result });
}

function rpcError(id, code, message) {
  return json({ jsonrpc: "2.0", id, error: { code, message } });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

async function readD1Status(db) {
  const counts = await db.prepare(
    "SELECT " +
      "(SELECT COUNT(*) FROM product_devices) AS devices, " +
      "(SELECT COUNT(*) FROM product_owners) AS owners, " +
      "(SELECT COUNT(*) FROM product_spaces) AS spaces, " +
      "(SELECT COUNT(*) FROM product_projects) AS projects, " +
      "(SELECT COUNT(*) FROM product_action_requests) AS action_requests",
  ).first();

  const tableCount = await db.prepare(
    "SELECT COUNT(*) AS count FROM sqlite_master " +
      "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
  ).first();

  return {
    database: "ordax-product-state",
    backend: "cloudflare-d1",
    postgres_dependency: false,
    supabase_auth_dependency: true,
    supabase_database_dependency: false,
    schema_tables: Number(tableCount?.count ?? 0),
    counts: {
      devices: Number(counts?.devices ?? 0),
      owners: Number(counts?.owners ?? 0),
      spaces: Number(counts?.spaces ?? 0),
      projects: Number(counts?.projects ?? 0),
      action_requests: Number(counts?.action_requests ?? 0),
    },
    capability_scope: "read-only-development-diagnostics",
  };
}


const OWNER_PROJECTS_PATH = "/v3/owner/projects";
const OWNER_PROJECT_ONBOARDING_PATH = "/v3/owner/projects/onboarding";
const OWNER_PROJECT_DEVICE_BINDING_INTENTS_PATH = "/v3/owner/projects/device-binding-intents";
const DEVICE_PROJECT_BINDING_INTENTS_PATH = "/v3/device/transport/project-binding-intents";
const DEVICE_PROJECT_BINDING_CONFIRM_PATH = "/v3/device/transport/project-binding-confirm";
const DEVICE_FORGE_READ_AUTHORIZATION_PATH = "/v3/device/transport/forge-read-authorization";

async function handleOwnerProjectBindingIntent(request, env) {
  if (request.method !== "POST") return json({ ok:false,error:"method_not_allowed" },405);
  const identity=await authenticateProductRequest(request,env);
  if(!identity.ok)return json({ok:false,error:identity.error},identity.status);
  const owner=authorizeProductOwnerIdentity(identity,env);
  if(!owner.ok)return json({ok:false,error:owner.error},owner.status);
  const body=await readBoundedJsonObject(request,16*1024);
  if(!body||!exactKeys(body,["project_id","device_id"])||Object.keys(body).length!==2)
    return json({ok:false,error:"project_device_binding_intent_invalid"},400);
  try {
    const result=await createProjectDeviceBindingIntentD1(env,{issuer:identity.issuer,ownerUserId:owner.ownerUserId},
      {projectId:body.project_id,deviceId:body.device_id});
    return json(result,result.ok?200:403);
  } catch { return json({ok:false,error:"project_device_binding_d1_unavailable"},503); }
}
async function handleDeviceProjectBinding(request,env,confirm=false) {
  if(request.method!=="POST")return json({ok:false,error:"method_not_allowed"},405);
  const deviceId=(request.headers.get("x-ordax-device-id")??"").trim().toLowerCase();
  const token=request.headers.get("x-ordax-device-token")??"";
  if(!isCanonicalUuid(deviceId)||token.length<32||token.length>512||/[\r\n]/.test(token))
    return json({ok:false,error:"device_auth_required"},401);
  const tokenSha256=await sha256Hex(token);
  const body=confirm?await readBoundedJsonObject(request,16*1024):{};
  if(confirm&&(!body||!exactKeys(body,["intent_id","local_project_ref"])||Object.keys(body).length!==2))
    return json({ok:false,error:"project_device_binding_confirmation_invalid"},400);
  try {
    const result=confirm
      ? await confirmProjectDeviceBindingD1(env,{deviceId,tokenSha256,intentId:body.intent_id,localProjectRef:body.local_project_ref})
      : await readProjectDeviceBindingIntentsD1(env,{deviceId,tokenSha256});
    const status=result.ok?200:result.error==="device_not_active"?401:409;
    return json(result,status);
  } catch { return json({ok:false,error:"project_device_binding_d1_unavailable"},503); }
}
async function handleDeviceForgeReadAuthorization(request, env) {
  if (request.method !== "POST") return json({ ok:false,error:"method_not_allowed" },405);
  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const token = request.headers.get("x-ordax-device-token") ?? "";
  if (!isCanonicalUuid(deviceId) || token.length < 32 || token.length > 512 || /[\\r\\n]/.test(token))
    return json({ ok:false,error:"device_auth_required" },401);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const keys = ["request_id","effect_id","attempt_id","lease_id","execution_epoch","agent_instance_id","boot_id"];
  if (!body || !exactKeys(body,keys) || Object.keys(body).length !== keys.length)
    return json({ ok:false,error:"forge_read_authorization_invalid" },400);
  try {
    const tokenSha256 = await sha256Hex(token);
    const result = await forgeReadAuthorizationD1(env,{deviceId,tokenSha256,
      requestId:body.request_id,effectId:body.effect_id,attemptId:body.attempt_id,
      leaseId:body.lease_id,executionEpoch:body.execution_epoch,
      agentInstanceId:body.agent_instance_id,bootId:body.boot_id});
    return json(result,result.ok?200:403);
  } catch {
    return json({ok:false,error:"forge_read_authorization_unavailable"},503);
  }
}
async function handleOwnerProjectRequest(request, env, onboarding = false) {
  if (request.method !== "POST") return json({ ok:false,error:"method_not_allowed" },405);
  const identity = await authenticateProductRequest(request, env);
  if (!identity.ok) return json({ ok:false,error:identity.error },identity.status);
  const owner = authorizeProductOwnerIdentity(identity, env);
  if (!owner.ok) return json({ ok:false,error:owner.error },owner.status);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const expected = onboarding ? ["device_id"] : ["space_id","name","kind"];
  if (!body || !isObject(body) || Object.keys(body).length !== expected.length ||
      Object.keys(body).some((key) => !expected.includes(key))) {
    return json({ ok:false,error:"owner_project_payload_invalid" },400);
  }
  const principal = { issuer: identity.issuer, ownerUserId: owner.ownerUserId };
  try {
    const result = onboarding
      ? await readOwnerProjectOnboardingStateD1(env, principal, { deviceId: body.device_id })
      : await createOwnerProjectD1(env, principal, { spaceId: body.space_id, name: body.name, kind: body.kind });
    return json(result, result.ok ? 200 : 403);
  } catch {
    return json({ ok:false,error:"owner_project_d1_unavailable" },503);
  }
}

const PRODUCT_FORGE_RPC_PATH = "/v3/forge/rpc";
const FORGE_OPERATIONS = new Set([
  "mcp_resolve","mcp_instances_list","mcp_instance_select","mcp_instances_prune","mcp_enqueue","mcp_get",
  "native_register","native_presence","native_claim","native_start","native_renew","native_report",
]);
function exactKeys(value, keys) {
  return isObject(value) && Object.keys(value).every(key => keys.includes(key));
}
async function handleForgeRpc(request, env) {
  if (request.method !== "POST") return json({ ok:false,error:"method_not_allowed" },405);
  const identity = await authenticateProductMcpClientRequest(request, env);
  if (!identity.ok) return json({ ok:false,error:identity.error },identity.status);
  const body = await readBoundedJsonObject(request, 256 * 1024);
  if (!body || !exactKeys(body,["operation","payload"]) ||
      typeof body.operation !== "string" || !FORGE_OPERATIONS.has(body.operation) ||
      !isObject(body.payload)) return json({ ok:false,error:"forge_http_payload_invalid" },400);
  const payload = body.payload;
  const principal = { issuer: env.PRODUCT_AUTH_ISSUER, ownerUserId: identity.ownerUserId.toLowerCase(), clientId: identity.clientId };
  const p = env;
  const op = body.operation;
  const keys = {
    mcp_resolve:[], mcp_instances_list:[],
    mcp_instance_select:["target_instance_id","expected_instance_id"],
    mcp_instances_prune:["instance_id","older_than_seconds"],
    mcp_enqueue:["instance_id","tool_name","access_mode","arguments","idempotency_key","expires_at"],
    mcp_get:["request_id"],
    native_register:["instance_id","display_name","app_version","catalog","catalog_digest"],
    native_presence:["instance_id","online","app_version","catalog","catalog_digest"],
    native_claim:["instance_id","agent_instance_id","boot_id"],
    native_start:["instance_id","request_id","attempt_id","lease_id","agent_instance_id","boot_id"],
    native_renew:["instance_id","request_id","attempt_id","lease_id","agent_instance_id","boot_id"],
    native_report:["instance_id","request_id","attempt_id","lease_id","agent_instance_id","boot_id","succeeded","result","error_code"],
  }[op];
  if (op === "native_report" && (typeof payload.succeeded !== "boolean" ||
      (payload.error_code !== null && typeof payload.error_code !== "string"))) {
    return json({ ok:false,error:"forge_http_payload_invalid" },400);
  }
  if (!exactKeys(payload,keys) || (op==="mcp_resolve"||op==="mcp_instances_list") && Object.keys(payload).length!==0 ||
      (op==="mcp_instance_select" && Object.keys(payload).length!==2) ||
      (op==="mcp_instances_prune" && (Object.keys(payload).length<1 || Object.keys(payload).length>1 ||
        !("instance_id" in payload) && !("older_than_seconds" in payload))) ||
      (op==="mcp_enqueue" && Object.keys(payload).length!==6) ||
      (op==="mcp_get" && Object.keys(payload).length!==1) ||
      (op==="native_register" && Object.keys(payload).length!==5) ||
      (op==="native_presence" && Object.keys(payload).length!==5) ||
      (op==="native_claim" && Object.keys(payload).length!==3) ||
      (op==="native_start" && Object.keys(payload).length!==6) ||
      (op==="native_renew" && Object.keys(payload).length!==6) ||
      (op==="native_report" && Object.keys(payload).length!==9)) {
    return json({ ok:false,error:"forge_http_payload_invalid" },400);
  }
  try {
    let result;
    if(op==="mcp_resolve") result=await resolveForgeMcpInstance(p,principal);
    else if(op==="mcp_instances_list") result=await listForgeMcpInstances(p,principal);
    else if(op==="mcp_instance_select") result=await selectForgeMcpInstance(p,principal,{targetInstanceId:payload.target_instance_id,expectedInstanceId:payload.expected_instance_id});
    else if(op==="mcp_instances_prune") result=await pruneForgeMcpInstances(p,principal,{instanceId:payload.instance_id??null,olderThanSeconds:payload.older_than_seconds??null});
    else if(op==="mcp_enqueue") result=await enqueueForgeAction(p,principal,{instanceId:payload.instance_id,toolName:payload.tool_name,accessMode:payload.access_mode,arguments:payload.arguments,idempotencyKey:payload.idempotency_key,expiresAt:payload.expires_at});
    else if(op==="mcp_get") result=await getForgeAction(p,principal,{requestId:payload.request_id});
    else if(op==="native_register") result=await registerForgeInstance(p,principal,{instanceId:payload.instance_id,displayName:payload.display_name,appVersion:payload.app_version,catalog:payload.catalog,catalogDigest:payload.catalog_digest});
    else if(op==="native_presence") result=await updateForgePresence(p,principal,{instanceId:payload.instance_id,online:payload.online,appVersion:payload.app_version,catalog:payload.catalog,catalogDigest:payload.catalog_digest});
    else if(op==="native_claim") result=await claimForgeAction(p,principal,{instanceId:payload.instance_id,agentInstanceId:payload.agent_instance_id,bootId:payload.boot_id});
    else if(op==="native_start") result={ok:await startForgeAction(p,principal,{instanceId:payload.instance_id,requestId:payload.request_id,attemptId:payload.attempt_id,leaseId:payload.lease_id,agentInstanceId:payload.agent_instance_id,bootId:payload.boot_id})};
    else if(op==="native_renew") { const until=await renewForgeAction(p,principal,{instanceId:payload.instance_id,requestId:payload.request_id,attemptId:payload.attempt_id,leaseId:payload.lease_id,agentInstanceId:payload.agent_instance_id,bootId:payload.boot_id}); result={ok:until!==null,lease_expires_at:until}; }
    else result=await reportForgeAction(p,principal,{instanceId:payload.instance_id,requestId:payload.request_id,attemptId:payload.attempt_id,leaseId:payload.lease_id,agentInstanceId:payload.agent_instance_id,bootId:payload.boot_id,succeeded:payload.succeeded,result:payload.result??null,errorCode:payload.error_code??null});
    return json(result);
  } catch {
    return json({ ok:false,error:"forge_d1_unavailable" },503);
  }
}

const PRODUCT_DEVICE_HEARTBEAT_PATH = "/v3/device/transport/heartbeat";
const DEVICE_RUNTIME_KINDS = new Set(["ordax-os", "desktop-agent", "mobile-client", "other"]);

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function deviceTokenAccepted(db, deviceId, tokenSha256) {
  const row = await db.prepare(
    "SELECT 1 AS accepted FROM product_devices " +
      "WHERE device_id=? AND token_sha256=? AND state IN ('pending_owner','active') LIMIT 1",
  ).bind(deviceId, tokenSha256).first();
  return row?.accepted === 1;
}

async function authenticatedHeartbeatError(db, deviceId, tokenSha256, error = "heartbeat_invalid", status = 400) {
  let accepted;
  try {
    accepted = await deviceTokenAccepted(db, deviceId, tokenSha256);
  } catch {
    return json({ ok: false, error: "product_capacity_unavailable" }, 503);
  }
  return accepted
    ? json({ ok: false, error }, status)
    : json({ ok: false, error: "invalid_device_token" }, 401);
}

async function handleDeviceHeartbeat(request, db) {
  if (request.method !== "POST") {
    return json({ ok: false, error: "method_not_allowed" }, 405);
  }

  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const token = request.headers.get("x-ordax-device-token") ?? "";
  if (!isCanonicalUuid(deviceId) || token.length < 32 || token.length > 512 ||
      /[\r\n]/.test(token)) {
    return json({ ok: false, error: "device_auth_required" }, 401);
  }

  const tokenSha256 = await sha256Hex(token);
  const maxBytes = 196 * 1024;
  const body = await readBoundedJsonObject(request, maxBytes);
  const invalid = async (error = "heartbeat_invalid", status = 400) =>
    authenticatedHeartbeatError(db, deviceId, tokenSha256, error, status);
  if (!body) return invalid();

  if (!isObject(body)) return invalid();

  const status = body.status;
  const agentVersion = typeof body.agent_version === "string" ? body.agent_version.trim() : "";
  const capabilityDigest = canonicalDeviceHeartbeatDigest(body);
  const actions = body.capabilities === undefined
    ? undefined
    : canonicalHeartbeatCapabilities(body.capabilities);
  if (actions === null) return invalid();
  if (actions !== undefined && (capabilityDigest === null ||
      await sha256Hex(JSON.stringify(actions)) !== capabilityDigest)) return invalid();

  const desktopSession = canonicalDesktopSession(body.desktop_session);
  const desktopInstance = parseDesktopInstance(body);
  const rawCapacity = body.max_concurrent_jobs;
  if (rawCapacity !== undefined && (typeof rawCapacity !== "number" ||
      !Number.isInteger(rawCapacity) || rawCapacity < 1 || rawCapacity > 32)) return invalid();

  const runtimeKind = body.runtime_kind === undefined ? "desktop-agent" : body.runtime_kind;
  if ((status !== "online" && status !== "busy" && status !== "offline") ||
      agentVersion.length < 1 || agentVersion.length > 80 ||
      capabilityDigest === null ||
      typeof runtimeKind !== "string" || !DEVICE_RUNTIME_KINDS.has(runtimeKind) ||
      (body.runtime_kind !== undefined &&
        !Object.prototype.hasOwnProperty.call(body, "capabilities_digest")) ||
      desktopInstance === null) return invalid();

  const now = Date.now();
  const online = status !== "offline" ? 1 : 0;
  const force = online === 0 ? 1 : 0;
  const maxConcurrentJobs = rawCapacity === undefined ? 4 : rawCapacity;
  const desktopSessionJson = desktopSession === null ? null : JSON.stringify(desktopSession);
  const insertSql =
    "INSERT INTO product_device_presence " +
      "(device_id,online,last_seen_at_ms,runtime_kind,agent_version,capability_digest," +
      "capability_manifest_digest,instance_id,catalog_digest,desktop_session_json,updated_at_ms) " +
      "SELECT d.device_id,?,?,?,?,?,?,?,?,?,? FROM product_devices d " +
      "WHERE d.device_id=? AND d.token_sha256=? AND d.state IN ('pending_owner','active') " +
      "ON CONFLICT(device_id) DO NOTHING";
  const updateSql =
    "UPDATE product_device_presence SET " +
      "online=?," +
      "last_seen_at_ms=CASE WHEN ?=1 THEN ? ELSE last_seen_at_ms END," +
      "runtime_kind=?,agent_version=?,capability_digest=?,instance_id=?,catalog_digest=?," +
      "desktop_session_json=?,updated_at_ms=? " +
    "WHERE device_id=? AND EXISTS (" +
      "SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.token_sha256=? " +
      "AND d.state IN ('pending_owner','active')) " +
      "AND (?=1 OR online IS NOT ? OR runtime_kind IS NOT ? OR agent_version IS NOT ? " +
      "OR capability_digest IS NOT ? OR instance_id IS NOT ? OR catalog_digest IS NOT ? " +
      "OR desktop_session_json IS NOT ? OR updated_at_ms<=?)";
  const capacitySql =
    "UPDATE product_device_presence SET max_concurrent_jobs=?,remote_capacity_reported_at_ms=? " +
    "WHERE device_id=? AND online=1 AND last_seen_at_ms<=? AND last_seen_at_ms>? " +
    "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.token_sha256=? " +
    "AND d.state IN ('pending_owner','active'))";
  const statements = [
    db.prepare(insertSql).bind(
      online, online === 1 ? now : null, runtimeKind, agentVersion, capabilityDigest,
      null, desktopInstance.instanceId, desktopInstance.catalogDigest, desktopSessionJson, now,
      deviceId, tokenSha256,
    ),
    db.prepare(updateSql).bind(
      online, online, now, runtimeKind, agentVersion, capabilityDigest,
      desktopInstance.instanceId, desktopInstance.catalogDigest, desktopSessionJson, now,
      deviceId, deviceId, tokenSha256, force,
      online, runtimeKind, agentVersion, capabilityDigest,
      desktopInstance.instanceId, desktopInstance.catalogDigest, desktopSessionJson,
      now - 300000,
    ),
  ];
  if (online === 1) {
    statements.push(db.prepare(capacitySql).bind(
      maxConcurrentJobs, now, deviceId, now, now - 360000, deviceId, tokenSha256,
    ));
  }
  if (actions !== undefined && online === 1) {
    statements.push(db.prepare(
      "UPDATE product_device_presence SET capabilities_json=?,capability_manifest_digest=? " +
      "WHERE device_id=? AND online=1 AND capability_digest=? " +
      "AND last_seen_at_ms<=? AND last_seen_at_ms>? " +
      "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.token_sha256=? " +
      "AND d.state IN ('pending_owner','active'))",
    ).bind(
      JSON.stringify(actions), capabilityDigest, deviceId, capabilityDigest, now, now - 360000, deviceId, tokenSha256,
    ));
  }

  try {
    const results = await db.batch(statements);
    const inserted = Number(results[0]?.meta?.changes ?? 0) === 1;
    const presenceUpdated = Number(results[1]?.meta?.changes ?? 0) === 1;
    const recorded = inserted || presenceUpdated;

    if (!recorded && !(await deviceTokenAccepted(db, deviceId, tokenSha256).catch(() => false))) {
      return json({ ok: false, error: "invalid_device_token" }, 401);
    }
    if (online === 1) {
      const capacityIndex = 2;
      if (Number(results[capacityIndex]?.meta?.changes ?? 0) !== 1) {
        return json({ ok: false, error: "product_capacity_unavailable" }, 503);
      }
      if (actions !== undefined &&
          Number(results[capacityIndex + 1]?.meta?.changes ?? 0) !== 1) {
        return json({ ok: false, error: "product_capacity_unavailable" }, 503);
      }
    } else if (!recorded) {
      return json({ ok: false, error: "product_capacity_unavailable" }, 503);
    }
    return json({ ok: true, recorded, server_time: new Date().toISOString() });
  } catch {
    return json({ ok: false, error: "product_capacity_unavailable" }, 503);
  }
}

const TOOLS = [
  {
    name: "ordax_dev_status",
    description:
      "Diagnóstico somente leitura do MCP de desenvolvimento e do banco D1. Não executa ações em computadores.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_targets",
    description:
      "Lista dispositivos registrados no D1 com presença resumida. Somente leitura; não envia comandos.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_recent_actions",
    description:
      "Lista recibos recentes sem expor payloads ou credenciais. Somente leitura.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_schema",
    description:
      "Lista as tabelas existentes no banco D1 de desenvolvimento. Somente leitura.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
];

async function callTool(db, name) {
  if (name === "ordax_dev_status") return readD1Status(db);

  if (name === "ordax_dev_targets") {
    const result = await db.prepare(
      "SELECT d.state, COUNT(*) AS total, " +
        "SUM(CASE WHEN p.online = 1 THEN 1 ELSE 0 END) AS online " +
        "FROM product_devices d " +
        "LEFT JOIN product_device_presence p ON p.device_id = d.device_id " +
        "GROUP BY d.state ORDER BY d.state",
    ).all();
    return { states: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_recent_actions") {
    const result = await db.prepare(
      "SELECT status, COUNT(*) AS count " +
        "FROM product_action_requests GROUP BY status ORDER BY status",
    ).all();
    return { status_counts: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_schema") {
    const result = await db.prepare(
      "SELECT name FROM sqlite_master " +
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    ).all();
    return {
      tables: (result.results ?? []).map((row) => row.name),
      read_only: true,
    };
  }

  throw new Error("tool_not_found");
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      try {
        return json({ ok: true, ...(await readD1Status(env.DB)) });
      } catch {
        return json(
          { ok: false, backend: "cloudflare-d1", error: "d1_unavailable" },
          503,
        );
      }
    }

    if (url.pathname === OWNER_PROJECT_DEVICE_BINDING_INTENTS_PATH) return handleOwnerProjectBindingIntent(request,env);
    if (url.pathname === DEVICE_PROJECT_BINDING_INTENTS_PATH) return handleDeviceProjectBinding(request,env,false);
    if (url.pathname === DEVICE_PROJECT_BINDING_CONFIRM_PATH) return handleDeviceProjectBinding(request,env,true);
    if (url.pathname === DEVICE_FORGE_READ_AUTHORIZATION_PATH) return handleDeviceForgeReadAuthorization(request,env);
    if ([PRODUCT_OWNER_GITHUB_AUTHORIZATION_CHALLENGES_PATH,PRODUCT_OWNER_GITHUB_AUTHORIZATION_COMPLETIONS_PATH,
      PRODUCT_OWNER_GITHUB_REPOSITORY_CANDIDATES_PATH,PRODUCT_OWNER_GITHUB_REPOSITORY_SELECTIONS_PATH].includes(url.pathname))
      return handleOwnerGithubAuthorizationD1(request,env);
    if (url.pathname === PRODUCT_GITHUB_WEBHOOK_PATH) return handleProductGithubWebhookD1(request,env);
    if (isProductOwnerGrantAdminD1Path(url.pathname)) return handleProductOwnerGrantAdminD1(request,env);
    if (url.pathname === OWNER_PROJECTS_PATH) return handleOwnerProjectRequest(request, env, false);
    if (url.pathname === OWNER_PROJECT_ONBOARDING_PATH) return handleOwnerProjectRequest(request, env, true);
    if (url.pathname === PRODUCT_FORGE_RPC_PATH) return handleForgeRpc(request, env);

    if (url.pathname === PRODUCT_DEVICE_HEARTBEAT_PATH) {
      return handleDeviceHeartbeat(request, env.DB);
    }

    const ownerActionRoutes = await handleProductOwnerActionD1Routes(request, env);
    if (ownerActionRoutes) return ownerActionRoutes;
    const actionRoutes = await handleProductD1McpActionRoutes(request, env);
    if (actionRoutes) return actionRoutes;
    const workspaceResource = await handleProjectWorkspaceResourceD1Routes(request, env);
    if (workspaceResource) return workspaceResource;
    const mcpUsageRoutes = await handleProductMcpUsageD1Routes(request, env, ctx);
    if (mcpUsageRoutes) return mcpUsageRoutes;
      const deviceSetupRoutes = await handleProductDeviceSetupD1Routes(request, env);
      if (deviceSetupRoutes) return deviceSetupRoutes;
    if (url.pathname.startsWith(PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/")) {
      return handleProductD1DeviceTransport(request, env.DB);
    }
    if (url.pathname !== "/mcp") return json({ error: "not_found" }, 404);
    if (request.method !== "POST") {
      return json({ error: "method_not_allowed" }, 405);
    }

    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_BODY_BYTES) {
      return json({ error: "request_too_large" }, 413);
    }

    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) {
      return json({ error: "request_too_large" }, 413);
    }

    let message;
    try {
      message = JSON.parse(raw);
    } catch {
      return rpcError(null, -32700, "parse_error");
    }

    if (!isObject(message) || message.jsonrpc !== "2.0" ||
        typeof message.method !== "string") {
      return rpcError(message?.id ?? null, -32600, "invalid_request");
    }

    const id = Object.hasOwn(message, "id") ? message.id : null;

    if (message.method === "notifications/initialized" ||
        message.method === "notifications/cancelled") {
      return new Response(null, {
        status: 202,
        headers: { "cache-control": "no-store" },
      });
    }

    if (message.method === "ping") return rpc(id, {});
    if (message.method === "initialize") {
      return rpc(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "ordax-mcp-d1-dev", version: "0.1.0" },
        instructions:
          "Ambiente de desenvolvimento Cloudflare D1. Ferramentas somente leitura. Nenhuma ferramenta executa ações em computadores reais.",
      });
    }
    if (message.method === "tools/list") return rpc(id, { tools: TOOLS });

    if (message.method === "tools/call") {
      if (!isObject(message.params) ||
          typeof message.params.name !== "string" ||
          (message.params.arguments !== undefined &&
            (!isObject(message.params.arguments) ||
              Object.keys(message.params.arguments).length !== 0))) {
        return rpcError(id, -32602, "invalid_params");
      }

      try {
        const value = await callTool(env.DB, message.params.name);
        return rpc(id, {
          content: [{ type: "text", text: JSON.stringify(value) }],
          structuredContent: value,
          isError: false,
        });
      } catch (error) {
        const code = error instanceof Error && error.message === "tool_not_found"
          ? "tool_not_found"
          : "d1_query_failed";
        return rpc(id, {
          content: [{ type: "text", text: JSON.stringify({ error: code }) }],
          isError: true,
        });
      }
    }

    return rpcError(id, -32601, "method_not_found");
  },
};
