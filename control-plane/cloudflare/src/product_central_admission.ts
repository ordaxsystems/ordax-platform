/**
 * Product-authorized Central conversation admission.
 *
 * NOT a ChatGPT conversation authentication mechanism. Each request has a
 * signed OAuth client, one canonical Product target and an independent,
 * trusted, durable conversation mapping verified by the host's authority.
 * A browser URL, ChatGPT Project, model prompt or MCP argument cannot mint
 * that mapping. No Product mapping adapter is wired up yet: consumers must
 * supply verifySession from an authenticated, authoritative implementation.
 *
 * Internal only. Never mount the "binding" parameter on a model-facing route.
 *
 * DORMANT + CUT DATE 2027-03-31: this module is NOT mounted on any public
 * route and no production code writes a conversation binding (see
 * docs/CENTRAL-DURABLE-CONVERSATION-AUTHORITY.md: production connects no
 * host that provides independent attestation). Its only session identifier
 * is the vendor "openai/session" marker, which admission stopped reading
 * on 2026-12-07. By 2027-03-31 this module must either gain a
 * vendor-neutral conversation identifier (the same standard MCP session id
 * that retry correlation uses) or be deleted with its PostgreSQL
 * bind/verify RPCs, its docs and its tests. Keeping it past the cut needs
 * an explicit Owner decision.
 */
import { authenticateProductMcpClientRequest, type ProductAuthEnv } from "./product_auth.ts";
import {
  listCanonicalProductTargets, verifyProductCentralConversation,
  type ProductPostgresEnv,
} from "./product_postgres_store.ts";
import { selectCanonicalRelayProjectScope, selectCanonicalRelayDeviceScope } from "./product_relay_scope.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";

type Env = ProductAuthEnv & ProductPostgresEnv;
type CanonicalClient = Readonly<{ownerUserId:string; clientId:string; clientKind:"product-mcp"}>;
export type TrustedCentralConversation = Readonly<{
  subjectId: string;
  clientId: string;
  deviceId: string;
  spaceId: string | null;
  projectId: string | null;
  requestId: string;
  /** Stable, host-observed provider conversation identifier, not a grant. */
  conversationId: string;
  /** ChatGPT MCP _meta["openai/session"] marker; correlation only. */
  sessionId?: string;
}>;
export type VerifiedCentralAdmission = Readonly<{
  subjectId: string;
  clientId: string;
  deviceId: string;
  spaceId: string | null;
  projectId: string | null;
  requestId: string;
  conversationId: string;
  allowedActions: readonly string[];
  expiresAt: number;
}>;
type VerifySession = (client: CanonicalClient, binding: TrustedCentralConversation) => Promise<boolean>;
type Dependencies = Readonly<{
  listTargets?: typeof listCanonicalProductTargets;
  /** Required authority lookup, backed by persisted server-owned records.
   * This callback MUST NOT simply return true or trust the model/request body. */
  verifySession: VerifySession;
}>;

const CLIENT=/^[A-Za-z0-9][A-Za-z0-9._:-]+$/;
const CONVERSATION=/^[A-Za-z0-9_-]{8,128}$/;
const KEYS="clientId,conversationId,deviceId,projectId,requestId,spaceId,subjectId";
const KEYS_WITH_SESSION="clientId,conversationId,deviceId,projectId,requestId,sessionId,spaceId,subjectId";
export const validChatGptSessionMarker=(value:unknown):value is string=>
  typeof value==="string" && value.length>=8 && value.length<=256
  && !/[\x00-\x20\x7f]/u.test(value);
function validBinding(value: unknown): value is TrustedCentralConversation {
  if(!value || typeof value!=="object" || Array.isArray(value))return false;
  const b=value as Record<string,unknown>;
  return (Object.keys(b).sort().join(",")===KEYS
      || Object.keys(b).sort().join(",")===KEYS_WITH_SESSION)
    && (b.sessionId===undefined || validChatGptSessionMarker(b.sessionId))
    && isCanonicalUuid(b.subjectId) && isCanonicalUuid(b.deviceId)
    && ((b.spaceId === null && b.projectId === null)
      || (isCanonicalUuid(b.spaceId) && isCanonicalUuid(b.projectId)))
    && isCanonicalUuid(b.requestId) && typeof b.clientId==="string"
    && b.clientId.length>=8 && b.clientId.length<=160
    && CLIENT.test(b.clientId)
    && typeof b.conversationId==="string" && CONVERSATION.test(b.conversationId);
}
const sameScopeId=(observed:string|null, expected:string|null)=>
  observed===null ? expected===null
    : isCanonicalUuid(expected) && observed.toLowerCase()===expected.toLowerCase();
const deny=()=>Object.freeze({ok:false as const,error:"central_admission_denied" as const});
const unavailable=()=>Object.freeze({ok:false as const,error:"central_admission_unavailable" as const});
export type CentralAdmissionResult = VerifiedCentralAdmission & {ok:true} |
  ReturnType<typeof deny> | ReturnType<typeof unavailable>;

/**
 * Revalidates ALL authority for each operation. This includes a second
 * independent check that the conversation mapping actually exists in the
 * trusted owner. Without a real verifySession provider, construction fails.
 *
 * A server-attested binding can select ONE exact PC from multiple OAuth-client
 * grants. Without durable session attestation, all access is denied. Device
 * grants must carry BOTH null Space and null project, never either alone.
 * There is no "pick the device ID from the prompt" fallback. Any revocation,
 * invalid OAuth client or missing/stale mapping fails closed.
 */
export function createCanonicalCentralAdmissionVerifier(env: Env, deps: Dependencies) {
  if(!deps || typeof deps.verifySession!=="function") {
    throw new TypeError("central_session_authority_required");
  }
  const targets=deps.listTargets ?? listCanonicalProductTargets;
  return async (request: Request, trusted: TrustedCentralConversation | null): Promise<CentralAdmissionResult> => {
    if(!validBinding(trusted))return deny();
    try {
      const identity=await authenticateProductMcpClientRequest(request,env);
      if(!identity.ok || identity.ownerUserId.toLowerCase()!==trusted.subjectId.toLowerCase()
        || identity.clientId!==trusted.clientId) return deny();
      const client:CanonicalClient=Object.freeze({
        ownerUserId:identity.ownerUserId, clientKind:identity.clientKind,
        clientId:identity.clientId,
      });
      // First prove this binding came from a durable Product request/session
      // owner. Only after that proof may its PC UUID select from multiple
      // exact-client grants. No model-selected hint ever reaches this resolver.
      if((await deps.verifySession(client,trusted))!==true)return deny();
      const catalog=await targets(env,client);
      const deviceOnly=trusted.spaceId===null && trusted.projectId===null;
      const scope=deviceOnly
        ? selectCanonicalRelayDeviceScope(catalog,trusted.deviceId)
        : selectCanonicalRelayProjectScope(catalog,trusted.deviceId);
      if(!scope || scope.deviceId.toLowerCase()!==trusted.deviceId.toLowerCase()
        || !sameScopeId(scope.spaceId,trusted.spaceId)
        || !sameScopeId(scope.projectId,trusted.projectId))return deny();
      return Object.freeze({
        ok:true as const,
        subjectId:identity.ownerUserId, clientId:identity.clientId,
        deviceId:scope.deviceId, spaceId:scope.spaceId, projectId:scope.projectId,
        requestId:trusted.requestId, conversationId:trusted.conversationId,
        allowedActions:scope.allowedActions, expiresAt:identity.expiresAt,
      });
    } catch {
      return unavailable();
    }
  };
}


/**
 * Real Product PostgreSQL adapter for the previously abstract verifySession.
 * Every lookup goes to the same canonical Hyperdrive/PostgreSQL owner.
 * There is no cache and no fallback to browser URLs, MCP model arguments,
 * a provider correlation marker alone or the old D1 database.
 *
 * Bindings can only be REGISTERED after a trusted host has authenticated the
 * originating Central request and independently attested this conversation.
 * The SQL lookup is an additional proof that the mapping exists and that the
 * signed OAuth client + CURRENT grant still match; it cannot by itself prove
 * that ChatGPT generated an observed _meta value.
 */
export function createPostgresCentralSessionVerifier(
  env: Env,
  lookup: typeof verifyProductCentralConversation=verifyProductCentralConversation,
): VerifySession {
  return async (client,binding):Promise<boolean> => {
    if (!validBinding(binding) || !validChatGptSessionMarker(binding.sessionId)
      || client.ownerUserId.toLowerCase()!==binding.subjectId.toLowerCase()
      || client.clientId!==binding.clientId || client.clientKind!=="product-mcp")
      return false;
    try {
      return (await lookup(env,{
        ownerUserId:client.ownerUserId,clientId:client.clientId,
        deviceId:binding.deviceId,spaceId:binding.spaceId,
        projectId:binding.projectId,requestId:binding.requestId,
        conversationId:binding.conversationId,sessionId:binding.sessionId,
      }))===true;
    } catch {
      // DB/Hyperdrive unavailable is a hard denial, never a local fallback.
      return false;
    }
  };
}
