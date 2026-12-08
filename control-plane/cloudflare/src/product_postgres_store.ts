import { openPostgresSession } from "./data_postgres_driver.ts";
import { scheduleProductDeviceWake } from "./product_device_wake.ts";
import { encodePostgresTextArrayLiteral, InvalidPostgresTextArrayError } from "./product_postgres_text_array.ts";
import type { DesktopSessionAttestation } from "./product_desktop_session.ts";
import {
  canonicalRemoteClient,
  canonicalRemoteGrantGroup,
  isCanonicalUuid,
  type RemoteClientKind,
  type RemoteGrantGroupInput,
} from "./product_remote_grant_contract.ts";

type JsonObject = Record<string, unknown>;

export interface ProductPostgresEnv {
  POSTGRES?: Hyperdrive;
  /** Advisory wake channel only; SQL retains all action/grant authority. */
  DEVICE_WAKE?: DurableObjectNamespace;
  /** Explicitly disabled until both the Worker and installed Runtime are validated. */
  PRODUCT_DEVICE_WAKE_ENABLED?: string;
  // Deliberately opt-in after SQL migration and end-to-end attestation gates.
  // Absence/any other string keeps the workspace-proof route unavailable.
  WORKSPACE_RESOURCE_VERIFIER_ENABLED?: string;
  // Separate rollout gate: verifier approval must NOT enable grant issuance.
  WORKSPACE_RESOURCE_ISSUANCE_ENABLED?: string;
  // Owner request + enrolled Device Agent confirmation for Project binding.
  // Absent/any other value keeps both endpoints unavailable.
  OWNER_PROJECT_DEVICE_BINDING_ENABLED?: string;
  /** Usage recording stays off until the privacy and database rollout gates pass. */
  MCP_USAGE_METER_MODE?: string;
  /** High-entropy Cloudflare secret; required for retry fingerprints. */
  MCP_USAGE_FINGERPRINT_KEY?: string;
  /** Desktop login is observational unless explicitly enabled for device actions. */
  PRODUCT_DESKTOP_LOGIN_REQUIRED?: string;
}

export type ProductMcpUsageRecording = Readonly<{
  ownerUserId: string;
  clientId: string;
  toolName: string;
  requestFingerprint: string;
}>;

export type ProductMcpUsageRecordResult = Readonly<{
  ok: boolean;
  recorded?: boolean;
  usage_month?: string;
  tool_calls?: number;
  error?: string;
}>;

export type ProductRemoteJob = {
  request_id: string;
  device_id: string;
  project_id: string | null;
  capability: string;
  payload: JsonObject;
  payload_sha256: string;
  effect_id: string;
  attempt_id: string;
  lease_id: string;
  execution_epoch: number;
  agent_instance_id: string;
  boot_id: string;
  lease_expires_at: string;
};

export type ProductActionEnqueueResult = {
  ok: boolean;
  replayed?: boolean;
  request_id?: string;
  effect_id?: string;
  status?: string;
  error?: string;
};

export type ProductActionClaimResult = {
  ok: boolean;
  job: ProductRemoteJob | null;
  error?: string;
};

export class ProductPostgresError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number) {
    super(code);
    this.name = "ProductPostgresError";
    this.code = code;
    this.status = status;
  }
}

type SafePostgresFailure = {
  event: "product_postgres_failure";
  rpc: string;
  name: string;
  code: string | null;
  errno: string | number | null;
  syscall: string | null;
  cause_name: string | null;
  cause_code: string | null;
  classification: string;
  signals: string[];
};

const POSTGRES_FAILURE_SIGNAL_MARKERS = Object.freeze([
  ["server_connection_attempt", "server connection attempt"],
  ["pool_acquire", "connection from the pool"],
  ["server_closed_connection", "server return error and closed connection"],
  ["database_connect", "failed to connect to the provided database"],
  ["tls", "tls"],
  ["certificate", "cert"],
  ["timeout", "timeout"],
  ["connection_refused", "connection_refused"],
  ["connection_reset", "connection reset"],
  ["authentication", "authentication"],
  ["prepared_statement", "prepared statement"],
  ["protocol", "protocol"],
  ["internal_error", "internal error"],
  ["pg_connection_terminated_unexpectedly", "connection terminated unexpectedly"],
  ["pg_connection_terminated", "connection terminated"],
  ["pg_client_connection_error", "client has encountered a connection error"],
  ["pg_client_closed", "client was closed and is not queryable"],
  ["pg_cross_request_io", "cannot perform i/o on behalf of a different request"],
  ["pg_client_reused", "client has already been connected"],
] as const);

function postgresFailureMessage(error: unknown): string {
  // Postgres/Hyperdrive may wrap origin failures in structured ErrorResponse
  // fields or a single nested cause. Only inspect locally to classify known
  // errors: never copy provider messages, details, hints or connection URLs
  // into logs or public responses.
  const record = error && typeof error === "object" ? error as Record<string, unknown> : {};
  const cause = record.cause && typeof record.cause === "object"
    ? record.cause as Record<string, unknown> : {};
  const fields = [record.message, record.detail, record.hint, cause.message, cause.detail];
  return fields.filter((value): value is string => typeof value === "string")
    .map(value => value.toLowerCase()).join(" ");
}

function postgresFailureSignals(error: unknown): string[] {
  const message = postgresFailureMessage(error);
  return POSTGRES_FAILURE_SIGNAL_MARKERS
    .filter(([, marker]) => message.includes(marker))
    .map(([signal]) => signal);
}

function classifyPostgresFailure(error: unknown): string {
  const message = postgresFailureMessage(error);
  if (message.includes("failed to acquire a connection from the pool")) return "hyperdrive_pool_acquire_failed";
  if (message.includes("server connection attempt failed") && message.includes("connection_refused")) return "hyperdrive_origin_connection_refused";
  if (message.includes("server connection attempt failed")) return "hyperdrive_server_connection_failed";
  if (message.includes("server return error and closed connection")) return "hyperdrive_server_closed_connection";
  if (message.includes("failed to connect to the provided database")) return "hyperdrive_database_connect_failed";
  if (message.includes("internal error")) return "hyperdrive_internal_error";
  if (message.includes("connection terminated unexpectedly")) return "pg_connection_terminated_unexpectedly";
  if (message.includes("connection terminated")) return "pg_connection_terminated";
  if (message.includes("client has encountered a connection error")) return "pg_client_connection_error";
  if (message.includes("client was closed and is not queryable")) return "pg_client_closed";
  if (message.includes("cannot perform i/o on behalf of a different request")) return "pg_cross_request_io";
  if (message.includes("client has already been connected")) return "pg_client_reused";
  if (message.includes("bad hostname")) return "hyperdrive_bad_hostname";
  if (message.includes("cannot connect to the host")) return "hyperdrive_origin_unreachable";
  if (message.includes("tls handshake failed")) return "hyperdrive_tls_handshake_failed";
  if (message.includes("cert validation failed")) return "hyperdrive_tls_cert_validation_failed";
  if (message.includes("password authentication failed") || message.includes("authentication failed")) return "origin_authentication_failed";
  if (message.includes("connection refused")) return "origin_connection_refused";
  if (message.includes("connection reset")) return "origin_connection_reset";
  if (message.includes("timeout")) return "connection_timeout";
  if (message.includes("prepared statement")) return "prepared_statement_failure";
  if (message.includes("protocol")) return "protocol_failure";
  return "unclassified";
}

function boundedDiagnostic(value: unknown, max = 80): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= max
    ? value : null;
}

export function safePostgresFailure(error: unknown, rpc: string): SafePostgresFailure {
  const record = error && typeof error === "object" ? error as Record<string, unknown> : {};
  const cause = record.cause && typeof record.cause === "object"
    ? record.cause as Record<string, unknown> : {};
  return {
    event: "product_postgres_failure",
    rpc,
    name: boundedDiagnostic(record.name) ?? (error instanceof Error ? error.name : "UnknownError"),
    code: boundedDiagnostic(record.code),
    errno: typeof record.errno === "number" ? record.errno : boundedDiagnostic(record.errno),
    syscall: boundedDiagnostic(record.syscall),
    cause_name: boundedDiagnostic(cause.name),
    cause_code: boundedDiagnostic(cause.code),
    classification: classifyPostgresFailure(error),
    signals: postgresFailureSignals(error),
  };
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const RPC_SPECS = {
  ordax_owner_project_onboarding_state_v1: {
    keys: ["p_owner_user_id", "p_device_id"],
    casts: ["uuid", "uuid"],
  },
  ordax_create_project_v1: {
    keys: ["p_actor_user_id", "p_space_id", "p_name", "p_kind", "p_metadata"],
    casts: ["uuid", "uuid", "text", "text", "jsonb"],
  },
  ordax_owner_create_project_device_binding_intent_v1: {
    keys: ["p_owner_user_id", "p_project_id", "p_device_id", "p_intent_id", "p_expires_at"],
    casts: ["uuid", "uuid", "uuid", "uuid", "timestamptz"],
  },
  ordax_device_read_project_binding_intents_v1: {
    keys: ["p_device_id"],
    casts: ["uuid"],
  },
  ordax_device_confirm_project_binding_v1: {
    keys: ["p_device_id", "p_intent_id", "p_local_project_ref"],
    casts: ["uuid", "uuid", "text"],
  },
  ordax_owner_create_github_authorization_challenge_v1: {
    keys: ["p_owner_user_id", "p_project_id", "p_challenge_id", "p_state_sha256", "p_expires_at"],
    casts: ["uuid", "uuid", "uuid", "text", "timestamptz"],
  },
  ordax_owner_begin_github_authorization_completion_v1: {
    keys: ["p_owner_user_id", "p_challenge_id", "p_state_sha256"],
    casts: ["uuid", "uuid", "text"],
  },
  ordax_owner_complete_github_authorization_v1: {
    keys: ["p_owner_user_id", "p_challenge_id", "p_github_user_id",
      "p_github_user_login", "p_candidates"],
    casts: ["uuid", "uuid", "bigint", "text", "jsonb"],
  },
  ordax_owner_read_github_repository_candidates_v1: {
    keys: ["p_owner_user_id", "p_challenge_id"],
    casts: ["uuid", "uuid"],
  },
  ordax_owner_select_github_repository_v1: {
    keys: ["p_owner_user_id", "p_challenge_id", "p_repository_id"],
    casts: ["uuid", "uuid", "text"],
  },
  ordax_apply_github_authority_revocation_v2: {
    keys: ["p_delivery_id", "p_event", "p_action", "p_installation_id",
      "p_github_user_id", "p_repository_ids", "p_payload_sha256"],
    casts: ["uuid", "text", "text", "bigint", "bigint", "bigint[]", "text"],
  },
  // Staged read-only RPC: remains unavailable until the separately governed
  // PostgreSQL proposal is applied. No new grant authority is created here.
  ordax_approve_project_workspace_resource_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_lab_project_id", "p_space_id",
      "p_project_id", "p_device_id", "p_actor_id", "p_workspace_session_id",
      "p_resource_id", "p_intent_id"],
    casts: ["uuid", "uuid", "text", "uuid", "uuid", "uuid", "uuid", "text", "text", "uuid"],
  },
  ordax_commit_project_workspace_resource_v1: {
    keys: ["p_device_id", "p_intent_id", "p_actor_id",
      "p_client_id", "p_workspace_session_id", "p_resource_id"],
    casts: ["uuid", "uuid", "uuid", "uuid", "text", "text"],
  },
  ordax_revoke_project_workspace_resource_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_resource_id"],
    casts: ["uuid", "uuid", "text"],
  },
  ordax_verify_project_workspace_resource_v1: {
    keys: ["p_owner_user_id", "p_actor_id", "p_client_id",
      "p_workspace_session_id", "p_lab_project_id",
      "p_device_id", "p_resource_id"],
    casts: ["uuid", "uuid", "uuid", "text", "text", "uuid", "text"],
  },
  ordax_forge_read_authorization_v1: {
    keys: ["p_device_id", "p_request_id", "p_effect_id", "p_attempt_id",
      "p_lease_id", "p_execution_epoch", "p_agent_instance_id", "p_boot_id"],
    casts: ["uuid", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text"],
  },
  ordax_enqueue_product_action_v1: {
    keys: [
      "p_owner_user_id",
      "p_space_id",
      "p_project_id",
      "p_device_id",
      "p_client_kind",
      "p_client_id",
      "p_capability",
      "p_access_mode",
      "p_payload",
      "p_idempotency_key",
      "p_expires_at",
    ],
    casts: ["uuid", "uuid", "uuid", "uuid", "text", "text", "text", "text", "jsonb", "text", "timestamptz"],
  },
  ordax_claim_product_action_v1: {
    keys: ["p_device_id", "p_agent_instance_id", "p_boot_id", "p_lease_seconds"],
    casts: ["uuid", "uuid", "text", "integer"],
  },
  ordax_authenticated_claim_product_action_v1: {
    keys: ["p_device_id", "p_token_sha256", "p_agent_instance_id", "p_boot_id", "p_lease_seconds"],
    casts: ["uuid", "text", "uuid", "text", "integer"],
  },
  ordax_authenticated_start_product_action_v1: {
    keys: [
      "p_device_id", "p_token_sha256", "p_request_id", "p_effect_id",
      "p_attempt_id", "p_lease_id", "p_execution_epoch", "p_agent_instance_id",
      "p_boot_id", "p_runtime_kind", "p_agent_version",
    ],
    casts: ["uuid", "text", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text", "text", "text"],
  },
  ordax_authenticated_renew_product_action_lease_v1: {
    keys: [
      "p_device_id",
      "p_token_sha256",
      "p_request_id",
      "p_effect_id",
      "p_attempt_id",
      "p_lease_id",
      "p_execution_epoch",
      "p_agent_instance_id",
      "p_boot_id",
      "p_lease_seconds",
    ],
    casts: ["uuid", "text", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text", "integer"],
  },
  ordax_authenticated_progress_product_action_v1: {
    keys: [
      "p_device_id",
      "p_token_sha256",
      "p_request_id",
      "p_effect_id",
      "p_attempt_id",
      "p_lease_id",
      "p_execution_epoch",
      "p_agent_instance_id",
      "p_boot_id",
      "p_stage",
      "p_message",
      "p_progress_percent",
    ],
    casts: ["uuid", "text", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text", "text", "text", "smallint"],
  },
  ordax_report_product_action_v1: {
    keys: [
      "p_device_id",
      "p_request_id",
      "p_effect_id",
      "p_attempt_id",
      "p_lease_id",
      "p_execution_epoch",
      "p_agent_instance_id",
      "p_boot_id",
      "p_report_id",
      "p_status",
      "p_result",
      "p_result_sha256",
      "p_error_code",
    ],
    casts: ["uuid", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text", "uuid", "text", "jsonb", "text", "text"],
  },
  ordax_authenticated_report_product_action_v1: {
    keys: [
      "p_device_id", "p_token_sha256", "p_request_id", "p_effect_id", "p_attempt_id", "p_lease_id",
      "p_execution_epoch", "p_agent_instance_id", "p_boot_id", "p_report_id",
      "p_status", "p_result", "p_result_sha256", "p_error_code",
      "p_runtime_kind", "p_agent_version",
    ],
    casts: ["uuid", "text", "uuid", "uuid", "uuid", "uuid", "bigint", "uuid", "text",
      "uuid", "text", "jsonb", "text", "text", "text", "text"],
  },
  ordax_get_product_action_v1: {
    keys: ["p_owner_user_id", "p_client_kind", "p_client_id", "p_request_id"],
    casts: ["uuid", "text", "text", "uuid"],
  },
  ordax_list_product_mcp_recent_actions_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_device_id", "p_pending_only", "p_limit"],
    casts: ["uuid", "uuid", "uuid", "boolean", "integer"],
  },
  ordax_replace_remote_grant_group_v1: {
    keys: [
      "p_owner_user_id", "p_space_id", "p_project_id", "p_device_id",
      "p_client_kind", "p_client_id", "p_profile_key", "p_capabilities",
      "p_access_modes", "p_valid_until",
    ],
    casts: ["uuid", "uuid", "uuid", "uuid", "text", "text", "text", "text[]", "text[]", "timestamptz"],
  },
  ordax_revoke_remote_grant_group_v1: {
    keys: ["p_owner_user_id", "p_grant_group_id"],
    casts: ["uuid", "uuid"],
  },
  // Read-only Owner inventory; its SQL authority is already applied and
  // grants EXECUTE only to the canonical edge executor role.
  ordax_owner_mcp_devices_v1: {
    keys: ["p_owner_user_id"],
    casts: ["uuid"],
  },
  ordax_owner_mcp_remote_authority_v1: {
    keys: ["p_owner_user_id", "p_device_id"],
    casts: ["uuid", "uuid"],
  },
  ordax_revoke_owner_product_device_v1: {
    keys: ["p_owner_user_id", "p_device_id"],
    casts: ["uuid", "uuid"],
  },
  ordax_replace_owner_mcp_grant_group_v1: {
    keys: [
      "p_owner_user_id", "p_space_id", "p_project_id", "p_device_id",
      "p_client_id", "p_profile_key", "p_capabilities", "p_access_modes",
      "p_valid_until",
    ],
    casts: ["uuid", "uuid", "uuid", "uuid", "text", "text", "text[]", "text[]", "timestamptz"],
  },
  ordax_revoke_owner_mcp_grant_group_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_grant_group_id"],
    casts: ["uuid", "text", "uuid"],
  },
  ordax_bind_central_conversation_v1: {
    keys: ["p_owner_user_id","p_client_id","p_device_id","p_space_id",
      "p_project_id","p_request_id","p_conversation_id","p_session_sha256",
      "p_expires_at"],
    casts: ["uuid","text","uuid","uuid","uuid","uuid","text","text","timestamptz"],
  },
  ordax_verify_central_conversation_v1: {
    keys: ["p_owner_user_id","p_client_id","p_device_id","p_space_id",
      "p_project_id","p_request_id","p_conversation_id","p_session_sha256"],
    casts: ["uuid","text","uuid","uuid","uuid","uuid","text","text"],
  },
  ordax_revoke_central_conversation_v1: {
    keys: ["p_owner_user_id","p_client_id","p_request_id"],
    casts: ["uuid","text","uuid"],
  },
  ordax_list_product_targets_v1: {
    keys: ["p_owner_user_id", "p_client_kind", "p_client_id"],
    casts: ["uuid", "text", "text"],
  },
  ordax_record_product_heartbeat_v1: {
    keys: [
      "p_device_id", "p_online", "p_runtime_kind", "p_agent_version", "p_capability_digest", "p_force", "p_max_concurrent_jobs", "p_instance_id", "p_catalog_digest", "p_desktop_session_account_authenticated", "p_desktop_session_pin_unlocked", "p_desktop_session_subject_fingerprint", "p_desktop_session_attested_at",
    ],
    casts: ["uuid", "boolean", "text", "text", "text", "boolean", "integer", "uuid", "text", "boolean", "boolean", "text", "timestamptz"],
  },
  ordax_authenticated_product_heartbeat_v1: {
    keys: [
      "p_device_id", "p_token_sha256", "p_online", "p_runtime_kind", "p_agent_version", "p_capability_digest", "p_force", "p_max_concurrent_jobs", "p_instance_id", "p_catalog_digest", "p_desktop_session_account_authenticated", "p_desktop_session_pin_unlocked", "p_desktop_session_subject_fingerprint", "p_desktop_session_attested_at",
    ],
    casts: ["uuid", "text", "boolean", "text", "text", "text", "boolean", "integer", "uuid", "text", "boolean", "boolean", "text", "timestamptz"],
  },
  ordax_authenticated_product_heartbeat_v2: {
    keys: [
      "p_device_id", "p_token_sha256", "p_online", "p_runtime_kind", "p_agent_version", "p_capability_digest", "p_force", "p_max_concurrent_jobs", "p_actions", "p_instance_id", "p_catalog_digest", "p_desktop_session_account_authenticated", "p_desktop_session_pin_unlocked", "p_desktop_session_subject_fingerprint", "p_desktop_session_attested_at",
    ],
    casts: ["uuid", "text", "boolean", "text", "text", "text", "boolean", "integer", "text[]", "uuid", "text", "boolean", "boolean", "text", "timestamptz"],
  },
  ordax_record_product_capacity_v1: {
    keys: ["p_device_id", "p_max_concurrent_jobs"],
    casts: ["uuid", "integer"],
  },
  ordax_record_product_presence_v1: {
    keys: [
      "p_device_id", "p_online", "p_runtime_kind", "p_agent_version", "p_capability_digest", "p_force", "p_instance_id", "p_catalog_digest", "p_desktop_session_account_authenticated", "p_desktop_session_pin_unlocked", "p_desktop_session_subject_fingerprint", "p_desktop_session_attested_at",
    ],
    casts: ["uuid", "boolean", "text", "text", "text", "boolean", "uuid", "text", "boolean", "boolean", "text", "timestamptz"],
  },
  ordax_record_product_mcp_usage_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_tool_name", "p_request_fingerprint"],
    casts: ["uuid", "uuid", "text", "text"],
  },
  ordax_get_product_mcp_usage_v1: {
    keys: ["p_owner_user_id"],
    casts: ["uuid"],
  },
  ordax_prune_product_mcp_usage_v1: {
    keys: [],
    casts: [],
  },
  ordax_enroll_product_device_v1: {
    keys: [
      "p_owner_user_id",
      "p_device_name",
      "p_device_kind",
      "p_channel",
      "p_token_sha256",
      "p_machine_binding_sha256",
    ],
    casts: ["uuid", "text", "text", "text", "text", "text"],
  },
  ordax_identify_product_device_v1: {
    keys: ["p_token_sha256", "p_machine_binding_sha256"],
    casts: ["text", "text"],
  },
  ordax_authenticate_product_device_v1: {
    keys: ["p_device_id", "p_token_sha256"],
    casts: ["uuid", "text"],
  },
} as const;

type RpcName = keyof typeof RPC_SPECS;

function configuredConnectionString(env: ProductPostgresEnv): string | null {
  const raw = (env.POSTGRES?.connectionString ?? "").trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
      return null;
    }
    return raw;
  } catch {
    return null;
  }
}

export function productPostgresConfigured(env: ProductPostgresEnv): boolean {
  return configuredConnectionString(env) !== null;
}

/** An actual Hyperdrive connection and bounded, non-privileged SQL query.
 * This is the existing PostgreSQL authority, not a second health backend.
 * The returned diagnosis is public-safe; do not propagate pg exception text.
 */
export const PRODUCT_HEARTBEAT_RPC_CONTRACT_QUERY = `
select 1::int as alive,
(
  (select count(*)
     from pg_catalog.pg_proc p
     join pg_catalog.pg_namespace n on n.oid=p.pronamespace
    where n.nspname='public'
      and p.proname in (
        'ordax_record_product_presence_v1',
        'ordax_record_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v2'
      )) = 4
  and pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)') is not null
  and pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is not null
  and pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is not null
  and pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)') is not null
  and (select p.pronargdefaults=7 and p.prosecdef and 'search_path=""'=any(p.proconfig)
         from pg_catalog.pg_proc p where p.oid=pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)'))
  and (select p.pronargdefaults=6 and p.prosecdef and 'search_path=""'=any(p.proconfig)
         from pg_catalog.pg_proc p where p.oid=pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)'))
  and (select p.pronargdefaults=6 and p.prosecdef and 'search_path=""'=any(p.proconfig)
         from pg_catalog.pg_proc p where p.oid=pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)'))
  and (select p.pronargdefaults=6 and p.prosecdef and 'search_path=""'=any(p.proconfig)
         from pg_catalog.pg_proc p where p.oid=pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)'))
  and has_function_privilege('service_role','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and has_function_privilege('ordax_edge_executor','public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and has_function_privilege('ordax_edge_executor','public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and has_function_privilege('ordax_edge_executor','public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and not has_function_privilege('anon','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and not has_function_privilege('authenticated','public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and not has_function_privilege('service_role','public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and not has_function_privilege('service_role','public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
  and not has_function_privilege('service_role','public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE')
) as heartbeat_rpc_contract_valid
`;

export type ProductPostgresReadiness = Readonly<{
  ok: boolean;
  error: "product_postgres_unconfigured" | "product_postgres_unavailable" |
    "product_postgres_rpc_contract_invalid" | null;
  failure_stage?: "connect" | "query" | "contract" | "decode";
}>;
type ReadinessClient = {
  connect(): Promise<void>;
  query(sql: string): Promise<{ rows: Array<{ alive?: unknown; heartbeat_rpc_contract_valid?: unknown }> }>;
  end(): Promise<void>;
};

export async function checkCanonicalProductPostgresReadiness(
  env: ProductPostgresEnv,
  createClient: (connectionString: string) => ReadinessClient =
    connectionString => openPostgresSession(connectionString),
): Promise<ProductPostgresReadiness> {
  const connectionString = configuredConnectionString(env);
  if (!connectionString) return { ok: false, error: "product_postgres_unconfigured" };
  let client: ReadinessClient | null = null;
  let phase: "connect" | "query" | "contract" | "decode" = "connect";
  try {
    client = createClient(connectionString);
    await client.connect();
    phase = "query";
    const result = await client.query(PRODUCT_HEARTBEAT_RPC_CONTRACT_QUERY);
    phase = "decode";
    if (result.rows.length !== 1 || result.rows[0]?.alive !== 1) {
      return { ok: false, error: "product_postgres_unavailable", failure_stage: phase };
    }
    phase = "contract";
    if (result.rows[0]?.heartbeat_rpc_contract_valid !== true) {
      console.error(JSON.stringify({
        event: "product_postgres_rpc_contract_failure",
        contract: "heartbeat-v1-superset",
      }));
      return {
        ok: false,
        error: "product_postgres_rpc_contract_invalid",
        failure_stage: "contract",
      };
    }
    return { ok: true, error: null };
  } catch (error) {
    // Public readiness remains generic. Operators need a bounded diagnostic
    // for connectivity incidents without ever logging exception messages,
    // credentials, URLs or raw PostgreSQL connection strings.
    const safe = safePostgresFailure(error, "readiness");
    console.error(JSON.stringify({
      event: "product_postgres_readiness_failure",
      phase,
      code: /^[A-Z0-9]{5}$/.test(safe.code ?? "") ? safe.code : null,
      cause_code: /^[A-Z0-9]{5}$/.test(safe.cause_code ?? "") ? safe.cause_code : null,
      classification: safe.classification,
      signals: safe.signals,
    }));
    return { ok: false, error: "product_postgres_unavailable", failure_stage: phase };
  } finally {
    if (client) {
      try { await client.end(); } catch { /* Connection cleanup cannot mask probe outcome. */ }
    }
  }
}

function encodeRpcValue(value: unknown, cast: string): unknown {
  if (value === undefined) return null;
  if (cast === "jsonb" && value !== null) return JSON.stringify(value);
  return value;
}

async function callRpc<T>(
  env: ProductPostgresEnv,
  rpc: RpcName,
  payload: JsonObject,
  createClient: typeof openPostgresSession = openPostgresSession,
): Promise<T> {
  const connectionString = configuredConnectionString(env);
  if (!connectionString) {
    throw new ProductPostgresError("product_postgres_unconfigured", 503);
  }

  const spec = RPC_SPECS[rpc];
  const args = spec.casts.map((cast, index) => `$${index + 1}::${cast}`).join(", ");
  const resultCast = "resultCast" in spec ? `::${spec.resultCast}` : "";
  const query = `select public.${rpc}(${args})${resultCast} as result`;
  const client = createClient(connectionString);

  let phase: "connect" | "query" | "decode" = "connect";
  try {
    const values = spec.keys.map((key, index) => {
      const value = encodeRpcValue(payload[key], spec.casts[index]);
      if (spec.casts[index] !== "text[]") return value;
      // Bind a canonical PostgreSQL text[] literal; the allowlisted RPC owns
      // the explicit $n::text[] cast.
      try {
        return encodePostgresTextArrayLiteral(value);
      } catch (error) {
        if (error instanceof InvalidPostgresTextArrayError) {
          throw new ProductPostgresError("product_grant_invalid", 400);
        }
        throw error;
      }
    });
    await client.connect();
    phase = "query";
    const response = await client.query(query, values);
    phase = "decode";
    const rows = response.rows;
    const row = rows[0] as { result?: T } | undefined;
    if (!row || !Object.prototype.hasOwnProperty.call(row, "result")) {
      throw new ProductPostgresError("product_postgres_invalid_response", 502);
    }
    return row.result as T;
  } catch (error) {
    if (error instanceof ProductPostgresError) throw error;
    // The client-facing response remains deliberately generic. Emit only an
    // allowlisted diagnostic envelope: never SQL, values, connection strings,
    // hostnames, credentials, messages or stacks.
    const diagnostic = safePostgresFailure(error, rpc);
    console.error(JSON.stringify({ ...diagnostic, phase }));
    // SQLSTATE 23505 on the canonical enqueue can be an overlapping retry:
    // another transaction committed the same Owner/key between SELECT and
    // INSERT. Re-query once with the *identical* SQL inputs, never a new key.
    // A conflicting payload is still rejected by the existing SQL authority.
    if (rpc === "ordax_enqueue_product_action_v1"
        && (diagnostic.code === "23505" || diagnostic.cause_code === "23505")) {
      throw new ProductPostgresError("product_action_enqueue_unique_race", 409);
    }
    // SQLSTATE 22P05 means the report contains a U+0000 character that
    // PostgreSQL JSONB cannot store. This is invalid action output, not an
    // unavailable database: retries of identical bytes can never succeed.
    if (rpc === "ordax_report_product_action_v1"
        && (diagnostic.code === "22P05" || diagnostic.cause_code === "22P05")) {
      throw new ProductPostgresError("report_result_invalid_unicode", 422);
    }
    throw new ProductPostgresError("product_postgres_unavailable", 503);
  } finally {
    try {
      await client.end();
    } catch {
      // Hyperdrive owns the upstream pool; connection cleanup must not mask
      // the result of an already-completed authority call.
    }
  }
}

export async function readOwnerProjectOnboardingState(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; deviceId: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_project_onboarding_state_v1", {
    p_owner_user_id: input.ownerUserId,
    p_device_id: input.deviceId,
  });
}

export async function createOwnerProject(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    spaceId: string;
    name: string;
    kind: "general" | "development" | "creative" | "legal" | "business" | "research";
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_create_project_v1", {
    p_actor_user_id: input.ownerUserId,
    p_space_id: input.spaceId,
    p_name: input.name,
    p_kind: input.kind,
    // Onboarding does not accept arbitrary metadata from the browser. Provider
    // identity and repository selection remain separate server authorities.
    p_metadata: {},
  });
}

export async function createOwnerProjectDeviceBindingIntent(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    projectId: string;
    deviceId: string;
    intentId: string;
    expiresAt: string;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_create_project_device_binding_intent_v1", {
    p_owner_user_id: input.ownerUserId,
    p_project_id: input.projectId,
    p_device_id: input.deviceId,
    p_intent_id: input.intentId,
    p_expires_at: input.expiresAt,
  });
}

export async function readDeviceProjectBindingIntents(
  env: ProductPostgresEnv,
  input: { deviceId: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_device_read_project_binding_intents_v1", {
    p_device_id: input.deviceId,
  });
}

export async function confirmDeviceProjectBinding(
  env: ProductPostgresEnv,
  input: { deviceId: string; intentId: string; localProjectRef: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_device_confirm_project_binding_v1", {
    p_device_id: input.deviceId,
    p_intent_id: input.intentId,
    p_local_project_ref: input.localProjectRef,
  });
}

export async function createOwnerGithubAuthorizationChallenge(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    projectId: string;
    challengeId: string;
    stateSha256: string;
    expiresAt: string;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_create_github_authorization_challenge_v1", {
    p_owner_user_id: input.ownerUserId,
    p_project_id: input.projectId,
    p_challenge_id: input.challengeId,
    p_state_sha256: input.stateSha256,
    p_expires_at: input.expiresAt,
  });
}

export async function beginOwnerGithubAuthorizationCompletion(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; challengeId: string; stateSha256: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_begin_github_authorization_completion_v1", {
    p_owner_user_id: input.ownerUserId,
    p_challenge_id: input.challengeId,
    p_state_sha256: input.stateSha256,
  });
}

export async function completeOwnerGithubAuthorization(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    challengeId: string;
    githubUserId: string;
    githubUserLogin: string;
    candidates: readonly Record<string, unknown>[];
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_complete_github_authorization_v1", {
    p_owner_user_id: input.ownerUserId,
    p_challenge_id: input.challengeId,
    p_github_user_id: input.githubUserId,
    p_github_user_login: input.githubUserLogin,
    p_candidates: input.candidates,
  });
}

export async function readOwnerGithubRepositoryCandidates(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; challengeId: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_read_github_repository_candidates_v1", {
    p_owner_user_id: input.ownerUserId,
    p_challenge_id: input.challengeId,
  });
}

export async function selectOwnerGithubRepository(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; challengeId: string; repositoryId: string },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_owner_select_github_repository_v1", {
    p_owner_user_id: input.ownerUserId,
    p_challenge_id: input.challengeId,
    p_repository_id: input.repositoryId,
  });
}

export type GithubAuthorityRevocationResult = Readonly<{
  ok: boolean;
  replayed?: boolean;
  delivery_id?: string;
  connection_count?: number;
  binding_count?: number;
  grant_count?: number;
  action_count?: number;
  intent_count?: number;
  error?: string;
}>;

export async function applyGithubAuthorityRevocation(
  env: ProductPostgresEnv,
  input: {
    deliveryId: string;
    event: "github_app_authorization" | "installation" | "installation_repositories" | "repository";
    action: string;
    installationId: string | null;
    githubUserId: string | null;
    repositoryIds: readonly string[];
    payloadSha256: string;
  },
): Promise<GithubAuthorityRevocationResult> {
  const repositoryIds = input.repositoryIds.length
    ? `{${input.repositoryIds.join(",")}}`
    : "{}";
  return callRpc<GithubAuthorityRevocationResult>(
    env,
    "ordax_apply_github_authority_revocation_v2",
    {
      p_delivery_id: input.deliveryId,
      p_event: input.event,
      p_action: input.action,
      p_installation_id: input.installationId,
      p_github_user_id: input.githubUserId,
      p_repository_ids: repositoryIds,
      p_payload_sha256: input.payloadSha256,
    },
  );
}

export async function enqueueProductAction(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    spaceId: string | null;
    projectId: string | null;
    deviceId: string;
    clientKind: RemoteClientKind;
    clientId: string;
    capability: string;
    accessMode: "read" | "write";
    payload: JsonObject;
    idempotencyKey: string;
    expiresAt: string;
    /** Request-owned execution context; advisory wake cannot delay a committed ACK. */
    scheduleWake?: (wake: Promise<void>) => void;
  },
  createClient: typeof openPostgresSession = openPostgresSession,
): Promise<ProductActionEnqueueResult> {
  // caller must derive this identity from verified credentials; never from payload
  const client = canonicalRemoteClient(input.ownerUserId, input.clientKind, input.clientId);
  if (!client || client.p_client_id === null) {
    throw new ProductPostgresError("product_action_client_identity_invalid", 400);
  }
  const rpcPayload: JsonObject = {
      p_owner_user_id: input.ownerUserId,
      p_space_id: input.spaceId,
      p_project_id: input.projectId,
      p_device_id: input.deviceId,
      p_client_kind: client.p_client_kind,
      p_client_id: client.p_client_id,
      p_capability: input.capability,
      p_access_mode: input.accessMode,
      p_payload: input.payload,
      p_idempotency_key: input.idempotencyKey,
      p_expires_at: input.expiresAt,
  };
  let recorded: ProductActionEnqueueResult | null = null;
  // The original unique constraint prevents duplicate insertion, but an
  // overlapping transaction can raise 23505 instead of returning the prior
  // receipt. Reconnect once after the winner commits; reusing these exact
  // inputs lets the sole PostgreSQL authority return replay or conflict.
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      recorded = await callRpc<ProductActionEnqueueResult>(
        env, "ordax_enqueue_product_action_v1", rpcPayload, createClient,
      );
      break;
    } catch (error) {
      const uniqueRace = error instanceof ProductPostgresError
        && error.code === "product_action_enqueue_unique_race";
      if (!uniqueRace || attempt === 1) {
        if (uniqueRace) throw new ProductPostgresError("product_postgres_unavailable", 503);
        throw error;
      }
    }
  }
  if (!recorded) throw new ProductPostgresError("product_postgres_invalid_response", 502);
  // New accepted enqueues and queued replays may still need a Runtime claim.
  // Leased/running actions are already claimed; terminal actions cannot be
  // claimed. Those replayed receipts require no additional advisory wake.
  // A lost queued wake is recoverable by replay or periodic device claim.
  const wakeEligible = recorded.replayed !== true || recorded.status === "queued";
  if (recorded.ok && recorded.request_id && wakeEligible) {
    // Identical, single signalling path also serves device-attested session
    // challenges. No work or trust can be conveyed by this advisory message.
    await scheduleProductDeviceWake(env, input.deviceId, input.scheduleWake);
  }
  return recorded;
}

export async function claimProductAction(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    agentInstanceId: string;
    bootId: string;
    leaseSeconds?: number;
  },
): Promise<ProductActionClaimResult> {
  return callRpc<ProductActionClaimResult>(
    env,
    "ordax_claim_product_action_v1",
    {
      p_device_id: input.deviceId,
      p_agent_instance_id: input.agentInstanceId,
      p_boot_id: input.bootId,
      p_lease_seconds: input.leaseSeconds ?? 120,
    },
  );
}

/** Single SQL-backed credential check plus canonical claim admission. */
export async function claimProductActionAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    agentInstanceId: string;
    bootId: string;
    leaseSeconds: number;
  },
): Promise<ProductActionClaimResult> {
  return callRpc<ProductActionClaimResult>(env,"ordax_authenticated_claim_product_action_v1",{
    p_device_id:input.deviceId,
    p_token_sha256:input.tokenSha256,
    p_agent_instance_id:input.agentInstanceId,
    p_boot_id:input.bootId,
    p_lease_seconds:input.leaseSeconds,
  });
}

export async function startProductActionAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    requestId: string;
    effectId: string;
    attemptId: string;
    leaseId: string;
    executionEpoch: number;
    agentInstanceId: string;
    bootId: string;
    runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other" | null;
    agentVersion: string | null;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_authenticated_start_product_action_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
    p_request_id: input.requestId,
    p_effect_id: input.effectId,
    p_attempt_id: input.attemptId,
    p_lease_id: input.leaseId,
    p_execution_epoch: input.executionEpoch,
    p_agent_instance_id: input.agentInstanceId,
    p_boot_id: input.bootId,
    p_runtime_kind: input.runtimeKind,
    p_agent_version: input.agentVersion,
  });
}

export type WorkspaceOwnerApprovalInput = Readonly<{
  ownerUserId: string;
  clientId: string;
  labProjectId: string;
  spaceId: string;
  projectId: string;
  deviceId: string;
  actorId: string;
  workspaceSessionId: string;
  resourceId: string;
  intentId: string;
}>;
export type WorkspaceDeviceConfirmationInput = Readonly<{
  deviceId: string;
  intentId: string;
  actorId: string;
  clientId: string;
  workspaceSessionId: string;
  resourceId: string;
}>;

/** Two independent authenticated transport boundaries, one existing ledger.
 * Workers MUST supply Owner subject and enrolled Device ID from canonical
 * authentication; the body merely narrows which exact row may be approved.
 */
export async function approveProjectWorkspaceResource(
  env: ProductPostgresEnv, input: WorkspaceOwnerApprovalInput,
): Promise<boolean> {
  return callRpc<boolean>(env, "ordax_approve_project_workspace_resource_v1", {
    p_owner_user_id: input.ownerUserId, p_client_id: input.clientId,
    p_lab_project_id: input.labProjectId, p_space_id: input.spaceId,
    p_project_id: input.projectId, p_device_id: input.deviceId,
    p_actor_id: input.actorId, p_workspace_session_id: input.workspaceSessionId,
    p_resource_id: input.resourceId, p_intent_id: input.intentId,
  });
}
export async function commitProjectWorkspaceResource(
  env: ProductPostgresEnv, input: WorkspaceDeviceConfirmationInput,
): Promise<boolean> {
  return callRpc<boolean>(env, "ordax_commit_project_workspace_resource_v1", {
    p_device_id: input.deviceId, p_intent_id: input.intentId,
    p_actor_id: input.actorId, p_client_id: input.clientId,
    p_workspace_session_id: input.workspaceSessionId,
    p_resource_id: input.resourceId,
  });
}

export type WorkspaceResourceVerificationInput = Readonly<{
  ownerUserId: string;
  actorId: string;
  clientId: string;
  workspaceSessionId: string;
  labProjectId: string;
  deviceId: string;
  resourceId: string;
}>;

/** Execute only the canonical PostgreSQL read-only resource verifier.
 * Caller authentication belongs to the existing Product Device transport.
 * No issuer, path lookup, grant cache, or shadow permissions table.
 */
/** Owner-only revocation of the subordinate resource row. The trusted
 * HTTP handler must derive ownerUserId from the signed Product session.
 * This is not a grant issuer and never modifies the canonical grant ledger.
 */
export async function revokeProjectWorkspaceResource(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; resourceId: string },
): Promise<boolean> {
  const result = await callRpc<boolean>(
    env, "ordax_revoke_project_workspace_resource_v1", {
      p_owner_user_id: input.ownerUserId,
      p_client_id: input.clientId,
      p_resource_id: input.resourceId,
    },
  );
  return result === true;
}

export async function verifyProjectWorkspaceResource(
  env: ProductPostgresEnv,
  input: WorkspaceResourceVerificationInput,
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_verify_project_workspace_resource_v1", {
    p_owner_user_id: input.ownerUserId,
    p_actor_id: input.actorId,
    p_client_id: input.clientId,
    p_workspace_session_id: input.workspaceSessionId,
    p_lab_project_id: input.labProjectId,
    p_device_id: input.deviceId,
    p_resource_id: input.resourceId,
  });
}

export async function resolveOrchestratorReadAuthorization(
  env: ProductPostgresEnv,
  input: Parameters<typeof startProductAction>[1],
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_forge_read_authorization_v1", {
    p_device_id: input.deviceId, p_request_id: input.requestId,
    p_effect_id: input.effectId, p_attempt_id: input.attemptId,
    p_lease_id: input.leaseId, p_execution_epoch: input.executionEpoch,
    p_agent_instance_id: input.agentInstanceId, p_boot_id: input.bootId,
  });
}

export async function renewProductActionLeaseAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    requestId: string;
    effectId: string;
    attemptId: string;
    leaseId: string;
    executionEpoch: number;
    agentInstanceId: string;
    bootId: string;
    leaseSeconds?: number;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_authenticated_renew_product_action_lease_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
    p_request_id: input.requestId,
    p_effect_id: input.effectId,
    p_attempt_id: input.attemptId,
    p_lease_id: input.leaseId,
    p_execution_epoch: input.executionEpoch,
    p_agent_instance_id: input.agentInstanceId,
    p_boot_id: input.bootId,
    p_lease_seconds: input.leaseSeconds ?? 120,
  });
}

export async function progressProductActionAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    requestId: string;
    effectId: string;
    attemptId: string;
    leaseId: string;
    executionEpoch: number;
    agentInstanceId: string;
    bootId: string;
    stage: string;
    message: string | null;
    progressPercent: number | null;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_authenticated_progress_product_action_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
    p_request_id: input.requestId,
    p_effect_id: input.effectId,
    p_attempt_id: input.attemptId,
    p_lease_id: input.leaseId,
    p_execution_epoch: input.executionEpoch,
    p_agent_instance_id: input.agentInstanceId,
    p_boot_id: input.bootId,
    p_stage: input.stage,
    p_message: input.message,
    p_progress_percent: input.progressPercent,
  });
}

export async function reportProductActionAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    requestId: string;
    effectId: string;
    attemptId: string;
    leaseId: string;
    executionEpoch: number;
    agentInstanceId: string;
    bootId: string;
    reportId: string;
    status: "succeeded" | "failed" | "cancelled";
    result: JsonObject;
    resultSha256: string;
    errorCode: string | null;
    runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other" | null;
    agentVersion: string | null;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_authenticated_report_product_action_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
    p_request_id: input.requestId,
    p_effect_id: input.effectId,
    p_attempt_id: input.attemptId,
    p_lease_id: input.leaseId,
    p_execution_epoch: input.executionEpoch,
    p_agent_instance_id: input.agentInstanceId,
    p_boot_id: input.bootId,
    p_report_id: input.reportId,
    p_status: input.status,
    p_result: input.result,
    p_result_sha256: input.resultSha256,
    p_error_code: input.errorCode,
    p_runtime_kind: input.runtimeKind,
    p_agent_version: input.agentVersion,
  });
}

export async function getProductAction(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    clientKind: RemoteClientKind;
    clientId: string;
    requestId: string;
  },
): Promise<JsonObject | null> {
  const client = canonicalRemoteClient(input.ownerUserId, input.clientKind, input.clientId);
  if (!client || client.p_client_id === null || !isCanonicalUuid(input.requestId)) {
    throw new ProductPostgresError("product_action_identity_invalid", 400);
  }
  return callRpc<JsonObject | null>(env, "ordax_get_product_action_v1", {
    ...client,
    p_request_id: input.requestId,
  });
}

export async function listRecentProductMcpActions(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; deviceId: string; pendingOnly: boolean; limit: number },
): Promise<JsonObject> {
  if (![input.ownerUserId, input.clientId, input.deviceId].every(isCanonicalUuid)
      || typeof input.pendingOnly !== "boolean" || !Number.isInteger(input.limit)
      || input.limit < 1 || input.limit > 20) {
    throw new ProductPostgresError("product_action_history_invalid", 400);
  }
  return callRpc<JsonObject>(env, "ordax_list_product_mcp_recent_actions_v1", {
    p_owner_user_id: input.ownerUserId,
    p_client_id: input.clientId,
    p_device_id: input.deviceId,
    p_pending_only: input.pendingOnly,
    p_limit: input.limit,
  });
}

/** A single bounded PostgreSQL call updates presence and actual capacity. */
/** Device credential and existing atomic heartbeat execute in one SQL call. */
export async function recordProductHeartbeatAuthenticated(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
    online: boolean;
    runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other";
    agentVersion: string;
    capabilityDigest: string;
    force: boolean;
    maxConcurrentJobs: number;
    actions?: readonly string[];
    instanceId?: string | null;
    catalogDigest?: string | null;
    desktopSession?: DesktopSessionAttestation | null;
  },
): Promise<{ok: boolean; recorded?: boolean; error?: string}> {
  if (!Number.isInteger(input.maxConcurrentJobs)
      || input.maxConcurrentJobs < 1 || input.maxConcurrentJobs > 32)
    throw new ProductPostgresError("product_device_capacity_invalid", 400);
  const inputArgs = {
      p_device_id: input.deviceId,
      p_token_sha256: input.tokenSha256,
      p_online: input.online,
      p_runtime_kind: input.runtimeKind,
      p_agent_version: input.agentVersion,
      p_capability_digest: input.capabilityDigest,
      p_force: input.force,
      p_max_concurrent_jobs: input.maxConcurrentJobs,
      p_instance_id: input.instanceId ?? null,
      p_catalog_digest: input.catalogDigest ?? null,
      p_desktop_session_account_authenticated: input.desktopSession?.accountAuthenticated ?? null,
      p_desktop_session_pin_unlocked: input.desktopSession?.pinUnlocked ?? null,
      p_desktop_session_subject_fingerprint: input.desktopSession?.subjectFingerprint ?? null,
      p_desktop_session_attested_at: input.desktopSession?.attestedAt ?? null,
  };
  // A real registered Runtime may supply its canonical action set only at
  // startup or when the digest changes. Both RPCs retain ONE authenticated
  // PostgreSQL statement; neither manifest nor digest grants execution.
  return input.actions === undefined
    ? callRpc<{ok: boolean; recorded?: boolean; error?: string}>(
        env, "ordax_authenticated_product_heartbeat_v1", inputArgs)
    : callRpc<{ok: boolean; recorded?: boolean; error?: string}>(
        env, "ordax_authenticated_product_heartbeat_v2", {
        ...inputArgs, p_actions: [...input.actions],
      });
}

export async function recordProductHeartbeat(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    online: boolean;
    runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other";
    agentVersion: string;
    capabilityDigest: string;
    force: boolean;
    maxConcurrentJobs: number;
  },
): Promise<{ok: boolean; recorded?: boolean; error?: string}> {
  if (!Number.isInteger(input.maxConcurrentJobs)
      || input.maxConcurrentJobs < 1 || input.maxConcurrentJobs > 32) {
    throw new ProductPostgresError("product_device_capacity_invalid", 400);
  }
  return callRpc<{ok: boolean; recorded?: boolean; error?: string}>(
    env, "ordax_record_product_heartbeat_v1", {
      p_device_id: input.deviceId,
      p_online: input.online,
      p_runtime_kind: input.runtimeKind,
      p_agent_version: input.agentVersion,
      p_capability_digest: input.capabilityDigest,
      p_force: input.force,
      p_max_concurrent_jobs: input.maxConcurrentJobs,
      p_instance_id: null,
      p_catalog_digest: null,
      p_desktop_session_account_authenticated: null,
      p_desktop_session_pin_unlocked: null,
      p_desktop_session_subject_fingerprint: null,
      p_desktop_session_attested_at: null,
    },
  );
}

export async function recordProductPresence(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    online: boolean;
    runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other" | null;
    agentVersion: string | null;
    capabilityDigest: string | null;
    instanceId?: string | null;
    catalogDigest?: string | null;
    desktopSession?: DesktopSessionAttestation | null;
    force?: boolean;
  },
): Promise<boolean> {
  return callRpc<boolean>(env, "ordax_record_product_presence_v1", {
    p_device_id: input.deviceId,
    p_online: input.online,
    p_runtime_kind: input.runtimeKind,
    p_agent_version: input.agentVersion,
    p_capability_digest: input.capabilityDigest,
    p_force: input.force ?? false,
    p_instance_id: input.instanceId ?? null,
    p_catalog_digest: input.catalogDigest ?? null,
    p_desktop_session_account_authenticated: input.desktopSession?.accountAuthenticated ?? null,
    p_desktop_session_pin_unlocked: input.desktopSession?.pinUnlocked ?? null,
    p_desktop_session_subject_fingerprint: input.desktopSession?.subjectFingerprint ?? null,
    p_desktop_session_attested_at: input.desktopSession?.attestedAt ?? null,
  });
}

/** Capacity reported by the authenticated Device heartbeat, never by MCP clients. */
export async function recordProductCapacity(
  env: ProductPostgresEnv,
  input: { deviceId: string; maxConcurrentJobs: number },
): Promise<boolean> {
  if (!Number.isInteger(input.maxConcurrentJobs)
      || input.maxConcurrentJobs < 1 || input.maxConcurrentJobs > 32) {
    throw new ProductPostgresError("product_device_capacity_invalid", 400);
  }
  return callRpc<boolean>(env, "ordax_record_product_capacity_v1", {
    p_device_id: input.deviceId,
    p_max_concurrent_jobs: input.maxConcurrentJobs,
  });
}

export function productMcpUsageMeterEnabled(env: ProductPostgresEnv): boolean {
  return env.MCP_USAGE_METER_MODE === "shadow"
    && typeof env.MCP_USAGE_FINGERPRINT_KEY === "string"
    && env.MCP_USAGE_FINGERPRINT_KEY.length >= 32;
}

export async function recordProductMcpUsage(
  env: ProductPostgresEnv,
  input: ProductMcpUsageRecording,
): Promise<ProductMcpUsageRecordResult> {
  if (!isCanonicalUuid(input.ownerUserId) || !isCanonicalUuid(input.clientId)
      || typeof input.toolName !== "string" || !/^[a-z][a-z0-9._-]{1,95}$/.test(input.toolName)
      || typeof input.requestFingerprint !== "string" || !/^[a-f0-9]{64}$/.test(input.requestFingerprint)) {
    throw new ProductPostgresError("product_mcp_usage_input_invalid", 400);
  }
  return callRpc<ProductMcpUsageRecordResult>(env, "ordax_record_product_mcp_usage_v1", {
    p_owner_user_id: input.ownerUserId,
    p_client_id: input.clientId,
    p_tool_name: input.toolName,
    p_request_fingerprint: input.requestFingerprint,
  });
}

/** Observational account read; never supplies entitlement or billing authority. */
export async function readProductMcpUsage(
  env: ProductPostgresEnv,
  ownerUserId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId)) {
    throw new ProductPostgresError("product_mcp_usage_owner_invalid", 400);
  }
  return callRpc<JsonObject>(env, "ordax_get_product_mcp_usage_v1", {
    p_owner_user_id: ownerUserId,
  });
}

export async function pruneProductMcpUsage(env: ProductPostgresEnv): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_prune_product_mcp_usage_v1", {});
}

export async function enrollProductDevice(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    deviceName: string;
    deviceKind: "desktop" | "laptop" | "mobile" | "server" | "other";
    channel: "stable" | "development";
    tokenSha256: string;
    machineBindingSha256: string;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_enroll_product_device_v1", {
    p_owner_user_id: input.ownerUserId,
    p_device_name: input.deviceName,
    p_device_kind: input.deviceKind,
    p_channel: input.channel,
    p_token_sha256: input.tokenSha256,
    p_machine_binding_sha256: input.machineBindingSha256,
  });
}

export async function identifyProductDevice(
  env: ProductPostgresEnv,
  input: {
    tokenSha256: string;
    machineBindingSha256: string;
  },
): Promise<JsonObject> {
  return callRpc<JsonObject>(env, "ordax_identify_product_device_v1", {
    p_token_sha256: input.tokenSha256,
    p_machine_binding_sha256: input.machineBindingSha256,
  });
}

export async function authenticateProductDevice(
  env: ProductPostgresEnv,
  input: {
    deviceId: string;
    tokenSha256: string;
  },
): Promise<boolean> {
  return callRpc<boolean>(env, "ordax_authenticate_product_device_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
  });
}

/**
 * Canonical grant-group boundary. Not wired into the legacy D1 handlers:
 * changing public endpoints requires a coordinated Product client cutover.
 * PostgreSQL alone enforces access decisions for these RPCs.
 */
export async function replaceRemoteGrantGroup(
  env: ProductPostgresEnv,
  input: RemoteGrantGroupInput,
): Promise<JsonObject> {
  const args = canonicalRemoteGrantGroup(input);
  if (!args) throw new ProductPostgresError("remote_grant_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_replace_remote_grant_group_v1", args);
}

export async function revokeRemoteGrantGroup(
  env: ProductPostgresEnv,
  ownerUserId: string,
  grantGroupId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId) || !isCanonicalUuid(grantGroupId)) {
    throw new ProductPostgresError("remote_grant_revoke_invalid", 400);
  }
  return callRpc<JsonObject>(env, "ordax_revoke_remote_grant_group_v1", {
    p_owner_user_id: ownerUserId,
    p_grant_group_id: grantGroupId,
  });
}

/** Bounded Owner inventory: device metadata only, no grants or credentials.
 * Grant detail and revocation continue through the existing Owner RPCs.
 */
export async function listOwnerMcpDevices(
  env: ProductPostgresEnv,
  ownerUserId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId))
    throw new ProductPostgresError("owner_devices_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_owner_mcp_devices_v1", {
    p_owner_user_id: ownerUserId,
  });
}

/** Revoke the signed Owner's exact active device regardless of presence or channel.
 * PostgreSQL atomically revokes its credential and all app grants.
 */
export async function revokeOwnerProductDevice(
  env: ProductPostgresEnv, ownerUserId: string, deviceId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId) || !isCanonicalUuid(deviceId))
    throw new ProductPostgresError("owner_device_revoke_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_revoke_owner_product_device_v1", {
    p_owner_user_id: ownerUserId, p_device_id: deviceId,
  });
}

export async function listOwnerMcpRemoteAuthority(
  env: ProductPostgresEnv,
  ownerUserId: string,
  deviceId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId) || !isCanonicalUuid(deviceId))
    throw new ProductPostgresError("owner_remote_authority_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_owner_mcp_remote_authority_v1", {
    p_owner_user_id: ownerUserId, p_device_id: deviceId,
  });
}

export async function replaceOwnerMcpGrantGroup(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string; spaceId: string | null; projectId: string | null;
    deviceId: string; clientId: string; profileKey: string;
    capabilities: readonly { capability: string; accessMode: "read" | "write" }[];
    validUntil: string | null;
  },
): Promise<JsonObject> {
  const args = canonicalRemoteGrantGroup({
    ownerUserId: input.ownerUserId, spaceId: input.spaceId, projectId: input.projectId,
    deviceId: input.deviceId, clientKind: "product-mcp", clientId: input.clientId,
    profileKey: input.profileKey, capabilities: [...input.capabilities], validUntil: input.validUntil,
  });
  if (!args) throw new ProductPostgresError("remote_grant_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_replace_owner_mcp_grant_group_v1", {
    p_owner_user_id: args.p_owner_user_id, p_space_id: args.p_space_id,
    p_project_id: args.p_project_id, p_device_id: args.p_device_id,
    p_client_id: args.p_client_id, p_profile_key: args.p_profile_key,
    p_capabilities: args.p_capabilities, p_access_modes: args.p_access_modes,
    p_valid_until: args.p_valid_until,
  });
}

export async function revokeOwnerMcpGrantGroup(
  env: ProductPostgresEnv, ownerUserId: string, clientId: string, grantGroupId: string,
): Promise<JsonObject> {
  if (!isCanonicalUuid(ownerUserId) || !isCanonicalUuid(grantGroupId)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(clientId))
    throw new ProductPostgresError("owner_mcp_grant_revoke_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_revoke_owner_mcp_grant_group_v1", {
    p_owner_user_id: ownerUserId, p_client_id: clientId, p_grant_group_id: grantGroupId,
  });
}

export async function listCanonicalProductTargets(
  env: ProductPostgresEnv,
  input: {
    ownerUserId: string;
    clientKind: RemoteClientKind;
    clientId: string | null;
  },
): Promise<JsonObject> {
  const args = canonicalRemoteClient(input.ownerUserId, input.clientKind, input.clientId);
  if (!args) throw new ProductPostgresError("product_target_identity_invalid", 400);
  return callRpc<JsonObject>(env, "ordax_list_product_targets_v1", args);
}


/** Product's only durable Central request-to-ChatGPT conversation mapping.
 * These calls are trusted-server operations, NEVER expose them as model tools.
 * The caller must authenticate the originating Central request and attest the
 * provider session/conversation before binding. Neither a prompt nor a
 * provider _meta marker (which can be forged) alone is authority.
 */
export type CentralSessionRecord = {
  ownerUserId: string;
  clientId: string;
  deviceId: string;
  spaceId: string | null;
  projectId: string | null;
  requestId: string;
  conversationId: string;
  /** Provider correlation marker, kept out of PostgreSQL in raw form. */
  sessionId: string;
};
const CENTRAL_WEB_ID=/^[A-Za-z0-9_-]{8,128}$/;
const CENTRAL_CLIENT_ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/;
function validCentralRecord(x:CentralSessionRecord): boolean {
  return isCanonicalUuid(x.ownerUserId) && isCanonicalUuid(x.deviceId)
    && isCanonicalUuid(x.requestId)
    && (x.spaceId===null && x.projectId===null
      || (isCanonicalUuid(x.spaceId) && isCanonicalUuid(x.projectId)))
    && CENTRAL_CLIENT_ID.test(x.clientId)
    && CENTRAL_WEB_ID.test(x.conversationId)
    && typeof x.sessionId==="string"
    && x.sessionId.length>=8 && x.sessionId.length<=256
    && !/[\x00-\x20\x7f]/u.test(x.sessionId);
}
async function centralParams(x:CentralSessionRecord):Promise<JsonObject> {
  if(!x || !validCentralRecord(x))
    throw new ProductPostgresError("central_session_invalid",400);
  const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(x.sessionId));
  const sessionSha256=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,"0")).join("");
  return {
    p_owner_user_id:x.ownerUserId,
    p_client_id:x.clientId,
    p_device_id:x.deviceId,
    p_space_id:x.spaceId,
    p_project_id:x.projectId,
    p_request_id:x.requestId,
    p_conversation_id:x.conversationId,
    p_session_sha256:sessionSha256,
  };
}
export async function bindProductCentralConversation(
  env:ProductPostgresEnv, trusted:CentralSessionRecord, expiresAt:string,
):Promise<boolean> {
  if(typeof expiresAt!=="string"||Number.isNaN(Date.parse(expiresAt)))
    throw new ProductPostgresError("central_expiry_invalid",400);
  return callRpc<boolean>(env,"ordax_bind_central_conversation_v1",{
    ...await centralParams(trusted),p_expires_at:expiresAt,
  });
}
export async function verifyProductCentralConversation(
  env:ProductPostgresEnv, trusted:CentralSessionRecord,
):Promise<boolean> {
  return callRpc<boolean>(env,"ordax_verify_central_conversation_v1",
    await centralParams(trusted));
}
export async function revokeProductCentralConversation(
  env:ProductPostgresEnv,ownerUserId:string,clientId:string,requestId:string,
):Promise<boolean> {
  if(!isCanonicalUuid(ownerUserId)||!isCanonicalUuid(requestId)
    ||!CENTRAL_CLIENT_ID.test(clientId))
    throw new ProductPostgresError("central_revocation_invalid",400);
  return callRpc<boolean>(env,"ordax_revoke_central_conversation_v1",{
    p_owner_user_id:ownerUserId,p_client_id:clientId,p_request_id:requestId,
  });
}
