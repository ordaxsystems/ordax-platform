import {
  OWNER_DEVICE_COMPUTER_GRANT_PROFILES,
  COMPUTER_DEVICE_ACTIONS,
  DEVICE_BLENDER_ACTIONS,
  PROJECT_CONTINUITY_ACTIONS,
  REPOSITORY_CATALOG_DEVICE_ACTIONS,
  deviceBlenderAction,
} from "./product_action_scope.ts";
import { OWNER_MCP_GRANT_PROFILES } from "./product_owner_grant_profiles.ts";
import {
  SYSTEM_CONTEXT_TELEMETRY_ACTION,
  SYSTEM_CONTEXT_REPOSITORY_CATALOG_ACTION,
  SYSTEM_CONTEXT_PROJECTS_LIST_ACTION,
  selectSystemContextTarget,
  planSystemContextSections,
  extractSystemContextSection,
} from "./product_mcp_system_context.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { canonicalDesktopSession } from "./product_desktop_session.ts";
import { validChatGptSessionMarker } from "./product_central_admission.ts";
import { MISSION_LIST_LABEL_PATTERN, MISSION_LIST_MAX_OFFSET } from "./product_mcp_mission_list_query.ts";

export type JsonObject = Record<string, unknown>;

type Handler = (request: Request) => Promise<Response>;
type StatusHandler = (request: Request, requestId: string) => Promise<Response>;

export interface OrdaxMcpHandlers {
  session: Handler;
  targets: Handler;
  /** Internal retry correlation is computed from the authenticated OAuth
   * client and a verified session marker; never
   * supplied by the model as an action argument. */
  createAction: (request: Request, retryDigest?: string | null) => Promise<Response>;
  getAction: StatusHandler;
  /** Request-local device selected by the attested PostgreSQL session, never by
   * MCP action arguments. Used only for an advisory pre-read completion wait. */
  verifiedActionDeviceId?: string;
  /** Advisory wait after canonical authorization; never returns a receipt. */
  waitForCompletion?: (deviceId: string, requestId: string, remainingMs: number) => Promise<"signalled" | "timeout" | "unavailable">;
  listRecentActions?: (input: { deviceId: string; pendingOnly: boolean; limit: number }) => Promise<Response>;
  /** Deployment-only HMAC secret. Never returned from a tool or logged. */
  usageFingerprintKey?: string;
  /** Optional shadow-only accounting hook. It receives verified session
   * identity and a digest, never tool arguments or conversation content. */
  recordUsage?: (usage: Readonly<{
    ownerUserId: string;
    clientId: string;
    toolName: string;
    requestFingerprint: string;
  }>) => Promise<void>;
}

interface ToolSpec {
  name: string;
  description: string;
  action?: string;
  projectRequired?: boolean;
  projectOptional?: boolean;
  properties?: Record<string, JsonObject>;
  required?: string[];
}

const STRING = { type: "string" };
const OAUTH_SCOPES = ["openid", "email", "offline_access"];
const NUMBER = { type: "number" };
const BOOLEAN = { type: "boolean" };
const DEVICE = { type: "string", description: "ORDAX device UUID returned by ordax_targets." };
const PROJECT = { type: "string", description: "Local Runtime project slug; not a Space UUID, canonical cloud Project ID, or GitHub repository identity." };
const REPOSITORY_PROJECT = { type: "string", pattern: "^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", description: "Verified GitHub owner/repository connected to one canonical ORDAX Project; not a local path, slug, Space or authorization grant." };
const REPOSITORY = { type: "string", description: "Canonical GitHub owner/repository returned by repository_catalog." };
const SPACE = { type: "string", description: "Optional canonical OrdaX Space UUID for scope disambiguation. Omission never bypasses account, device, project, grant or Runtime policy." };
const WAIT = { type: "integer", minimum: 0, maximum: 20000, default: 8000, description: "How long the gateway waits for completion before returning a request_id." };
const MISSION_LABEL = { type: "string", pattern: MISSION_LIST_LABEL_PATTERN, minLength: 1, maxLength: 80 };
const MISSION_OFFSET = { type: "integer", minimum: 0, maximum: MISSION_LIST_MAX_OFFSET };
// Interactive shells can already be awaited explicitly. By default, release
// the MCP request immediately after the durable PostgreSQL receipt to avoid
// holding upstream per-client request slots for eight seconds while other
// conversations dispatch independent work. No new queue or polling authority.
const SHELL_FAST_ACK_WAIT = { ...WAIT, default: 0, description:
  "Default 0: return the committed request_id immediately without polling. "
  + "Use ordax_action_status to retrieve the result, or explicitly set 1-20000 "
  + "milliseconds to wait for completion in this tool call." };
const FAST_ACK_ACTIONS = new Set(["computer.terminal_exec", "terminal.exec"]);
const STRING_ARRAY = { type: "array", items: STRING, minItems: 1, maxItems: 256 };
const ENV_OBJECT = { type: "object", maxProperties: 64, additionalProperties: { anyOf: [{ type: "string" }, { type: "number" }, { type: "boolean" }] } };
const PROCESS_ENV_OBJECT = { type: "object", maxProperties: 64, additionalProperties: { type: "string" } };
const PROCESS_ARGV = { type: "array", items: { type: "string", minLength: 1, maxLength: 8192 }, minItems: 1, maxItems: 128 };
const PROCESS_STDIN_TEXT = { type: "string", maxLength: 65536 };
const REPLACEMENTS = {
  type: "array",
  minItems: 1,
  maxItems: 100,
  items: {
    type: "object",
    properties: {
      old: STRING,
      new: STRING,
      expected_count: { type: "integer", minimum: 1, maximum: 10000 },
    },
    required: ["old", "new"],
    additionalProperties: false,
  },
};

// The MCP operational guidance is one public protocol, projected into initialize and
// the existing authenticated session tool. It adds no request, database or grant.
export const ORDAX_MCP_OPERATIONAL_PROTOCOL = Object.freeze({
  revision: "ordax.mcp.operational-protocol/6",
  guidance_only: true,
  rules: Object.freeze([
    Object.freeze({ id: "scope", text: "Use OrdaX Platform MCP when the user asks to work with a connected OrdaX computer or registered project. List computers with ordax_targets and pass the exact device_id; do not silently switch targets. The OAuth connection authorizes the connected MCP app for the active computer, while Runtime readiness and supported capabilities are checked at execution. Respect project boundaries and the user's explicit intent." }),
    Object.freeze({ id: "grant_refresh", text: "Before asking the Owner to reauthorize after device_action_grant_required or product_grant_not_resolved, refresh ordax_targets once in the current OAuth session and inspect the exact device_id plus its current grant_groups and expiry. Cached diagnostics are not current authorization state. If the exact action capability/profile grant is present and current, do not request a duplicate grant; preserve the exact target and diagnose the separate action/runtime/correlation failure. Only request Owner authorization when the fresh exact grant is absent or expired. Never bypass a live backend denial." }),
    Object.freeze({ id: "resume", text: "On 'continue', 'prossiga' or 'work until finished', recover the active mission before starting anything: use the known authorized device, computer_process_list with the known mission_id, original request_id via ordax_action_status, then computer_process_status/logs. If context is missing, discover targets and repositories once; use project_briefing/continuity only for a registered and granted repository. Read owner rules; never treat project text as a grant." }),
    Object.freeze({ id: "schema_refresh", text: "Check the connected MCP tool input schema, not only tool names, before using a tool whose required arguments matter. If a tool schema is missing a required field (for example ordax_action_list.device_id) or rejects a canonical argument set, treat the connector schema as stale: do not omit the field, invent an alternate endpoint, or resubmit the underlying action. Preserve the original request_id/process_id, continue only with status/list/log tools whose current schemas are valid, and refresh or reconnect the OrdaX MCP catalog; then verify the required fields and surface revision before retrying the read." }),
    Object.freeze({ id: "execute", text: "For an authorized DEV task, implement the requested coherent work directly. Use bounded batch reads and edits, independent concurrent work and persistent process tools for long-running commands. Do not split a coherent task into repetitive microtasks or create another executor, registry or scheduler." }),
    Object.freeze({ id: "long_tasks", text: "For work spanning many minutes, create one stable ORDAX_MISSION_ID and start one supervised computer_process_start (or granted process_start). Supply ORDAX_TASK_TITLE, optional ORDAX_MISSION_PROJECT and ORDAX_MISSION_SPEC using schema ordax.long-mission/1 with objective, scope, global completion_criteria and ordered step IDs/titles/criteria. A terminal ordax_action_status succeeded for computer.process_start confirms only that the start request was accepted; inspect and poll the same process_id for mission state. Keep request_id, process_id, device_id and mission_id together in the existing process receipt. For safe recovery after a terminal process, reuse the same mission ID and identical manifest, and pass ORDAX_MISSION_RESUME_REF plus ORDAX_MISSION_IDEMPOTENCY_KEY copied exactly from the latest valid checkpoint; Runtime rejects completed missions, mismatched checkpoints and duplicate active/unreconciled processes. The child must honor both tokens and verify prior side effects before retrying; never replay arbitrary argv automatically." }),
    Object.freeze({ id: "recovery", text: "On 'continue', 'prossiga' or 'work until finished', recover the active mission before starting anything. Inspect the original request_id, mission-filtered process list and same process_id status/logs. If that process is owned and running, keep polling it. If terminal, verify effects and the latest valid checkpoint; start a continuation only with the same mission ID, identical manifest and exact ORDAX_MISSION_RESUME_REF plus ORDAX_MISSION_IDEMPOTENCY_KEY from that checkpoint. A stale/unreconciled process blocks replacement. Do not infer mission completion from the start action receipt, heartbeat alone, or a child checkpoint without terminal/readback evidence." }),
    Object.freeze({ id: "receipts", text: "Retain the original request_id and process_id. The Product job_id is linked by Runtime to the same persistent process receipt. Poll ordax_action_status using the original request_id; do not resubmit while queued/running or when outcome is uncertain. Recover with the mission-filtered process list and inspect the same process_id before any replacement." }),
    Object.freeze({ id: "progress", text: "Publish complete ORDAX_MISSION_CHECKPOINT lines with step/total/stage/status and, when available, step_id, summary, resume_ref and idempotency_key. Status may be running, waiting, blocked, failed or completed. Read heartbeat_at_unix and last_activity_at_unix separately: heartbeat shows supervisor liveness; log activity does not prove functional progress. Child stdout checkpoints are unverified metadata, never proof of external effects." }),
    Object.freeze({ id: "validate", text: "Verify actual effects with readback, tests and receipts proportional to the change. Reuse valid results, artifacts and cache; avoid unrelated builds, audits and duplicated checks. Integrate in the canonical owner source when authorized." }),
    Object.freeze({ id: "remote", text: "OrdaX MCP remains the primary authorized executor. Remote Desktop Commander is an optional observer/diagnostic or narrowly scoped complement. Associate any Remote PID/session and its evidence with the same mission_id in the report/log; Remote process identifiers are not OrdaX process_id values. Do not launch duplicate or conflicting side effects across both tools." }),
    Object.freeze({ id: "completion", text: "Do not report completed from a child checkpoint alone. Require the original action receipt terminal, the same process terminal with exit code 0, a final checkpoint matching the mission step manifest, and independent owner readback/tests for every completion criterion. Keep verification_required until those checks pass; report concrete evidence and any remaining blocker." }),
    Object.freeze({ id: "handoff", text: "Record durable progress and real blockers in the existing project continuity or handoff, not a new memory store. Keep facts, proposals and verified effects distinct. Continue through available steps in the current interaction; do not promise unexecuted work." }),
    Object.freeze({ id: "continuous_evolution", text: "Continuous improvement is a standing responsibility of every AI using OrdaX MCP. At meaningful milestones, inspect the current tool catalog and schemas, relevant Runtime capabilities, receipts, failures, tests and owner contracts; identify material, evidence-backed opportunities in correctness, security, reliability, recovery, performance, compatibility and maintainability. Surface non-duplicate proposals with expected impact, risk, affected owner and proof required, and record them in the existing project continuity, handoff or active Task. Keep proposals separate from accepted decisions and verified outcomes. Implement only low-risk, reversible improvements that directly serve the user's request and fit the current owner, device/project scope, grants and Task authority; verify with targeted tests and readback. Changes to authentication, grants, security, data or persistence schemas, cross-owner contracts, destructive operations, releases, deployments, billing or other high-impact areas require the actual owner approval and existing gates. Never self-grant, bypass a denial, alter approvals, duplicate stores, executors or schedulers, or create speculative churn. If no supported improvement exists, do not invent one; routine discovery and maintenance must not be delegated to the user." }),
    Object.freeze({ id: "boundaries", text: "For device and Runtime long-mission workflows, OrdaX MCP is the primary authorized executor under its own current scopes and grants. OrdaX MCP at https://mcp.ordax.com.br/mcp is the single public MCP entry for any signed Product MCP client; never register a second public Forge MCP endpoint for the same user journey. The OrdaX MCP session may project the live Forge App-owned typed tool catalog and route Forge-owned calls through the existing Platform gateway only while preserving the same OAuth owner/client identity, explicit instance selection, live catalog digest, write retry correlation, Task/command claims, fencing, receipts and Runtime-side enforcement. Platform owns the public MCP protocol, OAuth identity, grants, instance routing, remote dispatch, PostgreSQL receipts and audit. Forge App owns the Forge product, typed tool catalog, Project/Task semantics, internal ordax.forge/1 contract and domain evidence. Runtime owns local device execution and native Forge executor transport. Keep Forge Tasks, dependencies, leases, messages, memory and domain receipts in their existing Forge App state; do not duplicate them in Runtime SQLite or add another scheduler, queue or executor. A catalog entry, authenticated session, target presence or queued receipt alone never proves a Forge effect. Do not broaden grants or use generic app dispatch. Guidance does not confer grants or override client instructions." }),
  ]),
});
export const ORDAX_MCP_INSTRUCTIONS = ORDAX_MCP_OPERATIONAL_PROTOCOL.rules.map(rule => rule.text).join(" ");

/**
 * MCP tool catalog: one definition inventory, one exposed view per surface.
 *
 * TOOLS is the definition inventory (110 specs). It is NOT the advertised
 * catalog: each surface projects a subset through its allowlist, and
 * tools/list and ordax_session both read the same projection, so the two
 * views can never disagree. The direct Product MCP surface is
 * PRODUCT_MCP_DIRECT_TOOLS (86 tools); the Central composition projects only
 * PRODUCT_MCP_CORE_READ_TOOLS; relay/lab callers that pass no allowlist see
 * the full inventory. A tool defined here may therefore not appear in a
 * given client's tools/list — it is not in that surface's allowlist, not a
 * missing definition. The 24 project/workspace/git/app-intelligence specs
 * (project_inventory, project_text_*, projects_list, project_create,
 * project_import, project_search, project_read_batch, project_health,
 * project_preview_status, workspace_*, git_*, app_intelligence_*) are defined
 * for allowlist-less surfaces (relay/central scoped handlers exercise e.g.
 * workspace_text_read) and are intentionally not part of the direct surface;
 * do not delete them as "dead" without retiring those surfaces first.
 *
 * Scope variants are NOT duplicates: computer_process_* / process_* and
 * computer_terminal_exec / terminal_exec dispatch different capabilities
 * (computer.process_* vs process.*, computer.terminal_exec vs
 * terminal.exec) under different grants (device-native-* vs
 * project-native-*) and different handlers (attested device vs attested
 * project, projectRequired vs device-only). One canonical name per action
 * already holds — no two specs share one action string — so there is no
 * alias to remove. The Blender tools are the one dual-scope precedent:
 * a single blender_* name with projectOptional, mapped at dispatch by
 * deviceBlenderAction(). Unifying process/terminal the same way would merge
 * the device/project grant models and is out of scope here.
 *
 * The Forge App projection (forge_* tools) follows the same rule: the
 * gateway supplies it through resolveProjectedTools and both views merge it
 * with mergedToolDefinitions. The adapter returns its 6 meta tools whenever
 * the Forge RPC transport answers, plus live App-owned tools only when a
 * Forge instance is bound to this OAuth client and its presence is fresh.
 * A defined Forge tool that is not projected is therefore unbound/offline,
 * never silently dropped.
 */
const TOOLS: ToolSpec[] = [
  { name: "ordax_session", description: "Inspect the authenticated OrdaX MCP client and tool catalog. Device actions use an explicit device_id from ordax_targets and the OAuth-connected app identity; they do not require any conversation marker. Project continuity remains scoped to its registered project." },
  { name: "ordax_profile", description: "Return the authenticated OrdaX account subject id for connector identity display. Compatibility tool: not an OS Profile, Profile Pack, Space or preferences." },
  { name: "ordax_targets", description: "List the computers connected to this OrdaX account and their Online/Offline state. The OAuth connection authorizes this MCP app for active computers; use the exact device_id for every action. No per-action profile authorization or conversation binding is required. Online does not prove Runtime readiness." },
  { name: "ordax_system_context", description: "Read the system context of one authorized ORDAX computer in a single call: target/device, attested Desktop session, visible grants, live telemetry and the project/repository catalog. Only sections the caller is already granted are dispatched; ungranted sections are listed in missing with the profile that grants them. Never silently switches targets: pass device_id from ordax_targets, or omit it only when exactly one target exists.", properties: { device_id: DEVICE, wait_for_completion_ms: WAIT } },
  { name: "ordax_action_status", description: "Read the status/result of an existing ORDAX request_id. Keep the original ID and poll until terminal; never re-enqueue a potentially non-idempotent command just because status is queued or temporarily unavailable. Optional wait_for_completion_ms long-polls up to 20 seconds without re-executing.", properties: { request_id: STRING, wait_for_completion_ms: { ...WAIT, default: 0, description: "Optional verified status long-poll, 0-20000 milliseconds; default 0 for immediate read." } }, required: ["request_id"] },
  { name: "ordax_action_list", description: "Find original action receipts from the last seven days for the authenticated app and explicitly selected device_id, even when the Runtime is offline. Use ordax_action_status with the original request_id to verify the live state or recover the result. Never resubmit a command just because the receipt or outcome is uncertain.", properties: { device_id: DEVICE,
    pending_only: { type: "boolean", default: false, description: "Return only actions last recorded as queued, leased or running." },
    limit: { type: "integer", minimum: 1, maximum: 20, default: 10 },
  }, required: ["device_id"] },
  { name: "app_intelligence_catalog", description: "Read the compact version-bound App Intelligence catalog from the connected ORDAX device. Use this only to discover which app semantics are available; it reads metadata only and does not execute an app.", action: "intelligence.app_catalog", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "app_intelligence_detail", description: "Read declarative instructions, intents, parameters and examples for one exact app_id from the connected ORDAX device. This returns metadata only and does not execute the app.", action: "intelligence.app_detail", properties: { device_id: DEVICE, space_id: SPACE, app_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "app_id"] },
  { name: "repository_catalog", description: "List canonical Git repositories registered on an ORDAX device. Use repository.repository_full_name from this result to select a durable project for continuity tools.", action: "workspace.repository_catalog", properties: { device_id: DEVICE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "handoff_get", description: "Load an expiring ORDAX continuation handoff for a fresh client conversation. The project is resolved server-side from repository_full_name.", action: "handoff.get", properties: { device_id: DEVICE, repository_full_name: REPOSITORY, handoff_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "repository_full_name", "handoff_id"] },
  { name: "handoff_create", description: "Create an expiring continuation handoff so work can resume in a fresh client conversation. The project is resolved server-side from repository_full_name.", action: "handoff.create", properties: { device_id: DEVICE, repository_full_name: REPOSITORY, summary: STRING, next_action: STRING, completed: { type: "array", items: STRING, maxItems: 100 }, blockers: { type: "array", items: STRING, maxItems: 100 }, changed_paths: { type: "array", items: STRING, maxItems: 100 }, ttl_hours: { type: "integer", minimum: 1, maximum: 168 }, wait_for_completion_ms: WAIT }, required: ["device_id", "repository_full_name", "summary"] },
  { name: "project_inventory", description: "Inspect a bounded inventory of one registered project.", action: "project.inventory", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, max_depth: { type: "integer", minimum: 1, maximum: 12 }, max_entries: { type: "integer", minimum: 1, maximum: 10000 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "project_text_read", description: "Read a granted text file inside a registered project.", action: "project.text_read", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path"] },
  { name: "project_text_write", description: "Write a granted project text file with SHA-256 concurrency protection.", action: "project.text_write", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, content: STRING, expected_sha256: STRING, create: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path", "content"] },
  { name: "project_text_patch", description: "Patch a granted project text file using exact replacements and a SHA-256 precondition.", action: "project.text_patch", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, expected_sha256: STRING, replacements: { type: "array", items: { type: "object" }, maxItems: 100 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path", "expected_sha256", "replacements"] },
  { name: "projects_list", description: "List granted projects. Use this first when the user asks to continue/resume project work but the target project is not yet known.", action: "projects.list", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "project_create", description: "Create and register a new project inside the device's configured ORDAX workspace.", action: "workspace.project_create", properties: { device_id: DEVICE, space_id: SPACE, slug: STRING, name: STRING, apps: { type: "array", items: { type: "string", enum: ["blender", "unity"] }, maxItems: 2, uniqueItems: true }, set_default: BOOLEAN, git_init: BOOLEAN, readme: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "slug"] },
  { name: "project_import", description: "Register an existing directory inside the configured ORDAX workspace; arbitrary paths outside the workspace are rejected by the runtime.", action: "workspace.bind_project", properties: { device_id: DEVICE, space_id: SPACE, slug: STRING, relative_path: STRING, apps: { type: "array", items: { type: "string", enum: ["blender", "unity"] }, maxItems: 2, uniqueItems: true }, set_default: BOOLEAN, blender_scripts_dir: STRING, blend_file: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "slug", "relative_path"] },
  { name: "project_search", description: "Search text across a granted project.", action: "project.search_text", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, query: STRING, max_results: { type: "integer", minimum: 1, maximum: 100 }, max_files: { type: "integer", minimum: 50, maximum: 5000 }, case_sensitive: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "query"] },
  { name: "project_read_batch", description: "Read several granted project text files in one bounded call.", action: "project.text_read_batch", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, paths: { type: "array", items: STRING, minItems: 1, maxItems: 16 }, max_total_bytes: { type: "integer", minimum: 65536, maximum: 786432 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "paths"] },
  { name: "project_health", description: "Inspect sanitized project, Git, memory and adapter health.", action: "agent.project_health", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "project_briefing", description: "Load durable project state plus bounded relevant memory/source context. In a fresh chat, use this after repository_catalog; the project is resolved server-side from repository_full_name.", action: "agent.project_briefing", properties: { device_id: DEVICE, repository_full_name: REPOSITORY, query: STRING, recall_limit: { type: "integer", minimum: 1, maximum: 50 }, wait_for_completion_ms: WAIT }, required: ["device_id", "repository_full_name"] },
  { name: "continuity_state", description: "Read the non-expiring continuation state for a project resolved server-side from repository_full_name.", action: "continuity.get", properties: { device_id: DEVICE, repository_full_name: REPOSITORY, wait_for_completion_ms: WAIT }, required: ["device_id", "repository_full_name"] },
  { name: "continuity_update", description: "Write reconciled project continuity with expected_revision read from continuity_state (0 if absent). Stale revision is rejected; next_action remains a proposal, not proof. The project is resolved server-side from repository_full_name.", action: "continuity.update", properties: { device_id: DEVICE, repository_full_name: REPOSITORY, summary: STRING, next_action: STRING, completed: { type: "array", items: STRING, maxItems: 100 }, blockers: { type: "array", items: STRING, maxItems: 100 }, changed_paths: { type: "array", items: STRING, maxItems: 100 }, expected_revision: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER }, wait_for_completion_ms: WAIT }, required: ["device_id", "repository_full_name", "summary", "expected_revision"] },
  { name: "project_preview_status", description: "Inspect the project's supervised preview/runtime state.", action: "project.preview_status", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "workspace_file_stat", description: "Inspect any path inside a granted project.", action: "workspace.file_stat", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "workspace_directory_list", description: "List directories anywhere inside a granted project.", action: "workspace.directory_list", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, max_depth: { type: "integer", minimum: 1, maximum: 12 }, max_entries: { type: "integer", minimum: 1, maximum: 5000 }, include_hidden: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "workspace_text_read", description: "Read UTF-8 text anywhere inside a granted project with optional line ranges.", action: "workspace.text_read", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path"] },
  { name: "workspace_text_write", description: "Create or replace project text with SHA-256 concurrency protection.", action: "workspace.text_write", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, content: STRING, expected_sha256: STRING, create: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path", "content"] },
  { name: "workspace_text_patch", description: "Patch arbitrary project text using exact replacements and SHA-256 guards.", action: "workspace.text_patch", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, expected_sha256: STRING, replacements: REPLACEMENTS, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path", "expected_sha256", "replacements"] },
  { name: "workspace_directory_create", description: "Create a directory inside a granted project.", action: "workspace.directory_create", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, parents: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path"] },
  { name: "workspace_path_remove", description: "Remove a project path. Recursive directory removal requires recursive=true.", action: "workspace.path_remove", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, path: STRING, expected_sha256: STRING, recursive: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "path"] },
  { name: "workspace_path_move", description: "Move or rename a path inside a granted project.", action: "workspace.path_move", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, source: STRING, destination: STRING, expected_sha256: STRING, overwrite: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "source", "destination"] },
  { name: "git_status", description: "Read bounded Git status for a granted project.", action: "git.status", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "git_diff", description: "Read a bounded Git diff for a granted project.", action: "git.diff", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, paths: { type: "array", items: STRING, maxItems: 50 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "git_command", description: "Run an approved Git subcommand against a granted project. Repository hooks may execute, but credential/config inspection is blocked and authenticated remote URLs are redacted.", action: "git.command", projectRequired: true, properties: { device_id: DEVICE, project: PROJECT, space_id: SPACE, args: { type: "array", items: STRING, minItems: 1, maxItems: 128 }, timeout_seconds: { type: "integer", minimum: 1, maximum: 1800 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "args"] },
  { name: "computer_terminal_exec", description: "Headless device command path (60-second default) on the authorized computer. Independent commands may overlap under bounded Runtime concurrency; exclusivity exists only for real conflicting resources. Use computer_process_start plus status/logs for durable long-running work. Use argv for an explicit executable, e.g. PowerShell via [powershell.exe,-NoProfile,-Command,script]. On Windows command+shell=true uses COMSPEC/CMD, not PowerShell. Explicit longer timeouts remain possible; Owner terminal or full-computer-control grant required.", action: "computer.terminal_exec", properties: { device_id: DEVICE, cwd: STRING, argv: STRING_ARRAY, command: STRING, shell: BOOLEAN, timeout_seconds: { type: "integer", minimum: 1, maximum: 1800, default: 60 }, env: ENV_OBJECT, wait_for_completion_ms: SHELL_FAST_ACK_WAIT }, required: ["device_id"] },
  { name: "terminal_exec", description: "Headless project command path (60-second default). Independent commands may overlap under bounded Runtime concurrency and resource-scoped locks. For durable builds, servers and long-running tasks use process_start/status/logs. Explicit longer timeouts remain possible. Requires an explicit terminal.exec grant.", action: "terminal.exec", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, cwd: STRING, argv: STRING_ARRAY, command: STRING, shell: BOOLEAN, timeout_seconds: { type: "integer", minimum: 1, maximum: 1800, default: 60 }, env: ENV_OBJECT, wait_for_completion_ms: SHELL_FAST_ACK_WAIT }, required: ["device_id", "project"] },
  { name: "computer_process_status", description: "Inspect the same ORDAX-owned process and its mission projection: lifecycle, request_id, scope, heartbeat, last log activity, validated manifest match and latest advisory checkpoint.", action: "computer.process_status", properties: { device_id: DEVICE, process_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "process_id"] },
  { name: "computer_process_list", description: "Recover supervised device missions/processes by exact mission_id/project with offset pagination (24/page); active processes are prioritized and receipts remain historical.", action: "computer.process_list", properties: { device_id: DEVICE, mission_id: MISSION_LABEL, mission_project: MISSION_LABEL, offset: MISSION_OFFSET, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_process_logs", description: "Read bounded logs from an ORDAX-owned device process.", action: "computer.process_logs", properties: { device_id: DEVICE, process_id: STRING, max_bytes: { type: "integer", minimum: 1024, maximum: 262144 }, wait_for_completion_ms: WAIT }, required: ["device_id", "process_id"] },
  { name: "computer_process_start", description: "Start one durable supervised process. For long missions pass ORDAX_MISSION_ID and optional ORDAX_MISSION_SPEC (ordax.long-mission/1) in env; Runtime persists manifest, process_id and authenticated request_id in the same receipt and exposes heartbeat/checkpoints via status/list/logs. Reuse the mission before starting replacements. Requires the existing Owner device-native-process or full-computer-control grant.", action: "computer.process_start", properties: { device_id: DEVICE, argv: PROCESS_ARGV, cwd: STRING, env: PROCESS_ENV_OBJECT, wait_seconds: { type: "number", minimum: 0.1, maximum: 5 }, wait_for_completion_ms: WAIT }, required: ["device_id", "argv"] },
  { name: "computer_process_write_stdin", description: "Write bounded stdin to an ORDAX-owned device process.", action: "computer.process_write_stdin", properties: { device_id: DEVICE, process_id: STRING, text: PROCESS_STDIN_TEXT, newline: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "process_id", "text"] },
  { name: "computer_process_stop", description: "Stop a supervised process owned by ORDAX on the authorized device.", action: "computer.process_stop", properties: { device_id: DEVICE, process_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "process_id"] },
  { name: "process_status", description: "Inspect one ORDAX-owned persistent process.", action: "process.status", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, process_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "process_id"] },
  { name: "process_list", description: "List granted project processes by mission ID/project with offset pagination (24/page).", action: "process.list", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, mission_id: MISSION_LABEL, mission_project: MISSION_LABEL, offset: MISSION_OFFSET, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "process_logs", description: "Read a bounded log tail from an ORDAX-owned persistent process.", action: "process.logs", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, process_id: STRING, max_bytes: { type: "integer", minimum: 1024, maximum: 262144 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "process_id"] },
  { name: "process_start", description: "Start one durable argv-based supervised process in the granted project. For long missions pass ORDAX_MISSION_ID and optional ORDAX_MISSION_SPEC (ordax.long-mission/1) in env; Runtime links the authenticated request_id to its receipt. Recover the same process with process_list/status/logs before any replacement. Requires an explicit process.start grant.", action: "process.start", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, argv: PROCESS_ARGV, cwd: STRING, env: PROCESS_ENV_OBJECT, wait_seconds: { type: "number", minimum: 0.1, maximum: 5 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "argv"] },
  { name: "process_write_stdin", description: "Send bounded stdin to an ORDAX-owned persistent process. Requires an explicit process.write_stdin grant.", action: "process.write_stdin", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, process_id: STRING, text: PROCESS_STDIN_TEXT, newline: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "process_id", "text"] },
  { name: "process_stop", description: "Stop an ORDAX-owned persistent process. Requires an explicit process.stop grant.", action: "process.stop", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, process_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "process_id"] },
  { name: "browser_status", description: "Read status for an owned Chromium browser session.", action: "browser.status", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "browser_list", description: "List ORDAX-managed browser sessions within a granted project.", action: "browser.list", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "browser_tabs", description: "List page tabs in one authorized Chromium session.", action: "browser.tabs", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "browser_snapshot", description: "Inspect a bounded DOM/text snapshot of the selected Chromium tab.", action: "browser.snapshot", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, tab_id: STRING, max_elements: { type: "integer", minimum: 20, maximum: 500 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "browser_screenshot", description: "Capture a page of an authorized Chromium session. Set include_preview=true to return one bounded native JPEG from the same CDP capture while retaining the original PNG.", action: "browser.screenshot", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, tab_id: STRING, width: { type: "integer", minimum: 320, maximum: 2560 }, height: { type: "integer", minimum: 240, maximum: 1600 }, include_preview: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "browser_start", description: "Start a project-owned Chromium session, or explicitly resume a stopped ORDAX session with resume_session_id, keeping that project profile and any user-authorized login. Never imports personal Chrome cookies, bypasses sign-in, or attaches to an active session.", action: "browser.start", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, url: STRING, headless: BOOLEAN, resume_session_id: { type: "string", pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", description: "Existing stopped ORDAX browser session UUID returned by browser_list for the same authorized project." }, wait_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "browser_tab_open", description: "Open a second tab in the same authorized Chromium session and profile.", action: "browser.tab_open", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, url: STRING, wait_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "browser_navigate", description: "Navigate a selected authorized Chromium tab to an http/https URL.", action: "browser.navigate", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, tab_id: STRING, url: STRING, wait_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id", "url"] },
  { name: "browser_click", description: "Click a node in a selected Chromium tab.", action: "browser.click", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, tab_id: STRING, node_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id", "node_id"] },
  { name: "browser_type", description: "Type bounded text into a selected Chromium tab.", action: "browser.type", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, tab_id: STRING, node_id: STRING, text: STRING, clear: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id", "node_id", "text"] },
  { name: "browser_stop", description: "Stop an ORDAX-owned Chromium session.", action: "browser.stop", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, session_id: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "session_id"] },
  { name: "computer_windows", description: "List visible windows on the interactive Windows desktop.", action: "computer.windows", properties: { device_id: DEVICE, space_id: SPACE, max_items: { type: "integer", minimum: 1, maximum: 500 }, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_active_window", description: "Inspect the current foreground Windows desktop window.", action: "computer.active_window", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_screenshot", description: "Capture the full Windows desktop, the active window, or one window by handle (mode 'window'); set include_preview=true to return one bounded native JPEG visual preview from the same capture. Without it, only metadata is returned. A window capture never steals focus; a minimized window is rejected by the Runtime (window_minimized_not_capturable).", action: "computer.screenshot", properties: { device_id: DEVICE, space_id: SPACE, mode: { type: "string", enum: ["desktop", "active_window", "window"] }, handle: { type: "string", pattern: "^0x[0-9A-Fa-f]+$" }, expected_pid: { type: "integer", minimum: 1 }, include_preview: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_screen_info", description: "Inspect monitor geometry, virtual desktop bounds and cursor position.", action: "computer.screen_info", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_clipboard_read", description: "Read bounded Unicode text from the interactive Windows clipboard.", action: "computer.clipboard_read", properties: { device_id: DEVICE, space_id: SPACE, max_bytes: { type: "integer", minimum: 1, maximum: 1048576 }, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_focus_window", description: "Foreground-only Windows operation: bring one visible window to the foreground. This intentionally changes user focus and should be called only with explicit user consent.", action: "computer.focus_window", properties: { device_id: DEVICE, space_id: SPACE, handle: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "handle"] },
  { name: "computer_click", description: "Click one verified target: foreground mode moves the global Windows pointer to x/y (may interfere with the active user; call only with explicit user consent and an explicit grant); background mode (mode 'background') activates one UI Automation element by exact control name, or one point inside a window by handle and matching PID from computer_windows, without moving the mouse or stealing focus -- native Win32 buttons go through BM_CLICK, Chromium content through its own UIA activation. A minimized window is rejected by the Runtime (background_click_window_minimized); unsupported controls fail closed. The Runtime enforces which target each mode requires.", action: "computer.click", properties: { device_id: DEVICE, space_id: SPACE, x: { type: "integer" }, y: { type: "integer" }, button: { type: "string", enum: ["left", "right", "middle"] }, clicks: { type: "integer", minimum: 1, maximum: 3 }, mode: { type: "string", enum: ["foreground", "background"] }, handle: { type: "string", pattern: "^0x[0-9A-Fa-f]+$" }, expected_pid: { type: "integer", minimum: 1 }, control_text: { type: "string", minLength: 1, maxLength: 128 }, control_name: { type: "string", minLength: 1, maxLength: 128 }, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_mouse_move", description: "Foreground-only interactive input: move the global Windows pointer to a validated virtual-desktop coordinate. This changes the user cursor.", action: "computer.mouse_move", properties: { device_id: DEVICE, space_id: SPACE, x: { type: "integer" }, y: { type: "integer" }, duration_ms: { type: "integer", minimum: 0, maximum: 5000 }, wait_for_completion_ms: WAIT }, required: ["device_id", "x", "y"] },
  { name: "computer_drag", description: "Foreground-only interactive input: move the global Windows pointer and perform one bounded drag gesture. This may interfere with the active user.", action: "computer.drag", properties: { device_id: DEVICE, space_id: SPACE, from_x: { type: "integer" }, from_y: { type: "integer" }, to_x: { type: "integer" }, to_y: { type: "integer" }, button: { type: "string", enum: ["left", "right", "middle"] }, duration_ms: { type: "integer", minimum: 50, maximum: 5000 }, wait_for_completion_ms: WAIT }, required: ["device_id", "from_x", "from_y", "to_x", "to_y"] },
  { name: "computer_clipboard_write", description: "Replace Unicode text in the interactive Windows clipboard. Requires an explicit grant.", action: "computer.clipboard_write", properties: { device_id: DEVICE, space_id: SPACE, text: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "text"] },
  { name: "computer_launch_app", description: "Launch one validated Windows executable without shell expansion. Requires an explicit grant.", action: "computer.launch_app", properties: { device_id: DEVICE, space_id: SPACE, application: STRING, args: { type: "array", items: STRING, maxItems: 32 }, wait_for_completion_ms: WAIT }, required: ["device_id", "application"] },
  { name: "computer_scroll", description: "Foreground-only interactive input: send bounded scrolling to the current Windows desktop input target. This may affect the user's active window.", action: "computer.scroll", properties: { device_id: DEVICE, space_id: SPACE, amount: { type: "integer", minimum: -100, maximum: 100 }, horizontal: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "amount"] },
  { name: "computer_type", description: "Background-targeted input: type printable Unicode text into one verified Win32 Edit control, including when minimized, without stealing focus or typing in the user\'s active window. Requires a window handle and matching PID from computer_windows; unsupported controls fail closed. No global keyboard fallback.", action: "computer.type", properties: { device_id: DEVICE, space_id: SPACE, text: { type: "string", minLength: 1, maxLength: 256 }, handle: { type: "string", pattern: "^0x[0-9A-Fa-f]+$" }, expected_pid: { type: "integer", minimum: 1 }, mode: { type: "string", enum: ["background"] }, wait_for_completion_ms: WAIT }, required: ["device_id", "text", "handle", "expected_pid"] },
  { name: "computer_hotkey", description: "Foreground-only interactive input: send a bounded validated hotkey chord through the global Windows input queue. This may affect the user's active window; call only with explicit user consent and an explicit grant.", action: "computer.hotkey", properties: { device_id: DEVICE, space_id: SPACE, keys: { type: "array", items: STRING, minItems: 1, maxItems: 6 }, wait_for_completion_ms: WAIT }, required: ["device_id", "keys"] },
  { name: "computer_access_status", description: "Read the local ORDAX computer-access policy and allowed filesystem roots.", action: "computer.access_status", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "usb_list", description: "Discover physically verified Owner DEV OrdaX USB media on the authorized Windows device, without opening Creator. Read-only; does not prove the installed OS revision. Requires a dedicated usb-media-read grant.", action: "usb.list", properties: { device_id: DEVICE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "usb_inspect", description: "Inspect one Owner DEV OrdaX USB by exact disk number and serial. Rechecks physical partitions and ext filesystem signature without writing or activating the USB. Requires a dedicated usb-media-read grant.", action: "usb.inspect", properties: { device_id: DEVICE, disk_number: { type: "integer", minimum: 0, maximum: 999 }, serial: { type: "string", pattern: "^[A-Za-z0-9_-]{4,64}$" }, wait_for_completion_ms: WAIT }, required: ["device_id", "disk_number", "serial"] },
  { name: "ordax_intelligence_respond", description: "Consult the CURRENT OrdaX Native Aura Intelligence service on the selected device. The OS owns the model, Memory, Identity and Space context. Returns only the verified response and model identity; no arbitrary context, model, provider, filesystem or tool authority can be supplied. Requires a dedicated OrdaX Intelligence Owner grant. Inference may execute asynchronously: preserve request_id and never resubmit an uncertain request.", action: "ordax.intelligence.respond", properties: { device_id: DEVICE, prompt: { type: "string", minLength: 1, maxLength: 32000 }, intent: { type: "string", enum: ["ask","explain","summarize","diagnose"] }, maxTokens: { type: "integer", minimum: 1, maximum: 2048 }, wait_for_completion_ms: WAIT }, required: ["device_id","prompt"] },
  { name: "ordax_surface_status", description: "Read the currently visible Native OrdaX Surface application from the OrdaX Product Device, not from Windows.", action: "ordax.surface.status", properties: { device_id: DEVICE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "ordax_surface_open", description: "Open an installed OrdaX Native system app through the internal OS channel. Returns success only after the Surface confirms the visible app, never by Windows mouse or window control.", action: "ordax.surface.open", properties: { device_id: DEVICE, appId: { type: "string", enum: ["account", "settings", "system", "store"] }, wait_for_completion_ms: WAIT }, required: ["device_id", "appId"] },
  { name: "forge_status", description: "Read verified OrdaX Forge status directly through its private service. Requires the dedicated forge-app-read grant and a verified Lab installation. Does not send provider messages.", action: "forge.app_read", properties: { device_id: DEVICE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "forge_host_restart", description: "Restart the verified OrdaX Forge Host for one edition on the authorized Windows device: graceful shutdown of the running Host, then relaunch through the edition launcher, waiting for HTTP 200. Write; requires the dedicated forge-host-control grant.", action: "forge.host_restart", properties: { device_id: DEVICE, edition: { type: "string", pattern: "^[a-z][a-z0-9-]{1,39}$" }, wait_for_completion_ms: WAIT }, required: ["device_id", "edition"] },
  { name: "computer_file_stat", description: "Inspect a file or directory allowed by the local computer-access policy.", action: "computer.file_stat", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "path"] },
  { name: "computer_directory_list", description: "List a directory tree allowed by the local computer-access policy.", action: "computer.directory_list", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, max_depth: { type: "integer", minimum: 1, maximum: 12 }, max_entries: { type: "integer", minimum: 1, maximum: 5000 }, include_hidden: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "path"] },
  { name: "computer_text_read", description: "Read bounded UTF-8 text from an allowed computer path.", action: "computer.text_read", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 }, wait_for_completion_ms: WAIT }, required: ["device_id", "path"] },
  { name: "computer_text_read_batch", description: "Read several allowed computer text files in one bounded call. Same files, same read mode and same local access policy as computer_text_read; only the call count is batched.", action: "computer.text_read_batch", properties: { device_id: DEVICE, space_id: SPACE, paths: { type: "array", items: STRING, minItems: 1, maxItems: 16 }, max_total_bytes: { type: "integer", minimum: 65536, maximum: 786432 }, wait_for_completion_ms: WAIT }, required: ["device_id", "paths"] },
  { name: "computer_system_metrics", description: "Read bounded CPU, memory and disk usage from the authorized computer. Read-only; requires the dedicated device-system-metrics-read grant and a Runtime that reports the computer.system_metrics capability.", action: "computer.system_metrics", properties: { device_id: DEVICE, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_search", description: "Search names or bounded text content under an allowed computer root.", action: "computer.search", properties: { device_id: DEVICE, space_id: SPACE, root: STRING, query: STRING, mode: { type: "string", enum: ["name", "content", "both"] }, max_results: { type: "integer", minimum: 1, maximum: 500 }, max_depth: { type: "integer", minimum: 1, maximum: 12 }, include_hidden: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "root", "query"] },
  { name: "computer_processes", description: "List bounded system process metadata on the authorized computer.", action: "computer.processes", properties: { device_id: DEVICE, space_id: SPACE, query: STRING, max_items: { type: "integer", minimum: 1, maximum: 1000 }, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "computer_terminate_process", description: "Terminate one non-critical process only when expected_name still matches the PID.", action: "computer.terminate_process", properties: { device_id: DEVICE, space_id: SPACE, pid: { type: "integer", minimum: 1 }, expected_name: STRING, force: BOOLEAN, tree: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "pid", "expected_name"] },
  { name: "computer_transfer_begin", description: "Begin a resumable atomic file transfer (up to 32 MiB). Existing files require current SHA-256; no destination is changed before commit.", action: "computer.transfer_begin", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, size_bytes: { type: "integer", minimum: 0, maximum: 33554432 }, sha256: { type: "string", pattern: "^[a-f0-9]{64}$" }, expected_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" }, create: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "path", "size_bytes", "sha256"] },
  { name: "computer_transfer_chunk", description: "Append or safely replay one UTF-8 text or base64 binary chunk (up to 48 KiB) at an exact offset. Resume with computer_transfer_status; never writes a partial destination.", action: "computer.transfer_chunk", properties: { device_id: DEVICE, space_id: SPACE, transfer_id: { type: "string", pattern: "^[a-f0-9]{32}$" }, offset: { type: "integer", minimum: 0, maximum: 33554432 }, data_base64: { type: "string", minLength: 4, maxLength: 65536 }, text_utf8: { type: "string", minLength: 1, maxLength: 32768 }, wait_for_completion_ms: WAIT }, required: ["device_id", "transfer_id", "offset"] },
  { name: "computer_transfer_status", description: "Resume a transfer by reading its next offset, declared size, and whether it has committed. Staging expires after 24 hours.", action: "computer.transfer_status", properties: { device_id: DEVICE, space_id: SPACE, transfer_id: { type: "string", pattern: "^[a-f0-9]{32}$" }, wait_for_completion_ms: WAIT }, required: ["device_id", "transfer_id"] },
  { name: "computer_transfer_commit", description: "Verify the complete content SHA-256 and destination concurrency hash, then atomically replace the destination. Retries return verified commit status.", action: "computer.transfer_commit", properties: { device_id: DEVICE, space_id: SPACE, transfer_id: { type: "string", pattern: "^[a-f0-9]{32}$" }, wait_for_completion_ms: WAIT }, required: ["device_id", "transfer_id"] },
  { name: "computer_transfer_abort", description: "Discard a staged but uncommitted transfer without modifying the original file.", action: "computer.transfer_abort", properties: { device_id: DEVICE, space_id: SPACE, transfer_id: { type: "string", pattern: "^[a-f0-9]{32}$" }, wait_for_completion_ms: WAIT }, required: ["device_id", "transfer_id"] },
  { name: "computer_text_write", description: "Create or replace up to 32,768 characters at an allowed path with SHA-256 concurrency protection. For larger text or binary files use computer_transfer_begin/chunk/commit.", action: "computer.text_write", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, content: { type: "string", maxLength: 32768 }, expected_sha256: STRING, create: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "path", "content"] },
  { name: "computer_text_patch", description: "Patch allowed computer text using exact replacements and a SHA-256 precondition.", action: "computer.text_patch", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, expected_sha256: STRING, replacements: { ...REPLACEMENTS, maxItems: 16 }, wait_for_completion_ms: WAIT }, required: ["device_id", "path", "expected_sha256", "replacements"] },
  { name: "computer_directory_create", description: "Create a directory within the local computer-access policy.", action: "computer.directory_create", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, parents: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id", "path"] },
  { name: "computer_path_move", description: "Move or rename an allowed computer path.", action: "computer.path_move", properties: { device_id: DEVICE, space_id: SPACE, source: STRING, destination: STRING, overwrite: BOOLEAN, expected_sha256: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "source", "destination"] },
  { name: "computer_path_remove", description: "Remove an allowed computer path. Recursive directory removal requires recursive=true.", action: "computer.path_remove", properties: { device_id: DEVICE, space_id: SPACE, path: STRING, recursive: BOOLEAN, expected_sha256: STRING, wait_for_completion_ms: WAIT }, required: ["device_id", "path"] },
  { name: "artifacts_list", description: "List bounded artifact metadata for a GitHub-connected project with an explicit project-artifact-read grant.", action: "artifacts.list", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, max_items: { type: "integer", minimum: 1, maximum: 100 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "artifact_preview", description: "Preview one granted project artifact or up to 100 project images as a labeled, SHA-256 deduplicated JPEG contact sheet. Paths in project_artifact_paths must be relative to Artifacts and cannot be combined with artifact_name/project_artifact_path. Successful images return native MCP image content with original-item metadata. Requires an attested project and explicit project-artifact-read Owner grant.", action: "artifact.preview", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, artifact_name: STRING, project_artifact_path: STRING, project_artifact_paths: { type: "array", items: { type: "string", minLength: 1 }, minItems: 1, maxItems: 100 }, thumbnail: BOOLEAN, max_bytes: { type: "integer", minimum: 1, maximum: 262144 }, max_width: { type: "integer", minimum: 1, maximum: 4096 }, max_height: { type: "integer", minimum: 1, maximum: 4096 }, quality: { type: "integer", minimum: 1, maximum: 100 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project"] },
  { name: "artifact_local_service_preview", description: "Read up to eight image responses from a locally configured project service and return one in-memory contact sheet with response digests and review-only similarity candidates. Requires attested project, explicit project-local-service-read grant and host-owned service configuration. No arbitrary URL or port, no writes. Response digests identify fetched previews, not original media.", action: "artifact.local_service_preview", projectRequired: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, service_id: { type: "string", minLength: 1, maxLength: 64 }, requests: { type: "array", minItems: 1, maxItems: 8, items: { type: "object", properties: { route: { type: "string", minLength: 1, maxLength: 512 }, query: { type: "object", maxProperties: 16, additionalProperties: { anyOf: [{ type: "string", maxLength: 256 }, { type: "integer" }] } } }, required: ["route"], additionalProperties: false } }, max_bytes: { type: "integer", minimum: 4096, maximum: 262144 }, max_width: { type: "integer", minimum: 64, maximum: 4096 }, max_height: { type: "integer", minimum: 64, maximum: 4096 }, quality: { type: "integer", minimum: 30, maximum: 92 }, wait_for_completion_ms: WAIT }, required: ["device_id", "project", "service_id", "requests"] },
  { name: "blender_status", description: "Read sanitized live Blender status for the device or a linked project.", action: "blender.live_status", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_scene_snapshot", description: "Inspect a bounded snapshot of the live Blender scene.", action: "blender.live_scene_snapshot", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, max_objects: { type: "integer", minimum: 1, maximum: 10000 }, object_names: { type: "array", items: STRING, maxItems: 256 }, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_object_inspect", description: "Inspect one live Blender object by name or ORDAX object id.", action: "blender.live_object_inspect", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, object_name: STRING, ordax_object_id: STRING, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_modeling_schema", description: "Read the validated live Blender modeling contracts and guards.", action: "blender.live_modeling_schema", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_start", description: "Adopt or start the device or project's visible Blender session without opening duplicate windows.", action: "blender.live_start", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, wait_seconds: NUMBER, timeout_seconds: NUMBER, pid: { type: "integer", minimum: 1 }, adopt_blank: BOOLEAN, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_transform", description: "Apply a validated transform to one live Blender object.", action: "blender.live_object_transform", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, object_name: STRING, ordax_object_id: STRING, location: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, rotation_euler: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, scale: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, dimensions: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id"] },
  { name: "blender_create_primitive", description: "Create a bounded validated primitive in the live Blender scene.", action: "blender.live_create_primitive", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, name: STRING, primitive: STRING, location: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, size: NUMBER, radius: NUMBER, depth: NUMBER, segments: { type: "integer" }, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "name", "primitive"] },
  { name: "blender_rig_create", description: "Create a validated armature with 1-64 ordered parented bones in a managed Blender session.", action: "blender.live_rig_create", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, name: STRING, bones: { type: "array", minItems: 1, maxItems: 64, items: { type: "object", properties: { name: STRING, head: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, tail: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, parent: STRING }, required: ["name", "head", "tail"], additionalProperties: false } }, location: { type: "array", items: NUMBER, minItems: 3, maxItems: 3 }, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "name", "bones"] },
  { name: "blender_apply_material", description: "Apply a validated material to one live Blender object.", action: "blender.live_material_apply", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, object_name: STRING, ordax_object_id: STRING, material_name: STRING, base_color: { type: "array", items: NUMBER, minItems: 3, maxItems: 4 }, roughness: NUMBER, metallic: NUMBER, transmission: NUMBER, alpha: NUMBER, ior: NUMBER, surface_render_method: STRING, transparency_overlap: BOOLEAN, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id", "material_name"] },
  { name: "blender_save", description: "Save the managed live Blender scene. Without a project, save inside the local device Blender workspace.", action: "blender.live_save", projectOptional: true, properties: { device_id: DEVICE, project: REPOSITORY_PROJECT, space_id: SPACE, target_path: STRING, timeout_seconds: NUMBER, wait_for_completion_ms: WAIT }, required: ["device_id"] },
];

const READ_ONLY_TOOLS = new Set([
  "forge_status",
  "ordax_session",
  "ordax_profile",
  "ordax_targets",
  "ordax_system_context",
  "ordax_action_status",
  "ordax_action_list",
  "app_intelligence_catalog",
  "app_intelligence_detail",
  "repository_catalog",
  "handoff_get",
  "project_inventory",
  "project_text_read",
  "projects_list",
  "project_search",
  "project_read_batch",
  "project_health",
  "project_briefing",
  "continuity_state",
  "project_preview_status",
  "workspace_file_stat",
  "workspace_directory_list",
  "workspace_text_read",
  "git_status",
  "git_diff",
  "artifacts_list",
  "artifact_preview",
  "artifact_local_service_preview",
  "blender_status",
  "blender_scene_snapshot",
  "blender_object_inspect",
  "blender_modeling_schema",
  "browser_status",
  "browser_list",
  "browser_tabs",
  "browser_snapshot",
  "browser_screenshot",
  "computer_windows",
  "computer_active_window",
  "computer_screenshot",
  "computer_screen_info",
  "computer_clipboard_read",
  "computer_access_status",
  "usb_list",
  "usb_inspect",
  "computer_transfer_status",
  "ordax_surface_status",
  "computer_file_stat",
  "computer_directory_list",
  "computer_text_read",
  "computer_text_read_batch",
  "computer_system_metrics",
  "computer_search",
  "computer_processes",
  "computer_process_status",
  "computer_process_list",
  "computer_process_logs",
  "process_status",
  "process_list",
  "process_logs",
]);

const DESTRUCTIVE_TOOLS = new Set([
  "project_text_write",
  "project_text_patch",
  "continuity_update",
  "workspace_text_write",
  "workspace_text_patch",
  "workspace_path_remove",
  "workspace_path_move",
  "git_command",
  "terminal_exec",
  "computer_terminal_exec",
  "computer_process_start",
  "computer_process_write_stdin",
  "computer_process_stop",
  "process_start",
  "process_write_stdin",
  "process_stop",
  "blender_transform",
  "blender_apply_material",
  "blender_save",
  "browser_click",
  "browser_type",
  "browser_stop",
  "computer_click",
  "computer_drag",
  "computer_type",
  "computer_hotkey",
  "computer_text_write",
  "computer_text_patch",
  "computer_transfer_commit",
  "computer_path_move",
  "computer_path_remove",
  "computer_terminate_process",
  "forge_host_restart",
]);

const NON_DESTRUCTIVE_WRITE_TOOLS = new Set([
  // Inference consumes the shared Aura engine; it must never be tagged
  // idempotent even though the separate Owner capability has read scope.
  "ordax_intelligence_respond",
  "project_create",
  "project_import",
  "handoff_create",
  "workspace_directory_create",
  "blender_start",
  "blender_create_primitive",
  "blender_rig_create",
  "browser_start",
  "browser_tab_open",
  "browser_navigate",
  "computer_focus_window",
  "ordax_surface_open",
  "computer_mouse_move",
  "computer_scroll",
  "computer_clipboard_write",
  "computer_launch_app",
  "computer_directory_create",
  "computer_transfer_begin",
  "computer_transfer_chunk",
  "computer_transfer_abort",
]);

const OPEN_WORLD_TOOLS = new Set([
  "git_command",
  "terminal_exec",
  "computer_terminal_exec",
  "computer_process_start",
  "computer_process_write_stdin",
  "process_start",
  "process_write_stdin",
  "browser_snapshot",
  "browser_screenshot",
  "browser_start",
  "browser_tab_open",
  "browser_navigate",
  "browser_click",
  "browser_type",
  "computer_click",
  "computer_mouse_move",
  "computer_drag",
  "computer_type",
  "computer_hotkey",
  "computer_launch_app",
]);

const TOOL_TITLES: Record<string, string> = {
  ordax_session: "Check ORDAX account session",
  ordax_profile: "Identify connected ORDAX account",
  ordax_targets: "List authorized ORDAX devices",
  ordax_system_context: "Read ORDAX system context",
  ordax_action_status: "Check ORDAX action status",
  ordax_action_list: "Recover recent ORDAX actions",
  app_intelligence_catalog: "List App Intelligence catalog",
  app_intelligence_detail: "Read App Intelligence detail",
  repository_catalog: "List device repositories",
  handoff_get: "Load continuation handoff",
  handoff_create: "Create continuation handoff",
  project_inventory: "Inspect project inventory",
  project_text_read: "Read project text file",
  project_text_write: "Write project text file",
  project_text_patch: "Patch project text file",
  projects_list: "List device projects",
  project_create: "Create ORDAX project",
  project_import: "Import existing ORDAX project",
  project_search: "Search project text",
  project_read_batch: "Read project files",
  project_health: "Inspect project health",
  project_briefing: "Load project briefing",
  continuity_state: "Read project continuity",
  continuity_update: "Update project continuity",
  project_preview_status: "Inspect project preview",
  workspace_file_stat: "Inspect project path",
  workspace_directory_list: "List project directory",
  workspace_text_read: "Read workspace text",
  workspace_text_write: "Write workspace text",
  workspace_text_patch: "Patch workspace text",
  workspace_directory_create: "Create workspace directory",
  workspace_path_remove: "Remove workspace path",
  workspace_path_move: "Move workspace path",
  git_status: "Read Git status",
  git_diff: "Read Git diff",
  git_command: "Run Git command",
  terminal_exec: "Run project command",
  computer_terminal_exec: "Execute device command",
  computer_transfer_begin: "Begin verified file transfer",
  computer_transfer_chunk: "Send verified file chunk",
  computer_transfer_status: "Check file transfer progress",
  computer_transfer_commit: "Commit verified file",
  computer_transfer_abort: "Cancel file transfer",
  computer_process_status: "Inspect device process",
  computer_process_list: "List device processes",
  computer_process_logs: "Read device process logs",
  computer_process_start: "Start device process",
  computer_process_write_stdin: "Send device process input",
  computer_process_stop: "Stop device process",
  process_status: "Inspect persistent process",
  process_list: "List persistent processes",
  process_logs: "Read persistent process logs",
  process_start: "Start persistent process",
  process_write_stdin: "Send process input",
  process_stop: "Stop persistent process",
  browser_status: "Inspect managed browser status",
  browser_list: "List managed browsers",
  browser_tabs: "List browser tabs",
  browser_tab_open: "Open browser tab",
  browser_snapshot: "Inspect browser page",
  browser_screenshot: "Capture browser page",
  browser_start: "Start managed browser",
  browser_navigate: "Navigate managed browser",
  browser_click: "Click browser element",
  browser_type: "Type in browser element",
  browser_stop: "Stop managed browser",
  computer_windows: "List desktop windows",
  computer_active_window: "Inspect active desktop window",
  computer_screenshot: "Capture desktop",
  computer_screen_info: "Inspect desktop screens",
  computer_clipboard_read: "Read desktop clipboard",
  computer_focus_window: "Focus desktop window",
  computer_click: "Click desktop",
  computer_mouse_move: "Move desktop pointer",
  computer_drag: "Drag on desktop",
  computer_clipboard_write: "Write desktop clipboard",
  computer_launch_app: "Launch desktop application",
  computer_scroll: "Scroll desktop",
  computer_type: "Type on desktop",
  computer_hotkey: "Send desktop hotkey",
  computer_access_status: "Inspect computer access policy",
  usb_list: "Discover OrdaX USB media",
  usb_inspect: "Inspect OrdaX USB media",
  ordax_intelligence_respond: "Consult shared Native OrdaX Intelligence (Aura)",
  ordax_surface_status: "Inspect Native OrdaX Surface",
  ordax_surface_open: "Open Native OrdaX system app",
  computer_file_stat: "Inspect computer path",
  computer_directory_list: "List computer directory",
  computer_text_read: "Read computer text",
  computer_text_read_batch: "Read computer text files",
  computer_system_metrics: "Inspect device system metrics",
  computer_search: "Search computer files",
  computer_processes: "List system processes",
  computer_terminate_process: "Terminate system process",
  computer_text_write: "Write computer text",
  computer_text_patch: "Patch computer text",
  computer_directory_create: "Create computer directory",
  computer_path_move: "Move computer path",
  computer_path_remove: "Remove computer path",
  artifacts_list: "List project artifacts",
  artifact_preview: "Preview project artifact",
  artifact_local_service_preview: "Preview authorized local service images",
  blender_status: "Inspect Blender status",
  blender_scene_snapshot: "Inspect Blender scene",
  blender_object_inspect: "Inspect Blender object",
  blender_modeling_schema: "Read Blender modeling capabilities",
  blender_start: "Start or adopt Blender",
  blender_transform: "Transform Blender object",
  blender_create_primitive: "Create Blender primitive",
  blender_rig_create: "Create Blender armature",
  blender_apply_material: "Apply Blender material",
  blender_save: "Save Blender project",
};

function toolAnnotations(name: string): JsonObject {
  const readOnly = READ_ONLY_TOOLS.has(name);
  const destructive = DESTRUCTIVE_TOOLS.has(name);
  const nonDestructiveWrite = NON_DESTRUCTIVE_WRITE_TOOLS.has(name);
  const effectClassCount = Number(readOnly) + Number(destructive) + Number(nonDestructiveWrite);
  if (effectClassCount !== 1) {
    throw new Error(`MCP tool must have exactly one explicit effect classification: ${name}`);
  }
  return {
    readOnlyHint: readOnly,
    destructiveHint: destructive,
    openWorldHint: OPEN_WORLD_TOOLS.has(name),
    idempotentHint: readOnly,
  };
}

function responseJson(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: {
    "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
  } });
}

function rpcResult(id: unknown, result: unknown): Response {
  return responseJson({ jsonrpc: "2.0", id, result });
}

function rpcError(id: unknown, code: number, message: string, data?: unknown): Response {
  return responseJson({ jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data === undefined ? {} : { data }) } });
}

async function bodyJson(response: Response): Promise<JsonObject> {
  return await readBoundedJsonObject(response, 2 * 1024 * 1024) ?? {};
}

const ACTION_STATUSES = new Set(["queued", "leased", "running", "succeeded", "failed", "cancelled", "expired"]);
export function isProductActionStatus(value: unknown): value is string {
  return typeof value === "string" && ACTION_STATUSES.has(value);
}

function publicErrorCode(value: unknown, fallback: string): string {
  return typeof value === "string" && /^[a-z][a-z0-9_]{1,119}$/.test(value) ? value : fallback;
}

// Shared public projection for HTTP discovery and MCP; never grant resolution.
export function sanitizeTargets(payload: JsonObject): JsonObject {
  if (payload.ok !== true || !Array.isArray(payload.targets)) {
    return { ok: false, error: "targets_invalid_response", targets: [] };
  }
  const rawTargets = payload.targets;
  const boundedText = (value: unknown, limit = 128): string | null =>
    typeof value === "string" && value.length <= limit && !/[\x00-\x1f]/.test(value) ? value : null;
  const timestamp = (value: unknown): string | null => {
    const text = boundedText(value, 40);
    return text && Number.isFinite(Date.parse(text)) ? new Date(text).toISOString() : null;
  };
  const targets = rawTargets.slice(0, 100).flatMap((raw) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
    const target = raw as JsonObject;
    if (typeof target.device_id !== "string" || !/^[a-zA-Z0-9:_-]{1,128}$/.test(target.device_id)) return [];
    const rawGroups = Array.isArray(target.grant_groups) ? target.grant_groups : [];
    const grantGroups = rawGroups.slice(0, 128).flatMap((rawGroup) => {
      if (!rawGroup || typeof rawGroup !== "object" || Array.isArray(rawGroup)) return [];
      const group = rawGroup as JsonObject;
      const rawCapabilities = Array.isArray(group.capabilities) ? group.capabilities : [];
      const capabilities = rawCapabilities.slice(0, 128).flatMap((rawCapability) => {
        if (!rawCapability || typeof rawCapability !== "object" || Array.isArray(rawCapability)) return [];
        const item = rawCapability as JsonObject;
        const capability = boundedText(item.capability);
        return capability && ["read", "write"].includes(String(item.access_mode))
          ? [{ capability, access_mode: item.access_mode }] : [];
      });
      const profileKey = boundedText(group.profile_key);
      const validUntil = timestamp(group.valid_until);
      const canonicalProfile = profileKey ? OWNER_MCP_GRANT_PROFILES[profileKey] : null;
      // A previously consented Owner grant is an explicit snapshot: profile
      // additions never enlarge it. A subset is NOT a blanket reauthorization
      // requirement; it only means those additional capabilities are not
      // granted by this snapshot. Each action is still checked against its
      // exact capability and access mode before dispatch. Incomplete, expired
      // and project-scoped grants are not compared as device-wide snapshots.
      const comparable = canonicalProfile?.scope === "device"
        && group.space_id === null && group.project_id === null
        && Array.isArray(group.capabilities) && rawCapabilities.length <= 128
        && (group.valid_until === null
          || (validUntil !== null && Date.parse(validUntil) > Date.now()));
      const present = new Set(capabilities.map(item => item.capability + ":" + item.access_mode));
      const missing = comparable ? canonicalProfile.capabilities.filter(item =>
        !present.has(item.capability + ":" + item.accessMode)).map(item => ({
        capability: item.capability, access_mode: item.accessMode,
      })) : [];
      return [{
        profile_key: profileKey,
        space_id: boundedText(group.space_id),
        project_id: boundedText(group.project_id),
        valid_until: validUntil,
        capabilities,
        ...(missing.length ? { profile_alignment: {
          state: "grant_snapshot_subset",
          ungranted_profile_capabilities: missing,
          profile_reauthorization_required: false,
          capability_authorization: "per_action",
          attested: false,
        } } : {}),
      }];
    });
    // This is only a device-token-authenticated ActionRegistry projection,
    // never an Owner grant. Incomplete or invalid reports cannot masquerade
    // as supported actions; the executor remains the final authority.
    const reported = target.runtime_capabilities;
    const validReported = Array.isArray(reported) && reported.length >= 1
      && reported.length <= 1024 && reported.every((name, index) =>
        typeof name === "string" && /^[a-z][a-z0-9._-]{0,159}$/.test(name)
        && (index === 0 || reported[index - 1] < name));
    const runtimeCapabilities: string[] | null =
      validReported && Array.isArray(reported) ? [...reported] as string[] : null;
    const runtimeCapabilityState = reported === undefined || reported === null
      ? "unverified" : validReported ? "device_reported" : "invalid";
    const unsupportedGrantedActions = runtimeCapabilities === null ? []
      : [...new Set(grantGroups.flatMap(group => group.capabilities
          .map(item => item.capability)))].filter(name =>
            name !== "product.target.read" && !runtimeCapabilities.includes(name)).sort();
    // Runtime identity from the device heartbeat already stored in
    // ordax_device_presence: display metadata only, never authority.
    // Values outside the presence contract stay null instead of leaking
    // an unvalidated string.
    const runtimeKind = typeof target.runtime_kind === "string"
      && ["ordax-os", "desktop-agent", "mobile-client", "other"]
        .includes(target.runtime_kind) ? target.runtime_kind : null;
    const agentVersion = typeof target.agent_version === "string"
      && target.agent_version.length >= 1 && target.agent_version.length <= 80
      && target.agent_version.trim() === target.agent_version
      ? boundedText(target.agent_version, 80) : null;
    // Both identity and login state are display-only target metadata.
    // Validate at the projection boundary; neither value is an Owner grant.
    const instanceId = typeof target.instance_id === "string"
      && isCanonicalUuid(target.instance_id) ? target.instance_id.toLowerCase() : null;
    const catalogDigest = typeof target.catalog_digest === "string"
      && /^[0-9a-f]{64}$/.test(target.catalog_digest) ? target.catalog_digest : null;
    const desktopSession = canonicalDesktopSession(target.desktop_session);
    const name = boundedText(target.device_name) ?? "ORDAX device";
    return [{
      device_id: typeof target.device_id === "string" ? target.device_id : "",
      name,
      device_name: name,
      online: typeof target.online === "boolean" ? target.online : null,
      last_seen_at: timestamp(target.last_seen_at),
      device_kind: boundedText(target.device_kind),
      channel: boundedText(target.channel),
      runtime_kind: runtimeKind,
      agent_version: agentVersion,
      instance_id: instanceId,
      catalog_digest: catalogDigest,
      desktop_session: desktopSession === null ? null : {
        account_authenticated: desktopSession.accountAuthenticated,
        pin_unlocked: desktopSession.pinUnlocked,
        subject_fingerprint: desktopSession.subjectFingerprint,
        attested_at: desktopSession.attestedAt,
      },
      link_id: typeof target.link_id === "string" ? target.link_id : null,
      grant_groups: grantGroups,
      runtime_capabilities: runtimeCapabilities,
      runtime_capability_diagnostic: {
        state: runtimeCapabilityState,
        unsupported_granted_actions: unsupportedGrantedActions,
        availability_is_not_authorization: true,
      },
    }];
  });
  // Descriptive preflight only: the exact OAuth client has already scoped the
  // canonical target catalog. SQL session/grant checks remain the sole authority.
  // Never select a device for execution based on this diagnostic.
  const complete = rawTargets.length > 0 && rawTargets.length < 100 &&
    rawTargets.every(raw => {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
      const groups = (raw as JsonObject).grant_groups;
      return Array.isArray(groups) && groups.length < 128 &&
        groups.every(group => {
          if (!group || typeof group !== "object" || Array.isArray(group)) return false;
          const item = group as JsonObject;
          // Never turn an omitted/invalid grant scope or expiry into a
          // device-wide, unbounded authorization hint by sanitizing it to null.
          const completeScope = ["space_id", "project_id"].every(key =>
            Object.hasOwn(item, key) && (item[key] === null ||
              (typeof item[key] === "string" && boundedText(item[key]) !== null)));
          return completeScope && Object.hasOwn(item, "valid_until")
            && (item.valid_until === null || timestamp(item.valid_until) !== null)
            && Array.isArray(item.capabilities) && item.capabilities.length <= 128;
        });
    });
  if (!complete || targets.length !== rawTargets.length) {
    return { ok: true, targets };
  }
  const now = Date.now();
  // Only online devices can be routing candidates; offline grants remain visible.
  const grantCandidates = targets.filter(target => {
    if (typeof target.device_id !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(target.device_id))
      return false;
    return Array.isArray(target.grant_groups) &&
      target.grant_groups.some((group: unknown) => {
        if (!group || typeof group !== "object" || Array.isArray(group)) return false;
        const g = group as JsonObject;
        return typeof g.profile_key === "string" && g.profile_key !== "mcp-discovery" &&
          g.space_id === null && g.project_id === null &&
          (g.valid_until === null ||
            (typeof g.valid_until === "string" && Date.parse(g.valid_until) > now)) &&
          Array.isArray(g.capabilities) && g.capabilities.some((cap: unknown) =>
            cap && typeof cap === "object" && !Array.isArray(cap) &&
            typeof (cap as JsonObject).capability === "string" &&
            (cap as JsonObject).capability !== "product.target.read");
      });
  });
  const candidates = grantCandidates.filter(target => target.online === true);
  const candidateIds = new Set(candidates.map(target => target.device_id));
  // Reuse the exact routing candidate computation, not another permissions
  // inventory. Presence + a grant snapshot is NOT attested readiness. A grant
  // profile that gained new capabilities does not revoke existing actions and
  // cannot be silently extended on behalf of the Owner.
  const targetsWithDiagnostics = targets.map(target => {
    const hasCandidate = candidateIds.has(target.device_id);
    const missingRuntime = target.runtime_capability_diagnostic?.state === "device_reported"
      && Array.isArray(target.runtime_capability_diagnostic.unsupported_granted_actions)
      && target.runtime_capability_diagnostic.unsupported_granted_actions.length > 0;
    const state = target.online === false ? "reported_offline"
      : target.online !== true ? "presence_unknown"
      : !hasCandidate ? "device_action_grant_required"
      : missingRuntime ? "online_grant_runtime_mismatch"
      : "online_grant_unverified";
    return { ...target, connection_diagnostic: {
      state,
      attested: false,
      dispatch_proven: false,
      ...(state === "device_action_grant_required"
        ? { owner_action: "authorize_in_ordax_owner_permissions" }
        : {}),
    } };
  });
  const routing = candidates.length === 1
    ? { state: "single_action_grant_candidate",
        candidate_device_id: candidates[0].device_id,
        reported_online: candidates[0].online }
    : candidates.length === 0 && grantCandidates.length > 0
      ? { state: "no_online_action_grant_candidate",
          selection_mode: "explicit_device_id_per_action" }
      : candidates.length === 0
        ? { state: "no_device_action_grant",
            owner_action: "authorize_in_ordax_owner_permissions" }
        : { state: "multiple_action_grant_candidates",
          selection_mode: "explicit_device_id_per_action",
          // This is only a descriptive view of the EXISTING current OAuth
          // grant candidates, never execution authority. Never truncate choices.
          ...(candidates.length <= 20 ? { options: candidates.map(target => ({
            device_id: target.device_id,
            display_name: target.name,
            reported_online: target.online,
            device_kind: target.device_kind,
            target_type: "ordax_runtime_endpoint",
          })) } : {}),
        };
  return { ok: true, targets: targetsWithDiagnostics, client_device_routing: {
    ...routing, basis: "current_oauth_client_target_catalog",
    authoritative_for_current_session: false,
    current_session_authority: "authenticated_owner_client_and_exact_device_grant",
    attested: false, dispatch_authorized: false,
  } };
}

/** Action error codes are public machine identifiers, never free-form runtime
 * diagnostics, connection URLs or exception messages. Both the PostgreSQL
 * read adapter and MCP projection use this one contract.
 */
export function isProductActionErrorCode(value: unknown): value is string | null {
  return value === null || (typeof value === "string"
    && /^[A-Za-z][A-Za-z0-9._-]{0,119}$/.test(value));
}

function sanitizeActionPayload(payload: JsonObject, requestId?: string): JsonObject {
  const invalid = { ok: false, monitoring_state: "unknown", error: "action_status_invalid_response",
    ...(requestId ? { request_id: requestId } : {}) };
  if (payload.ok !== true) return { ...invalid,
    error: publicErrorCode(payload.error, "action_status_invalid_response") };
  // The only canonical Product queue identifier is a PostgreSQL UUID.
  // Permissive transport strings must not be projected as action receipts.
  const matchesId = (value: unknown): value is string => isCanonicalUuid(value)
    && (!requestId || (isCanonicalUuid(requestId)
      && value.toLowerCase() === requestId.toLowerCase()));
  if (payload.pending === true && !Object.hasOwn(payload, "action")) {
    if (!matchesId(payload.request_id)) return invalid;
    return {
      ok: payload.ok !== false,
      pending: true,
      request_id: requestId ?? (typeof payload.request_id === "string" ? payload.request_id : ""),
      // Never reflect an untrusted backend diagnostic into a public MCP tool
      // result. A valid request ID does not make its arbitrary message safe.
      message: "Action is awaiting a verified status; check ordax_action_status with this request_id.",
    };
  }
  const rawAction = payload.action;
  if (rawAction && typeof rawAction === "object" && !Array.isArray(rawAction)) {
    const action = rawAction as JsonObject;
    if (!matchesId(action.request_id) || !isProductActionStatus(action.status)
      || typeof action.action !== "string" || action.action.length > 120
      || !/^[a-z][a-z0-9._-]+$/.test(action.action)
      || (action.space_id !== undefined && action.space_id !== null
        && !isCanonicalUuid(action.space_id))) return invalid;
    const status = action.status;
    const pending = !["succeeded", "failed", "cancelled", "expired"].includes(status);
    const runtimeKind = action.execution_runtime_kind;
    const runtimeVersion = action.execution_agent_version;
    const provenanceUnknown = (runtimeKind === null || runtimeKind === undefined)
      && (runtimeVersion === null || runtimeVersion === undefined);
    const provenanceValid = typeof runtimeKind === "string"
      && ["ordax-os", "desktop-agent", "mobile-client", "other"].includes(runtimeKind)
      && typeof runtimeVersion === "string"
      && runtimeVersion.length >= 1 && runtimeVersion.length <= 80
      && runtimeVersion === runtimeVersion.trim()
      && !/[\x00-\x1f\x7f]/u.test(runtimeVersion);
    if (!provenanceUnknown && !provenanceValid) return invalid;
    if (action.error_code !== undefined && !isProductActionErrorCode(action.error_code)) return invalid;
    return {
      ok: payload.ok !== false,
      pending,
      request_id: requestId ?? (typeof action.request_id === "string" ? action.request_id : ""),
      action: {
        name: typeof action.action === "string" ? action.action : "",
        ...(isCanonicalUuid(action.device_id) ? { device_id: action.device_id } : {}),
        ...(action.space_id === null || isCanonicalUuid(action.space_id)
          ? { space_id: action.space_id } : {}),
        project: typeof action.project === "string" ? action.project : null,
        ...(isCanonicalUuid(action.project_id) ? { project_id: action.project_id } : {}),
        status,
        result: action.result ?? null,
        error_code: typeof action.error_code === "string" ? action.error_code : null,
        ...(action.error_code === "execution_outcome_unconfirmed"
          ? { execution_outcome: "unconfirmed", retry_safe: false } : {}),
        runtime_kind: provenanceValid ? runtimeKind : null,
        runtime_version: provenanceValid ? runtimeVersion : null,
      },
    };
  }
  return invalid;
}

/**
 * Promote an already-authorized completed artifact.preview or explicit
 * computer.screenshot image into one native MCP image content block. Keep the exact queue receipt and metadata; never
 * echo a second copy of the encoded pixels in text or structuredContent.
 *
 * This is presentation only, not an authorization or device-action fallback.
 * Invalid/non-image receipts retain their existing textual representation.
 */
function nativeArtifactImageReceipt(payload: unknown): { metadata: JsonObject; mimeType: string; base64: string } | null {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const receipt = payload as JsonObject;
  if (receipt.ok !== true || receipt.pending !== false) return null;
  const action = receipt.action;
  if (!action || typeof action !== "object" || Array.isArray(action)) return null;
  const completed = action as JsonObject;
  if (!["artifact.preview", "artifact.local_service_preview", "computer.screenshot", "browser.screenshot"].includes(String(completed.name))
    || completed.status !== "succeeded") return null;
  const result = completed.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) return null;
  const outcome = result as JsonObject;
  if (outcome.ok !== true || !outcome.data || typeof outcome.data !== "object"
    || Array.isArray(outcome.data)) return null;
  const image = outcome.data as JsonObject;
  const mimeType = image.mime_type;
  const base64 = image.base64;
  const size = image.size_bytes;
  // Bound the representation before running any regex or creating an MCP
  // image block. The Runtime's batch/single-preview inline limit is 256 KiB.
  if ((mimeType !== "image/jpeg" && mimeType !== "image/png" && mimeType !== "image/webp")
    || typeof base64 !== "string" || typeof size !== "number"
    || !Number.isSafeInteger(size) || size < 1 || size > 262144
    || base64.length !== Math.ceil(size / 3) * 4
    || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64)
    || (size % 3 === 0 && base64.endsWith("="))
    || (size % 3 === 1 && !base64.endsWith("=="))
    || (size % 3 === 2 && (base64.endsWith("==") || !base64.endsWith("=")))) return null;
  const { base64: _pixels, ...safeData } = image;
  return {
    mimeType, base64,
    metadata: { ...receipt, action: { ...completed, result: { ...outcome, data: safeData } } },
  };
}

function textToolResult(payload: unknown, isError = false): JsonObject {
  const image = !isError ? nativeArtifactImageReceipt(payload) : null;
  const projected = image ? image.metadata : payload;
  const text = JSON.stringify(projected, null, 2);
  const structured = projected && typeof projected === "object" && !Array.isArray(projected)
    ? projected : { value: projected };
  return {
    content: [
      { type: "text", text },
      ...(image ? [{ type: "image", data: image.base64, mimeType: image.mimeType }] : []),
    ],
    structuredContent: structured,
    isError,
  };
}

function cloneWithAuth(source: Request, url: string, method: string, body?: unknown): Request {
  const headers = new Headers();
  const auth = source.headers.get("authorization");
  if (auth) headers.set("authorization", auth);
  if (body !== undefined) headers.set("content-type", "application/json");
  return new Request(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}

function buildToolDefinitions(): JsonObject[] {
  return TOOLS.map((tool) => {
    return {
      name: tool.name,
      title: TOOL_TITLES[tool.name] ?? tool.name.replace(/_/g, " "),
      description: tool.description,
      securitySchemes: [{ type: "oauth2", scopes: OAUTH_SCOPES }],
      annotations: toolAnnotations(tool.name),
      _meta: {
        securitySchemes: [{ type: "oauth2", scopes: OAUTH_SCOPES }],
      },
      inputSchema: {
        type: "object",
        properties: tool.properties ?? {},
        required: tool.required ?? [],
        additionalProperties: false,
      },
      outputSchema: tool.name === "ordax_profile"
        ? {
            type: "object",
            properties: {
              id: { type: "string", minLength: 1, pattern: "\\S", description: "Opaque authenticated account subject ID; not a Profile Pack or Space ID." },
            },
            required: ["id"],
            additionalProperties: false,
          }
        : {
            type: "object",
            additionalProperties: true,
          },
    };
  });
}

// Immutable public schemas are independent of sessions, grants and device state.
// Build once per isolate; filter by the caller's current tool allowlist.
let publicToolDefinitions: ReadonlyArray<JsonObject> | undefined;
function toolDefinitions(allowedTools?: ReadonlySet<string>): JsonObject[] {
  // Lazy: action-only requests do not pay to construct the public catalog.
  const definitions = publicToolDefinitions ??= Object.freeze(buildToolDefinitions());
  return definitions.filter((tool) =>
    !allowedTools || allowedTools.has(String(tool.name)));
}

/** Gateway-supplied projection (Forge App tools) for the exposed catalog.
 * Resolved lazily, after the session probe, only for the two catalog-reading
 * methods (tools/list and ordax_session). A rejection means the projection
 * source is unavailable; the dispatcher fails the catalog closed. */
export type ResolveProjectedMcpTools = () => Promise<ReadonlyArray<JsonObject>>;

const PROJECTED_TOOL_NAME = /^forge_[a-z0-9_]{2,112}$/;

/**
 * The one catalog merge. The exposed catalog is the caller's allowlist
 * projection of the TOOLS inventory plus the gateway-supplied projection.
 * tools/list and ordax_session both read this merge, so the two views agree
 * by construction. A projected name that is malformed, collides with a
 * Product tool, or repeats inside the projection fails the catalog closed
 * instead of advertising a partial or ambiguous inventory.
 */
export function mergedToolDefinitions(
  allowedTools: ReadonlySet<string> | undefined,
  projected: ReadonlyArray<JsonObject>,
): JsonObject[] {
  const definitions = toolDefinitions(allowedTools);
  const names = new Set(definitions.map((tool) => String(tool.name)));
  for (const tool of projected) {
    const name = tool && typeof tool === "object" && !Array.isArray(tool)
      ? String((tool as JsonObject).name ?? "") : "";
    if (!PROJECTED_TOOL_NAME.test(name) || names.has(name)) {
      throw new Error("MCP tool catalog collision");
    }
    names.add(name);
  }
  return [...definitions, ...projected];
}

export type ResolvedMcpCatalog = Readonly<{
  definitions: JsonObject[];
  /** Tools contributed by the gateway projection (0 when none was supplied). */
  projectedCount: number;
  state: "projected" | "not_configured";
}>;

function catalogUnavailable(id: unknown): Response {
  return responseJson({ jsonrpc: "2.0", id, error: { code: -32603, message: "MCP catalog source unavailable" } }, 503);
}

function catalogCollision(id: unknown): Response {
  return responseJson({ jsonrpc: "2.0", id, error: { code: -32603, message: "MCP tool catalog collision" } }, 503);
}

/**
 * Resolve the single exposed catalog for a catalog-reading method. Without a
 * gateway projection the catalog is the Product allowlist projection alone
 * (state "not_configured"); with one, the merged catalog (state
 * "projected"). A failed or colliding projection fails the catalog closed
 * with the same JSON-RPC error for tools/list and ordax_session alike.
 */
async function resolveExposedCatalog(
  id: unknown,
  allowedTools: ReadonlySet<string> | undefined,
  resolveProjectedTools?: ResolveProjectedMcpTools,
): Promise<ResolvedMcpCatalog | Response> {
  if (!resolveProjectedTools) {
    return { definitions: toolDefinitions(allowedTools), projectedCount: 0, state: "not_configured" };
  }
  let projected: ReadonlyArray<JsonObject>;
  try {
    projected = await resolveProjectedTools();
  } catch {
    return catalogUnavailable(id);
  }
  try {
    return { definitions: mergedToolDefinitions(allowedTools, projected),
      projectedCount: projected.length, state: "projected" };
  } catch {
    return catalogCollision(id);
  }
}

/**
 * Deterministic MCP catalog identity, computed from the canonical public tool
 * definitions (including security annotations, input schemas and descriptions).
 * Never require a manual version bump when MCP tools are added or changed.
 */
export async function mcpCatalogRevision(definitions: readonly JsonObject[]): Promise<string> {
  const encoded = new TextEncoder().encode(JSON.stringify(definitions));
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `catalog-v1-${hex}`;
}

let surfaceRevisionPromise: Promise<string> | undefined;
function currentMcpToolSurfaceRevision(): Promise<string> {
  return surfaceRevisionPromise ??= mcpCatalogRevision(toolDefinitions());
}

/** tools/list paging. The full catalog is ~132 KB with schemas, so a
 * client that only needs names (or a page at a time) should not pay for all
 * of it on every call. Pagination is opt-in and backward compatible: with no
 * cursor, pageSize or summary param the response is exactly the current full
 * catalog, with no nextCursor key. A summary entry carries only name, title
 * and description — no inputSchema/outputSchema/annotations/_meta. */
export const TOOLS_LIST_PAGE_SIZE = 25;
export const TOOLS_LIST_MAX_PAGE_SIZE = 200;

export type ToolsListCursor = { offset: number; summary: boolean; pageSize: number };

export function encodeToolsListCursor(cursor: ToolsListCursor): string {
  const bytes = new TextEncoder().encode(JSON.stringify({
    o: cursor.offset, s: cursor.summary ? 1 : 0, p: cursor.pageSize,
  }));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function decodeToolsListCursor(value: unknown): ToolsListCursor | null {
  if (typeof value !== "string" || !value || value.length > 256) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
    const binary = atob(padded.replaceAll("-", "+").replaceAll("_", "/"));
    const parsed = JSON.parse(new TextDecoder().decode(
      Uint8Array.from(binary, (char) => char.charCodeAt(0)))) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const record = parsed as Record<string, unknown>;
    const offset = record.o;
    const summary = record.s;
    const pageSize = record.p;
    if (typeof offset !== "number" || !Number.isSafeInteger(offset) || offset < 0) return null;
    if (summary !== 0 && summary !== 1) return null;
    if (typeof pageSize !== "number" || !Number.isSafeInteger(pageSize)
      || pageSize < 1 || pageSize > TOOLS_LIST_MAX_PAGE_SIZE) return null;
    return { offset, summary: summary === 1, pageSize };
  } catch {
    return null;
  }
}

export function summarizeToolDefinition(tool: JsonObject): JsonObject {
  const summary: JsonObject = { name: tool.name };
  if (typeof tool.title === "string" && tool.title) summary.title = tool.title;
  summary.description = tool.description;
  return summary;
}

/** One tools/list page. Returns null for invalid params (caller maps to
 * -32602); never throws, never guesses a page for a malformed cursor. */
export function listToolsPage(
  definitions: readonly JsonObject[],
  params: JsonObject,
): { tools: JsonObject[]; nextCursor?: string } | null {
  const keys = Object.keys(params);
  if (keys.some((key) => key !== "cursor" && key !== "pageSize" && key !== "summary")) return null;
  const hasCursor = Object.hasOwn(params, "cursor");
  const hasPageSize = Object.hasOwn(params, "pageSize");
  const hasSummary = Object.hasOwn(params, "summary");
  if (!hasCursor && !hasPageSize && !hasSummary) return { tools: [...definitions] };
  let cursor: ToolsListCursor | null = null;
  if (hasCursor) {
    cursor = decodeToolsListCursor(params.cursor);
    if (!cursor) return null;
  }
  let pageSize = cursor?.pageSize ?? TOOLS_LIST_PAGE_SIZE;
  if (hasPageSize) {
    const size = params.pageSize;
    if (typeof size !== "number" || !Number.isSafeInteger(size)
      || size < 1 || size > TOOLS_LIST_MAX_PAGE_SIZE) return null;
    pageSize = size;
  }
  let summary = cursor?.summary ?? false;
  if (hasSummary) {
    if (typeof params.summary !== "boolean") return null;
    summary = params.summary;
  }
  // Summary without paging: the full catalog, slim entries when asked for,
  // still one page. summary:false without paging is the current full list.
  if (!hasCursor && !hasPageSize) {
    return { tools: summary ? definitions.map(summarizeToolDefinition) : [...definitions] };
  }
  const offset = cursor?.offset ?? 0;
  const page = definitions.slice(offset, offset + pageSize);
  const projected = summary ? page.map(summarizeToolDefinition) : [...page];
  const nextOffset = offset + page.length;
  if (nextOffset >= definitions.length) return { tools: projected };
  return {
    tools: projected,
    nextCursor: encodeToolsListCursor({ offset: nextOffset, summary, pageSize }),
  };
}

const TOOL_SPEC_BY_NAME: ReadonlyMap<string, ToolSpec> = new Map(TOOLS.map(tool => [tool.name, tool] as const));
function specFor(name: string): ToolSpec | undefined {
  return TOOL_SPEC_BY_NAME.get(name);
}

type OwnerGrantHint = {
  profile: string;
  surface: string;
};

// MCP remediation uses the canonical Owner grant authority on every OS.
// Owner clients may be Runtime, OS Settings or other first-party surfaces.
const COMPUTER_GRANT_SURFACE = "OrdaX Owner: /v3/owner/remote-grant-groups (dispositivo)";
const BROWSER_GRANT_SURFACE = "OrdaX Owner: /v3/owner/remote-grant-groups (navegador)";
const APP_INTELLIGENCE_GRANT_SURFACE = "OrdaX Owner: /v3/owner/remote-grant-groups (aplicativos)";
const PROJECT_GRANT_SURFACE = "OrdaX Owner: /v3/owner/remote-grant-groups (projeto vinculado)";

const OWNER_GRANT_HINT_BY_ACTION = new Map<string, OwnerGrantHint>([
  // Reuse the same canonical capability sets as Owner profile issuance and
  // the attested action handlers. A computer-control grant is NOT an
  // alternative to either repository discovery or project continuity.
  ...[...REPOSITORY_CATALOG_DEVICE_ACTIONS].map((action) =>
    [action, { profile: "repository-catalog-read", surface: COMPUTER_GRANT_SURFACE }] as const),
  ...[...PROJECT_CONTINUITY_ACTIONS].map((action) =>
    [action, { profile: "project-continuity", surface: PROJECT_GRANT_SURFACE }] as const),
  ["ordax.intelligence.respond", { profile: "ordax-intelligence-consult", surface: APP_INTELLIGENCE_GRANT_SURFACE }],
  ["ordax.surface.status", { profile: "ordax-surface-read", surface: COMPUTER_GRANT_SURFACE }],
  ["ordax.surface.open", { profile: "ordax-surface-control", surface: COMPUTER_GRANT_SURFACE }],
  ["forge.app_read", { profile: "forge-app-read", surface: COMPUTER_GRANT_SURFACE }],
  ["forge.host_restart", { profile: "forge-host-control", surface: COMPUTER_GRANT_SURFACE }],
  ["computer.terminal_exec", { profile: "device-native-terminal", surface: COMPUTER_GRANT_SURFACE }],
  ...[
    "computer.process_start",
    "computer.process_status",
    "computer.process_list",
    "computer.process_logs",
    "computer.process_write_stdin",
    "computer.process_stop",
  ].map((action) => [action, { profile: "device-native-process", surface: COMPUTER_GRANT_SURFACE }] as const),
  ["computer.system_metrics", { profile: "device-system-metrics-read", surface: COMPUTER_GRANT_SURFACE }],
  ["usb.list", { profile: "usb-media-read", surface: COMPUTER_GRANT_SURFACE }],
  ["usb.inspect", { profile: "usb-media-read", surface: COMPUTER_GRANT_SURFACE }],
  ...[
    "intelligence.app_catalog",
    "intelligence.app_detail",
  ].map((action) => [action, { profile: "app-intelligence-read", surface: APP_INTELLIGENCE_GRANT_SURFACE }] as const),
  ...Object.entries(OWNER_DEVICE_COMPUTER_GRANT_PROFILES).flatMap(([profile, actions]) =>
    actions.map((action) => [action, { profile, surface: COMPUTER_GRANT_SURFACE }] as const),
  ),
  ...[
    "browser.click",
    "browser.list",
    "browser.tabs",
    "browser.tab_open",
    "browser.navigate",
    "browser.screenshot",
    "browser.snapshot",
    "browser.start",
    "browser.status",
    "browser.stop",
    "browser.type",
  ].map((action) => [action, { profile: "project-browser-automation", surface: BROWSER_GRANT_SURFACE }] as const),
  ...[...DEVICE_BLENDER_ACTIONS].map((action) => [action, { profile: "device-blender-control", surface: COMPUTER_GRANT_SURFACE }] as const),
  ["artifact.preview", "artifacts.list"].map((action) =>
    [action, { profile: "project-artifact-read", surface: PROJECT_GRANT_SURFACE }] as const),
  ["artifact.local_service_preview"].map((action) =>
    [action, { profile: "project-local-service-read", surface: PROJECT_GRANT_SURFACE }] as const),
  ["terminal.exec"].map((action) =>
    [action, { profile: "project-native-terminal", surface: PROJECT_GRANT_SURFACE }] as const),
  ["process.start", "process.status", "process.list", "process.logs",
    "process.write_stdin", "process.stop"].map((action) =>
    [action, { profile: "project-native-process", surface: PROJECT_GRANT_SURFACE }] as const),
]);

function authorizationHintForAction(action: string): JsonObject | null {
  const hint = OWNER_GRANT_HINT_BY_ACTION.get(action);
  if (!hint) return null;
  // full-computer-control is only a real alternative when the capability is
  // actually in that profile. Dedicated-profile capabilities (usb-media-read,
  // device-system-metrics-read) are never folded into it by inference, and
  // their preflight rejects a full-computer-control group outright.
  const inFullComputerControl = COMPUTER_DEVICE_ACTIONS.has(action)
    || DEVICE_BLENDER_ACTIONS.has(action);
  const computerAlternative = action.startsWith("computer.") && inFullComputerControl
    ? {
        alternative_owner_profile: "full-computer-control",
        alternative_profile_requires_local_full_access: true,
      }
    : {};
  return {
    required_owner_profile: hint.profile,
    authorization_surface: hint.surface,
    authorization_required: true,
    ...computerAlternative,
  };
}

function actionMonitoringUnavailable(requestId: string, upstreamStatus?: number): JsonObject {
  // Enqueue already succeeded. Losing the status query is NOT evidence that
  // the device failed or stopped: callers must retain the original action ID
  // rather than executing a potentially non-idempotent command a second time.
  return {
    ok: true,
    pending: true,
    request_id: requestId,
    monitoring_error: "action_status_unavailable",
    ...(upstreamStatus === undefined ? {} : { upstream_status: upstreamStatus }),
    message: "Action was accepted, but its current state cannot be verified. Do not resubmit; check ordax_action_status with this request_id.",
  };
}

/**
 * An existing request ID is not evidence of its current execution state.
 * Never describe an unavailable status lookup as pending=false: this can
 * cause clients to submit the same non-idempotent action again.
 */
function unverifiedActionStatus(requestId: string, upstreamStatus?: number): JsonObject {
  // A denied or invisible status read is not a gateway outage. Keep the same
  // continuation identity, but do not claim execution failed, stopped or was
  // never queued. The backend response body is untrusted and must not leak.
  const denied = upstreamStatus === 401 || upstreamStatus === 403;
  const invisible = upstreamStatus === 404;
  return {
    ok: false,
    request_id: requestId,
    error: denied ? "action_status_access_denied"
      : invisible ? "action_status_not_visible" : "action_status_unavailable",
    monitoring_state: "unknown",
    ...(upstreamStatus === undefined ? {} : { upstream_status: upstreamStatus }),
    message: denied
      ? "This client cannot read the action status. Do not resubmit the action; restore authorized access before checking this request_id."
      : invisible
        ? "The request is not visible to this client. Do not resubmit the action; verify the original client and request_id."
        : "Action status could not be verified. Do not resubmit the action; retry ordax_action_status with the same request_id.",
  };
}

function pendingActionMessage(status: unknown): string {
  if (status === "queued") return "Action is queued and has not started; check ordax_action_status with this request_id.";
  if (status === "leased") return "Action has been leased to the device; check ordax_action_status with this request_id.";
  if (status === "running") return "Action is executing on the device; check ordax_action_status with this request_id.";
  return "Action has not reached a verified terminal state; check ordax_action_status with this request_id.";
}

/** Delay for a nonterminal Product action: caller-owned deadline and per-read
 * authorization remain authoritative. The default immediate status read and
 * first 250/500/1000ms updates are unchanged. Beyond that, 2/2.5s polling
 * reduces Hyperdrive traffic without caching results, tokens or grants.
 */
export function canonicalProductStatusPollDelayMs(remainingMs: number, round: number): number {
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) return 0;
  const step = Math.max(0, Math.min(4, Math.floor(round)));
  return Math.min(remainingMs, 250 * (2 ** step), 2500);
}

/** Reuse the same one-retry read policy for direct status and accepted-action
 * polling. The deadline is owned by the caller, not inferred from a response.
 * A transient failure may justify one *read*, never another enqueue.
 */
function boundedTransientActionStatusRetry(deadline: number): () => Promise<boolean> {
  let used = false;
  return async () => {
    if (used || deadline - Date.now() < 250) return false;
    used = true;
    await new Promise((resolve) => setTimeout(resolve, 200));
    return true;
  };
}

async function readActionStatusWithRecovery(
  source: Request,
  requestId: string,
  handlers: OrdaxMcpHandlers,
  retry: () => Promise<boolean>,
  origin: "worker_wait" | "client_wait" | "client_poll",
): Promise<Response | null> {
  // Sample complete request_id cohorts (1/16) without storing/logging IDs.
  // This counts actual gateway reads, including transient retries, grouped
  // by caller origin without adding any PostgreSQL/Hyperdrive queries.
  const sampled = parseInt(requestId.slice(-1), 16) === 0;
  while (true) {
    let statusResponse: Response;
    if (sampled) console.info(JSON.stringify({
      event: "product_status_db_read_sample", origin, sample_rate: 16,
    }));
    try {
      statusResponse = await handlers.getAction(
        cloneWithAuth(source, new URL(`/v3/product/actions/${requestId}`, source.url).toString(), "GET"),
        requestId,
      );
    } catch {
      if (await retry()) continue;
      return null;
    }
    // Never repeat an authorization denial or backpressure response. The
    // exact signed OAuth identity is checked again by the canonical adapter.
    if ((statusResponse.status === 408 || statusResponse.status >= 500) && await retry()) continue;
    return statusResponse;
  }
}

/**
 * Dispatch one system-context read through the canonical device-action
 * path (handlers.createAction + waitForAction) and return the projected
 * payload. The sub-action is validated and authorized by its canonical
 * handler; a denial here becomes a section error, never an exception.
 */
async function dispatchSystemContextRead(
  source: Request,
  handlers: OrdaxMcpHandlers,
  deviceId: string,
  action: string,
  waitMs: number,
): Promise<JsonObject> {
  const createRequest = cloneWithAuth(source, new URL("/v3/product/actions", source.url).toString(), "POST", {
    device_id: deviceId,
    space_id: null,
    action,
    project: null,
    arguments: {},
  });
  const created = await handlers.createAction(createRequest, null);
  const createdPayload = await bodyJson(created);
  if (!created.ok || createdPayload.ok !== true) {
    return {
      ok: false,
      error: publicErrorCode(createdPayload.error, "system_context_section_unavailable"),
      action_dispatched: false,
    };
  }
  const requestId = typeof createdPayload.request_id === "string" ? createdPayload.request_id : "";
  if (!isCanonicalUuid(requestId)) {
    return { ok: false, error: "product_request_id_missing", action_dispatched: false };
  }
  if (waitMs === 0 && createdPayload.status === "queued") {
    return {
      ok: true,
      pending: true,
      request_id: requestId,
      action: { name: action, status: "queued" },
      message: pendingActionMessage("queued"),
    };
  }
  return waitForAction(source, requestId, waitMs, handlers, true, createdPayload.status === "queued");
}

async function waitForAction(source: Request, requestId: string, timeoutMs: number, handlers: OrdaxMcpHandlers, acceptedReceipt = true, initiallyQueued = false): Promise<JsonObject> {
  const deadline = Date.now() + timeoutMs;
  // Creation already proved a persisted receipt; a standalone status query
  // does not. Never promote an unreadable arbitrary ID to "accepted/pending".
  const unreadable = (status?: number): JsonObject => acceptedReceipt
    ? actionMonitoringUnavailable(requestId, status)
    : unverifiedActionStatus(requestId, status);
  let pollRound = 0;
  let completionHintSeen = false;
  // The enqueue RPC has already committed an authorized queued receipt.
  // Give the existing completion signal a short chance to arrive before the
  // first *redundant* status SQL read. Only the request-local attested device
  // can select the DO. A timeout/unavailable signal falls through to a fresh
  // PostgreSQL authorization read, never a guessed action result.
  // Direct client status checks still begin with SQL to authorize the ID.
  if (acceptedReceipt && initiallyQueued && timeoutMs > 0
      && isCanonicalUuid(handlers.verifiedActionDeviceId)
      && handlers.waitForCompletion) {
    try {
      const hint = await handlers.waitForCompletion(
        handlers.verifiedActionDeviceId, requestId,
        Math.min(1000, Math.max(1, Math.floor(timeoutMs / 4)),
          Math.max(0, deadline - Date.now())),
      );
      // A stale/replayed signal must not drive an unbounded SQL loop.
      if (hint === "signalled") completionHintSeen = true;
    } catch { /* Advisory failure restores normal SQL-first recovery. */ }
  }
  // Request-local poll authorization cache for this request_id. The enqueue
  // in THIS incoming request already proved, via PostgreSQL, that this exact
  // request_id belongs to this signed OAuth client and is queued; that fact
  // is cached only for this waitForAction call (TTL = the caller's deadline,
  // at most 20000 ms by the wire contract) and only to skip the one
  // provably-redundant first SQL re-read of the state the enqueue just
  // proved. It caches authorization, never a status: every projection
  // returned below still comes from a fresh ordax_get_product_action_v1
  // read, whose WHERE clause revalidates owner/client/request_id on every
  // round, so a revoked grant is observed at most one poll interval late and
  // a terminal state is never served from the cache. The cache is created
  // only from the enqueue receipt in this same request — never from a
  // request body, header or another request — and it never crosses an HTTP
  // request boundary: no isolate/global token or permission cache exists, per
  // product_auth.ts. A standalone status check (acceptedReceipt=false) has
  // no enqueue proof in this request and must begin with SQL to authorize
  // the ID, so it never uses the cache.
  let pollAuthorization: {
    requestId: string;
    deviceId: string | undefined;
    verifiedAtMs: number;
    expiresAtMs: number;
  } | null = acceptedReceipt && initiallyQueued
    ? {
        requestId,
        deviceId: handlers.verifiedActionDeviceId,
        verifiedAtMs: Date.now(),
        expiresAtMs: deadline,
      }
    : null;
  const retryRead = boundedTransientActionStatusRetry(deadline);
  while (true) {
    if (pollAuthorization && !completionHintSeen) {
      // Consume the cache once: the enqueue just proved this request_id is
      // queued, so re-reading it 0 ms later cannot return anything else.
      // Start with the first poll delay instead of a redundant SQL read, then
      // fall through to the fresh SQL read below — the caller still gets a
      // projection read from PostgreSQL, never the cached queued state. If
      // the deadline already passed during the hint wait, skip the sleep and
      // read immediately so the caller still gets a fresh projection.
      const remainingMs = Math.max(0, deadline - Date.now());
      const expired = Date.now() >= pollAuthorization.expiresAtMs;
      pollAuthorization = null;
      if (!expired && remainingMs > 0) {
        const delayMs = canonicalProductStatusPollDelayMs(remainingMs, pollRound);
        pollRound++;
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
    const statusResponse = await readActionStatusWithRecovery(source, requestId, handlers, retryRead, acceptedReceipt ? "worker_wait" : "client_wait");
    if (!statusResponse) return unreadable();
    if (!statusResponse.ok) {
      const status = statusResponse.status;
      if (status === 408 || status === 429 || status >= 500) {
        return unreadable(status);
      }
      return unverifiedActionStatus(requestId, status);
    }
    const projected = sanitizeActionPayload(await bodyJson(statusResponse), requestId);
    if (projected.ok !== true) return unreadable();
    if (projected.pending === false) return projected;
    if (Date.now() >= deadline) {
      // Preserve the last attested state (queued/leased/running) rather than
      // misreporting every pending action as "running" or discarding it.
      const raw = projected.action;
      const stage = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as JsonObject).status : null;
      return { ...projected, message: pendingActionMessage(stage) };
    }
    // Preserve quick first reads, then widen bounded waits for long-running
    // actions. Every read still rechecks the signed OAuth owner/client and
    // canonical PostgreSQL grants. Never sleep past the caller's deadline.
    const remainingMs = Math.max(0, deadline - Date.now());
    const action = projected.action as JsonObject | undefined;
    if (!completionHintSeen && handlers.waitForCompletion && isCanonicalUuid(action?.device_id)) {
      const event = await handlers.waitForCompletion(action.device_id, requestId, remainingMs);
      // A replayed/stale hint cannot cause a tight SQL loop if a subsequent
      // canonical read is still pending. Only the database determines state.
      if (event === "signalled") completionHintSeen = true;
      if (event !== "unavailable") continue;
    }
    const delayMs = canonicalProductStatusPollDelayMs(Math.max(0, deadline - Date.now()), pollRound);
    pollRound++;
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
}

function canonicalRetryValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalRetryValue);
  if (value && typeof value === "object") {
    const source = value as JsonObject;
    const canonical: JsonObject = {};
    for (const key of Object.keys(source).sort()) canonical[key] = canonicalRetryValue(source[key]);
    return canonical;
  }
  return value;
}

/** Stable per signed OAuth client, independently verified session marker,
 * JSON-RPC call ID and exact tool call. JSON-RPC permits sequential request
 * ID reuse, so an ID alone cannot distinguish a retry from a later,
 * different tool invocation. The tool name and canonical arguments
 * participate only in this in-memory digest; neither content nor marker is
 * persisted or forwarded. PostgreSQL remains responsible for ownership,
 * current grants, payload conflicts and replay, and this digest never grants
 * authority.
 *
 * REMOVED 2026-12-07 (owner order): the Forge Native namespace. A native
 * value in _meta is now IGNORED entirely — it neither produces a digest
 * nor denies one. The Forge Native client is a signed Product MCP OAuth
 * client; its retry correlation is the standard MCP session id below,
 * exactly like any other non-ChatGPT client. A forged native value used
 * to fail closed; it is no longer a correlation input at all, so there is
 * nothing left to forge.
 *
 * KEPT, WITH CUT DATE 2027-03-31: the "openai/session" ChatGPT
 * per-conversation marker, as a retry-correlation input ONLY — never as
 * admission (admission no longer reads it; see
 * product_central_device_session.ts). It stays because the live Forge App
 * adapter (forge_app_adapter.ts) now threads the Mcp-Session-Id header
 * into its digest call (migration step (1), done in
 * feat/forge-retry-correlation-session-id), but the live echo check for
 * ChatGPT (step (2)) is still pending, so today the ChatGPT marker is the
 * only correlation source proven to produce one for the ChatGPT client, and
 * the standard MCP session id path was built for non-OpenAI clients
 * (mcp_http.ts initialize issues it "for non-OpenAI clients"). Removing
 * this branch now would break all Forge App writes from ChatGPT with
 * forge_app_retry_correlation_required. Migration before the cut date:
 * (1) DONE — thread the Mcp-Session-Id header into the Forge adapter's
 * digest call, (2) verify live that the ChatGPT client echoes the issued
 * session id on subsequent tools/call requests, (3) delete this branch.
 * If the live check fails, the cut moves only by explicit Owner decision. */
export async function verifiedMcpRetryDigest(
  sessionPayload: JsonObject,
  requestId: string | number,
  params: unknown,
  mcpSessionId?: string | null,
): Promise<string | null> {
  if (!params || typeof params !== "object" || Array.isArray(params)) return null;
  const object = params as JsonObject;
  const metaValue = object._meta;
  const meta = metaValue && typeof metaValue === "object" && !Array.isArray(metaValue)
    ? metaValue as JsonObject : null;
  const name = object.name;
  const args = object.arguments;
  if ((metaValue !== undefined && !meta)
    || typeof name !== "string" || !name
    || !args || typeof args !== "object" || Array.isArray(args)) return null;
  // The removed Forge native namespace is deliberately NOT read here: a
  // native value is ignored, never a digest input and never a denial. Only
  // the legacy ChatGPT marker below (cut 2027-03-31) and the standard MCP
  // session id still correlate retries.
  const chatgpt = meta?.["openai/session"];
  const session = sessionPayload.session;
  const clientId = session && typeof session === "object" && !Array.isArray(session)
    ? (session as JsonObject).client_id : null;
  if (!isCanonicalUuid(clientId)) return null;
  let marker: string;
  if (validChatGptSessionMarker(chatgpt)) {
    marker = chatgpt;
  } else if (chatgpt !== undefined) {
    return null;
  } else if (typeof mcpSessionId === "string"
    && mcpSessionId.length >= 1 && mcpSessionId.length <= 256
    && /^[\x21-\x7e]+$/.test(mcpSessionId)) {
    // Standard MCP session IDs support non-OpenAI clients. This marker is
    // correlation only; OAuth and Owner grants remain the authorization source.
    marker = "mcp-session-v1:" + mcpSessionId;
  } else {
    return null;
  }
  // Preserve JSON-RPC type: numeric 1 and string "1" are distinct request IDs.
  // wait_for_completion_ms controls only how long the caller observes the
  // already-enqueued action. It is not part of the device effect and therefore
  // must not create a second write when a retry changes only its wait budget.
  const effectArgs: JsonObject = { ...(args as JsonObject) };
  delete effectArgs.wait_for_completion_ms;
  // Canonical argument ordering keeps byte-equivalent retries stable without
  // allowing a reused request ID to collide with a different action payload.
  const bytes = new TextEncoder().encode(JSON.stringify([
    "ordax-mcp-enqueue-retry-v2", clientId.toLowerCase(), marker, typeof requestId, requestId,
    name, canonicalRetryValue(effectArgs),
  ]));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), x => x.toString(16).padStart(2, "0")).join("");
}

async function callTool(source: Request, name: string, args: JsonObject, handlers: OrdaxMcpHandlers, allowedTools: ReadonlySet<string> | undefined, retryDigest: string | null, catalog?: ResolvedMcpCatalog): Promise<JsonObject> {
  if (name === "ordax_session") {
    const response = await handlers.session(cloneWithAuth(source, new URL("/v3/product/session", source.url).toString(), "GET"));
    const payload = await bodyJson(response);
    const authenticated = response.ok && payload.ok === true;
    // The only client identity shown to the model comes from the already
    // authenticated Product session endpoint. Query, body and custom headers
    // cannot select or replace it. This UUID is public OAuth metadata, not
    // an OAuth access token, device credential or grant.
    const session = payload.session;
    const identity = session && typeof session === "object" && !Array.isArray(session)
      ? session as JsonObject : null;
    const signedClientId = authenticated && identity?.client_kind === "product-mcp"
      && isCanonicalUuid(identity.client_id) ? identity.client_id.toLowerCase() : null;
    // The same merged catalog as tools/list, never a second inventory. The
    // projection state is reported explicitly so a missing forge_* tool is
    // attributable (not configured vs projected), never a silent exception.
    const exposed = catalog ?? { definitions: toolDefinitions(allowedTools), projectedCount: 0, state: "not_configured" as const };
    const toolNames = exposed.definitions.map((tool) => String(tool.name));
    const forgeProjection = { state: exposed.state, tool_count: exposed.projectedCount };
    return textToolResult(
      authenticated
        ? {
            ok: true,
            authenticated: true,
            ...(signedClientId ? { client_id: signedClientId, client_kind: "product-mcp" } : {}),

            mcp_tool_surface_revision: await currentMcpToolSurfaceRevision(),
            mcp_tool_count: toolNames.length,
            mcp_tool_names: toolNames,
            forge_tool_projection: forgeProjection,
            operational_protocol: ORDAX_MCP_OPERATIONAL_PROTOCOL,
          }
        : {
            ok: false,
            authenticated: false,
            error: "authentication_required",
            mcp_tool_surface_revision: await currentMcpToolSurfaceRevision(),
            mcp_tool_count: toolNames.length,
            forge_tool_projection: forgeProjection,
          },
      !authenticated,
    );
  }
  if (name === "ordax_profile") {
    const response = await handlers.session(cloneWithAuth(source, new URL("/v3/product/session", source.url).toString(), "GET"));
    const payload = await bodyJson(response);
    const session = payload.session;
    const subjectId = session && typeof session === "object" && !Array.isArray(session)
      ? (session as JsonObject).subject_id
      : null;
    if (!response.ok || payload.ok !== true || typeof subjectId !== "string" || !subjectId.trim()) {
      return textToolResult({ ok: false, error: "profile_unavailable" }, true);
    }
    return textToolResult({ id: subjectId });
  }
  if (name === "ordax_targets") {
    const response = await handlers.targets(cloneWithAuth(source, new URL("/v3/product/targets", source.url).toString(), "GET"));
    const payload = await bodyJson(response);
    const projected = response.ok ? sanitizeTargets(payload) : { ok: false, error: publicErrorCode(payload.error, "targets_unavailable") };
    return textToolResult(projected, projected.ok !== true);
  }
  if (name === "ordax_system_context") {
    if (Object.keys(args).some((key) => key !== "device_id" && key !== "wait_for_completion_ms")
        || (args.device_id !== undefined && !isCanonicalUuid(args.device_id))
        || (Object.hasOwn(args, "wait_for_completion_ms")
          && (typeof args.wait_for_completion_ms !== "number"
            || !Number.isSafeInteger(args.wait_for_completion_ms)
            || args.wait_for_completion_ms < 0 || args.wait_for_completion_ms > 20000))) {
      return textToolResult({ ok: false, error: "system_context_invalid_arguments" }, true);
    }
    const waitMs = typeof args.wait_for_completion_ms === "number" ? args.wait_for_completion_ms : 8000;
    const targetsResponse = await handlers.targets(cloneWithAuth(source, new URL("/v3/product/targets", source.url).toString(), "GET"));
    const rawCatalog = await bodyJson(targetsResponse);
    const projected = targetsResponse.ok
      ? sanitizeTargets(rawCatalog)
      : { ok: false, error: publicErrorCode(rawCatalog.error, "targets_unavailable") };
    if (projected.ok !== true || !Array.isArray(projected.targets)) {
      return textToolResult(projected, true);
    }
    const selection = selectSystemContextTarget(
      projected.targets, typeof args.device_id === "string" ? args.device_id : null);
    if (!selection.ok) return textToolResult({ ok: false, error: selection.error }, true);
    const target = selection.target;
    const plan = planSystemContextSections(rawCatalog, target.device_id);
    const settled = await Promise.all([
      plan.telemetry
        ? dispatchSystemContextRead(source, handlers, target.device_id, SYSTEM_CONTEXT_TELEMETRY_ACTION, waitMs)
          .then((payload) => ["telemetry", extractSystemContextSection(payload)] as const)
        : Promise.resolve(null),
      plan.repositories
        ? dispatchSystemContextRead(source, handlers, target.device_id, SYSTEM_CONTEXT_REPOSITORY_CATALOG_ACTION, waitMs)
          .then((payload) => ["repositories", extractSystemContextSection(payload)] as const)
        : Promise.resolve(null),
      plan.projects
        ? dispatchSystemContextRead(source, handlers, target.device_id, SYSTEM_CONTEXT_PROJECTS_LIST_ACTION, waitMs)
          .then((payload) => ["projects", extractSystemContextSection(payload)] as const)
        : Promise.resolve(null),
    ]);
    const sections: JsonObject = {};
    for (const entry of settled) {
      if (entry) sections[entry[0]] = entry[1];
    }
    return textToolResult({
      ok: true,
      device_id: target.device_id,
      target,
      desktop_session: target.desktop_session ?? null,
      grants: Array.isArray(target.grant_groups) ? target.grant_groups : [],
      ...sections,
      missing: plan.missing,
    });
  }
  if (name === "ordax_action_status") {
    const requestId = typeof args.request_id === "string" ? args.request_id : "";
    if (!requestId) return textToolResult({ ok: false, error: "request_id_required" }, true);
    if (!isCanonicalUuid(requestId)) return textToolResult({ ok: false, error: "product_request_id_invalid" }, true);
    const rawWait = args.wait_for_completion_ms;
    if (Object.hasOwn(args, "wait_for_completion_ms")
      && (typeof rawWait !== "number" || !Number.isSafeInteger(rawWait)
        || rawWait < 0 || rawWait > 20000)) {
      return textToolResult({ ok: false, error: "wait_for_completion_invalid",
        action_dispatched: false }, true);
    }
    if (typeof rawWait === "number" && rawWait > 0) {
      const projected = await waitForAction(source, requestId, rawWait, handlers, false);
      return textToolResult(projected, projected.ok !== true);
    }
    // A direct status lookup is read-only: recover one transient 408/5xx or
    // connection exception, but never enqueue a new action or mask 401/403/404
    // and 429 as a healthy read. The request ID and OAuth client stay exact.
    const response = await readActionStatusWithRecovery(
      source, requestId, handlers, boundedTransientActionStatusRetry(Date.now() + 1000),
      "client_poll",
    );
    if (!response) return textToolResult(unverifiedActionStatus(requestId), true);
    const projected = response.ok ? sanitizeActionPayload(await bodyJson(response), requestId)
      : unverifiedActionStatus(requestId, response.status);
    return textToolResult(projected, projected.ok !== true);
  }
  if (name === "ordax_action_list") {
    const deviceId = args.device_id;
    const pendingOnly = Object.hasOwn(args, "pending_only") ? args.pending_only : false;
    const limit = Object.hasOwn(args, "limit") ? args.limit : 10;
    if (Object.keys(args).some(key => key !== "device_id" && key !== "pending_only" && key !== "limit")
        || !isCanonicalUuid(deviceId) || typeof pendingOnly !== "boolean" || typeof limit !== "number"
        || !Number.isInteger(limit) || limit < 1 || limit > 20) {
      return textToolResult({ ok: false, error: "product_action_history_invalid" }, true);
    }    if (!handlers.listRecentActions) {
      return textToolResult({ ok: false, error: "product_action_history_unavailable" }, true);
    }
    const response = await handlers.listRecentActions({ deviceId, pendingOnly, limit });
    const history = await bodyJson(response);
    if (!response.ok || history.ok !== true) {
      return textToolResult({
        ok: false, error: publicErrorCode(history.error, "product_action_history_unavailable"),
      }, true);
    }
    if (!Array.isArray(history.actions) || history.actions.length > limit
        || !isCanonicalUuid(history.device_id)) {
      return textToolResult({ ok: false, error: "product_action_history_invalid_response" }, true);
    }
    const actions = [];
    for (const action of history.actions) {
      if (!action || typeof action !== "object" || !isCanonicalUuid(action.request_id)
          || action.device_id !== history.device_id
          || !(action.project_id === null || isCanonicalUuid(action.project_id))
          || !isProductActionStatus(action.status)
          || (pendingOnly && !["queued", "leased", "running"].includes(action.status))
          || typeof action.name !== "string" || !/^[a-z][a-z0-9._-]{1,119}$/.test(action.name)
          || !isProductActionErrorCode(action.error_code)
          || typeof action.created_at !== "string" || !Number.isFinite(Date.parse(action.created_at))) {
        return textToolResult({ ok: false, error: "product_action_history_invalid_response" }, true);
      }
      actions.push({
        request_id: action.request_id,
        project_id: action.project_id,
        name: action.name,
        status: action.status,
        error_code: action.error_code,
        created_at: new Date(action.created_at).toISOString(),
        ...(action.error_code === "execution_outcome_unconfirmed"
          ? { execution_outcome: "unconfirmed", retry_safe: false } : {}),
      });
    }
    return textToolResult({
      ok: true, device_id: history.device_id, actions,
      message: "Use ordax_action_status with the original request_id for a verified result. Do not resubmit an uncertain action.",
    });
  }

  const spec = specFor(name);
  if (!spec?.action) return textToolResult({ ok: false, error: "tool_not_found", tool: name }, true);
  const deviceId = typeof args.device_id === "string" ? args.device_id : "";
  const explicitProject = Object.hasOwn(args, "project");
  // Only omission selects device mode. Explicit invalid/null/empty input is
  // never silently downgraded to broader device authority.
  if (spec.projectOptional && explicitProject
      && (typeof args.project !== "string" || !/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(args.project))) {
    return textToolResult({ ok: false, error: "project_invalid", action_dispatched: false }, true);
  }
  const project = (spec.projectRequired || spec.projectOptional) && typeof args.project === "string" ? args.project : null;
  const selectedCapability = spec.projectOptional && !explicitProject
    ? deviceBlenderAction(spec.action) : spec.action;
  if (!selectedCapability) return textToolResult({ ok: false, error: "tool_not_found" }, true);
  // A supplied but invalid Space must never be silently converted into
  // an unscoped action. The canonical Product authority still decides whether
  // the exact UUID is granted; the MCP boundary only validates the input.
  if (Object.prototype.hasOwnProperty.call(args, "space_id") && !isCanonicalUuid(args.space_id)) {
    return textToolResult({ ok: false, error: "space_id_invalid" }, true);
  }
  const spaceId = typeof args.space_id === "string" ? args.space_id : null;
  // MCP schemas are advisory to callers. Enforce the exact integer wire
  // contract before dispatch; a string/null/boolean, fraction or out-of-range
  // value must not silently become an eight-second status-polling workload.
  const rawWait = args.wait_for_completion_ms;
  if (Object.hasOwn(args, "wait_for_completion_ms")
      && (typeof rawWait !== "number" || !Number.isSafeInteger(rawWait)
        || rawWait < 0 || rawWait > 20000)) {
    return textToolResult({ ok: false, error: "wait_for_completion_invalid",
      action_dispatched: false }, true);
  }
  // Explicit waits preserve the prior one-call UX. Shells default to an
  // immediate acknowledged receipt so the gateway does not monopolize
  // upstream MCP request slots with status polling while other chats send
  // independent commands. Read-only tools retain their eight-second default.
  const waitMs = typeof rawWait === "number" ? rawWait
    : FAST_ACK_ACTIONS.has(spec.action) ? 0 : 8000;
  const actionArgs: JsonObject = {};
  for (const [key, value] of Object.entries(args)) {
    if (!["device_id", "project", "space_id", "wait_for_completion_ms"].includes(key)) actionArgs[key] = value;
  }
  const createRequest = cloneWithAuth(source, new URL("/v3/product/actions", source.url).toString(), "POST", {
    device_id: deviceId,
    space_id: spaceId,
    action: selectedCapability,
    project,
    arguments: actionArgs,
  });
  const created = await handlers.createAction(createRequest, retryDigest);
  const createdPayload = await bodyJson(created);
  if (!created.ok) {
    if (createdPayload.error === "central_session_unavailable") {
      // This is a PostgreSQL/Hyperdrive availability failure, not missing
      // authorization. Do not issue Owner prompts, enqueue or retry in a hot loop.
      return textToolResult({
        ok: false,
        error: "central_session_unavailable",
        retryable: true,
        retry_after_seconds: 300,
        action_dispatched: false,
        required_action: "restore_platform_postgres_connection",
      }, true);
    }
    if (createdPayload.error === "central_device_offline"
      || createdPayload.error === "central_device_runtime_not_ready"
      || createdPayload.error === "central_session_pending") {
      const offline = createdPayload.error === "central_device_offline";
      const runtimeMissing = createdPayload.error === "central_device_runtime_not_ready";
      return textToolResult({
        ok: false,
        error: createdPayload.error,
        retryable: true,
        action_dispatched: false,
        required_action: offline ? "reconnect_authorized_device_runtime"
          : runtimeMissing ? "start_or_restore_authorized_product_action_runtime"
          : "wait_for_device_session_confirmation",
      }, true);
    }
    if (createdPayload.error === "central_session_owner_selection_required") {
      // The Owner must confirm the exact challenge through a separately
      // authenticated first-party session. A user reply in the chat is a
      // preference, not authority to bind, change grants or dispatch actions.
      // Reuse OAuth-scoped ordax_targets instead of duplicating grant logic.
      let options: JsonObject[] = [];
      if (allowedTools.has("ordax_targets")) {
        try {
          const listing = await handlers.targets(cloneWithAuth(source,
            new URL("/v3/product/targets", source.url).toString(), "GET"));
          if (listing.ok) {
            const catalog = await bodyJson(listing);
            const routing = catalog.client_device_routing;
            if (routing && typeof routing === "object" && !Array.isArray(routing)) {
              const snapshot = routing as JsonObject;
              if (snapshot.state === "multiple_action_grant_candidates"
                  && Array.isArray(snapshot.options)
                  && snapshot.options.length >= 2 && snapshot.options.length <= 20
                  && snapshot.options.every((item: unknown) => {
                    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
                    const entry = item as JsonObject;
                    return isCanonicalUuid(entry.device_id)
                      && typeof entry.display_name === "string"
                      && entry.display_name.length <= 128
                      && !/[\x00-\x1f]/.test(entry.display_name)
                      && (entry.reported_online === true || entry.reported_online === false
                        || entry.reported_online === null)
                      && entry.target_type === "ordax_runtime_endpoint";
                  })) options = snapshot.options as JsonObject[];
            }
          }
        } catch { /* Optional UI hint never changes the authorization decision. */ }
      }
      // Awaiting consent is a fulfilled tool interaction, NOT a completed
      // device action. Do not emit an MCP error that host clients reclassify
      // as INVALID_ARGUMENT. The response still explicitly denies dispatch.
      return textToolResult({
        ok: false, error: "central_session_owner_selection_required",
        ...(isCanonicalUuid(createdPayload.challenge_id)
          ? { challenge_id: createdPayload.challenge_id } : {}),
        required_action: "ask_user_to_choose_then_confirm_in_authenticated_ordax_owner",
        question: "Qual dispositivo ou instalacao OrdaX deseja acessar nesta conversa?",
        ...(options.length ? { device_options: options } : {}),
        owner_confirmation_required: true,
        selection_location: "ordax_owner",
        selection_scope: "this_conversation_only",
        choices_are_authority: false,
        action_dispatched: false, attested: false,
      }, false);
    }
    if ((spec.projectRequired || (spec.projectOptional && explicitProject)) && createdPayload.error === "product_project_scope_not_found") {
      // A missing Owner-managed Space/project/repository/device association
      // precedes grant evaluation. Never suggest a Windows global grant,
      // fabricate a project ID, or surface private repository metadata.
      return textToolResult({
        ok: false,
        error: "product_project_scope_not_found",
        setup_required: "space_project_repository_device_binding",
        owner_action: "register_project_and_device_in_ordax_owner",
      }, true);
    }
    if (createdPayload.error === "product_mcp_app_not_connected") {
      return textToolResult({ ok:false, error:"product_mcp_app_not_connected", owner_action:"reconnect_mcp_app" }, true);
    }
    if (createdPayload.error === "product_grant_not_resolved") {
      const hint = authorizationHintForAction(selectedCapability);
      return textToolResult({ ok: false, error: "product_grant_not_resolved", ...hint }, true);
    }
    return textToolResult({ ok: false, error: publicErrorCode(createdPayload.error, "product_action_unavailable") }, true);
  }
  const requestId = typeof createdPayload.request_id === "string" ? createdPayload.request_id : "";
  if (createdPayload.ok !== true || !isCanonicalUuid(requestId)) {
    // Do not publish a fake continuation token: the Product queue only
    // creates UUID receipts. An invalid ACK is not a successful enqueue.
    return textToolResult({ ok: false, error: "product_request_id_missing" }, true);
  }
  if (waitMs === 0 && createdPayload.status === "queued") {
    // PostgreSQL has already committed the queue receipt, including the exact
    // request ID. A zero-wait caller needs no second SQL query just to
    // rediscover that same queued state. All other/unknown states still use
    // the canonical status read, never a guessed completion result.
    return textToolResult({
      ok: true, pending: true, request_id: requestId,
      action: { name: spec.action, status: "queued" },
      message: pendingActionMessage("queued"),
    });
  }
  // A current handler echoes the validated destination so the advisory wake
  // follows the committed target rather than the conversation's first device.
  // Legacy ACKs without this field retain the gateway-attested wake hint;
  // this is only a latency hint, never routing or authorization authority.
  const confirmedTarget = typeof createdPayload.device_id === "string"
    ? (isCanonicalUuid(createdPayload.device_id)
      && createdPayload.device_id.toLowerCase() === deviceId.toLowerCase()
      ? createdPayload.device_id.toLowerCase() : undefined)
    : handlers.verifiedActionDeviceId;
  const finalPayload = await waitForAction(
    source, requestId, waitMs, { ...handlers, verifiedActionDeviceId: confirmedTarget },
    true, createdPayload.status === "queued",
  );
  const action = finalPayload.action;
  const failed = finalPayload.ok === false || Boolean(action && typeof action === "object" && !Array.isArray(action) && String((action as JsonObject).status ?? "") !== "succeeded" && !finalPayload.pending);
  return textToolResult(finalPayload, failed);
}

async function recordSuccessfulToolCall(
  handlers: OrdaxMcpHandlers,
  sessionPayload: JsonObject,
  requestId: unknown,
  toolName: string,
  args: JsonObject,
  verifiedRetryDigest: string | null,
): Promise<void> {
  if (!handlers.recordUsage || !handlers.usageFingerprintKey || handlers.usageFingerprintKey.length < 32
      || !(typeof requestId === "string" || typeof requestId === "number")) return;
  const session = sessionPayload.session;
  if (!session || typeof session !== "object" || Array.isArray(session)) return;
  const ownerUserId = (session as JsonObject).subject_id;
  const clientId = (session as JsonObject).client_id;
  if (!isCanonicalUuid(ownerUserId) || !isCanonicalUuid(clientId)) return;

  try {
    // A JSON-RPC id can be reused by the same OAuth client in different
    // ChatGPT conversations. Its HMAC alone would silently undercount those
    // distinct calls. The existing gateway-derived retry digest already binds
    // the verified OAuth client, verified MCP session marker and exact RPC id.
    // Scope shadow usage to that correlation without persisting the marker.
    // Without a valid session marker, retain the legacy conservative fallback:
    // that caller cannot promise perfect cross-conversation deduplication.
    const fingerprintInput = JSON.stringify({
      version: "ordax-mcp-usage-fingerprint-v2",
      id: requestId, tool: toolName, arguments: args,
      ...(verifiedRetryDigest ? { retry_correlation: verifiedRetryDigest } : {}),
    });
    if (typeof fingerprintInput !== "string") return;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(handlers.usageFingerprintKey),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(fingerprintInput));
    const requestFingerprint = Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("");
    await handlers.recordUsage({ ownerUserId, clientId, toolName, requestFingerprint });
  } catch {
    // Metering is observational and cannot turn a completed device action into
    // a user-visible failure or cause a client to retry a successful action.
    console.error(JSON.stringify({ event: "product_mcp_usage_meter_write_failed" }));
  }
}

/** Shared upper bound for both MCP pre-routing and JSON-RPC parsing. */
export const MAX_MCP_REQUEST_BYTES = 1024 * 1024;

/** Correlation ID must be safe to echo and usable for action completion.
 * JSON-RPC notifications must never enqueue side-effecting tools. */
function validRpcRequestId(value: unknown): value is string | number {
  return (typeof value === "string" && value.length > 0 && value.length <= 256)
    || (typeof value === "number" && Number.isSafeInteger(value));
}

/** The single structural tools/call envelope validator. Both the gateway's
 * pre-routing/session bootstrap and the JSON-RPC dispatcher must agree before
 * any authenticated session challenge, device resolution or action dispatch.
 * Policy for named tools/permissions remains in the dispatcher/SQL authority. */
export function validMcpToolCallEnvelope(value: unknown): value is JsonObject & {
  id: string | number;
  params: JsonObject;
} {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const body = value as JsonObject;
  if (body.jsonrpc !== "2.0" || body.method !== "tools/call"
    || !validRpcRequestId(body.id)) return false;
  const params = body.params;
  if (!params || typeof params !== "object" || Array.isArray(params)) return false;
  const args = (params as JsonObject).arguments;
  return args === undefined || (args !== null && typeof args === "object" && !Array.isArray(args));
}

export async function handleOrdaxMcp(
  request: Request,
  handlers: OrdaxMcpHandlers,
  allowedTools?: ReadonlySet<string>,
  context?: { waitUntil(promise: Promise<unknown>): void },
  /** Gateway-supplied Forge App projection. Absent for callers without a
   * Forge projection (relay/lab); tools/list and ordax_session still agree
   * because both read the same resolved catalog. */
  resolveProjectedTools?: ResolveProjectedMcpTools,
): Promise<Response> {
  if (request.method === "GET") return new Response(null, { status: 405, headers: { allow: "POST" } });
  if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "GET, POST" } });

  let sessionProbe: Response;
  try { sessionProbe = await handlers.session(cloneWithAuth(request, new URL("/v3/product/session", request.url).toString(), "GET")); }
  catch { return responseJson({ ok: false, error: "product_session_unavailable" }, 503); }
  if (!sessionProbe.ok) {
    const headers = new Headers(sessionProbe.headers);
    headers.set("www-authenticate", `Bearer resource_metadata="${new URL("/.well-known/oauth-protected-resource", request.url).toString()}"`);
    return new Response(sessionProbe.body, { status: sessionProbe.status, headers });
  }
  const sessionPayload = await bodyJson(sessionProbe);
  if (sessionPayload.ok !== true) return responseJson({ ok: false, error: "product_session_invalid_response" }, 503);

  let message: JsonObject;
  try {
    const raw = await readBoundedJsonObject(request, MAX_MCP_REQUEST_BYTES);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("invalid");
    message = raw as JsonObject;
  } catch {
    return rpcError(null, -32700, "Parse error");
  }
  if (message.jsonrpc !== "2.0" || typeof message.method !== "string") return rpcError(null, -32600, "Invalid Request");
  const id = message.id;
  const method = message.method;
  if (method === "notifications/initialized" && id === undefined) return new Response(null, { status: 202 });
  // Only notifications are one-way. Every request, especially tools/call, must
  // carry a safe correlation ID so no device operation loses its reply identity.
  if (!validRpcRequestId(id) || method === "notifications/initialized") {
    return rpcError(null, -32600, "Invalid Request");
  }
  if (method === "ping") return rpcResult(id, {});
  if (method === "initialize") {
    const response = rpcResult(id, {
      protocolVersion: "2025-06-18",
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "OrdaX Platform", version: "0.5.0" },
      instructions: ORDAX_MCP_INSTRUCTIONS,
    });
    // Issue a standard MCP session ID for non-OpenAI clients. It is used only
    // for retry correlation; OAuth identity and Owner grants authorize actions.
    const suppliedSessionId = request.headers.get("Mcp-Session-Id");
    const sessionId = typeof suppliedSessionId === "string"
      && suppliedSessionId.length >= 1 && suppliedSessionId.length <= 256
      && /^[\x21-\x7e]+$/.test(suppliedSessionId)
      ? suppliedSessionId : crypto.randomUUID();
    response.headers.set("Mcp-Session-Id", sessionId);
    response.headers.set("Mcp-Protocol-Version", "2025-06-18");
    return response;
  }
  if (method === "tools/list") {
    const catalog = await resolveExposedCatalog(id, allowedTools, resolveProjectedTools);
    if (catalog instanceof Response) return catalog;
    const params = message.params;
    if (params !== undefined && (typeof params !== "object" || Array.isArray(params))) {
      return rpcError(id, -32602, "Invalid params");
    }
    // Paginate the resolved catalog (Product + Forge projection), so both
    // views stay identical: same definitions, same order, same cursor.
    const page = listToolsPage(catalog.definitions, (params ?? {}) as JsonObject);
    if (!page) return rpcError(id, -32602, "Invalid params");
    return rpcResult(id, page);
  }
  if (method === "tools/call") {
    if (!validMcpToolCallEnvelope(message)) return rpcError(id, -32602, "Invalid params");
    const params = message.params;
    const name = typeof params.name === "string" ? String(params.name) : "";
    const args = (params.arguments ?? {}) as JsonObject;
    if (!specFor(name) || (allowedTools && !allowedTools.has(name))) return rpcError(id, -32601, "Tool not found", { tool: name, surface: "product-mcp-direct", hint: "refresh the MCP catalog (tools/list) and verify the tool is granted for this client" });
    // Only the session tool reads the catalog. Other calls never pay for the
    // Forge projection fetch and never fail on its unavailability.
    let catalog: ResolvedMcpCatalog | undefined;
    if (name === "ordax_session") {
      const resolved = await resolveExposedCatalog(id, allowedTools, resolveProjectedTools);
      if (resolved instanceof Response) return resolved;
      catalog = resolved;
    }
    try {
      const retryDigest = await verifiedMcpRetryDigest(
        sessionPayload, id, params,
        request.headers.get("Mcp-Session-Id"),
      );
      const result = await callTool(request, name, args, handlers, allowedTools, retryDigest, catalog);
      if (result.isError !== true && result.structuredContent?.ok !== false && handlers.recordUsage) {
        // Shadow-only accounting records actual successful tools, never an
        // Owner-selection prompt (ok:false with isError:false). A slow write
        // must not delay a successful MCP answer or duplicate an action retry.
        const usage = recordSuccessfulToolCall(handlers, sessionPayload, id, name, args, retryDigest);
        if (context) {
          try {
            context.waitUntil(usage);
          } catch {
            // Preserve the original awaited behavior for an invalid Worker
            // execution context: do not silently drop an accounting attempt.
            await usage;
          }
        } else {
          // Direct/test callers without Worker context retain legacy ordering.
          await usage;
        }
      }
      return rpcResult(id, result);
    } catch {
      return rpcResult(id, textToolResult({ ok: false, error: "ordax_mcp_internal_error" }, true));
    }
  }
  return rpcError(id, -32601, "Method not found");
}

