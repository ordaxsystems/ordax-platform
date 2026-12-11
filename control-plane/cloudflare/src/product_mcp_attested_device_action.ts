import { runtimeCapabilityAvailability } from "./product_runtime_capability_availability.ts";
/**
 * Attested Product-MCP -> canonical device action enqueue boundary.
 *
 * The model may request only capabilities explicitly published by the Product
 * MCP. A Runtime-attested session establishes the signed Owner/client context;
 * the explicit device_id selects a destination only within that Owner account.
 * Current per-device PostgreSQL grants are re-resolved before every enqueue,
 * and the canonical enqueue RPC rechecks device ownership, capability and mode.
 */
import {
  authenticateProductMcpClientRequest,
  type ProductAuthEnv,
  type VerifiedProductMcpClient,
} from "./product_auth.ts";
import {
  enqueueProductAction,
  listCanonicalProductTargets,
  ProductPostgresError,
  type ProductActionEnqueueResult,
  type ProductPostgresEnv,
} from "./product_postgres_store.ts";
import {
  CLIPBOARD_COMPUTER_CONTROL_MODE,
  FILESYSTEM_COMPUTER_CONTROL_MODE,
  TEXT_EDIT_COMPUTER_CONTROL_MODE,
  INTERACTIVE_COMPUTER_CONTROL_MODE,
  OBSERVE_COMPUTER_CONTROL_MODE,
  PROCESS_COMPUTER_CONTROL_MODE,
  OWNER_DEVICE_COMPUTER_GRANT_PROFILES,
  NATIVE_SURFACE_DEVICE_ACTIONS,
  NATIVE_INTELLIGENCE_DEVICE_ACTIONS,
  APP_INTELLIGENCE_DEVICE_ACTIONS,
  DEVICE_BLENDER_ACTIONS,
  DEVICE_SYSTEM_METRICS_ACTIONS,
  USB_MEDIA_DEVICE_ACTIONS,
} from "./product_action_scope.ts";
import { validAttestedBlenderActionArguments } from "./product_mcp_attested_project_action.ts";
import { productCapabilityAccessMode } from "./product_owner_grant_profiles.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { canonicalDesktopSession, desktopSessionFresh } from "./product_desktop_session.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import { validMissionProcessListQuery } from "./product_mcp_mission_list_query.ts";

type Env = ProductAuthEnv & ProductPostgresEnv;
type Json = Record<string, unknown>;

export type AttestedMcpDevice = Readonly<{
  ownerUserId: string;
  clientId: string;
  deviceId: string | null;
}>;

type Dependencies = Readonly<{
  authenticate?: (request: Request, env: ProductAuthEnv) => Promise<VerifiedProductMcpClient>;
  listTargets?: typeof listCanonicalProductTargets;
  enqueue?: typeof enqueueProductAction;
  /** Supplied only by Worker waitUntil; no model or HTTP input controls it. */
  scheduleWake?: (wake: Promise<void>) => void;
  now?: () => number;
  operationId?: () => string;
}>;

const QUEUE_TTL_MS = 2 * 60 * 1000;
const ACTIVE_STATUSES = new Set(["queued", "leased", "running", "succeeded", "failed", "cancelled", "expired"]);
const FULL_COMPUTER_CONTROL_MODE = "full-computer-control";
const OBSERVE_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[OBSERVE_COMPUTER_CONTROL_MODE]);
const INTERACTIVE_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[INTERACTIVE_COMPUTER_CONTROL_MODE]);
const FILESYSTEM_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[FILESYSTEM_COMPUTER_CONTROL_MODE]);
const TEXT_EDIT_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[TEXT_EDIT_COMPUTER_CONTROL_MODE]);
const CLIPBOARD_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[CLIPBOARD_COMPUTER_CONTROL_MODE]);
const PROCESS_ACTIONS = new Set<string>(OWNER_DEVICE_COMPUTER_GRANT_PROFILES[PROCESS_COMPUTER_CONTROL_MODE]);
const ATTESTED_FILESYSTEM_READ_ACTIONS = new Set([
  "computer.file_stat",
  "computer.directory_list",
  "computer.text_read",
  "computer.text_read_batch",
  "computer.transfer_status",
  "computer.search",
]);
const ATTESTED_FILESYSTEM_WRITE_ACTIONS = new Set([
  "computer.text_write", "computer.text_patch",
  "computer.transfer_begin", "computer.transfer_chunk",
  "computer.transfer_commit", "computer.transfer_abort",
  "computer.directory_create", "computer.path_move", "computer.path_remove",
]);
const ATTESTED_CLIPBOARD_ACTIONS = new Set(["computer.clipboard_read", "computer.clipboard_write"]);
const ATTESTED_PROCESS_MUTATION_ACTIONS = new Set(["computer.terminate_process"]);
const ATTESTED_TERMINAL_ACTIONS = new Set(["computer.terminal_exec"]);
const ATTESTED_DEVICE_PROCESS_ACTIONS = new Set(["computer.process_start", "computer.process_status", "computer.process_list", "computer.process_logs", "computer.process_write_stdin", "computer.process_stop"]);
export const ATTESTED_MCP_DEVICE_ACTIONS: ReadonlySet<string> = new Set([
  ...USB_MEDIA_DEVICE_ACTIONS,
  ...DEVICE_SYSTEM_METRICS_ACTIONS,
  "forge.app_read",
  ...NATIVE_SURFACE_DEVICE_ACTIONS,
  ...NATIVE_INTELLIGENCE_DEVICE_ACTIONS,
  ...APP_INTELLIGENCE_DEVICE_ACTIONS,
  ...DEVICE_BLENDER_ACTIONS,
  ...OBSERVE_ACTIONS,
  ...INTERACTIVE_ACTIONS,
  ...ATTESTED_FILESYSTEM_READ_ACTIONS,
  ...ATTESTED_FILESYSTEM_WRITE_ACTIONS,
  ...ATTESTED_CLIPBOARD_ACTIONS,
  ...ATTESTED_PROCESS_MUTATION_ACTIONS,
  ...ATTESTED_TERMINAL_ACTIONS,
  ...ATTESTED_DEVICE_PROCESS_ACTIONS,
]);

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

function isRecord(value: unknown): value is Json {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validAttestedDevice(value: AttestedMcpDevice | null): value is AttestedMcpDevice {
  return Boolean(value)
    && isCanonicalUuid(value!.ownerUserId)
    && (value!.deviceId === null || isCanonicalUuid(value!.deviceId))
    && /^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(value!.clientId);
}

function requiredProfile(action: string): string | null {
  if (DEVICE_BLENDER_ACTIONS.has(action)) return "device-blender-control";
  if (USB_MEDIA_DEVICE_ACTIONS.has(action)) return "usb-media-read";
  if (DEVICE_SYSTEM_METRICS_ACTIONS.has(action)) return "device-system-metrics-read";
  if (APP_INTELLIGENCE_DEVICE_ACTIONS.has(action)) return "app-intelligence-read";
  if (action === "forge.app_read") return "forge-app-read";
  if (action === "ordax.surface.status") return "ordax-surface-read";
  if (action === "ordax.surface.open") return "ordax-surface-control";
  if (NATIVE_INTELLIGENCE_DEVICE_ACTIONS.has(action)) return "ordax-intelligence-consult";
  if (action === "computer.terminal_exec") return "device-native-terminal";
  if (ATTESTED_DEVICE_PROCESS_ACTIONS.has(action)) return "device-native-process";
  if (OBSERVE_ACTIONS.has(action)) return OBSERVE_COMPUTER_CONTROL_MODE;
  if (INTERACTIVE_ACTIONS.has(action)) return INTERACTIVE_COMPUTER_CONTROL_MODE;
  if (action === "computer.directory_create" || action === "computer.path_move"
    || action === "computer.path_remove") return FILESYSTEM_COMPUTER_CONTROL_MODE;
  if (TEXT_EDIT_ACTIONS.has(action)) return TEXT_EDIT_COMPUTER_CONTROL_MODE;
  if (ATTESTED_FILESYSTEM_READ_ACTIONS.has(action) && FILESYSTEM_ACTIONS.has(action)) {
    return FILESYSTEM_COMPUTER_CONTROL_MODE;
  }
  if (ATTESTED_CLIPBOARD_ACTIONS.has(action) && CLIPBOARD_ACTIONS.has(action)) {
    return CLIPBOARD_COMPUTER_CONTROL_MODE;
  }
  if (ATTESTED_PROCESS_MUTATION_ACTIONS.has(action) && PROCESS_ACTIONS.has(action)) {
    return PROCESS_COMPUTER_CONTROL_MODE;
  }
  return null;
}
function grantRequired(action: string): Response {
  // OAuth has already authenticated this client. A denial here is an exact
  // missing capability grant, never evidence that the MCP app is disconnected.
  // The required profile is information only: it never authorizes the call,
  // and the canonical enqueue RPC rechecks the stored grant before dispatch.
  const profile = requiredProfile(action);
  return json({ ok: false, error: "product_grant_not_resolved",
    ...(profile ? { required_profile: profile } : {}),
    owner_action: "authorize_in_ordax_owner_permissions",
    action_dispatched: false }, 403);
}

function keysOnly(value: Json, allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return Object.keys(value).every((key) => allowedSet.has(key));
}

function boundedInteger(value: unknown, min: number, max: number): boolean {
  return Number.isInteger(value) && Number(value) >= min && Number(value) <= max;
}

function boundedString(value: unknown, max: number, allowEmpty = false): value is string {
  return typeof value === "string"
    && (allowEmpty || value.length > 0)
    && value.length <= max
    && !/[\x00\x7f]/u.test(value);
}

function validButton(value: unknown): boolean {
  return value === undefined || value === "left" || value === "right" || value === "middle";
}

/** Strict argument allowlist for the published attested device tranche. */
export function validAttestedDeviceActionArguments(action: string, value: unknown): value is Json {
  if (!ATTESTED_MCP_DEVICE_ACTIONS.has(action) || !isRecord(value)) return false;
  if (DEVICE_BLENDER_ACTIONS.has(action)) {
    return validAttestedBlenderActionArguments(action.replace("computer.blender_", "blender.live_"), value);
  }
  const keys = Object.keys(value);
  if (action === "usb.list") return keys.length === 0;
  if (action === "usb.inspect") return keysOnly(value, ["disk_number", "serial"])
    && boundedInteger(value.disk_number, 0, 999)
    && typeof value.serial === "string"
    && /^[A-Za-z0-9_-]{4,64}$/.test(value.serial);
  if (action === "forge.app_read" || action === "ordax.surface.status") return keys.length === 0;
  if (action === "ordax.intelligence.respond") return keysOnly(value, ["prompt", "intent", "maxTokens"])
    && boundedString(value.prompt, 32000)
    && (value.intent === undefined || ["ask", "explain", "summarize", "diagnose"].includes(value.intent as string))
    && (value.maxTokens === undefined || boundedInteger(value.maxTokens, 1, 2048));
  if (action === "ordax.surface.open") return keysOnly(value, ["appId"])
    && ["account", "settings", "system", "store"].includes(value.appId as string);
  if (action === "intelligence.app_catalog") return keys.length === 0;
  if (action === "intelligence.app_detail") return keysOnly(value, ["app_id"])
    && boundedString(value.app_id, 4096);

  if (["computer.access_status", "computer.active_window", "computer.screen_info"].includes(action)) {
    return keys.length === 0;
  }
  if (action === "computer.windows") {
    return keysOnly(value, ["max_items"])
      && (value.max_items === undefined || boundedInteger(value.max_items, 1, 500));
  }
  if (action === "computer.processes") {
    return keysOnly(value, ["query", "max_items"])
      && (value.query === undefined || boundedString(value.query, 256, true))
      && (value.max_items === undefined || boundedInteger(value.max_items, 1, 1000));
  }
  if (action === "computer.screenshot") {
    // Shape only: the Runtime owns the semantic rule that mode "window"
    // requires a handle (window_handle_required) and decides minimized
    // behaviour (window_minimized_not_capturable). The gateway must not
    // enforce a second copy of that rule.
    return keysOnly(value, ["mode", "include_preview", "handle", "expected_pid"])
      && (value.mode === undefined || value.mode === "desktop" || value.mode === "active_window" || value.mode === "window")
      && (value.include_preview === undefined || typeof value.include_preview === "boolean")
      && (value.handle === undefined || (typeof value.handle === "string" && /^0x[0-9a-fA-F]{1,16}$/.test(value.handle)))
      && (value.expected_pid === undefined || boundedInteger(value.expected_pid, 1, 4_294_967_295));
  }
  if (action === "computer.clipboard_read") {
    return keysOnly(value, ["max_bytes"])
      && (value.max_bytes === undefined || boundedInteger(value.max_bytes, 1, 1_048_576));
  }
  if (action === "computer.clipboard_write") {
    return keysOnly(value, ["text"])
      && boundedString(value.text, 8192, true)
      && new TextEncoder().encode(value.text).byteLength <= 8192;
  }
  if (action === "computer.terminate_process") {
    return keysOnly(value, ["pid", "expected_name", "force", "tree"])
      && boundedInteger(value.pid, 1, 2_147_483_647)
      && boundedString(value.expected_name, 260)
      && (value.force === undefined || typeof value.force === "boolean")
      && (value.tree === undefined || typeof value.tree === "boolean");
  }
  if (action === "computer.terminal_exec") {
    if (!keysOnly(value, ["argv", "command", "shell", "cwd", "timeout_seconds", "env"])) return false;
    if (value.cwd !== undefined && !boundedString(value.cwd, 4096)) return false;
    if (value.timeout_seconds !== undefined && !boundedInteger(value.timeout_seconds, 1, 1800)) return false;
    if (value.shell !== undefined && typeof value.shell !== "boolean") return false;
    if (value.env !== undefined) {
      if (!isRecord(value.env) || Object.keys(value.env).length > 64
        || !Object.entries(value.env).every(([key, val]) => key.length > 0 && key.length <= 128
          && !/[=\x00]/u.test(key) && (typeof val === "string" || typeof val === "number" || typeof val === "boolean")
          && (typeof val !== "number" || Number.isFinite(val))
          && String(val).length <= 8192 && !String(val).includes("\x00"))) return false;
    }
    if (value.argv !== undefined) return value.command === undefined && value.shell !== true
      && Array.isArray(value.argv) && value.argv.length >= 1 && value.argv.length <= 256
      && value.argv.every((arg: unknown) => boundedString(arg, 8192));
    return value.shell === true && boundedString(value.command, 32768);
  }
  if (ATTESTED_DEVICE_PROCESS_ACTIONS.has(action)) {
    const identifierValid = isCanonicalUuid(value.process_id);
    if (action === "computer.process_list") return validMissionProcessListQuery(value);
    if (action === "computer.process_status" || action === "computer.process_stop")
      return keysOnly(value, ["process_id"]) && identifierValid;
    if (action === "computer.process_logs")
      return keysOnly(value, ["process_id", "max_bytes"]) && identifierValid
        && (value.max_bytes === undefined || boundedInteger(value.max_bytes, 1024, 262144));
    if (action === "computer.process_write_stdin")
      return keysOnly(value, ["process_id", "text", "newline"]) && identifierValid
        && boundedString(value.text, 65536, true)
        && new TextEncoder().encode(value.text).byteLength <= 65536
        && (value.newline === undefined || typeof value.newline === "boolean");
    if (!keysOnly(value, ["argv", "cwd", "env", "wait_seconds"])) return false;
    if (!Array.isArray(value.argv) || value.argv.length < 1 || value.argv.length > 128
      || !value.argv.every((item: unknown) => boundedString(item, 8192))) return false;
    if (value.cwd !== undefined && !boundedString(value.cwd, 4096)) return false;
    if (value.wait_seconds !== undefined && (typeof value.wait_seconds !== "number"
      || !Number.isFinite(value.wait_seconds) || value.wait_seconds < 0.1 || value.wait_seconds > 5)) return false;
    if (value.env !== undefined && (!isRecord(value.env) || Object.keys(value.env).length > 64
      || !Object.entries(value.env).every(([key, val]) => key.length > 0 && key.length <= 128
        && !/[=\x00]/u.test(key) && typeof val === "string" && val.length <= 8192
        && !val.includes("\x00")))) return false;
    return true;
  }
  if (action === "computer.file_stat") {
    return keysOnly(value, ["path"]) && boundedString(value.path, 4096);
  }
  if (action === "computer.directory_list") {
    return keysOnly(value, ["path", "max_depth", "max_entries", "include_hidden"])
      && boundedString(value.path, 4096)
      && (value.max_depth === undefined || boundedInteger(value.max_depth, 1, 12))
      && (value.max_entries === undefined || boundedInteger(value.max_entries, 1, 5000))
      && (value.include_hidden === undefined || typeof value.include_hidden === "boolean");
  }
  if (action === "computer.system_metrics") {
    return keys.length === 0;
  }
  if (action === "computer.text_read_batch") {
    // Same files, same read mode, same local access policy as computer_text_read;
    // only the call count is batched. Bounds mirror project_read_batch.
    return keysOnly(value, ["paths", "max_total_bytes"])
      && Array.isArray(value.paths) && value.paths.length >= 1 && value.paths.length <= 16
      && value.paths.every((item: unknown) => boundedString(item, 4096))
      && (value.max_total_bytes === undefined
        || boundedInteger(value.max_total_bytes, 65536, 786432));
  }
  if (action === "computer.text_read") {
    return keysOnly(value, ["path", "start_line", "end_line"])
      && boundedString(value.path, 4096)
      && (value.start_line === undefined || boundedInteger(value.start_line, 1, 10_000_000))
      && (value.end_line === undefined || boundedInteger(value.end_line, 1, 10_000_000))
      && (value.start_line === undefined || value.end_line === undefined || Number(value.end_line) >= Number(value.start_line));
  }
  if (action === "computer.directory_create") {
    return keysOnly(value, ["path", "parents"])
      && boundedString(value.path, 4096)
      && (value.parents === undefined || typeof value.parents === "boolean");
  }
  if (action === "computer.path_move") {
    return keysOnly(value, ["source", "destination", "overwrite", "expected_sha256"])
      && boundedString(value.source, 4096) && boundedString(value.destination, 4096)
      && value.source !== value.destination
      && (value.overwrite === undefined || typeof value.overwrite === "boolean")
      && (value.expected_sha256 === undefined
        || (typeof value.expected_sha256 === "string" && /^[0-9a-f]{64}$/.test(value.expected_sha256)));
  }
  if (action === "computer.path_remove") {
    return keysOnly(value, ["path", "recursive", "expected_sha256"])
      && boundedString(value.path, 4096)
      && (value.recursive === undefined || typeof value.recursive === "boolean")
      && (value.expected_sha256 === undefined
        || (typeof value.expected_sha256 === "string" && /^[0-9a-f]{64}$/.test(value.expected_sha256)));
  }
  if (action === "computer.transfer_begin") {
    const digest = typeof value.sha256 === "string" && /^[a-f0-9]{64}$/.test(value.sha256);
    const expected = typeof value.expected_sha256 === "string"
      && /^[a-f0-9]{64}$/.test(value.expected_sha256);
    return keysOnly(value, ["path", "size_bytes", "sha256", "expected_sha256", "create"])
      && boundedString(value.path, 4096)
      && boundedInteger(value.size_bytes, 0, 32 * 1024 * 1024)
      && digest
      && (value.expected_sha256 === undefined || expected)
      && (value.create === undefined || typeof value.create === "boolean")
      && (expected || value.create === true);
  }
  if (action === "computer.transfer_chunk") {
    const encoded = typeof value.data_base64 === "string"
      && value.data_base64.length >= 4 && value.data_base64.length <= 65536
      && value.data_base64.length % 4 === 0
      && /^[A-Za-z0-9+/]+={0,2}$/.test(value.data_base64);
    const plain = typeof value.text_utf8 === "string"
      && value.text_utf8.length > 0 && value.text_utf8.length <= 32768
      && new TextEncoder().encode(value.text_utf8).byteLength <= 48 * 1024;
    return keysOnly(value, ["transfer_id", "offset", "data_base64", "text_utf8"])
      && typeof value.transfer_id === "string" && /^[a-f0-9]{32}$/.test(value.transfer_id)
      && boundedInteger(value.offset, 0, 32 * 1024 * 1024)
      && ((encoded && value.text_utf8 === undefined)
        || (plain && value.data_base64 === undefined));
  }
  if (action === "computer.transfer_status" || action === "computer.transfer_commit"
    || action === "computer.transfer_abort") {
    return keysOnly(value, ["transfer_id"]) && typeof value.transfer_id === "string"
      && /^[a-f0-9]{32}$/.test(value.transfer_id);
  }
  if (action === "computer.text_write") {
    const hash = typeof value.expected_sha256 === "string"
      && /^[0-9a-f]{64}$/.test(value.expected_sha256);
    const create = value.create === true;
    return keysOnly(value, ["path", "content", "expected_sha256", "create"])
      && boundedString(value.path, 4096)
      && typeof value.content === "string" && value.content.length <= 32768
      && !value.content.includes(String.fromCharCode(0))
      && (value.create === undefined || typeof value.create === "boolean")
      // A new file may omit the SHA; replacing one must supply it. The local
      // ActionRegistry always rechecks existence, SHA and allowed roots.
      && (hash || (create && (value.expected_sha256 === undefined || value.expected_sha256 === "")));
  }
  if (action === "computer.text_patch") {
    return keysOnly(value, ["path", "expected_sha256", "replacements"])
      && boundedString(value.path, 4096)
      && typeof value.expected_sha256 === "string"
      && /^[0-9a-f]{64}$/.test(value.expected_sha256)
      && Array.isArray(value.replacements) && value.replacements.length >= 1
      && value.replacements.length <= 16
      && value.replacements.every((item: unknown) => isRecord(item)
        && keysOnly(item, ["old", "new", "expected_count"])
        && boundedString(item.old, 1024)
        && typeof item.new === "string" && item.new.length <= 4096
        && !item.new.includes(String.fromCharCode(0))
        && (item.expected_count === undefined || boundedInteger(item.expected_count, 1, 100)));
  }
  if (action === "computer.search") {
    return keysOnly(value, ["root", "query", "mode", "max_results", "max_depth", "include_hidden"])
      && boundedString(value.root, 4096)
      && boundedString(value.query, 4096)
      && (value.mode === undefined || value.mode === "name" || value.mode === "content" || value.mode === "both")
      && (value.max_results === undefined || boundedInteger(value.max_results, 1, 500))
      && (value.max_depth === undefined || boundedInteger(value.max_depth, 1, 12))
      && (value.include_hidden === undefined || typeof value.include_hidden === "boolean");
  }
  if (action === "computer.focus_window") {
    return keysOnly(value, ["handle"]) && boundedString(value.handle, 128);
  }
  if (action === "computer.click") {
    // Shape-only at the gateway: which target each mode requires (x/y for
    // foreground, handle + expected_pid + exactly one target for
    // background) stays in the Runtime, mirroring computer.screenshot.
    return keysOnly(value, ["x", "y", "button", "clicks", "mode", "handle",
      "expected_pid", "control_text", "control_name"])
      && (value.x === undefined || boundedInteger(value.x, -1_000_000, 1_000_000))
      && (value.y === undefined || boundedInteger(value.y, -1_000_000, 1_000_000))
      && validButton(value.button)
      && (value.clicks === undefined || boundedInteger(value.clicks, 1, 3))
      && (value.mode === undefined || value.mode === "foreground" || value.mode === "background")
      && (value.handle === undefined || (typeof value.handle === "string" && /^0x[0-9a-fA-F]{1,16}$/.test(value.handle)))
      && (value.expected_pid === undefined || boundedInteger(value.expected_pid, 1, 4_294_967_295))
      && (value.control_text === undefined || (boundedString(value.control_text, 128) && !/[\x00-\x1f\uD800-\uDFFF]/u.test(value.control_text)))
      && (value.control_name === undefined || (boundedString(value.control_name, 128) && !/[\x00-\x1f\uD800-\uDFFF]/u.test(value.control_name)));
  }
  if (action === "computer.mouse_move") {
    return keysOnly(value, ["x", "y", "duration_ms"])
      && boundedInteger(value.x, -1_000_000, 1_000_000)
      && boundedInteger(value.y, -1_000_000, 1_000_000)
      && (value.duration_ms === undefined || boundedInteger(value.duration_ms, 0, 5000));
  }
  if (action === "computer.drag") {
    return keysOnly(value, ["from_x", "from_y", "to_x", "to_y", "button", "duration_ms"])
      && boundedInteger(value.from_x, -1_000_000, 1_000_000)
      && boundedInteger(value.from_y, -1_000_000, 1_000_000)
      && boundedInteger(value.to_x, -1_000_000, 1_000_000)
      && boundedInteger(value.to_y, -1_000_000, 1_000_000)
      && validButton(value.button)
      && (value.duration_ms === undefined || boundedInteger(value.duration_ms, 50, 5000));
  }
  if (action === "computer.launch_app") {
    if (!keysOnly(value, ["application", "args"]) || !boundedString(value.application, 4096)) return false;
    if (value.args === undefined) return true;
    return Array.isArray(value.args)
      && value.args.length <= 32
      && value.args.every((item) => boundedString(item, 8192, true));
  }
  if (action === "computer.scroll") {
    return keysOnly(value, ["amount", "horizontal"])
      && boundedInteger(value.amount, -100, 100)
      && (value.horizontal === undefined || typeof value.horizontal === "boolean");
  }
  if (action === "computer.type") {
    return keysOnly(value, ["text", "handle", "expected_pid", "mode"])
      && boundedString(value.text, 256, true) && value.text.length <= 256
      && !/[\x00-\x1f\uD800-\uDFFF]/u.test(value.text)
      && typeof value.handle === "string" && /^0x[0-9a-fA-F]{1,16}$/.test(value.handle)
      && boundedInteger(value.expected_pid, 1, 4_294_967_295)
      && (value.mode === undefined || value.mode === "background");
  }
  if (action === "computer.hotkey") {
    return keysOnly(value, ["keys"])
      && Array.isArray(value.keys)
      && value.keys.length >= 1
      && value.keys.length <= 6
      && value.keys.every((item) => boundedString(item, 32));
  }
  return false;
}

function validCreateBody(body: Json): body is Json & {
  device_id: string;
  space_id: string | null;
  action: string;
  arguments: Json;
} {
  const keys = Object.keys(body).sort();
  if (keys.join(",") !== "action,arguments,device_id,project,space_id") return false;
  if (typeof body.action !== "string" || !validAttestedDeviceActionArguments(body.action, body.arguments)) {
    return false;
  }
  return isCanonicalUuid(body.device_id)
    && body.project === null
    && (body.space_id === null || isCanonicalUuid(body.space_id));
}

/**
 * Fail-closed preflight over the canonical target projection. The enqueue RPC
 * remains the final authority; this check exists to return useful remediation
 * without dispatching an action that is already known to lack a current grant.
 */
export function catalogAllowsAttestedDeviceAction(
  catalog: unknown,
  trustedDeviceId: string,
  action: string,
  spaceId: string | null = null,
): boolean {
  if (!isRecord(catalog) || catalog.ok !== true || !Array.isArray(catalog.targets)
    || catalog.targets.length < 1 || catalog.targets.length > 128
    || !isCanonicalUuid(trustedDeviceId)) return false;

  const ids = new Set<string>();
  let target: Json | null = null;
  for (const rawTarget of catalog.targets) {
    if (!isRecord(rawTarget) || !isCanonicalUuid(rawTarget.device_id)) return false;
    const id = rawTarget.device_id.toLowerCase();
    if (ids.has(id)) return false;
    ids.add(id);
    if (id === trustedDeviceId.toLowerCase()) target = rawTarget;
  }
  if (!target || !Array.isArray(target.grant_groups)
    || target.grant_groups.length > 128) return false;
  // Connected OAuth proves app consent, not authority for an explicitly selected Space.
  if (target.client_connected === true && spaceId === null)
    return productCapabilityAccessMode(action) !== null;
  if (target.grant_groups.length < 1) return false;

  const profile = requiredProfile(action);
  if (!profile) return false;
  const accessMode = productCapabilityAccessMode(action);
  let allowed = false;

  for (const rawGroup of target.grant_groups) {
    if (!isRecord(rawGroup) || !Array.isArray(rawGroup.capabilities)
      || rawGroup.capabilities.length < 1 || rawGroup.capabilities.length > 128) return false;
    const scopeKind = rawGroup.scope_kind
      ?? (rawGroup.space_id === null && rawGroup.project_id === null ? "device" : null);
    if (spaceId === null) {
      if (scopeKind !== "device" || rawGroup.space_id !== null || rawGroup.project_id !== null) continue;
    } else if (scopeKind !== "space" || rawGroup.space_id !== spaceId || rawGroup.project_id !== null) continue;
    const expires = rawGroup.valid_until;
    if (expires !== undefined && expires !== null
      && (typeof expires !== "string" || !Number.isFinite(Date.parse(expires)))) return false;
    if (typeof expires === "string" && Date.parse(expires) <= Date.now()) continue;
    if (NATIVE_SURFACE_DEVICE_ACTIONS.has(action)) {
      const allowedNativeProfiles = accessMode === "read"
        ? new Set(["ordax-surface-read", "ordax-surface-control"])
        : new Set(["ordax-surface-control"]);
      if (!allowedNativeProfiles.has(rawGroup.profile_key)) continue;
    } else if (NATIVE_INTELLIGENCE_DEVICE_ACTIONS.has(action)
      || USB_MEDIA_DEVICE_ACTIONS.has(action) || DEVICE_SYSTEM_METRICS_ACTIONS.has(action)
      || action === "forge.app_read") {
      if (rawGroup.profile_key !== profile) continue;
    } else if (rawGroup.profile_key !== profile
      && rawGroup.profile_key !== FULL_COMPUTER_CONTROL_MODE
      && !(profile === TEXT_EDIT_COMPUTER_CONTROL_MODE
        && rawGroup.profile_key === FILESYSTEM_COMPUTER_CONTROL_MODE)) continue;
    if (DEVICE_BLENDER_ACTIONS.has(action)
      && rawGroup.profile_key !== profile
      && !(target.channel === "development"
        && rawGroup.profile_key === FULL_COMPUTER_CONTROL_MODE)) continue;
    const seen = new Set<string>();
    for (const rawCapability of rawGroup.capabilities) {
      if (!isRecord(rawCapability) || typeof rawCapability.capability !== "string"
        || (rawCapability.access_mode !== "read" && rawCapability.access_mode !== "write")
        || seen.has(rawCapability.capability)) return false;
      seen.add(rawCapability.capability);
      if (rawCapability.capability === action && rawCapability.access_mode === accessMode) allowed = true;
    }
  }
  return allowed;
}

/**
 * A fresh authenticated Desktop login is an optional additional device-action
 * prerequisite. This is evaluated from the same canonical target snapshot
 * already read for grant authorization; it never creates a grant.
 */
export function desktopSessionAllowsDeviceAction(
  catalog: unknown,
  trustedDeviceId: string,
  nowMs: number,
): boolean {
  if (!isRecord(catalog) || catalog.ok !== true || !Array.isArray(catalog.targets)
    || !isCanonicalUuid(trustedDeviceId)) return false;
  let matched: Json | null = null;
  for (const rawTarget of catalog.targets) {
    if (!isRecord(rawTarget) || !isCanonicalUuid(rawTarget.device_id)) continue;
    if (rawTarget.device_id.toLowerCase() !== trustedDeviceId.toLowerCase()) continue;
    if (matched !== null) return false;
    matched = rawTarget;
  }
  if (!matched) return false;
  const attestation = canonicalDesktopSession(matched.desktop_session);
  return attestation !== null
    && attestation.accountAuthenticated
    && desktopSessionFresh(attestation, nowMs);
}

/** Build the only createAction handler exposed by the attested device MCP surface. */
export function createAttestedDeviceActionHandler(
  env: Env,
  trusted: AttestedMcpDevice | null,
  deps: Dependencies = {},
) {
  const authenticate = deps.authenticate ?? authenticateProductMcpClientRequest;
  const listTargets = deps.listTargets ?? listCanonicalProductTargets;
  const enqueue = deps.enqueue ?? enqueueProductAction;
  const now = deps.now ?? Date.now;
  const operationId = deps.operationId ?? (() => crypto.randomUUID());

  return async function createAction(request: Request, retryDigest?: string | null): Promise<Response> {
    if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
    if (!validAttestedDevice(trusted)) return json({ ok: false, error: "trusted_operation_required" }, 403);
    const identity = await authenticate(request, env);
    if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
    if (identity.ownerUserId.toLowerCase() !== trusted.ownerUserId.toLowerCase()
      || identity.clientId !== trusted.clientId) {
      return json({ ok: false, error: "trusted_operation_required" }, 403);
    }

    const body = await readBoundedJsonObject(request, 96 * 1024);
    if (!body || !validCreateBody(body)) {
      return json({ ok: false, error: "product_device_action_invalid" }, 400);
    }
    const targetDeviceId = body.device_id.toLowerCase();
    const targetSpaceId = body.space_id === null ? null : body.space_id.toLowerCase();

    const accessMode = productCapabilityAccessMode(body.action);
    // Reads and desired-state Surface activation use fresh operation IDs;
    // only ordinary writes require a stable, verified retry correlation.
    const needsStableRetry = accessMode === "write" && body.action !== "ordax.surface.open";
    if ((retryDigest !== undefined && retryDigest !== null
        && !/^[a-f0-9]{64}$/.test(retryDigest))
      || (needsStableRetry && retryDigest === null)) {
      return json({ ok: false, error: "product_mcp_retry_correlation_invalid" }, 400);
    }
    try {
      const catalog = await listTargets(env, {
        ownerUserId: identity.ownerUserId,
        clientKind: identity.clientKind,
        clientId: identity.clientId,
      });
      if (!catalogAllowsAttestedDeviceAction(catalog, targetDeviceId, body.action, targetSpaceId)) {
        return grantRequired(body.action);
      }
      // Explicitly opt-in. Unknown, malformed, logged-out or stale Desktop
      // state never counts as an authenticated session when this flag is on.
      if (env.PRODUCT_DESKTOP_LOGIN_REQUIRED === "enabled"
          && !desktopSessionAllowsDeviceAction(catalog, targetDeviceId, now())) {
        return json({
          ok: false,
          error: "product_mcp_desktop_session_required",
          action_dispatched: false,
          owner_action: "sign_in_on_ordax_desktop",
        }, 403);
      }
      if (runtimeCapabilityAvailability(catalog, targetDeviceId, body.action) === "unavailable") {
        return json({ ok: false, error: "product_runtime_capability_unavailable",
          action_dispatched: false, owner_action: "choose_device_with_runtime_capability_or_update_runtime" }, 409);
      }

      // Reads execute fresh. Most writes retain the verified retry identity
      // for at-most-once effects. Native Surface activation is a desired-state
      // operation: a later request to reopen the same app must be dispatched
      // again even when the MCP client reuses its JSON-RPC call ID. Replaying
      // the old receipt after another app became active would falsely report
      // success without observing the requested presentation.
      const stableRetry = accessMode === "write"
        && body.action !== "ordax.surface.open" ? retryDigest : undefined;
      const opId = stableRetry ?? operationId().toLowerCase();
      if (stableRetry === undefined && !isCanonicalUuid(opId))
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      const result: ProductActionEnqueueResult = await enqueue(env, {
        ownerUserId: identity.ownerUserId,
        spaceId: targetSpaceId,
        projectId: null,
        deviceId: targetDeviceId,
        clientKind: identity.clientKind,
        clientId: identity.clientId,
        capability: body.action,
        accessMode,
        payload: body.arguments,
        idempotencyKey: `mcp-${accessMode}-${opId}`,
        expiresAt: new Date(now() + QUEUE_TTL_MS).toISOString(),
        ...(deps.scheduleWake ? { scheduleWake: deps.scheduleWake } : {}),
      });

      if (result.ok === false) {
        if (result.error === "product_grant_not_resolved" || result.error === "product_owner_auth_ineligible") {
          return grantRequired(body.action);
        }
        // PostgreSQL rejects new work with no live executor; never advertise
        // a queued request that cannot currently be claimed. Replay receipts
        // for previously accepted effects remain authoritative in the SQL RPC.
        if (result.error === "product_device_busy") {
          return json({ ok: false, error: "product_device_busy", action_dispatched: false }, 503);
        }
        if (result.error === "product_device_offline") {
          return json({ ok: false, error: "product_device_offline", action_dispatched: false }, 503);
        }
        if (result.error === "idempotency_conflict") return json({ ok: false, error: "idempotency_conflict" }, 409);
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      }
      if (result.ok !== true
        || !isCanonicalUuid(result.request_id)
        || !isCanonicalUuid(result.effect_id)
        || typeof result.replayed !== "boolean"
        || !ACTIVE_STATUSES.has(result.status ?? "")) {
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      }
      return json({
        ok: true,
        device_id: targetDeviceId,
        request_id: result.request_id,
        effect_id: result.effect_id,
        status: result.status,
        replayed: result.replayed,
      }, result.replayed ? 200 : 202);
    } catch (error) {
      if (error instanceof ProductPostgresError
        && (error.code === "product_grant_not_resolved" || error.code === "product_owner_auth_ineligible")) {
        return grantRequired(body.action);
      }
      return json({ ok: false, error: "product_action_unavailable" }, 503);
    }
  };
}