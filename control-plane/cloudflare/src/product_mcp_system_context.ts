/**
 * ordax_system_context: one call returning the system context a new MCP
 * client needs before it can work — target/device, attested Desktop
 * session, visible grants, live telemetry and the project/repository
 * catalog — without guessing which tools to call.
 *
 * No new grant is required to call this tool, and it grants nothing:
 *
 * - The target, session and grants come from the same OAuth-scoped
 *   ordax_targets projection (sanitizeTargets) every client already
 *   reads. Nothing from another client is ever included: the device
 *   must be one of the caller's own sanitized targets.
 * - Telemetry, repositories and projects are dispatched ONLY when the
 *   canonical grant predicates already allow them for this client
 *   (catalogAllowsAttestedDeviceAction / catalogAllowsRepositoryCatalog
 *   / catalogAllowsProjectsList over the raw target catalog). Each
 *   section is dispatched through its canonical handler
 *   (createAttestedDeviceActionHandler /
 *   createAttestedRepositoryCatalogHandler /
 *   createAttestedProjectsListHandler), so PostgreSQL grants, the
 *   Runtime capability check and the D2 session rules stay the final
 *   authority — a section denied at dispatch is reported as a section
 *   error, never as a whole-call failure.
 * - The Owner grant profile "system-context" (see
 *   product_owner_grant_profiles.ts) is a one-tap bundle of the three
 *   read capabilities; it adds no capability that does not already
 *   have its own least-privilege profile.
 *
 * The pre-check is deliberately conservative: the sanitized projection
 * hides client_connected, so a connected app without an explicit
 * metrics grant may see telemetry listed as missing even though the
 * direct computer_system_metrics tool would succeed. The canonical
 * handler remains the authority; the hint only names the one-tap
 * profile that would grant the section.
 */
import {
  createAttestedDeviceActionHandler,
  catalogAllowsAttestedDeviceAction,
  type AttestedMcpDevice,
} from "./product_mcp_attested_device_action.ts";
import {
  createAttestedProjectsListHandler,
  createAttestedRepositoryCatalogHandler,
  catalogAllowsRepositoryCatalog,
  catalogAllowsProjectsList,
} from "./product_mcp_attested_repository_catalog.ts";

export const SYSTEM_CONTEXT_TOOL_NAME = "ordax_system_context";
export const SYSTEM_CONTEXT_TELEMETRY_ACTION = "computer.system_metrics";
export const SYSTEM_CONTEXT_REPOSITORY_CATALOG_ACTION = "workspace.repository_catalog";
export const SYSTEM_CONTEXT_PROJECTS_LIST_ACTION = "projects.list";
/** Repositories are bounded before the response is assembled. */
export const SYSTEM_CONTEXT_MAX_REPOSITORIES = 200;
/** One-tap Owner profile that grants a missing section (see the module doc). */
export const SYSTEM_CONTEXT_TELEMETRY_PROFILE = "device-system-metrics-read";
export const SYSTEM_CONTEXT_PROJECTS_PROFILE = "repository-catalog-read";

type Json = Record<string, unknown>;
type RouterDeps = Parameters<typeof createAttestedDeviceActionHandler>[2];

function isRecord(value: unknown): value is Json {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

/**
 * Composite createAction for ordax_system_context. It routes each
 * sub-action to the canonical handler that already serves the matching
 * direct tool, and to nothing else: an unknown action fails closed
 * with product_device_action_invalid before any enqueue. The router
 * adds no authority — every delegate re-checks the signed OAuth
 * client, the exact device and the current PostgreSQL grants.
 */
export function createSystemContextActionRouter(
  env: Parameters<typeof createAttestedDeviceActionHandler>[0],
  trusted: AttestedMcpDevice | null,
  deps: RouterDeps,
): (request: Request, retryDigest?: string | null) => Promise<Response> {
  return async function createAction(request, retryDigest) {
    let body: unknown = null;
    try {
      body = await request.clone().json();
    } catch {
      body = null;
    }
    const action = isRecord(body) ? body.action : undefined;
    if (action === SYSTEM_CONTEXT_TELEMETRY_ACTION) {
      return createAttestedDeviceActionHandler(env, trusted, deps)(request, retryDigest);
    }
    if (action === SYSTEM_CONTEXT_REPOSITORY_CATALOG_ACTION) {
      return createAttestedRepositoryCatalogHandler(env, trusted, deps)(request, retryDigest);
    }
    if (action === SYSTEM_CONTEXT_PROJECTS_LIST_ACTION) {
      return createAttestedProjectsListHandler(env, trusted, deps)(request, retryDigest);
    }
    return json({ ok: false, error: "product_device_action_invalid" }, 400);
  };
}

export type SystemContextTargetSelection =
  | { ok: true; target: Json & { device_id: string } }
  | {
    ok: false;
    error:
    | "system_context_no_targets"
    | "system_context_device_not_found"
    | "system_context_device_id_required";
  };

/**
 * Pick the target for a system-context call from the caller's own
 * sanitized targets. An explicit device_id must match exactly; without
 * one, exactly one target must exist — never silently switch targets.
 */
export function selectSystemContextTarget(
  targets: unknown,
  deviceId: string | null,
): SystemContextTargetSelection {
  if (!Array.isArray(targets) || targets.length === 0) {
    return { ok: false, error: "system_context_no_targets" };
  }
  const records = targets.filter(
    (target): target is Json & { device_id: string } =>
      isRecord(target) && typeof target.device_id === "string",
  );
  if (records.length === 0) return { ok: false, error: "system_context_no_targets" };
  if (deviceId) {
    const found = records.find(
      (target) => target.device_id.toLowerCase() === deviceId.toLowerCase(),
    );
    return found
      ? { ok: true, target: found }
      : { ok: false, error: "system_context_device_not_found" };
  }
  if (records.length !== 1) {
    return { ok: false, error: "system_context_device_id_required" };
  }
  return { ok: true, target: records[0] };
}

export type SystemContextSectionKey = "telemetry" | "repositories" | "projects";

export interface SystemContextMissingSection {
  section: SystemContextSectionKey;
  capability: string;
  required_profile: string;
}

export interface SystemContextPlan {
  telemetry: boolean;
  repositories: boolean;
  projects: boolean;
  missing: SystemContextMissingSection[];
}

/**
 * Which sections may be dispatched for this client on this device.
 * Uses the canonical grant predicates over the raw target catalog —
 * the same predicates the delegated handlers enforce at dispatch —
 * so the plan can never promise a section the handler would deny.
 * A missing section is reported with the one-tap profile that grants it.
 */
export function planSystemContextSections(
  rawCatalog: unknown,
  deviceId: string,
): SystemContextPlan {
  const telemetry = catalogAllowsAttestedDeviceAction(
    rawCatalog, deviceId, SYSTEM_CONTEXT_TELEMETRY_ACTION,
  );
  const repositories = catalogAllowsRepositoryCatalog(rawCatalog, deviceId);
  const projects = catalogAllowsProjectsList(rawCatalog, deviceId);
  const missing: SystemContextMissingSection[] = [];
  if (!telemetry) {
    missing.push({
      section: "telemetry",
      capability: SYSTEM_CONTEXT_TELEMETRY_ACTION,
      required_profile: SYSTEM_CONTEXT_TELEMETRY_PROFILE,
    });
  }
  if (!repositories) {
    missing.push({
      section: "repositories",
      capability: SYSTEM_CONTEXT_REPOSITORY_CATALOG_ACTION,
      required_profile: SYSTEM_CONTEXT_PROJECTS_PROFILE,
    });
  }
  if (!projects) {
    missing.push({
      section: "projects",
      capability: SYSTEM_CONTEXT_PROJECTS_LIST_ACTION,
      required_profile: SYSTEM_CONTEXT_PROJECTS_PROFILE,
    });
  }
  return { telemetry, repositories, projects, missing };
}

export type SystemContextSectionResult =
  | { ok: true; request_id?: string; result: unknown }
  | { ok: false; error: string; request_id?: string };

function boundSystemContextResult(result: unknown): unknown {
  if (!isRecord(result) || !Array.isArray(result.repositories)) return result;
  const repositories = result.repositories;
  if (repositories.length <= SYSTEM_CONTEXT_MAX_REPOSITORIES) return result;
  return {
    ...result,
    repositories: repositories.slice(0, SYSTEM_CONTEXT_MAX_REPOSITORIES),
    total: repositories.length,
    truncated: true,
  };
}

/**
 * Extract one dispatched section from a waitForAction projection. A
 * pending or failed action becomes a section error with its
 * request_id, so the caller can poll ordax_action_status; it never
 * fails the whole system-context call.
 */
export function extractSystemContextSection(projected: unknown): SystemContextSectionResult {
  if (!isRecord(projected)) {
    return { ok: false, error: "system_context_section_unavailable" };
  }
  const requestId = typeof projected.request_id === "string"
    ? projected.request_id
    : undefined;
  const withId = requestId ? { request_id: requestId } : {};
  if (projected.pending === true) {
    return { ok: false, error: "action_pending", ...withId };
  }
  if (projected.ok !== true) {
    return {
      ok: false,
      error: typeof projected.error === "string"
        ? projected.error
        : "system_context_section_unavailable",
      ...withId,
    };
  }
  const action = isRecord(projected.action) ? projected.action : null;
  if (!action || action.status !== "succeeded") {
    const code = action && typeof action.error_code === "string" && action.error_code
      ? action.error_code
      : "system_context_section_failed";
    return { ok: false, error: code, ...withId };
  }
  return { ok: true, ...withId, result: boundSystemContextResult(action.result) };
}
