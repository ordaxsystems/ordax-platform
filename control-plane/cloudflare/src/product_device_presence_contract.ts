import { isCanonicalUuid } from "./product_remote_grant_contract.ts";

type Json = Record<string, unknown>;
const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Native and Desktop Runtimes publish one bounded capability digest.
 * Reject unknown authority fields and schema ambiguity. A capability
 * manifest is inventory only; it never grants execution.
 */
export function canonicalDeviceHeartbeatDigest(body: Json): string | null {
  if (Object.keys(body).some(key => key !== "status" && key !== "agent_version"
      && key !== "capabilities_digest" && key !== "runtime_kind"
      && key !== "max_concurrent_jobs" && key !== "capabilities"
      && key !== "desktop_session" && key !== "instance_id" && key !== "catalog_digest")) return null;
  const digest = typeof body.capabilities_digest === "string"
    ? body.capabilities_digest.trim().toLowerCase() : "";
  return HEX64.test(digest) ? digest : null;
}

/**
 * Runtime's own sorted ActionRegistry names, never Owner permission names.
 * A malformed or stale snapshot cannot be interpreted as an authorization.
 */
export function canonicalHeartbeatCapabilities(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > 1024) return null;
  const names: string[] = [];
  let previous = "";
  for (const name of value) {
    if (typeof name !== "string" || !/^[a-z][a-z0-9._-]{0,159}$/.test(name)
        || (previous && previous >= name)) return null;
    names.push(name);
    previous = name;
  }
  return names;
}

/**
 * Desktop boot identity is diagnostic metadata, never authorization.
 * Both fields must be present and valid together; absent/null pairs remain
 * compatible with older Runtime agents.
 */
export function parseDesktopInstance(body: Json): {
  instanceId: string | null;
  catalogDigest: string | null;
} | null {
  const instanceId = body.instance_id;
  const catalogDigest = body.catalog_digest;
  const noInstance = instanceId === undefined || instanceId === null;
  const noCatalog = catalogDigest === undefined || catalogDigest === null;
  if (noInstance && noCatalog) return { instanceId: null, catalogDigest: null };
  if (noInstance || noCatalog
      || typeof instanceId !== "string" || !isCanonicalUuid(instanceId)
      || typeof catalogDigest !== "string" || !HEX64.test(catalogDigest)) {
    return null;
  }
  return {
    instanceId: instanceId.toLowerCase(),
    catalogDigest,
  };
}
