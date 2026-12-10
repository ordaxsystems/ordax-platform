/**
 * Product MCP usage self-read (RPC #44) on the DEV D1 Worker.
 *
 * D1 equivalent of handleProductOwnerMcpUsageRead: the Owner reads their
 * own observational usage ledger at GET /v3/product/usage. Recording (#43)
 * has no HTTP route, mirroring the canonical side, and pruning (#45) runs
 * as a background task after a successful read, mirroring the canonical
 * entry's waitUntil prune.
 */

import {
  authenticateProductRequest,
  authorizeProductOwnerIdentity,
  type ProductAuthEnv,
} from "../src/product_auth.ts";
import {
  productMcpUsageMeterEnabledD1,
  pruneProductMcpUsageD1,
  readProductMcpUsageD1,
  type ProductD1Database,
  type ProductMcpUsageMeterEnv,
  type ProductMcpUsageReadResult,
} from "./product_d1_mcp_usage_store.ts";

export const PRODUCT_OWNER_MCP_USAGE_D1_PATH = "/v3/product/usage";

const MONTH = /^\d{4}-(?:0[1-9]|1[0-2])-01$/;
const TOOL = /^[a-z][a-z0-9._-]{1,95}$/;

export type ProductMcpUsageD1Env = ProductAuthEnv &
  ProductMcpUsageMeterEnv & {
    DB: ProductD1Database;
  };

type ProductMcpUsageD1Context = {
  waitUntil?: (promise: Promise<unknown>) => void;
};

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function validOwnerMcpUsage(
  value: ProductMcpUsageReadResult,
): value is Extract<ProductMcpUsageReadResult, { ok: true }> {
  return (
    value.ok === true &&
    value.schema === "ordax.product-mcp-usage/1" &&
    value.observed_only === true &&
    value.billable === false &&
    MONTH.test(value.current_month) &&
    MONTH.test(value.previous_month) &&
    Array.isArray(value.entries) &&
    value.entries.length <= 256 &&
    value.entries.every(
      (entry) =>
        MONTH.test(entry.month) &&
        TOOL.test(entry.tool_name) &&
        typeof entry.tool_calls === "number",
    )
  );
}

/**
 * Serves GET /v3/product/usage from D1; returns null for any other path so
 * the DEV Worker can fall through to the next route module.
 */
export async function handleProductMcpUsageD1Routes(
  request: Request,
  env: ProductMcpUsageD1Env,
  ctx?: ProductMcpUsageD1Context,
): Promise<Response | null> {
  const url = new URL(request.url);
  if (url.pathname !== PRODUCT_OWNER_MCP_USAGE_D1_PATH) return null;
  try {
    if (request.method !== "GET") {
      return json({ ok: false, error: "method_not_allowed" }, 405);
    }
    const identity = await authenticateProductRequest(request, env);
    if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
    const owner = authorizeProductOwnerIdentity(identity, env);
    if (!owner.ok) return json({ ok: false, error: owner.error }, owner.status);
    if (url.search !== "") {
      return json({ ok: false, error: "product_mcp_usage_query_invalid" }, 400);
    }
    const usage = await readProductMcpUsageD1(env.DB, owner.ownerUserId);
    if (!usage.ok) {
      if (usage.error === "product_owner_auth_ineligible") {
        return json({ ok: false, error: usage.error }, 403);
      }
      return json({ ok: false, error: "product_mcp_usage_invalid_response" }, 502);
    }
    if (!validOwnerMcpUsage(usage)) {
      return json({ ok: false, error: "product_mcp_usage_invalid_response" }, 502);
    }
    ctx?.waitUntil?.(pruneProductMcpUsageD1(env.DB).catch(() => {}));
    return json({
      ok: true,
      schema: usage.schema,
      observed_only: usage.observed_only,
      billable: usage.billable,
      current_month: usage.current_month,
      previous_month: usage.previous_month,
      entries: usage.entries.map((entry) => ({
        month: entry.month,
        tool_name: entry.tool_name,
        tool_calls: entry.tool_calls,
      })),
      collection_active_now: productMcpUsageMeterEnabledD1(env),
      coverage: "partial_observational",
      quota: null,
      charge: null,
    });
  } catch {
    return json({ ok: false, error: "product_mcp_usage_unavailable" }, 503);
  }
}
