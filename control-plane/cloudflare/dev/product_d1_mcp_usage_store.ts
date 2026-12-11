/**
 * Product MCP usage metering (RPCs #43-#45): observational ledger only.
 *
 * D1 port of ordax_record_product_mcp_usage_v1, ordax_get_product_mcp_usage_v1
 * and ordax_prune_product_mcp_usage_v1 (20261022071118 and 20261022201500).
 * Recording is gated by the same rollout switch as the canonical side:
 * MCP_USAGE_METER_MODE "shadow" plus a MCP_USAGE_FINGERPRINT_KEY of at
 * least 32 characters. The canonical recorder has no live caller, and the
 * D1 recorder has none either; the store is exercised directly by tests
 * until the privacy and database rollout gates pass.
 *
 * Recording never creates entitlement, quota, or billing authority. The
 * Owner must stay eligible (fail-closed) and the recording OAuth client
 * must be a live public client with a live product-mcp consent for the
 * exact Owner and client. D1 has no FOR SHARE row lock; concurrent
 * duplicate-fingerprint records may read a monthly count one behind the
 * winner's increment, and the count converges on the next read.
 *
 * D1 batch() is the transaction boundary; never issue BEGIN/COMMIT on D1.
 */

import {
  isUuid,
  ownerEligible,
  resultRows,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

const TOOL_NAME = /^[a-z][a-z0-9._-]{1,95}$/;
const FINGERPRINT = /^[a-f0-9]{64}$/;
const DAY_MS = 24 * 60 * 60 * 1000;

export const PRODUCT_MCP_USAGE_SCHEMA = "ordax.product-mcp-usage/1" as const;

export type ProductMcpUsageRecording = {
  ownerUserId: string;
  clientId: string;
  toolName: string;
  requestFingerprint: string;
};

export type ProductMcpUsageRecordResult =
  | { ok: true; recorded: boolean; usage_month: string; tool_calls: number }
  | {
      ok: false;
      error:
        | "product_mcp_usage_input_invalid"
        | "product_owner_auth_ineligible"
        | "product_mcp_oauth_consent_required";
    };

export type ProductMcpUsageEntry = {
  month: string;
  tool_name: string;
  tool_calls: number;
};

export type ProductMcpUsageReadResult =
  | {
      ok: true;
      schema: "ordax.product-mcp-usage/1";
      observed_only: true;
      billable: false;
      current_month: string;
      previous_month: string;
      entries: ProductMcpUsageEntry[];
    }
  | {
      ok: false;
      error: "product_mcp_usage_owner_invalid" | "product_owner_auth_ineligible";
    };

export type ProductMcpUsagePruneResult = {
  ok: true;
  fingerprints_deleted: number;
  monthly_rows_deleted: number;
};

export type ProductMcpUsageMeterEnv = {
  MCP_USAGE_METER_MODE?: unknown;
  MCP_USAGE_FINGERPRINT_KEY?: unknown;
};

/** Same rollout gate as the canonical recorder: shadow mode plus a key. */
export function productMcpUsageMeterEnabledD1(env: ProductMcpUsageMeterEnv): boolean {
  return (
    env.MCP_USAGE_METER_MODE === "shadow" &&
    typeof env.MCP_USAGE_FINGERPRINT_KEY === "string" &&
    env.MCP_USAGE_FINGERPRINT_KEY.length >= 32
  );
}

function usageMonthFirstDay(now: number): string {
  const date = new Date(now);
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-01`;
}

function previousUsageMonth(month: string): string {
  const year = Number(month.slice(0, 4));
  const monthIndex = Number(month.slice(5, 7)) - 1;
  const previous = new Date(Date.UTC(year, monthIndex - 1, 1));
  return `${previous.getUTCFullYear()}-${String(previous.getUTCMonth() + 1).padStart(2, "0")}-01`;
}

async function publicMcpConsentActiveD1(
  db: ProductD1Database,
  ownerUserId: string,
  clientId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      "SELECT 1 AS active FROM product_client_consents consent " +
        "JOIN product_oauth_clients client ON client.client_id=consent.client_id " +
        "WHERE consent.owner_user_id=? AND consent.client_kind='product-mcp' " +
        "AND consent.client_id=? AND consent.consent_state='active' " +
        "AND consent.revoked_at_ms IS NULL AND client.deleted_at_ms IS NULL " +
        "AND client.client_type='public' LIMIT 1",
    )
    .bind(ownerUserId, clientId)
    .first<{ active: number }>();
  return row?.active === 1;
}

/** D1 equivalent of ordax_record_product_mcp_usage_v1 (#43). */
export async function recordProductMcpUsageD1(
  db: ProductD1Database,
  input: ProductMcpUsageRecording,
): Promise<ProductMcpUsageRecordResult> {
  if (
    !isUuid(input.ownerUserId) ||
    !isUuid(input.clientId) ||
    typeof input.toolName !== "string" ||
    !TOOL_NAME.test(input.toolName) ||
    typeof input.requestFingerprint !== "string" ||
    !FINGERPRINT.test(input.requestFingerprint)
  ) {
    return { ok: false, error: "product_mcp_usage_input_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, input.ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  if (!(await publicMcpConsentActiveD1(db, input.ownerUserId, input.clientId))) {
    return { ok: false, error: "product_mcp_oauth_consent_required" };
  }
  const usageMonth = usageMonthFirstDay(now);
  const results = await db.batch([
    db
      .prepare(
        "INSERT OR IGNORE INTO product_mcp_usage_monthly(" +
          "owner_user_id,usage_month,tool_name,tool_calls,updated_at_ms) VALUES(?,?,?,0,?)",
      )
      .bind(input.ownerUserId, usageMonth, input.toolName, now),
    db
      .prepare(
        "INSERT OR IGNORE INTO product_mcp_usage_dedup(" +
          "owner_user_id,client_id,usage_month,tool_name,request_fingerprint,recorded_at_ms) " +
          "VALUES(?,?,?,?,?,?)",
      )
      .bind(
        input.ownerUserId,
        input.clientId,
        usageMonth,
        input.toolName,
        input.requestFingerprint,
        now,
      ),
  ]);
  const recorded = Number(results[1]?.meta?.changes ?? 0) === 1;
  if (recorded) {
    const row = await db
      .prepare(
        "UPDATE product_mcp_usage_monthly SET tool_calls=tool_calls+1,updated_at_ms=? " +
          "WHERE owner_user_id=? AND usage_month=? AND tool_name=? RETURNING tool_calls",
      )
      .bind(now, input.ownerUserId, usageMonth, input.toolName)
      .first<{ tool_calls: number }>();
    return {
      ok: true,
      recorded,
      usage_month: usageMonth,
      tool_calls: Number(row?.tool_calls ?? 0),
    };
  }
  const row = await db
    .prepare(
      "SELECT tool_calls FROM product_mcp_usage_monthly " +
        "WHERE owner_user_id=? AND usage_month=? AND tool_name=?",
    )
    .bind(input.ownerUserId, usageMonth, input.toolName)
    .first<{ tool_calls: number }>();
  return {
    ok: true,
    recorded,
    usage_month: usageMonth,
    tool_calls: Number(row?.tool_calls ?? 0),
  };
}

/** D1 equivalent of ordax_get_product_mcp_usage_v1 (#44). */
export async function readProductMcpUsageD1(
  db: ProductD1Database,
  ownerUserId: string,
): Promise<ProductMcpUsageReadResult> {
  if (!isUuid(ownerUserId)) {
    return { ok: false, error: "product_mcp_usage_owner_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const currentMonth = usageMonthFirstDay(now);
  const previousMonth = previousUsageMonth(currentMonth);
  const rows = await db
    .prepare(
      "SELECT usage_month AS month,tool_name,tool_calls FROM product_mcp_usage_monthly " +
        "WHERE owner_user_id=? AND usage_month IN (?,?) ORDER BY usage_month DESC,tool_name ASC",
    )
    .bind(ownerUserId, currentMonth, previousMonth)
    .all<{ month: string; tool_name: string; tool_calls: number }>();
  return {
    ok: true,
    schema: PRODUCT_MCP_USAGE_SCHEMA,
    observed_only: true,
    billable: false,
    current_month: currentMonth,
    previous_month: previousMonth,
    entries: resultRows(rows).map((row) => ({
      month: row.month,
      tool_name: row.tool_name,
      tool_calls: Number(row.tool_calls),
    })),
  };
}

/** D1 equivalent of ordax_prune_product_mcp_usage_v1 (#45). */
export async function pruneProductMcpUsageD1(
  db: ProductD1Database,
): Promise<ProductMcpUsagePruneResult> {
  const now = Date.now();
  const previousMonth = previousUsageMonth(usageMonthFirstDay(now));
  const results = await db.batch([
    db
      .prepare("DELETE FROM product_mcp_usage_dedup WHERE recorded_at_ms<?")
      .bind(now - DAY_MS),
    db
      .prepare("DELETE FROM product_mcp_usage_monthly WHERE usage_month<?")
      .bind(previousMonth),
  ]);
  return {
    ok: true,
    fingerprints_deleted: Number(results[0]?.meta?.changes ?? 0),
    monthly_rows_deleted: Number(results[1]?.meta?.changes ?? 0),
  };
}
