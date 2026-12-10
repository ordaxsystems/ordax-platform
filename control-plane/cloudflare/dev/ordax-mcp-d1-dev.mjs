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
    supabase_dependency: false,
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
      "SELECT d.device_id, d.display_name, d.device_kind, d.channel, d.state, " +
        "p.online, p.last_seen_at_ms, p.runtime_kind, p.agent_version " +
        "FROM product_devices d " +
        "LEFT JOIN product_device_presence p ON p.device_id = d.device_id " +
        "ORDER BY d.display_name LIMIT 100",
    ).all();
    return { devices: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_recent_actions") {
    const result = await db.prepare(
      "SELECT request_id, device_id, capability, access_mode, status, " +
        "created_at_ms, started_at_ms, finished_at_ms, error_code " +
        "FROM product_action_requests ORDER BY created_at_ms DESC LIMIT 20",
    ).all();
    return { actions: result.results ?? [], read_only: true };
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
  async fetch(request, env) {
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
