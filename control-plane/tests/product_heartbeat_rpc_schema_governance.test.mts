import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = path.resolve(HERE, "../supabase/migrations");
const CANONICAL_MIGRATION = "20261208100000_product_heartbeat_rpc_canonical_v1.sql";

const CANONICAL_ARGUMENT_TYPES: Readonly<Record<string, readonly string[]>> = {
  ordax_record_product_presence_v1: [
    "uuid", "boolean", "text", "text", "text", "boolean", "uuid", "text",
    "boolean", "boolean", "text", "timestamptz",
  ],
  ordax_record_product_heartbeat_v1: [
    "uuid", "boolean", "text", "text", "text", "boolean", "integer", "uuid", "text",
    "boolean", "boolean", "text", "timestamptz",
  ],
  ordax_authenticated_product_heartbeat_v1: [
    "uuid", "text", "boolean", "text", "text", "text", "boolean", "integer", "uuid", "text",
    "boolean", "boolean", "text", "timestamptz",
  ],
  ordax_authenticated_product_heartbeat_v2: [
    "uuid", "text", "boolean", "text", "text", "text", "boolean", "integer", "text[]", "uuid", "text",
    "boolean", "boolean", "text", "timestamptz",
  ],
};

function splitTopLevelArguments(value: string): string[] {
  const result: string[] = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    if (char === "(") depth++;
    else if (char === ")") depth--;
    else if (char === "," && depth === 0) {
      result.push(value.slice(start, index).trim());
      start = index + 1;
    }
  }
  const tail = value.slice(start).trim();
  if (tail) result.push(tail);
  return result;
}

function declaredFunctionSignatures(sql: string): Array<{ name: string; types: string[] }> {
  const pattern = /\bcreate\s+(?:or\s+replace\s+)?function\s+public\.(ordax_record_product_presence_v1|ordax_record_product_heartbeat_v1|ordax_authenticated_product_heartbeat_v1|ordax_authenticated_product_heartbeat_v2)\s*\(/gi;
  const found: Array<{ name: string; types: string[] }> = [];
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(sql)) !== null) {
    let depth = 1;
    let cursor = pattern.lastIndex;
    const argsStart = cursor;
    while (cursor < sql.length && depth > 0) {
      if (sql[cursor] === "(") depth++;
      else if (sql[cursor] === ")") depth--;
      cursor++;
    }
    assert.equal(depth, 0, "heartbeat RPC declaration must have balanced arguments");
    const argsText = sql.slice(argsStart, cursor - 1);
    const types = splitTopLevelArguments(argsText).map(argument => {
      const tokens = argument.trim().split(/\s+/);
      assert.ok(tokens.length >= 2, "RPC arguments must declare a name and explicit type");
      return tokens[1].toLowerCase();
    });
    found.push({ name: match[1].toLowerCase(), types });
    pattern.lastIndex = cursor;
  }
  return found;
}

test("future migrations cannot reintroduce a second heartbeat RPC overload", () => {
  const migrations = fs.readdirSync(MIGRATIONS)
    .filter(name => name.endsWith(".sql") && name.localeCompare(CANONICAL_MIGRATION) > 0)
    .sort();
  for (const name of migrations) {
    const sql = fs.readFileSync(path.join(MIGRATIONS, name), "utf8");
    for (const declaration of declaredFunctionSignatures(sql)) {
      assert.deepEqual(
        declaration.types,
        CANONICAL_ARGUMENT_TYPES[declaration.name],
        name + " must preserve the unique canonical signature for " + declaration.name,
      );
    }
  }
});

test("the canonical migration remains the single overload-consolidation boundary", () => {
  const pathToMigration = path.join(MIGRATIONS, CANONICAL_MIGRATION);
  assert.equal(fs.existsSync(pathToMigration), true);
  const sql = fs.readFileSync(pathToMigration, "utf8");
  const drops = sql.match(/\bdrop\s+function\s+public\.(?:ordax_record_product_presence_v1|ordax_record_product_heartbeat_v1|ordax_authenticated_product_heartbeat_v1|ordax_authenticated_product_heartbeat_v2)\s*\(/gi) ?? [];
  assert.equal(drops.length, 8);
  assert.doesNotMatch(sql, /\bdrop\s+function\s+[^;]*\bcascade\b/i);
  for (const [name, types] of Object.entries(CANONICAL_ARGUMENT_TYPES)) {
    const declared = declaredFunctionSignatures(sql).filter(entry => entry.name === name);
    assert.equal(declared.length, 1, name + " must be declared exactly once in the consolidation migration");
    assert.deepEqual(declared[0].types, types, name + " canonical type order");
  }
});
