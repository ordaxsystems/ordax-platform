from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "control-plane/cloudflare/dev/ordax-mcp-d1-dev.mjs"
CONFIG = ROOT / "control-plane/cloudflare/wrangler.d1-dev.toml"
MIGRATION = ROOT / "control-plane/cloudflare/d1-dev/migrations/0001_product_state.sql"


class CloudflareD1DevelopmentMcpContractTests(unittest.TestCase):
    def test_development_worker_uses_only_the_existing_d1_binding(self) -> None:
        config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(config["name"], "ordax-mcp-d1-dev")
        self.assertEqual(config["main"], "dev/ordax-mcp-d1-dev.mjs")
        self.assertTrue(config["workers_dev"])
        bindings = config["d1_databases"]
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["binding"], "DB")
        self.assertEqual(bindings[0]["database_name"], "ordax-product-state")
        self.assertEqual(
            bindings[0]["database_id"],
            "2225c711-1a0d-49a4-8dcb-fc7e92367d79",
        )
        self.assertFalse(any("hyperdrive" in key.lower() for key in config))

    def test_development_worker_has_no_postgres_or_supabase_dependency(self) -> None:
        source = WORKER.read_text(encoding="utf-8").lower()
        for forbidden in ("supabase", "postgres", "hyperdrive", "oauth", "jwks"):
            self.assertNotIn(forbidden, source)

    def test_every_d1_query_is_read_only(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        statements = re.findall(
            r"\.prepare\(\s*(['\"])(.*?)\1",
            source,
            flags=re.DOTALL,
        )
        self.assertGreaterEqual(len(statements), 5)
        presence_writes = []
        for _quote, statement in statements:
            normalized = statement.lstrip().upper()
            if normalized.startswith("INSERT INTO PRODUCT_DEVICE_PRESENCE"):
                presence_writes.append(statement)
                self.assertIn("TOKEN_SHA256", normalized)
                self.assertIn("STATE IN ('PENDING_OWNER','ACTIVE')", normalized)
                continue
            self.assertTrue(
                normalized.startswith("SELECT"),
                msg=f"Unexpected D1 mutation in development MCP: {statement[:100]}",
            )
        self.assertEqual(len(presence_writes), 1)
        self.assertNotRegex(
            source,
            r"(?i)\\b(?:DELETE\\s+FROM|REPLACE\\s+INTO|DROP\\s+TABLE|ALTER\\s+TABLE)\\b",
        )

    def test_development_tools_are_diagnostics_only(self) -> None:
        source = WORKER.read_text(encoding="utf-8")
        for tool in (
            "ordax_dev_status",
            "ordax_dev_targets",
            "ordax_dev_recent_actions",
            "ordax_dev_schema",
        ):
            self.assertIn(f'name: "{tool}"', source)
        self.assertNotIn("computer_terminal_exec", source)
        self.assertNotIn("computer_click", source)
        self.assertNotIn("fetch(", source)

    def test_d1_baseline_is_checked_in(self) -> None:
        sql = MIGRATION.read_text(encoding="utf-8")
        for table in (
            "product_owners",
            "product_devices",
            "product_device_presence",
            "product_spaces",
            "product_projects",
            "product_remote_grant_groups",
            "product_remote_grant_capabilities",
            "product_action_requests",
            "product_action_events",
            "product_action_audit",
        ):
            self.assertIn(f"CREATE TABLE {table}", sql)
        self.assertNotIn("_cf_KV", sql)
        self.assertNotIn("CREATE TABLE auth.", sql)


if __name__ == "__main__":
    unittest.main()
