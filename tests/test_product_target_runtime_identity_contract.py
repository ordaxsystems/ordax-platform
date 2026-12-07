"""The target list projects the heartbeat runtime identity and nothing else."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "control-plane/supabase/migrations/"
          "20261207090000_product_target_runtime_identity_v1.sql")


class ProductTargetRuntimeIdentityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sql = SOURCE.read_text(encoding="utf-8")
        cls.lower = cls.sql.lower()

    def test_target_list_projects_heartbeat_identity(self) -> None:
        sql = self.sql
        self.assertIn("create or replace function public.ordax_list_product_targets_v1(", sql)
        self.assertIn("p.runtime_kind,p.agent_version", sql)
        self.assertIn("'runtime_kind',t.runtime_kind", sql)
        self.assertIn("'agent_version',t.agent_version", sql)
        self.assertIn("grant execute on function public.ordax_list_product_targets_v1", sql)
        self.assertIn("to ordax_edge_executor", sql)

    def test_no_new_authority_and_no_per_execution_identity(self) -> None:
        # The header comment documents the deliberate omission; only the
        # executable SQL must not reference per-execution identity.
        code = re.sub(r"--[^\n]*", "", self.lower)
        self.assertNotIn("create table", code)
        self.assertNotIn("insert into public.ordax_remote_capability_grants", code)
        self.assertNotIn("update public.ordax_remote_capability_grants", code)
        self.assertNotIn("boot_id", code)
        self.assertNotIn("agent_instance_id", code)


if __name__ == "__main__":
    unittest.main()
