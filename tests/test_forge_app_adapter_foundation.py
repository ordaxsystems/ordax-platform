from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOUNDATION = ROOT / "control-plane" / "cloudflare" / "production-foundation.json"


class ForgeAppAdapterFoundationTests(unittest.TestCase):
    def setUp(self):
        self.foundation = json.loads(FOUNDATION.read_text(encoding="utf-8"))
        self.adapter = self.foundation["forge_app_adapter"]
        self.ordax = self.foundation["mcp_release"]

    def test_forge_has_no_separate_public_mcp_endpoint(self):
        self.assertIs(self.adapter["public_mcp_endpoint"], False)
        self.assertEqual(self.adapter["entrypoint"], "canonical_ordax_mcp_tools")
        self.assertEqual(self.adapter["dispatch"], "internal_forge_app_adapter")
        self.assertEqual(self.adapter["catalog"], "merged_single_tools_list")
        self.assertEqual(self.ordax["hostname"], "mcp.ordax.com.br")

    def test_app_catalog_binding_and_state_keep_single_authorities(self):
        self.assertEqual(self.adapter["catalog_authority"], "forge_instance_published_catalog_sha256")
        self.assertEqual(self.adapter["binding_authority"], "owner_user_plus_oauth_client_to_forge_instance")
        self.assertEqual(self.adapter["instance_connection"], "outbound_https_long_poll")
        self.assertEqual(self.adapter["state_authority"], "forge_app_core_sqlite")


if __name__ == "__main__":
    unittest.main()
