"""Keep production deployment fail-closed until the complete release gate passes."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "forge-mcp-production.yml"
GUARD = ROOT / "scripts" / "cloudflare" / "check_mcp_release.py"


class McpProductionDeployGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = WORKFLOW.read_text(encoding="utf-8")
        cls.candidate, cls.production = cls.source.split("  deploy-production:", 1)

    def test_only_full_production_readiness_can_enter_deploy_job(self):
        self.assertRegex(self.source, r"(?m)^  workflow_dispatch:$")
        self.assertNotIn("publish_production", self.source)
        self.assertIn("needs.validate-candidate.outputs.production_ready == 'true'", self.production)
        self.assertNotIn("maintenance_ready", self.source)
        self.assertNotIn("--maintenance-upgrade", self.source)
        self.assertIn("environment: cloudflare-v3", self.production)
        self.assertIn("needs: validate-candidate", self.production)

    def test_candidate_can_never_write_production_or_read_deploy_token(self):
        self.assertRegex(self.candidate, r"(?m)^  validate-candidate:$")
        self.assertIn("deploy --dry-run --config wrangler.mcp.toml", self.candidate)
        self.assertNotIn("CLOUDFLARE_API_TOKEN", self.candidate)
        self.assertNotIn("environment: cloudflare-v3", self.candidate)
        self.assertNotIn("Deploy canonical Forge MCP", self.candidate)
        self.assertNotRegex(
            self.candidate,
            r"\bwrangler@[\d.]+\s+deploy\s+--config\s+wrangler\.mcp\.toml",
        )
        self.assertIn("production_ready=false", self.candidate)
        self.assertIn("python scripts/cloudflare/check_mcp_release.py --validation-candidate", self.candidate)
        self.assertNotIn("--maintenance-upgrade", self.candidate)

    def test_production_rechecks_evidence_before_exact_worker_deploy(self):
        self.assertEqual(
            self.production.count("npx --yes wrangler@4.141.0 deploy --config wrangler.mcp.toml"),
            1,
        )
        self.assertIn("python scripts/cloudflare/check_mcp_release.py", self.production)
        check = self.production.index("Revalidate exact release mode directly before publication")
        publish = self.production.index("Deploy canonical Forge MCP")
        self.assertLess(check, publish)
        self.assertIn("CLOUDFLARE_API_TOKEN", self.production)
        self.assertIn("Verify public Forge MCP health and readiness", self.production)
        self.assertIn("Verify workers.dev is trusted Forge MCP ingress", self.production)
        self.assertIn("permissions:\n  contents: read", self.source)
        self.assertNotIn("D1", self.production)

    def test_release_guard_describes_dry_run_not_unverified_deploy(self):
        source = GUARD.read_text(encoding="utf-8")
        self.assertIn("tests and dry-run bundling only", source)
        self.assertIn("without authorizing public Worker publication", source)
        self.assertNotIn("validate_maintenance_upgrade", source)
        self.assertNotIn("--maintenance-upgrade", source)
        self.assertNotIn("already-published canonical Worker", source)
        self.assertIn("return 0 if opt.inspect else 3", source)


if __name__ == "__main__":
    unittest.main()
