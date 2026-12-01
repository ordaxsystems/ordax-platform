"""Fail closed if release-candidate CI misses Owner-attested MCP boundaries.

Both existing candidate workflows are path-filtered. Generic source CI cannot
substitute for their explicit candidate builds and their Owner selection tests.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ROOT / ".github/workflows/ordax-mcp-canonical.yml",
    ROOT / ".github/workflows/product-mcp-canary.yml",
)
REQUIRED_SOURCE = (
    "product_central_device_session.ts",
    "product_central_device_session_store.ts",
    "product_central_mcp.ts",
    "product_central_admission.ts",
    "product_owner_grant_admin.ts",
    "product_device_presence.ts",
)
REQUIRED_TESTS = (
    "central_owner_device_selection_sql.test.mts",
    "owner_central_device_selection_route.test.mts",
    "owner_central_target_sql.test.mts",
    "owner_central_target_preflight.test.mts",
    "product_central_device_session.test.mts",
    "product_central_persisted_session.test.mts",
)


class CentralMcpCandidateGateTests(unittest.TestCase):
    def test_all_candidate_events_cover_canonical_owner_and_attestation_source(self):
        for workflow in WORKFLOWS:
            source = workflow.read_text(encoding="utf-8")
            with self.subTest(workflow=workflow.name):
                self.assertIn("\n  pull_request:\n", source)
                self.assertIn("\n  push:\n", source)
                pull = source.split("\n  pull_request:\n", 1)[1].split("\n  push:\n", 1)[0]
                push = source.split("\n  push:\n", 1)[1].split("\n  workflow_dispatch:\n", 1)[0]
                for section in (pull, push):
                    for name in REQUIRED_SOURCE:
                        self.assertIn(
                            f'"control-plane/cloudflare/src/{name}"', section,
                            f"{workflow.name} misses source: {name}"
                        )
                    self.assertEqual(
                        section.count('"control-plane/tests/*.test.mts"'), 1,
                        f"{workflow.name} must watch every current/future candidate test",
                    )
                    self.assertFalse(
                        any('"control-plane/tests/' in line
                            and line.strip() != '- "control-plane/tests/*.test.mts"'
                            for line in section.splitlines()),
                        f"{workflow.name} retains stale per-file test allowlist",
                    )

    def test_owner_sql_e2e_is_executed_in_both_non_deploy_candidate_jobs(self):
        # The single canonical runner discovers all Product tests, including
        # these Owner scopes. Do not return to long per-workflow test lists.
        runner = (ROOT / "scripts/cloudflare/run_mcp_candidate_tests.sh").read_text("utf-8")
        self.assertIn("node --test control-plane/tests/*.test.mts", runner)
        for name in REQUIRED_TESTS:
            self.assertTrue((ROOT / "control-plane/tests" / name).is_file(), name)
        for workflow in WORKFLOWS:
            source = workflow.read_text(encoding="utf-8")
            jobs = source.split("\njobs:\n", 1)[1]
            with self.subTest(workflow=workflow.name):
                self.assertIn("run: bash scripts/cloudflare/run_mcp_candidate_tests.sh", jobs)
                self.assertNotIn("run: node --test", jobs)
                self.assertIn("deploy --dry-run", jobs)
                self.assertNotIn("wrangler deploy --env production", jobs)
                self.assertIn("persist-credentials: false", jobs)


class ProductionMcpHealthSmokeTests(unittest.TestCase):
    def test_production_smoke_tracks_current_worker_topology_without_workflow_only_deploy(self):
        entry = (ROOT / "control-plane/cloudflare/src/product_mcp_entry.ts").read_text("utf-8")
        workflow = (ROOT / ".github/workflows/ordax-mcp-validation-deploy.yml").read_text("utf-8")
        self.assertIn('conversation_topology: "direct_oauth_mcp_client"', entry)
        self.assertIn("health.get('conversation_topology')=='direct_oauth_mcp_client'", workflow)
        self.assertNotIn("user_chatgpt_direct", workflow)
        self.assertIn("deadline=time.monotonic()+30", workflow)
        self.assertIn("time.sleep(min(2,remaining))", workflow)
        self.assertIn("ready=get('/ready',timeout=15)", workflow)
        push = workflow.split("\n  push:\n", 1)[1].split("\n\npermissions:\n", 1)[0]
        self.assertNotIn('".github/workflows/ordax-mcp-validation-deploy.yml"', push)
        self.assertNotIn('"control-plane/tests/*.test.mts"', push)
        self.assertNotIn('"tests/test_mcp_candidate_suite_ssot.py"', push)
        for validation_only in (
            '"tests/test_canonical_mcp_release.py"',
            '"scripts/cloudflare/check_mcp_release.py"',
            '"scripts/cloudflare/assert_canonical_mcp_bundle.py"',
            '"scripts/cloudflare/run_mcp_candidate_tests.sh"',
        ):
            self.assertNotIn(validation_only, push)
        grant_test = (ROOT / "control-plane/tests/product_owner_grant_admin.test.mts").read_text("utf-8")
        self.assertIn("new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString()", grant_test)
        self.assertNotIn('"2026-12-01T12:00:00.000Z"', grant_test)


if __name__ == "__main__":
    unittest.main()
