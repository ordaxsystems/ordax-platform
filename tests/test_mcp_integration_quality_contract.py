from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "control-plane" / "cloudflare" / "src"
MCP_HTTP = SRC / "mcp_http.ts"
DEVICE = SRC / "product_mcp_attested_device_action.ts"
REPO_CATALOG = SRC / "product_mcp_attested_repository_catalog.ts"
PROJECT = SRC / "product_mcp_attested_project_action.ts"
CONTINUITY = SRC / "product_mcp_attested_project_continuity.ts"
ENTRY = SRC / "product_mcp_entry.ts"
SESSION = SRC / "product_central_device_session.ts"
SESSION_STORE = SRC / "product_central_device_session_store.ts"
SCOPE = SRC / "product_action_scope.ts"
PROFILES = SRC / "product_owner_grant_profiles.ts"


def _set_body(source: str, start_marker: str) -> str:
    start = source.index(start_marker)
    end = source.index("]);", start)
    return source[start:end]


class GrantErrorContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mcp_http = MCP_HTTP.read_text(encoding="utf-8")
        cls.device = DEVICE.read_text(encoding="utf-8")
        cls.repo = REPO_CATALOG.read_text(encoding="utf-8")
        cls.project = PROJECT.read_text(encoding="utf-8")
        cls.continuity = CONTINUITY.read_text(encoding="utf-8")
        cls.entry = ENTRY.read_text(encoding="utf-8")
        cls.session = SESSION.read_text(encoding="utf-8")
        cls.scope = SCOPE.read_text(encoding="utf-8")
        cls.profiles = PROFILES.read_text(encoding="utf-8")

    def test_device_grant_denial_names_the_required_profile(self) -> None:
        # A grant error is information only: it names the profile the Owner
        # must grant and where to grant it, and never authorizes the call.
        self.assertIn("function grantRequired(action: string): Response {", self.device)
        self.assertIn("required_profile: profile", self.device)
        self.assertIn('owner_action: "authorize_in_ordax_owner_permissions"', self.device)
        self.assertIn("return grantRequired(body.action);", self.device)
        self.assertNotIn("return grantRequired();", self.device)

    def test_repository_grant_denial_names_its_profile(self) -> None:
        self.assertIn('required_profile: "repository-catalog-read"', self.repo)
        self.assertIn('owner_action: "authorize_in_ordax_owner_permissions"', self.repo)

    def test_project_and_continuity_denials_keep_naming_their_profile(self) -> None:
        self.assertIn("required_profile: profileForAction(action)", self.project)
        self.assertIn("required_profile: CONTINUITY_PROFILE", self.continuity)

    def test_hint_map_covers_terminal_process_surface_and_forge(self) -> None:
        for action, profile in (
            ("computer.terminal_exec", "device-native-terminal"),
            ("computer.process_start", "device-native-process"),
            ("computer.process_status", "device-native-process"),
            ("computer.process_list", "device-native-process"),
            ("computer.process_logs", "device-native-process"),
            ("computer.process_write_stdin", "device-native-process"),
            ("computer.process_stop", "device-native-process"),
            ("ordax.surface.status", "ordax-surface-read"),
            ("ordax.surface.open", "ordax-surface-control"),
            ("forge.app_read", "forge-app-read"),
        ):
            self.assertIn(f'"{action}"', self.mcp_http, action)
            self.assertIn(f'profile: "{profile}"', self.mcp_http, action)

    def test_full_computer_alternative_only_when_the_capability_is_in_it(self) -> None:
        # Advertising full-computer-control for a capability that lives in a
        # dedicated profile (usb, system metrics) would be a false remedy:
        # the preflight rejects that group outright.
        self.assertIn("COMPUTER_DEVICE_ACTIONS.has(action)", self.mcp_http)
        self.assertIn("DEVICE_BLENDER_ACTIONS.has(action)", self.mcp_http)
        self.assertNotIn(
            'const computerAlternative = action.startsWith("computer.")\n',
            self.mcp_http,
        )


class ChallengeIdContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.entry = ENTRY.read_text(encoding="utf-8")
        cls.session = SESSION.read_text(encoding="utf-8")
        cls.store = SESSION_STORE.read_text(encoding="utf-8")

    def test_failed_open_keeps_a_named_waiting_ticket(self) -> None:
        self.assertIn("failedChallengeId", self.entry)
        self.assertIn("isCanonicalUuid(failedChallengeId)", self.entry)

    def test_resolve_keeps_a_named_waiting_ticket(self) -> None:
        self.assertIn("challenge_id?: string;", self.store)
        self.assertIn("isCanonicalUuid(result.challenge_id)", self.session)

    def test_competing_ticket_stays_private(self) -> None:
        # The single-flight in-progress error carries no challenge_id by
        # design: another session's ticket is never shown to this client.
        self.assertIn("stays private", self.entry)
        self.assertIn("isCanonicalUuid(failedChallengeId)", self.entry)


class NewReadToolsContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mcp_http = MCP_HTTP.read_text(encoding="utf-8")
        cls.device = DEVICE.read_text(encoding="utf-8")
        cls.entry = ENTRY.read_text(encoding="utf-8")
        cls.scope = SCOPE.read_text(encoding="utf-8")
        cls.profiles = PROFILES.read_text(encoding="utf-8")

    def test_system_metrics_use_a_dedicated_read_profile(self) -> None:
        self.assertIn('"computer.system_metrics"', self.mcp_http)
        self.assertIn('"computer_system_metrics"', self.mcp_http)
        self.assertIn('"device-system-metrics-read"', self.profiles)
        self.assertIn("DEVICE_SYSTEM_METRICS_ACTIONS", self.scope)
        self.assertIn('"computer.system_metrics"', self.scope)
        # Never folded into the broad computer grant by inference.
        computer_actions = _set_body(
            self.scope, "export const COMPUTER_DEVICE_ACTIONS = new Set<string>(["
        )
        self.assertNotIn("computer.system_metrics", computer_actions)
        self.assertIn("device-system-metrics-read", self.device)
        self.assertIn("DEVICE_SYSTEM_METRICS_ACTIONS.has(action)", self.device)

    def test_text_read_batch_reuses_the_filesystem_profile(self) -> None:
        self.assertIn('"computer.text_read_batch"', self.mcp_http)
        self.assertIn('"computer_text_read_batch"', self.mcp_http)
        self.assertIn('"computer.text_read_batch"', self.scope)
        filesystem = self.scope[
            self.scope.index("[FILESYSTEM_COMPUTER_CONTROL_MODE]: ["):
            self.scope.index("[CLIPBOARD_COMPUTER_CONTROL_MODE]: [")
        ]
        self.assertIn('"computer.text_read_batch"', filesystem)
        self.assertIn("computer.text_read_batch", self.device)
        # Same bounds as project_read_batch: at most 16 paths, 786432 bytes.
        self.assertIn("value.paths.length <= 16", self.device)
        self.assertIn("boundedInteger(value.max_total_bytes, 65536, 786432)", self.device)

    def test_new_read_tools_are_read_only_and_published(self) -> None:
        for tool in ("computer_system_metrics", "computer_text_read_batch"):
            self.assertIn(f'"{tool}"', self.mcp_http)
        read_only = _set_body(self.mcp_http, "const READ_ONLY_TOOLS = new Set([")
        self.assertIn('"computer_system_metrics"', read_only)
        self.assertIn('"computer_text_read_batch"', read_only)
        self.assertIn('"computer_system_metrics"', self.entry)
        self.assertIn('"computer_text_read_batch"', self.entry)


class GenericAdmissionGuardTests(unittest.TestCase):
    """PR #453 proposed removing exactly these; the guard fails loudly if
    any future change reverts the merged #467 generic admission or folds the
    least-privilege device profiles into full-computer-control."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.session = SESSION.read_text(encoding="utf-8")
        cls.profiles = PROFILES.read_text(encoding="utf-8")

    def test_generic_product_mcp_admission_is_intact(self) -> None:
        self.assertIn('return { marker: "product-mcp-v1:" + identity.clientId', self.session)
        self.assertIn("PRODUCT_GENERIC_MCP_SESSION_ENABLED", self.session)

    def test_least_privilege_device_profiles_still_exist(self) -> None:
        for profile in (
            '"device-blender-control"',
            '"device-native-terminal"',
            '"device-native-process"',
            '"repository-catalog-read"',
        ):
            self.assertIn(profile, self.profiles, profile)


if __name__ == "__main__":
    unittest.main()
