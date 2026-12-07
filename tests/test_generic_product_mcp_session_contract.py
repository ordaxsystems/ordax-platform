from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "control-plane" / "cloudflare" / "src" / "product_central_device_session.ts"
ENTRY = ROOT / "control-plane" / "cloudflare" / "src" / "product_mcp_entry.ts"
HTTP = ROOT / "control-plane" / "cloudflare" / "src" / "mcp_http.ts"
WRANGLER = ROOT / "control-plane" / "cloudflare" / "wrangler.mcp.toml"
RELEASE = ROOT / "scripts" / "cloudflare" / "check_mcp_release.py"

# 2026-12-07: the legacy vendor namespaces were removed from admission
# (owner order; PR #467's compatibility decision superseded). Admission is
# generic-only. One vendor correlation remains, deliberately, in the retry
# digest (mcp_http.ts) with cut date 2027-03-31 — see
# test_chatgpt_marker_survives_only_in_retry_digest_with_cut_date.
CUT_DATE = "2027-03-31"


def _generic_branch(ts: str) -> str:
    """The fallback reached when neither legacy vendor namespace is present."""
    start = ts.index("// Generic Product MCP admission")
    end = ts.index('return { marker: "product-mcp-v1:"', start)
    return ts[start:end]


class GenericProductMcpSessionContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ts = SESSION.read_text(encoding="utf-8")
        cls.entry = ENTRY.read_text(encoding="utf-8")
        cls.http = HTTP.read_text(encoding="utf-8")
        cls.toml = WRANGLER.read_text(encoding="utf-8")
        cls.release = RELEASE.read_text(encoding="utf-8")

    def test_generic_marker_is_derived_from_signed_oauth_client_id(self):
        # The marker comes only from verified token claims — never from the
        # request body, a vendor namespace, or a client-chosen value.
        self.assertIn('"product-mcp-v1:" + identity.clientId', self.ts)
        self.assertNotIn('"product-mcp-v1:" + native', self.ts)
        self.assertNotIn('"product-mcp-v1:" + chatgpt', self.ts)

    def test_generic_admission_needs_no_vendor_namespace_and_no_meta(self):
        # Admission no longer reads _meta at all: the old hard "return
        # denied" on absent meta and the metaObject parsing are both gone.
        self.assertNotIn("metaObject", self.ts)
        self.assertNotIn("openai/session", self.ts)
        self.assertNotIn("ordax/native-session", self.ts)
        branch = _generic_branch(self.ts)
        self.assertNotIn("openai/session", branch)
        self.assertNotIn("ordax/native-session", branch)

    def test_generic_branch_names_no_vendor_or_ai(self):
        branch = _generic_branch(self.ts).lower()
        for forbidden in ("openai", "chatgpt", "forge", "muse", "claude", "gpt"):
            self.assertNotIn(forbidden, branch)

    def test_generic_admission_is_flag_gated_and_fails_closed(self):
        self.assertIn("PRODUCT_GENERIC_MCP_SESSION_ENABLED?: string;", self.ts)
        self.assertIn('env.PRODUCT_GENERIC_MCP_SESSION_ENABLED !== "enabled"', self.ts)
        self.assertIn('PRODUCT_GENERIC_MCP_SESSION_ENABLED = "enabled"', self.toml)

    def test_generic_admission_requires_a_signed_product_mcp_client(self):
        branch = _generic_branch(self.ts)
        self.assertIn("await authenticateMcp(request.clone(), env)", branch)
        self.assertIn("!identity.ok", branch)
        self.assertIn('identity.clientKind !== "product-mcp"', branch)

    def test_generic_marker_grants_nothing_by_itself(self):
        lowered = self.ts.lower()
        self.assertIn("correlation", lowered)
        self.assertNotIn("ordax_remote_capability_grants", lowered)
        # Grants, device selection and Runtime confirmation still happen
        # downstream, in the same PostgreSQL store as the legacy paths.
        self.assertIn("central_session_marker_required", self.ts)

    def test_legacy_vendor_namespaces_are_removed_from_admission(self):
        # Neither legacy namespace admits, denies or is read anymore.
        for forbidden in (
            '"ordax/native-session"',
            '"openai/session"',
            '"forge-native-v1:" + native',
            "validChatGptSessionMarker",
            "FORGE_NATIVE_DELEGATION_ENABLED",
            "authorizeNativeClient",
            "resolveForgeMcpInstance",
        ):
            self.assertNotIn(forbidden, self.ts)

    def test_native_rollout_flag_is_gone_everywhere(self):
        # The flag died with the native branch: no source, config or gate
        # may reference it anymore.
        for text in (self.entry, self.toml, self.release):
            self.assertNotIn("FORGE_NATIVE_DELEGATION_ENABLED", text)
            self.assertNotIn("forge_native_rollout_flag_invalid", text)

    def test_entry_has_no_native_retry_plumbing(self):
        for forbidden in (
            "nativeSessionRequested",
            "verifiedNativeRetryClientId",
            "FORGE_NATIVE_DELEGATION_ENABLED",
        ):
            self.assertNotIn(forbidden, self.entry)
        self.assertNotIn("verifiedNativeRetryClientId", self.http)

    def test_verified_identity_is_reused_without_a_second_jwt_check(self):
        self.assertIn("verifiedClientProof", self.ts)
        self.assertNotIn("nativeClientProof", self.ts)
        self.assertIn("context.verifiedClientProof ?? await authenticate(request, env)", self.ts)

    def test_entry_no_longer_claims_a_single_public_mcp_identity(self):
        self.assertNotIn("ChatGPT keeps the only public MCP identity", self.entry)
        self.assertIn("vendor-neutral", self.entry)

    def test_no_vendor_meta_fields_in_tool_definitions(self):
        # The ChatGPT-only _meta display fields are gone from tools/list.
        for forbidden in (
            '"openai/profile"',
            '"openai/toolInvocation/invoking"',
            '"openai/toolInvocation/invoked"',
            "toolInvocationText",
        ):
            self.assertNotIn(forbidden, self.http)

    def test_guidance_and_descriptions_are_vendor_neutral(self):
        self.assertNotIn("ADR-033 defines OrdaX MCP", self.http)
        self.assertNotIn("do not require a ChatGPT conversation marker", self.http)
        self.assertNotIn("No ChatGPT conversation marker", self.entry)
        self.assertNotIn("the private ChatGPT session marker", self.entry)

    def test_native_namespace_is_gone_from_retry_digest(self):
        # The digest never reads the removed namespace; a native value is
        # ignored, never a digest input and never a denial.
        self.assertNotIn('"ordax/native-session"', self.http)
        self.assertNotIn("forge-native-v1:", self.http)
        self.assertNotIn("verifiedNativeClientId", self.http)

    def test_chatgpt_marker_survives_only_in_retry_digest_with_cut_date(self):
        # The ONE deliberate exception: the ChatGPT per-conversation marker
        # is still a retry-correlation input (Forge App writes from ChatGPT
        # hard-require a digest and no verified standard-session-id
        # correlation exists for that client yet). It must carry the cut
        # date and the migration note, and must not appear in admission.
        self.assertIn('"openai/session"', self.http)
        self.assertIn(CUT_DATE, self.http)
        self.assertIn("forge_app_adapter", self.http.lower())
        self.assertNotIn('"openai/session"', self.ts)
        self.assertNotIn('"openai/session"', self.entry)

    def test_release_gate_knows_the_generic_flag(self):
        self.assertIn('"PRODUCT_GENERIC_MCP_SESSION_ENABLED":"enabled"', self.release)
        self.assertIn("generic_mcp_session_rollout_flag_invalid", self.release)


if __name__ == "__main__":
    unittest.main()
