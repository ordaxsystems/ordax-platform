from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "control-plane" / "cloudflare" / "src" / "product_central_device_session.ts"
ENTRY = ROOT / "control-plane" / "cloudflare" / "src" / "product_mcp_entry.ts"
WRANGLER = ROOT / "control-plane" / "cloudflare" / "wrangler.mcp.toml"
CLIENT = (
    Path.home()
    / "workspace"
    / "custom-connectors"
    / "custom.ordax-mcp"
    / "bin"
    / "client.py"
)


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
        cls.toml = WRANGLER.read_text(encoding="utf-8")

    def test_generic_marker_is_derived_from_signed_oauth_client_id(self):
        # The marker comes only from verified token claims — never from the
        # request body, a vendor namespace, or a client-chosen value.
        self.assertIn('"product-mcp-v1:" + identity.clientId', self.ts)
        self.assertNotIn('"product-mcp-v1:" + native', self.ts)
        self.assertNotIn('"product-mcp-v1:" + chatgpt', self.ts)

    def test_generic_admission_needs_no_vendor_namespace_and_no_meta(self):
        # Missing _meta must not deny before the generic fallback: the old
        # hard "return denied" on absent meta is gone.
        self.assertNotIn('if (!meta || typeof meta !== "object"', self.ts)
        self.assertIn("metaObject", self.ts)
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

    def test_legacy_vendor_namespaces_still_work(self):
        self.assertIn('"ordax/native-session"', self.ts)
        self.assertIn('"openai/session"', self.ts)
        self.assertIn('"forge-native-v1:" + native', self.ts)
        self.assertIn("validChatGptSessionMarker(chatgpt)", self.ts)

    def test_legacy_namespace_ambiguity_still_denied(self):
        branch = self.ts.split("const native = metaObject", 1)[1]
        guard = branch.split("return denied;")[0]
        self.assertIn("chatgpt !== undefined", guard)

    def test_verified_identity_is_reused_without_a_second_jwt_check(self):
        self.assertIn("verifiedClientProof", self.ts)
        self.assertNotIn("nativeClientProof", self.ts)
        self.assertIn("context.verifiedClientProof ?? await authenticate(request, env)", self.ts)

    def test_entry_no_longer_claims_a_single_public_mcp_identity(self):
        self.assertNotIn("ChatGPT keeps the only public MCP identity", self.entry)
        self.assertIn("vendor-neutral", self.entry)

    def test_release_gate_knows_the_generic_flag(self):
        release = (ROOT / "scripts" / "cloudflare" / "check_mcp_release.py").read_text(encoding="utf-8")
        self.assertIn('"PRODUCT_GENERIC_MCP_SESSION_ENABLED":"enabled"', release)
        self.assertIn("generic_mcp_session_rollout_flag_invalid", release)


class GenericProductMcpClientContractTests(unittest.TestCase):
    @unittest.skipUnless(
        CLIENT.exists(),
        "Muse connector checkout not present on this machine; "
        "server-side contract tests above still apply",
    )
    def test_client_sends_no_vendor_session_namespace(self):
        text = CLIENT.read_text(encoding="utf-8")
        # The v1 per-AI namespace is gone: no nonce, no _meta marker.
        self.assertNotIn('params["_meta"]', text)
        self.assertNotIn('"ordax/product-session":', text)
        self.assertNotIn("_PRODUCT_DIRECT_NONCE", text)
        self.assertNotIn("secrets.token_urlsafe", text)
        self.assertNotIn("ORDAX_PRODUCT_DIRECT_SESSION", text)


if __name__ == "__main__":
    unittest.main()
