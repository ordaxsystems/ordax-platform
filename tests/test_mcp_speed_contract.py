from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTTP = ROOT / "control-plane" / "cloudflare" / "src" / "mcp_http.ts"
AUTH = ROOT / "control-plane" / "cloudflare" / "src" / "product_auth.ts"


def _function(ts: str, name: str) -> str:
    """The body of one top-level function, up to its column-0 closing brace."""
    start = ts.index(name)
    end = ts.index("\n}\n", start) + 3
    return ts[start:end]


class McpSpeedContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ts = HTTP.read_text(encoding="utf-8")
        cls.auth = AUTH.read_text(encoding="utf-8")

    # --- tools/list pagination + summary ---

    def test_tools_list_uses_list_tools_page(self):
        handler = _function(self.ts, 'if (method === "tools/list")')
        # Pagination runs over the resolved catalog (Product + Forge
        # projection), so both catalog views stay identical.
        self.assertIn("resolveExposedCatalog(id, allowedTools, resolveProjectedTools)", handler)
        self.assertIn("listToolsPage(catalog.definitions", handler)
        self.assertIn("Invalid params", handler)

    def test_no_cursor_no_summary_returns_current_full_catalog(self):
        page = _function(self.ts, "export function listToolsPage(")
        self.assertIn('return { tools: [...definitions] };', page)

    def test_pagination_is_cursor_based_with_next_cursor(self):
        self.assertIn("export function encodeToolsListCursor(", self.ts)
        self.assertIn("export function decodeToolsListCursor(", self.ts)
        self.assertIn("nextCursor: encodeToolsListCursor(", self.ts)
        self.assertIn("TOOLS_LIST_PAGE_SIZE = 25", self.ts)

    def test_invalid_cursor_and_params_fail_closed(self):
        page = _function(self.ts, "export function listToolsPage(")
        self.assertIn("decodeToolsListCursor(params.cursor)", page)
        self.assertIn("return null;", page)
        self.assertIn("key !== \"cursor\" && key !== \"pageSize\" && key !== \"summary\"", page)

    def test_summary_mode_drops_schemas(self):
        summary = _function(self.ts, "export function summarizeToolDefinition(")
        self.assertIn("name: tool.name", summary)
        self.assertIn("summary.description = tool.description", summary)
        self.assertNotIn("inputSchema", summary)
        self.assertNotIn("outputSchema", summary)
        self.assertNotIn("annotations", summary)

    def test_catalog_revision_still_uses_full_definitions(self):
        # Pagination/summary are projections; the revision identity must not
        # change when a client asks for a page or a slim entry.
        self.assertIn("mcpCatalogRevision(toolDefinitions())", self.ts)

    # --- poll: request-local authorization cache ---

    def test_poll_cache_is_request_local_not_isolate_global(self):
        wait = _function(self.ts, "async function waitForAction(")
        self.assertIn("pollAuthorization", wait)
        self.assertIn("acceptedReceipt && initiallyQueued", wait)
        # The cache is created inside waitForAction (one incoming request's
        # poll loop), never at module scope.
        before = self.ts.split("async function waitForAction(")[0]
        self.assertNotIn("pollAuthorization", before)

    def test_poll_cache_ttl_is_the_caller_deadline(self):
        wait = _function(self.ts, "async function waitForAction(")
        self.assertIn("expiresAtMs: deadline", wait)
        self.assertIn("Date.now() >= pollAuthorization.expiresAtMs", wait)

    def test_poll_cache_never_serves_a_status(self):
        wait = _function(self.ts, "async function waitForAction(")
        # The cache only gates the first delay; the projection always comes
        # from a fresh SQL read below it.
        cache_use = wait.index("if (pollAuthorization && !completionHintSeen)")
        read = wait.index("readActionStatusWithRecovery(source, requestId", cache_use)
        self.assertGreater(read, cache_use)
        self.assertIn("pollAuthorization = null;", wait)

    def test_standalone_status_check_never_uses_the_cache(self):
        wait = _function(self.ts, "async function waitForAction(")
        self.assertIn("acceptedReceipt && initiallyQueued", wait)
        # acceptedReceipt=false (ordax_action_status) builds no cache.
        self.assertIn("? {\n        requestId,", wait)

    def test_no_cross_request_permission_cache_is_created(self):
        # The repo rule (product_auth.ts) still holds: token/permission
        # outcomes must never be cached across requests. The poll cache is
        # declared exactly once, inside waitForAction, and nowhere else.
        self.assertIn("token/permission outcomes", self.auth)
        self.assertIn("must never be cached", self.auth)
        self.assertEqual(self.ts.count("let pollAuthorization"), 1)
        before = self.ts.split("async function waitForAction(")[0]
        self.assertNotIn("pollAuthorization", before)

    def test_poll_delay_schedule_is_unchanged(self):
        self.assertIn(
            "return Math.min(remainingMs, 250 * (2 ** step), 2500);", self.ts)
