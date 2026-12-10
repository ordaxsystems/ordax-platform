import { claimProductActionD1, startProductActionD1, renewProductActionLeaseD1, progressProductActionD1, reportProductActionD1 } from "../src/product_d1_action_store.ts";

// Build-only module: not mounted by the public MCP or exposed as a route.
export default { async fetch() { return new Response("D1 action store module compiled"); } };
