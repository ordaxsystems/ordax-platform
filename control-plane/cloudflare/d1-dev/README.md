# OrdaX MCP — Cloudflare D1 development worker

This is an **isolated development-only MCP** used while the operational data layer is being moved to Cloudflare D1.

## Runtime

- Worker: `ordax-mcp-d1-dev`
- Entry point: `dev/ordax-mcp-d1-dev.mjs`
- Wrangler config: `wrangler.d1-dev.toml`
- D1 binding: `DB` → `ordax-product-state`
- Public development endpoint: `https://ordax-mcp-d1-dev.ordaxsystems.workers.dev/mcp`
- Health endpoint: `https://ordax-mcp-d1-dev.ordaxsystems.workers.dev/health`

This worker has **no Supabase, PostgreSQL, Hyperdrive, OAuth, or user-auth dependency**. Its currently published tool surface is deliberately read-only: status, device inventory, recent action receipts (redacted fields only), and schema inventory. It never dispatches commands or writes to devices.

The unauthenticated workers.dev endpoint is therefore restricted to read-only development diagnostics. Do not add write or computer-control tools here until device-level credentials, action authorization, idempotency, leasing, and Runtime attestation have been ported and tested.

## D1 schema

`d1-dev/migrations/0001_product_state.sql` is the checked-in baseline for a fresh development D1 database. It was exported from the existing `ordax-product-state` schema. Cloudflare's internal `_cf_KV` and SQLite internal tables are intentionally excluded.

The existing D1 database is currently the development store; its existing test records are not reseeded by this worker or migration.

## Relationship to production

This does **not** replace the current canonical `ordax-mcp` Worker or move `mcp.ordax.com.br`. Production deployment remains untouched until the complete D1 data adapter, device transport, Forge operations, and end-to-end checks are ported. This separation prevents an incomplete D1 adapter from taking down the installed Runtime.

## Local deploy

Use the account's existing Cloudflare CLI workflow with `wrangler.d1-dev.toml`. Do not deploy with `wrangler.mcp.toml`; that remains the current production target during this migration.
