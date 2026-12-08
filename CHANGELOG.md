# Changelog

All notable changes to `@paymos/elysia` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added

- Official Elysia (`>=1.4.0 <2.0.0`) plugin `paymos(options)` attaching a typed `PaymosClient` (`scoped` by default, configurable to `global`) with automatic per-instance non-secret seeds so distinct clients never collide across route groups.
- Official Elysia webhook plugin `paymosWebhook(options)` mounting a raw-body verified route (default `POST /webhooks/paymos`) using a route-local custom parser (`parse: () => true`) compatible with both `aot: true` and `aot: false` and global `.onParse()` hooks, with streaming `maxBodyBytes` (HTTP `413`), fail-closed `X-Webhook-Signature` dual-`v1` secret rotation verification, constant-time byte comparison, pre-body replay window validation, and strict JSON envelope validation without affecting sibling JSON routes.
- Zero-dependency Web Crypto (`crypto.subtle`) canonical utilities: `signRequest`, `buildCanonicalQuery`, `signWebhook`, and `verifyWebhookSignature`, compatible across Bun, Node.js 20+, Cloudflare Workers, and Deno.
- Hardened `PaymosClient` covering Payment (`pk_*`: invoices, Host-to-Host `confirm-payment`, Payment Channels, channel deposits, refunds, sandbox simulators), optional Payout (`rk_*`: balances, withdrawals, sandbox completion simulator), and unauthenticated `GET /v1/time`, with ASCII anti-SSRF HTTPS `baseUrl` validation (`allowInsecureHttp` for loopback HTTP tests only), `redirect: "error"`, bounded response reading (`maxResponseBytes`), capped `Retry-After`/backoff (`maxRetryDelayMs`), explicit per-attempt timer cleanup, strict path-segment validation, and secret redaction on errors, causes, and inspection.
- Dual ESM (`dist/esm/`) and CJS (`dist/cjs/`) builds with full TypeScript `.d.ts` declarations.
