# Changelog

All notable changes to `@paymos/elysia` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-09

### Security & Changed

- **RFC 9457 `ProblemDetails` webhook error responses (`paymosWebhook`)**: Converted all default HTTP error responses and `onError`-throws fallbacks to canonical RFC 9457 `ProblemDetails` (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with `{ type, title, status, detail, code }` linking to `https://paymos.io/docs/errors/codes#<code>`.
- **Zero exception or server-config leakage**: Mapped all webhook failure codes strictly through static safe messages (never propagating raw `error.message` or `verification.message` into HTTP responses), wrapped `verifyWebhookSignature` calls fail-closed, and masked internal configuration/clock failures (`empty_secret`, `invalid_tolerance`, `invalid_timestamp`, `invalid_body`) to generic `401 invalid_signature` (`"Webhook signature verification failed."`) on default HTTP responses while preserving custom `onError` callbacks.
- Updated `PAYMOS_USER_AGENT` to `paymos-elysia/1.0.1`.

## [1.0.0] - 2026-12-08

### Added

- Official Elysia (`>=1.4.0 <2.0.0`) plugin `paymos(options)` attaching a typed `PaymosClient` (`scoped` by default, configurable to `global`) with automatic per-instance non-secret seeds so distinct clients never collide across route groups.
- Official Elysia webhook plugin `paymosWebhook(options)` mounting a raw-body verified route (default `POST /webhooks/paymos`) using a route-local custom parser (`parse: () => true`) compatible with both `aot: true` and `aot: false` and global `.onParse()` hooks, with streaming `maxBodyBytes` (HTTP `413`), fail-closed `X-Webhook-Signature` dual-`v1` secret rotation verification, constant-time byte comparison, pre-body replay window validation, and strict JSON envelope validation without affecting sibling JSON routes.
- Zero-dependency Web Crypto (`crypto.subtle`) canonical utilities: `signRequest`, `buildCanonicalQuery`, `signWebhook`, and `verifyWebhookSignature`, compatible across Bun, Node.js 20+, Cloudflare Workers, and Deno.
- Hardened `PaymosClient` covering Payment (`pk_*`: invoices, Host-to-Host `confirm-payment`, Payment Channels, channel deposits, refunds, sandbox simulators), optional Payout (`rk_*`: balances, withdrawals, sandbox completion simulator), and unauthenticated `GET /v1/time`, with ASCII anti-SSRF HTTPS `baseUrl` validation (`allowInsecureHttp` for loopback HTTP tests only), `redirect: "error"`, bounded response reading (`maxResponseBytes`), capped `Retry-After`/backoff (`maxRetryDelayMs`), explicit per-attempt timer cleanup, strict path-segment validation, and secret redaction on errors, causes, and inspection.
- Dual ESM (`dist/esm/`) and CJS (`dist/cjs/`) builds with full TypeScript `.d.ts` declarations.
