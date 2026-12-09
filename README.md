# @paymos/elysia

Official **[Paymos](https://paymos.io)** plugin for **[Elysia](https://elysiajs.com)** (`>=1.4.0 <2.0.0`) — zero runtime dependencies, 100% Web Crypto API (`crypto.subtle`), dual ESM + CJS output.

Paymos is a custodial crypto payment gateway accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), settled into a unified double-entry merchant ledger per asset.

- Website: [paymos.io](https://paymos.io)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhooks: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Server SDKs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing) — `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants), `0%` Paymos withdrawal commission with subsidised network fees
- Video Walkthroughs: [YouTube `@paymos_io`](https://www.youtube.com/@paymos_io)

## Features

- **100% Web Standards (Zero Runtime Dependencies):** Built strictly on `crypto.subtle`, `TextEncoder`, `fetch`, and `AbortController`. Runs natively on **Bun**, **Node.js 20+**, **Cloudflare Workers**, and **Deno**.
- **`paymos(options)` Elysia Plugin:** Attaches a typed `paymos` (`PaymosClient`) instance to route handlers using `new Elysia({ name: '@paymos/elysia', seed })` with `'scoped'` (default) or `'global'` scope and automatic non-secret per-client seeds so distinct clients (e.g. Sandbox and Production groups) never collide.
- **Payment (`pk_*`) & Payout (`rk_*`) Key Separation:** Covers invoices, Host-to-Host `confirm-payment`, Payment Channels, channel deposits, server-calculated refunds, sandbox simulators, unauthenticated `GET /v1/time`, plus optional Payout-key balances and withdrawals—all against the single canonical endpoint `https://api.paymos.io` (used for both Sandbox `pk_test_*`/`rk_test_*` and Production `pk_live_*`/`rk_live_*`).
- **`paymosWebhook(options)` Elysia Plugin:** Mounts a dedicated verified webhook route (default `POST /webhooks/paymos`) with a route-local custom parser (`parse: () => true`) that works cleanly in both AOT (`aot: true`) and dynamic (`aot: false`) modes as well as alongside global `.onParse()` hooks without touching sibling JSON routes. Enforces streaming `maxBodyBytes` (HTTP `413`), fail-closed `X-Webhook-Signature` (`t={ts},v1={hex}`) verification with dual-`v1` rotation, constant-time byte comparison, replay window (`300s` default, max `86400s`), and Paymos webhook envelope validation.
- **Hardened Security Defaults:** Strict ASCII anti-SSRF HTTPS `baseUrl` validation (loopback `http://` only with `allowInsecureHttp: true`), `redirect: "error"` (never follows HTTP redirects), bounded response reading (`maxResponseBytes`, default `2 MiB`), bounded retry backoff and `Retry-After` capping (`maxRetryDelayMs`, default `30s`), explicit timer cleanup in `finally`, strict path-segment traversal protection, and automatic secret redaction on errors, causes, and inspection.

## Installation

### Bun

```bash
bun add @paymos/elysia elysia
```

### Node.js (npm / pnpm / yarn)

```bash
npm install @paymos/elysia elysia
```

## Quick Start

### Bun (with `paymos` + `paymosWebhook`)

```ts
import { Elysia } from "elysia";
import { paymos, paymosWebhook } from "@paymos/elysia";

const app = new Elysia()
  .use(
    paymos({
      apiKey: process.env.PAYMOS_API_KEY!, // pk_test_* or pk_live_*
      apiSecret: process.env.PAYMOS_API_SECRET!,
      // Optional Payout credentials for balances & withdrawals:
      // payoutApiKey: process.env.PAYMOS_PAYOUT_API_KEY, // rk_test_* or rk_live_*
      // payoutApiSecret: process.env.PAYMOS_PAYOUT_API_SECRET,
    }),
  )
  .use(
    paymosWebhook({
      path: "/webhooks/paymos", // default
      webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,
      toleranceSeconds: 300, // default (0..86400)
      maxBodyBytes: 1_048_576, // 1 MiB default (returns 413 if exceeded)
      onEvent: async (event, ctx) => {
        switch (event.event_type) {
          case "invoice.paid":
          case "invoice.paid_over":
            // Deduplicate deliveries by verified event.event_id and money state by invoice_id
            console.log("Invoice settled:", event.event_id, ctx.verification.timestamp);
            break;
          case "payment_channel.deposit.confirmed":
            // Credit customer balance only on confirmed deposits (keyed by deposit id)
            console.log("Channel deposit confirmed:", event.event_id);
            break;
          case "withdrawal.completed":
            console.log("Withdrawal completed:", event.event_id);
            break;
        }
      },
    }),
  )
  .post("/api/invoices", async ({ paymos }) => {
    // Fiat-priced invoices omit `network` so the payer chooses asset and network at checkout
    return paymos.createInvoice({
      project_id: process.env.PAYMOS_PROJECT_ID!,
      amount: "47.00",
      currency: "USD",
      external_order_id: `order-${Date.now()}`,
      products: [
        {
          title: "Studio Pro",
          description: "One-month access",
          quantity: 1,
          unit_amount: "47.00",
        },
      ],
    });
  })
  .post("/api/channels/:customerId", ({ paymos, params }) => {
    return paymos.createPaymentChannel({
      project_id: process.env.PAYMOS_PROJECT_ID!,
      external_id: params.customerId,
    });
  })
  .listen(3000);

console.log(`Elysia + Paymos listening at ${app.server?.url}`);
```

### Node.js 20+ (Web Standard `app.handle` or Node Adapter)

```ts
import { Elysia } from "elysia";
import { paymos, paymosWebhook } from "@paymos/elysia";

export const app = new Elysia()
  .use(
    paymos({
      apiKey: process.env.PAYMOS_API_KEY!,
      apiSecret: process.env.PAYMOS_API_SECRET!,
    }),
  )
  .use(
    paymosWebhook({
      webhookSecret: () => process.env.PAYMOS_WEBHOOK_SECRET,
      onEvent: async (event) => {
        if (event.event_type === "invoice.paid") {
          // Deduplicate deliveries by event.event_id and order fulfillment by invoice_id
        }
      },
    }),
  )
  .get("/api/invoices/:id", ({ paymos, params }) => paymos.getInvoice(params.id));

// Works with any Fetch-compatible runtime (Node 20+, Cloudflare Workers, Deno, Bun)
// const response = await app.handle(new Request("http://localhost/api/invoices/inv_123"));
```

## Payout Operations (`rk_*` Key Separation)

Paymos separates Payment keys (`pk_*`) from Payout keys (`rk_*`). Pass `payoutApiKey` and `payoutApiSecret` (matching the same Sandbox or Production environment) alongside `apiKey`/`apiSecret` when your service also queries balances or initiates withdrawals:

```ts
app
  .use(
    paymos({
      apiKey: process.env.PAYMOS_API_KEY!, // pk_live_*
      apiSecret: process.env.PAYMOS_API_SECRET!,
      payoutApiKey: process.env.PAYMOS_PAYOUT_API_KEY!, // rk_live_*
      payoutApiSecret: process.env.PAYMOS_PAYOUT_API_SECRET!,
    }),
  )
  .get("/api/balances", ({ paymos }) => paymos.getBalances())
  .post("/api/withdrawals", ({ paymos }) =>
    paymos.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20", // 11 payout networks supported (NEAR and SUI are deposit-only)
      currency: "USDT",
      amount: "25.00",
      external_order_id: `payout-${Date.now()}`,
    }),
  );
```

## Standalone Web Crypto Utilities

Use the canonical HMAC-SHA256 helpers directly anywhere Web Crypto is available:

```ts
import {
  buildCanonicalQuery,
  signRequest,
  signWebhook,
  verifyWebhookSignature,
} from "@paymos/elysia";

const query = buildCanonicalQuery({
  project_id: "prj/a",
  limit: 50,
  status: ["paid_over", "paid"],
});
// => "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"

const signed = await signRequest({
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: Math.floor(Date.now() / 1000),
  method: "GET",
  path: "/v1/invoices",
  query,
});
// signed.headers => { Authorization: "HMAC-SHA256 ...", "X-Request-Timestamp": "..." }

const { header } = await signWebhook({
  secret: "whsec_primary",
  secondarySecret: "whsec_rotated",
  timestamp: Math.floor(Date.now() / 1000),
  rawBody: '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
});

const verification = await verifyWebhookSignature({
  secret: "whsec_rotated",
  signatureHeader: header,
  rawBody: '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
  toleranceSeconds: 300,
});
```

## Webhook Security & Idempotency Guarantees

`paymosWebhook()` enforces the following fail-closed behavior in order:

1. **Empty or missing `webhookSecret` -> `401` (`invalid_signature`):** Never accepts unsigned traffic if configuration is absent; cancels any unread request stream and masks internal configuration or clock failures as generic `invalid_signature` on default HTTP responses (while still passing the internal reason to server-side `onError` callbacks).
2. **Oversized `Content-Length` -> `413` (`payload_too_large`):** Rejects declared oversized payloads before reading bytes.
3. **Missing or malformed `X-Webhook-Signature` -> `401`:** Rejects missing headers (`missing_signature`), spaces around `=`, duplicate or leading-zero or non-integer `t=`, and malformed `v1=` hex values (`malformed_header`).
4. **Early replay-window rejection -> `401` (`timestamp_skew`):** Rejects stale or future timestamps outside `toleranceSeconds` (default `300s`, max `86400s`) before streaming the body.
5. **Bounded raw-body reading -> `413` (`payload_too_large`):** Streams exact wire bytes up to `maxBodyBytes` (default `1 MiB`) and aborts immediately if exceeded.
6. **Dual-`v1` HMAC verification -> `401` (`invalid_signature`):** Verifies HMAC-SHA256 over the exact raw UTF-8 wire bytes (supporting 24-hour secret rotation with multiple `v1=` entries) using constant-time byte comparison.
7. **Strict UTF-8, JSON object & envelope validation -> `400`:** Rejects invalid UTF-8 (`invalid_utf8`), invalid JSON (`invalid_json`), non-object JSON payloads (`null`, arrays, primitives), and payloads missing required Paymos envelope fields (`event_id`, `event_type`, `version`, `occurred_at`, `data`) (`invalid_payload`).
8. **RFC 9457 `ProblemDetails` error responses (`application/problem+json`):** All default webhook error responses (and fallbacks if a custom `onError` callback throws) return canonical RFC 9457 `ProblemDetails` (`{ type, title, status, detail, code }` linking to [Paymos Error Codes](https://paymos.io/docs/errors/codes)) with `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`, using static safe messages with zero internal exception or server configuration leakage.
9. **Isolated raw parsing:** Uses a route-local custom parser (`parse: () => true`) compatible with both `aot: true` and `aot: false` and global `.onParse()` hooks so normal JSON body parsing on every other route in your Elysia app remains untouched.

> **Idempotency warning:** **NEVER deduplicate webhooks on the unsigned `X-Webhook-Id` HTTP header.** Because `X-Webhook-Id` is not covered by the HMAC signature, an intermediary or replay could vary it. Always deduplicate webhook deliveries on the signed `event.event_id` inside the verified JSON envelope, and gate money/business state transitions on the underlying resource ID (`invoice_id`, `withdrawal_id`, or payment-channel deposit `id`).

## API Reference

### Elysia Plugins

- `paymos(options)` — Attaches `Context.paymos` (`PaymosClient`) (`as?: 'scoped' | 'global'`, default `'scoped'`).
- `paymosWebhook(options)` — Registers a verified `POST` webhook route (`path?: string`, default `'/webhooks/paymos'`).

### `PaymosClient` Methods

- **Payment (`pk_*`):**
  - `createInvoice(input)` (`POST /v1/invoices`)
  - `getInvoice(invoiceId)` (`GET /v1/invoices/{id}`)
  - `listInvoices(params?)` (`GET /v1/invoices`)
  - `cancelInvoice(invoiceId, reason)` (`POST /v1/invoices/{id}/cancel`)
  - `confirmInvoicePayment(invoiceId, input)` (`POST /v1/invoices/{id}/confirm-payment`)
  - `simulateInvoicePayment(invoiceId, stage)` (`POST /v1/sandbox/invoices/{id}/simulate-payment`)
  - `createPaymentChannel(input)` (`POST /v1/payment-channels`)
  - `getPaymentChannel(paymentChannelId)` (`GET /v1/payment-channels/{id}`)
  - `listPaymentChannels(params?)` (`GET /v1/payment-channels`)
  - `blockPaymentChannel(paymentChannelId)` (`POST /v1/payment-channels/{id}/block`)
  - `unblockPaymentChannel(paymentChannelId)` (`POST /v1/payment-channels/{id}/unblock`)
  - `simulatePaymentChannelDeposit(paymentChannelId, input)` (`POST /v1/sandbox/payment-channels/{id}/simulate-deposit`)
  - `listPaymentChannelDeposits(params?)` (`GET /v1/payment-channel-deposits`)
  - `getPaymentChannelDeposit(depositId)` (`GET /v1/payment-channel-deposits/{id}`)
  - `createRefund(input)` (`POST /v1/refunds`)
  - `getRefund(refundId)` (`GET /v1/refunds/{id}`)
  - `listRefunds(params?)` (`GET /v1/refunds`)
  - `simulateRefund(refundId, status)` (`POST /v1/sandbox/refunds/{id}/simulate`)
- **Payout (`rk_*`):**
  - `getBalances()` (`GET /v1/balances`)
  - `createWithdrawal(input)` (`POST /v1/withdrawals`)
  - `getWithdrawal(withdrawalId)` (`GET /v1/withdrawals/{id}`)
  - `listWithdrawals(params?)` (`GET /v1/withdrawals`)
  - `cancelWithdrawal(withdrawalId, reason)` (`POST /v1/withdrawals/{id}/cancel`)
  - `simulateWithdrawalCompletion(withdrawalId)` (`POST /v1/sandbox/withdrawals/{id}/simulate-completion`)
- **System & Low-Level:** `getTime()` (unauthenticated `GET /v1/time`), `request(method, path, options?)`

### Crypto, Validation & Errors

- `signRequest`, `buildCanonicalQuery`, `canonicalizeQuery`, `normalizeRawQueryString`, `signWebhook`, `signWebhookPayload`, `buildWebhookSignatureHeader`, `verifyWebhookSignature`, `parseWebhookSignatureHeader`, `constantTimeEqual`, `sha256Hex`, `computeBodyHash`, `encodePathSegment`, `validatePathSegment`
- `isValidBaseUrl`, `normalizeBaseUrl`, `isAcceptedCryptoAsset`, `isValidDecimalAmount`, `isValidNonNegativeDecimalAmount`
- `PaymosError`, `PaymosConfigurationError`, `PaymosApiError`, `redactSecrets`, `redactProblemDetails`, `sanitizeErrorCause`, `parseRetryAfterMs`

## License

MIT — Copyright (c) 2026 Paymos Labs
