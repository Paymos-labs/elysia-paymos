import { Elysia } from "elysia";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_WEBHOOK_PATH,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosClient,
  PaymosConfigurationError,
  paymos,
  paymosWebhook,
  signWebhook,
  type PaymosWebhookEvent,
} from "../src/index.js";

async function expectProblemDetails(
  res: Response,
  expected: {
    status: 400 | 401 | 403 | 413 | 500;
    title: string;
    code: string;
    detail: string;
  },
  forbiddenSubstrings: readonly string[] = [],
): Promise<Record<string, unknown>> {
  expect(res.status).toBe(expected.status);
  expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("cache-control")).toBe("no-store");

  const rawText = await res.text();
  for (const forbidden of forbiddenSubstrings) {
    expect(rawText, `Response body leaked forbidden substring: ${forbidden}`).not.toContain(
      forbidden,
    );
  }

  const parsed = JSON.parse(rawText) as Record<string, unknown>;
  expect("error" in parsed).toBe(false);
  expect(parsed).toEqual({
    type: `https://paymos.io/docs/errors/codes#${expected.code}`,
    title: expected.title,
    status: expected.status,
    detail: expected.detail,
    code: expected.code,
  });
  return parsed;
}

describe("paymos() Elysia plugin", () => {
  it("attaches a typed PaymosClient with scoped lifecycle and executes signed API calls", async () => {
    const fetchSpy = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/v1/invoices")) {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_elysia_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_elysia_1",
            order: { external_id: "ord_1", amount: "47.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/balances")) {
        expect(new Headers(init?.headers).get("authorization")).toMatch(
          /^HMAC-SHA256 rk_test_elysia:/,
        );
        return new Response(JSON.stringify([{ currency: "USDT", available: "500.00" }]), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ server_time: 1700000000 }), { status: 200 });
    });

    const app = new Elysia()
      .use(
        paymos({
          apiKey: "pk_test_elysia",
          apiSecret: "sk_test_elysia",
          payoutApiKey: "rk_test_elysia",
          payoutApiSecret: "sk_test_payout_elysia",
          fetch: fetchSpy as typeof globalThis.fetch,
          clock: () => 1700000000 * 1000,
        }),
      )
      .post("/checkout", async ({ paymos: client, body }) => {
        const input = body as { amount: string; orderId: string };
        return client.createInvoice({
          project_id: "prj_1",
          amount: input.amount,
          currency: "USD",
          external_order_id: input.orderId,
        });
      })
      .get("/balances", ({ paymos: client }) => client.getBalances());

    const checkoutRes = await app.handle(
      new Request("http://localhost/checkout", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ amount: "47.00", orderId: "ord_1" }),
      }),
    );
    expect(checkoutRes.status).toBe(200);
    const inv = (await checkoutRes.json()) as { invoice_id: string };
    expect(inv.invoice_id).toBe("inv_elysia_1");

    const balRes = await app.handle(new Request("http://localhost/balances"));
    expect(balRes.status).toBe(200);
    expect(await balRes.json()).toEqual([{ currency: "USDT", available: "500.00" }]);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("isolates two distinct PaymosClient instances across /a and /b groups with zero seed collision", async () => {
    // Deliberately use keys with the SAME prefix and SAME length to verify monotonic WeakMap seed isolation.
    const fetchA = vi.fn(
      async (_input: string | URL | Request, init?: RequestInit) =>
        new Response(
          JSON.stringify({
            invoice_id: "from_A",
            authPrefix: new Headers(init?.headers).get("authorization")?.slice(0, 28),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    );
    const fetchB = vi.fn(
      async (_input: string | URL | Request, init?: RequestInit) =>
        new Response(
          JSON.stringify({
            invoice_id: "from_B",
            authPrefix: new Headers(init?.headers).get("authorization")?.slice(0, 28),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    );

    const app = new Elysia()
      .group("/a", (group) =>
        group
          .use(
            paymos({
              apiKey: "pk_test_1111aaaa",
              apiSecret: "sk_test_secret_a",
              fetch: fetchA as typeof globalThis.fetch,
            }),
          )
          .get("/inv", ({ paymos: client }) => client.getInvoice("inv_1")),
      )
      .group("/b", (group) =>
        group
          .use(
            paymos({
              apiKey: "pk_test_2222bbbb",
              apiSecret: "sk_test_secret_b",
              fetch: fetchB as typeof globalThis.fetch,
            }),
          )
          .get("/inv", ({ paymos: client }) => client.getInvoice("inv_1")),
      );

    const resA = await app.handle(new Request("http://localhost/a/inv"));
    const resB = await app.handle(new Request("http://localhost/b/inv"));

    expect(resA.status).toBe(200);
    expect(resB.status).toBe(200);
    expect(await resA.json()).toEqual({
      invoice_id: "from_A",
      authPrefix: "HMAC-SHA256 pk_test_1111aaaa",
    });
    expect(await resB.json()).toEqual({
      invoice_id: "from_B",
      authPrefix: "HMAC-SHA256 pk_test_2222bbbb",
    });
    expect(fetchA).toHaveBeenCalledTimes(1);
    expect(fetchB).toHaveBeenCalledTimes(1);
  });

  it("supports pre-built PaymosClient, global scope, clean deduplication, and never leaks secrets in seed", async () => {
    const fetchSpy = vi.fn(
      async () => new Response(JSON.stringify({ server_time: 123 }), { status: 200 }),
    );
    const client = new PaymosClient({
      apiKey: "pk_test_prebuilt",
      apiSecret: "sk_test_neverLeakMe",
      fetch: fetchSpy as typeof globalThis.fetch,
    });

    const plugin1 = paymos({ client, as: "global" });
    const plugin2 = paymos({ client, as: "global" });
    expect(plugin1.config.seed).toBe(plugin2.config.seed);
    expect(JSON.stringify(plugin1.config)).not.toContain("sk_test_neverLeakMe");

    const app = new Elysia()
      .use(plugin1)
      .use(plugin2)
      .get("/time", ({ paymos: p }) => p.getTime());
    const res = await app.handle(new Request("http://localhost/time"));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ server_time: 123 });
  });
});

describe("paymosWebhook() Elysia plugin", () => {
  const SECRET = "whsec_elysia_test_secret";
  const NOW = 1700000000;

  it("verifies whitespace-padded raw JSON without re-serialization and preserves sibling JSON routes", async () => {
    const receivedEvents: PaymosWebhookEvent[] = [];
    let capturedRawBody = "";
    let capturedMatchedIndex = -1;

    const rawPayload =
      '  {\n  "event_id" : "evt_ws_1" ,\n  "event_type" : "invoice.paid" ,\n  "version" : 1 ,\n  "occurred_at" : 1700000000 ,\n  "data" : {  "invoice_id" : "inv_ws_1" ,  "note" : "café ✓" , "amount" : "10.50"  }\n}\n  ';

    const signed = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: rawPayload,
    });

    const app = new Elysia()
      .use(
        paymosWebhook({
          webhookSecret: SECRET,
          nowSeconds: NOW,
          onEvent: (event, ctx) => {
            receivedEvents.push(event);
            capturedRawBody = ctx.rawBody;
            capturedMatchedIndex = ctx.verification.matchedIndex;
          },
        }),
      )
      .post("/api/orders", ({ body }) => ({ parsed: body }));

    const webhookRes = await app.handle(
      new Request(`http://localhost${DEFAULT_WEBHOOK_PATH}`, {
        method: "POST",
        headers: {
          "content-type": "application/json; charset=utf-8",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body: rawPayload,
      }),
    );

    expect(webhookRes.status).toBe(200);
    expect(await webhookRes.json()).toEqual({ received: true });
    expect(receivedEvents).toHaveLength(1);
    expect(receivedEvents[0]!.event_id).toBe("evt_ws_1");
    expect((receivedEvents[0]!.data as Record<string, unknown>).note).toBe("café ✓");
    expect(capturedRawBody).toBe(rawPayload);
    expect(capturedMatchedIndex).toBe(0);

    const siblingRes = await app.handle(
      new Request("http://localhost/api/orders", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '  { "sku" : "pro-plan" , "qty" : 2 }  ',
      }),
    );
    expect(siblingRes.status).toBe(200);
    expect(await siblingRes.json()).toEqual({ parsed: { sku: "pro-plan", qty: 2 } });
  });

  it("works cleanly with new Elysia({ aot: false }) and alongside global .onParse({ as: 'global' }) hooks", async () => {
    const rawPayload =
      '  {\n  "event_id": "evt_aot_1",\n  "event_type": "invoice.paid",\n  "version": 1,\n  "occurred_at": 1700000000,\n  "data": { "invoice_id": "inv_aot" }\n}\n';
    const signed = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: rawPayload,
    });

    for (const aot of [true, false]) {
      const seenIds: string[] = [];
      const app = new Elysia({ aot })
        .onParse({ as: "global" }, ({ request, contentType }) => {
          if (contentType === "application/xml") {
            return request.text();
          }
        })
        .use(
          paymosWebhook({
            webhookSecret: SECRET,
            nowSeconds: NOW,
            onEvent: (event, ctx) => {
              expect(ctx.rawBody).toBe(rawPayload);
              seenIds.push(event.event_id);
            },
          }),
        )
        .post("/xml", ({ body }) => ({ xml: body }))
        .post("/json", ({ body }) => ({ json: body }));

      const whRes = await app.handle(
        new Request("http://localhost/webhooks/paymos", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
          },
          body: rawPayload,
        }),
      );
      expect(whRes.status, `aot=${aot} webhook status`).toBe(200);
      expect(await whRes.json()).toEqual({ received: true });
      expect(seenIds).toEqual(["evt_aot_1"]);

      // Global onParse XML route and standard JSON sibling route both remain intact
      const xmlRes = await app.handle(
        new Request("http://localhost/xml", {
          method: "POST",
          headers: { "content-type": "application/xml" },
          body: "<ok/>",
        }),
      );
      expect(xmlRes.status).toBe(200);
      expect(await xmlRes.json()).toEqual({ xml: "<ok/>" });

      const jsonRes = await app.handle(
        new Request("http://localhost/json", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: '{"hello":"world"}',
        }),
      );
      expect(jsonRes.status).toBe(200);
      expect(await jsonRes.json()).toEqual({ json: { hello: "world" } });
    }
  });

  it("supports dual-v1 secret rotation pinned to the contract.json webhook vector", async () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","is_test":true}}';
    const rotated = await signWebhook({
      secret: "whsec_test_previous",
      secondarySecret: "whsec_test_secret",
      timestamp: 1700000000,
      rawBody,
    });
    const contractHeader = rotated.header;

    let matchedIndex = -1;
    let sigCount = 0;

    const app = new Elysia().use(
      paymosWebhook({
        path: "/custom/paymos-hook",
        webhookSecret: "whsec_test_secret",
        nowSeconds: 1700000000,
        toleranceSeconds: 300,
        onEvent: (_event, ctx) => {
          matchedIndex = ctx.verification.matchedIndex;
          sigCount = ctx.verification.signatureCount;
          ctx.set.status = 202;
          return { received: true, rotated: true };
        },
      }),
    );

    const res = await app.handle(
      new Request("http://localhost/custom/paymos-hook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: contractHeader,
        },
        body: rawBody,
      }),
    );

    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ received: true, rotated: true });
    expect(matchedIndex).toBe(1);
    expect(sigCount).toBe(2);
  });

  it("rejects oversized payloads with HTTP 413 for both declared Content-Length and chunked streams", async () => {
    const onEvent = vi.fn();
    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: SECRET,
        maxBodyBytes: 64,
        nowSeconds: NOW,
        onEvent,
      }),
    );

    const declaredRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": "512",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=${NOW},v1=${"a".repeat(64)}`,
        },
        body: JSON.stringify({ pad: "x".repeat(200) }),
      }),
    );
    await expectProblemDetails(declaredRes, {
      status: 413,
      title: "Payload Too Large",
      code: "payload_too_large",
      detail: "Webhook payload exceeds the maximum allowed size.",
    });

    const bigPayload = JSON.stringify({ pad: "y".repeat(200) });
    const bigSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: bigPayload,
    });
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const bytes = new TextEncoder().encode(bigPayload);
        controller.enqueue(bytes.subarray(0, 40));
        controller.enqueue(bytes.subarray(40));
        controller.close();
      },
    });
    const chunkedReq = new Request("http://localhost/webhooks/paymos", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: bigSigned.header,
      },
      body: stream,
      duplex: "half",
    } as RequestInit);

    const streamRes = await app.handle(chunkedReq);
    await expectProblemDetails(streamRes, {
      status: 413,
      title: "Payload Too Large",
      code: "payload_too_large",
      detail: "Webhook payload exceeds the maximum allowed size.",
    });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects out-of-window replay timestamps BEFORE streaming request body and cancels the stream", async () => {
    let streamCancelled = false;
    let pulled = 0;
    const onEvent = vi.fn();

    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: SECRET,
        nowSeconds: NOW,
        toleranceSeconds: 300,
        maxBodyBytes: 64,
        onEvent,
      }),
    );

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1;
        controller.enqueue(new Uint8Array(100));
      },
      cancel() {
        streamCancelled = true;
      },
    });

    const staleReq = new Request("http://localhost/webhooks/paymos", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=${NOW - 600},v1=${"a".repeat(64)}`,
      },
      body: stream,
      duplex: "half",
    } as RequestInit);

    const res = await app.handle(staleReq);
    await expectProblemDetails(
      res,
      {
        status: 401,
        title: "Unauthorized",
        code: "timestamp_skew",
        detail: "Webhook timestamp is outside the allowed replay window.",
      },
      ["600s", "300s"],
    );
    expect(streamCancelled).toBe(true);
    expect(pulled).toBeLessThanOrEqual(1);
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("fails closed when webhookSecret is empty, missing, or resolver fails and masks internal config errors as invalid_signature", async () => {
    const onEvent = vi.fn();
    const body =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const sig = await signWebhook({ secret: "whsec_other", timestamp: NOW, rawBody: body });

    for (const badSecret of [
      "",
      "   ",
      undefined,
      () => "",
      () => {
        throw new Error("VAULT_SECRET_RESOLVER_CRASH_CANARY");
      },
    ]) {
      const app = new Elysia().use(
        paymosWebhook({
          webhookSecret: badSecret,
          nowSeconds: NOW,
          onEvent,
        }),
      );
      const res = await app.handle(
        new Request("http://localhost/webhooks/paymos", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig.header,
          },
          body,
        }),
      );
      await expectProblemDetails(
        res,
        {
          status: 401,
          title: "Unauthorized",
          code: "invalid_signature",
          detail: "Webhook signature verification failed.",
        },
        ["empty_secret", "VAULT_SECRET_RESOLVER_CRASH_CANARY", "not configured"],
      );
    }
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("masks internal nowSeconds clock errors as generic 401 invalid_signature ProblemDetails", async () => {
    const onEvent = vi.fn();
    const body =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const sig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: body });

    for (const badClock of [
      () => {
        throw new Error("INTERNAL_CLOCK_FAILURE_CANARY");
      },
      () => Number.NaN,
      () => -1,
    ]) {
      const app = new Elysia().use(
        paymosWebhook({
          webhookSecret: SECRET,
          nowSeconds: badClock,
          onEvent,
        }),
      );
      const res = await app.handle(
        new Request("http://localhost/webhooks/paymos", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig.header,
          },
          body,
        }),
      );
      await expectProblemDetails(
        res,
        {
          status: 401,
          title: "Unauthorized",
          code: "invalid_signature",
          detail: "Webhook signature verification failed.",
        },
        ["invalid_timestamp", "INTERNAL_CLOCK_FAILURE_CANARY"],
      );
    }
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects missing, malformed, expired, and tampered signatures with 401 ProblemDetails without leaking secrets", async () => {
    const onEvent = vi.fn();
    const body =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';

    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: SECRET,
        nowSeconds: NOW,
        toleranceSeconds: 300,
        onEvent,
      }),
    );

    const missingRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body,
      }),
    );
    await expectProblemDetails(missingRes, {
      status: 401,
      title: "Unauthorized",
      code: "missing_signature",
      detail: "Missing webhook signature header.",
    });

    const malformedRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: "t=1700000000,v1=not-hex",
        },
        body,
      }),
    );
    await expectProblemDetails(malformedRes, {
      status: 401,
      title: "Unauthorized",
      code: "malformed_header",
      detail: "Malformed webhook signature header.",
    });

    const expiredSig = await signWebhook({ secret: SECRET, timestamp: NOW - 301, rawBody: body });
    const expiredRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: expiredSig.header,
        },
        body,
      }),
    );
    await expectProblemDetails(
      expiredRes,
      {
        status: 401,
        title: "Unauthorized",
        code: "timestamp_skew",
        detail: "Webhook timestamp is outside the allowed replay window.",
      },
      ["301s", "300s"],
    );

    const validSig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: body });
    const tamperedRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSig.header,
        },
        body: body.replace("inv_1", "inv_2"),
      }),
    );
    await expectProblemDetails(
      tamperedRes,
      {
        status: 401,
        title: "Unauthorized",
        code: "invalid_signature",
        detail: "Webhook signature verification failed.",
      },
      [SECRET, validSig.signature, "signature_mismatch"],
    );
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects validly signed invalid UTF-8, invalid JSON, non-object JSON, invalid envelopes, and unreadable streams with HTTP 400 ProblemDetails", async () => {
    const onEvent = vi.fn();
    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: SECRET,
        nowSeconds: NOW,
        onEvent,
      }),
    );

    const badUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
    const utf8Sig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: badUtf8 });
    const utf8Res = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: utf8Sig.header,
        },
        body: badUtf8,
      }),
    );
    await expectProblemDetails(utf8Res, {
      status: 400,
      title: "Bad Request",
      code: "invalid_utf8",
      detail: "Webhook body is not valid UTF-8.",
    });

    const badJson = "{not valid json";
    const jsonSig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: badJson });
    const jsonRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: jsonSig.header,
        },
        body: badJson,
      }),
    );
    await expectProblemDetails(jsonRes, {
      status: 400,
      title: "Bad Request",
      code: "invalid_json",
      detail: "Webhook body is not valid JSON.",
    });

    // Failing request body stream returns 400 invalid_payload without leaking stream exception message
    const failingStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.error(new Error("SENSITIVE_SOCKET_STREAM_ERR_CANARY"));
      },
    });
    const streamErrRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=${NOW},v1=${"a".repeat(64)}`,
        },
        body: failingStream,
        duplex: "half",
      } as RequestInit),
    );
    await expectProblemDetails(
      streamErrRes,
      {
        status: 400,
        title: "Bad Request",
        code: "invalid_payload",
        detail: "Invalid webhook payload.",
      },
      ["SENSITIVE_SOCKET_STREAM_ERR_CANARY"],
    );

    // Non-object JSON AND JSON objects missing required Paymos envelope fields
    const invalidPayloads = [
      "null",
      "[1,2,3]",
      '"hello"',
      "42",
      "true",
      "{}",
      '{"event_id":"e1"}',
      '{"event_id":"","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"e1","event_type":"invoice.paid","version":0,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":-1,"data":{}}',
      '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}',
    ];

    for (const badPayload of invalidPayloads) {
      const sig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: badPayload });
      const res = await app.handle(
        new Request("http://localhost/webhooks/paymos", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig.header,
          },
          body: badPayload,
        }),
      );
      await expectProblemDetails(res, {
        status: 400,
        title: "Bad Request",
        code: "invalid_payload",
        detail: "Invalid webhook payload.",
      });
    }

    expect(onEvent).not.toHaveBeenCalled();
  });

  it("handles unhandled onEvent errors safely (500 ProblemDetails without leaking stack), async resolvers, custom signatureHeader, and multiple mounts", async () => {
    const liveBody =
      '{"event_id":"evt_err","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"is_test":false}}';
    const sandboxBody =
      '{"event_id":"evt_err","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"is_test":true}}';
    const sig1 = await signWebhook({ secret: "whsec_live_1", timestamp: NOW, rawBody: liveBody });
    const sig2 = await signWebhook({ secret: "whsec_test_2", timestamp: NOW, rawBody: sandboxBody });

    const app = new Elysia()
      .use(
        paymosWebhook({
          path: "/webhooks/live",
          webhookSecret: async () => "whsec_live_1",
          nowSeconds: NOW,
          onEvent: () => {
            throw new Error("internal db password=supersecret");
          },
        }),
      )
      .use(
        paymosWebhook({
          path: "/webhooks/sandbox",
          signatureHeader: "X-Custom-Paymos-Signature",
          webhookSecret: async () => "whsec_test_2",
          nowSeconds: NOW,
          onEvent: (event) => ({ received: true, id: event.event_id }),
        }),
      );

    const errRes = await app.handle(
      new Request("http://localhost/webhooks/live", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig1.header },
        body: liveBody,
      }),
    );
    await expectProblemDetails(
      errRes,
      {
        status: 500,
        title: "Internal Server Error",
        code: "webhook_handler_error",
        detail: "Webhook handler failed.",
      },
      ["supersecret", "internal db"],
    );

    const okRes = await app.handle(
      new Request("http://localhost/webhooks/sandbox", {
        method: "POST",
        headers: { "X-Custom-Paymos-Signature": sig2.header },
        body: sandboxBody,
      }),
    );
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({ received: true, id: "evt_err" });
  });

  it("validates paymosWebhook configuration options eagerly (including RFC 7230 signatureHeader)", () => {
    expect(() => paymosWebhook({} as never)).toThrow(PaymosConfigurationError);
    expect(() =>
      paymosWebhook({ path: "no-leading-slash", webhookSecret: SECRET, onEvent: () => undefined }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      paymosWebhook({ maxBodyBytes: 0, webhookSecret: SECRET, onEvent: () => undefined }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      paymosWebhook({ toleranceSeconds: 86_401, webhookSecret: SECRET, onEvent: () => undefined }),
    ).toThrow(PaymosConfigurationError);

    for (const badHeader of ["", "   ", "Bad Header", "X-Sig\r\nX: 1", "X:Bad"]) {
      expect(
        () =>
          paymosWebhook({
            signatureHeader: badHeader,
            webhookSecret: SECRET,
            onEvent: () => undefined,
          }),
        `Expected invalid signatureHeader: ${JSON.stringify(badHeader)}`,
      ).toThrow(PaymosConfigurationError);
    }
  });

  it("supports custom onError responder and verifies TON raw/friendly payloads end-to-end", async () => {
    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: "whsec_sdk_fixture",
        nowSeconds: 1700000000,
        onEvent: (event) => ({
          ok: true,
          event_id: event.event_id,
          event_type: event.event_type,
        }),
        onError: (err) =>
          new Response(JSON.stringify({ customCode: err.code }), {
            status: err.status,
            headers: { "content-type": "application/json" },
          }),
      }),
    );

    const tonFriendlyBody =
      '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}';
    const tonOk = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]:
            "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        },
        body: tonFriendlyBody,
      }),
    );
    expect(tonOk.status).toBe(200);
    expect(await tonOk.json()).toEqual({
      ok: true,
      event_id: "evt_invoice_friendly",
      event_type: "invoice.paid",
    });

    const customErr = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: tonFriendlyBody,
      }),
    );
    expect(customErr.status).toBe(401);
    expect(await customErr.json()).toEqual({ customCode: "missing_signature" });
  });

  it("falls back to canonical RFC 9457 ProblemDetails with zero exception leakage when custom onError throws (sync or async)", async () => {
    const validBody =
      '{"event_id":"evt_fallback","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const badJsonBody = "{broken";
    const badJsonSig = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: badJsonBody,
    });
    const validSig = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: validBody,
    });

    const syncThrowApp = new Elysia()
      .use(
        paymosWebhook({
          path: "/webhooks/sync-throw",
          webhookSecret: SECRET,
          maxBodyBytes: 256,
          nowSeconds: NOW,
          onEvent: () => {
            throw new Error("ON_EVENT_SENSITIVE_CANARY");
          },
          onError: () => {
            throw new Error("ON_ERROR_SYNC_SENSITIVE_CANARY");
          },
        }),
      )
      .use(
        paymosWebhook({
          path: "/webhooks/empty-secret-throw",
          webhookSecret: "",
          nowSeconds: NOW,
          onEvent: () => undefined,
          onError: async () => {
            throw new Error("ON_ERROR_ASYNC_SENSITIVE_CANARY");
          },
        }),
      );

    // 401 missing_signature fallback when sync onError throws
    const res401 = await syncThrowApp.handle(
      new Request("http://localhost/webhooks/sync-throw", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: validBody,
      }),
    );
    await expectProblemDetails(
      res401,
      {
        status: 401,
        title: "Unauthorized",
        code: "missing_signature",
        detail: "Missing webhook signature header.",
      },
      ["ON_ERROR_SYNC_SENSITIVE_CANARY"],
    );

    // 401 masked empty_secret fallback when async onError throws
    const resMasked401 = await syncThrowApp.handle(
      new Request("http://localhost/webhooks/empty-secret-throw", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSig.header,
        },
        body: validBody,
      }),
    );
    await expectProblemDetails(
      resMasked401,
      {
        status: 401,
        title: "Unauthorized",
        code: "invalid_signature",
        detail: "Webhook signature verification failed.",
      },
      ["ON_ERROR_ASYNC_SENSITIVE_CANARY", "empty_secret", "not configured"],
    );

    // 400 invalid_json fallback when onError throws
    const res400 = await syncThrowApp.handle(
      new Request("http://localhost/webhooks/sync-throw", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: badJsonSig.header,
        },
        body: badJsonBody,
      }),
    );
    await expectProblemDetails(
      res400,
      {
        status: 400,
        title: "Bad Request",
        code: "invalid_json",
        detail: "Webhook body is not valid JSON.",
      },
      ["ON_ERROR_SYNC_SENSITIVE_CANARY"],
    );

    // 413 payload_too_large fallback when onError throws
    const res413 = await syncThrowApp.handle(
      new Request("http://localhost/webhooks/sync-throw", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": "512",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSig.header,
        },
        body: "x".repeat(200),
      }),
    );
    await expectProblemDetails(
      res413,
      {
        status: 413,
        title: "Payload Too Large",
        code: "payload_too_large",
        detail: "Webhook payload exceeds the maximum allowed size.",
      },
      ["ON_ERROR_SYNC_SENSITIVE_CANARY"],
    );

    // 500 webhook_handler_error fallback when both onEvent and onError throw
    const res500 = await syncThrowApp.handle(
      new Request("http://localhost/webhooks/sync-throw", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSig.header,
        },
        body: validBody,
      }),
    );
    await expectProblemDetails(
      res500,
      {
        status: 500,
        title: "Internal Server Error",
        code: "webhook_handler_error",
        detail: "Webhook handler failed.",
      },
      ["ON_EVENT_SENSITIVE_CANARY", "ON_ERROR_SYNC_SENSITIVE_CANARY"],
    );
  });

  it("R10-A5-07: enforces explicit whsec_live_/whsec_test_ prefix vs strict boolean data.is_test across single and rotated secrets", async () => {
    const liveOnEvent = vi.fn();
    const testOnEvent = vi.fn();
    const rotatedOnEvent = vi.fn();
    const genericOnEvent = vi.fn();

    const app = new Elysia()
      .use(
        paymosWebhook({
          path: "/webhooks/live-env",
          webhookSecret: "whsec_live_primary",
          nowSeconds: NOW,
          onEvent: liveOnEvent,
        }),
      )
      .use(
        paymosWebhook({
          path: "/webhooks/test-env",
          webhookSecret: "whsec_test_primary",
          nowSeconds: NOW,
          onEvent: testOnEvent,
        }),
      )
      .use(
        paymosWebhook({
          path: "/webhooks/rotated-env",
          webhookSecret: ["whsec_live_rot_new", "whsec_test_rot_old"],
          nowSeconds: NOW,
          onEvent: rotatedOnEvent,
        }),
      )
      .use(
        paymosWebhook({
          path: "/webhooks/generic-env",
          webhookSecret: "whsec_generic_custom",
          nowSeconds: NOW,
          onEvent: genericOnEvent,
        }),
      );

    const post = async (routePath: string, signingSecret: string, data: Record<string, unknown>) => {
      const body = JSON.stringify({
        event_id: "evt_env_check",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data,
      });
      const sig = await signWebhook({ secret: signingSecret, timestamp: NOW, rawBody: body });
      return app.handle(
        new Request(`http://localhost${routePath}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig.header,
          },
          body,
        }),
      );
    };

    // 1. whsec_live_* rejects true, missing, null, strings, numbers with 403 environment_mismatch
    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: null },
      { invoice_id: "inv_4", is_test: "false" },
      { invoice_id: "inv_5", is_test: 0 },
      { invoice_id: "inv_6", is_test: 1 },
    ]) {
      const res = await post("/webhooks/live-env", "whsec_live_primary", badData);
      await expectProblemDetails(res, {
        status: 403,
        title: "Forbidden",
        code: "environment_mismatch",
        detail: "Webhook event environment does not match the signing secret environment.",
      });
    }
    expect(liveOnEvent).not.toHaveBeenCalled();

    const liveOk = await post("/webhooks/live-env", "whsec_live_primary", {
      invoice_id: "inv_ok",
      is_test: false,
    });
    expect(liveOk.status).toBe(200);
    expect(liveOnEvent).toHaveBeenCalledTimes(1);

    // 2. whsec_test_* rejects false, missing, "true", 1 with 403 environment_mismatch
    for (const badData of [
      { invoice_id: "inv_1", is_test: false },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: "true" },
      { invoice_id: "inv_4", is_test: 1 },
    ]) {
      const res = await post("/webhooks/test-env", "whsec_test_primary", badData);
      await expectProblemDetails(res, {
        status: 403,
        title: "Forbidden",
        code: "environment_mismatch",
        detail: "Webhook event environment does not match the signing secret environment.",
      });
    }
    expect(testOnEvent).not.toHaveBeenCalled();

    const testOk = await post("/webhooks/test-env", "whsec_test_primary", {
      invoice_id: "inv_ok",
      is_test: true,
    });
    expect(testOk.status).toBe(200);
    expect(testOnEvent).toHaveBeenCalledTimes(1);

    // 3. Rotated secrets enforce the EXACT matched secret's prefix
    const rotMismatch = await post("/webhooks/rotated-env", "whsec_test_rot_old", {
      invoice_id: "inv_rot",
      is_test: false,
    });
    expect(rotMismatch.status).toBe(403);
    expect(rotatedOnEvent).not.toHaveBeenCalled();

    const rotOkTest = await post("/webhooks/rotated-env", "whsec_test_rot_old", {
      invoice_id: "inv_rot",
      is_test: true,
    });
    expect(rotOkTest.status).toBe(200);
    const rotOkLive = await post("/webhooks/rotated-env", "whsec_live_rot_new", {
      invoice_id: "inv_rot",
      is_test: false,
    });
    expect(rotOkLive.status).toBe(200);
    expect(rotatedOnEvent).toHaveBeenCalledTimes(2);

    // 4. Generic unprefixed whsec_* remains backwards compatible without data.is_test
    const genericOk = await post("/webhooks/generic-env", "whsec_generic_custom", {
      invoice_id: "inv_generic",
    });
    expect(genericOk.status).toBe(200);
    expect(genericOnEvent).toHaveBeenCalledTimes(1);
  });
});
